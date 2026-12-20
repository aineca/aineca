# SPDX-License-Identifier: GPL-3.0-or-later
"""The ``aineca-signer`` command: the signer service and the key ceremonies.

``aineca-signer serve <store>`` is what ``aineca-signer@<store>.service`` runs:
it opens the key store with the secret systemd hands it, refuses to start if
the store cannot be opened, and consumes the store's queue.

The other subcommands are key ceremonies, run by a CA administrator on the
signer host or on an offline machine holding a root key store:

- ``init-store``, ``generate-key``, ``list-keys``, ``destroy-key``;
- ``create-root``: self-sign a root CA certificate;
- ``create-request``: a certificate request for a subordinate CA key;
- ``sign-subordinate``: certify a subordinate CA from its request;
- ``create-crl``: list the subordinate CAs that an offline CA revoked.

Ceremonies print what participants should record (identifiers, fingerprints)
and append every step to the key event log.
"""

from __future__ import annotations

import argparse
import datetime
import errno
import getpass
import hashlib
import logging
import os
import pwd
import secrets
import sys
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import Flask, current_app
from redis.exceptions import RedisError
from rq import Queue, SimpleWorker
from rq.job import Job
from sqlalchemy import create_engine
from sqlalchemy import text as sql_text
from sqlalchemy.exc import SQLAlchemyError

from aineca import clitext, logjson, readx509, schema
from aineca.audit import syslog
from aineca.clitext import N_, _
from aineca.config import (
    ENV_PREFIX,
    ConfigError,
    load_settings,
    shared_roles,
    signer_database_url,
    web_role,
)
from aineca.cryptofloor import KeyAlgorithm
from aineca.inputs import is_line, visible
from aineca.jobs.alive import StayRegistered, StopsPromptly
from aineca.jobs.guard import GuardedJob, ValkeyOpenError, check_closed
from aineca.jobs.names import signer_queue
from aineca.keystore import KeyHandle, KeyStore, KeyStoreError
from aineca.profiles import ca as ca_profiles
from aineca.signer import ALLOWED_FUNCTIONS, configs
from aineca.signer import certificates as certs
from aineca.signer.audit import (
    AuditUnavailableError,
    CeremonyAudit,
    DatabaseAudit,
    JsonLinesAudit,
    key_target,
)
from aineca.signer.stores import (
    STATE_DIRECTORY,
    StoreConfig,
    StoreConfigError,
    build,
    parse,
    read_secret,
)

log = logging.getLogger("aineca.signer")
# A job still running this long after its own time limit is stuck where the
# limit cannot stop it, such as in a key store that no longer answers: the
# signer then ends, with this status, and systemd starts it again.
# How often the signer lists its keys again, from a thread, as a sign of life.
SIGN_OF_LIFE_EVERY: Final = 300
STUCK_AFTER: Final = 60
EXIT_STUCK: Final = 70


@contextmanager
def _backstop(seconds: float, what: str) -> Iterator[None]:
    """End the process if what runs inside takes longer than some seconds.

    Args:
        seconds: How long it may take.
        what: What runs, for the log.

    Yields:
        Nothing; the timer stops when the block ends.
    """

    def give_up() -> None:
        log.critical("%s still runs after %d s: the signer stops", what, seconds)
        logging.shutdown()
        os._exit(EXIT_STUCK)

    timer = threading.Timer(seconds, give_up)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()


class SignerJob(GuardedJob):
    """A signer job: one of the functions on the signer's allow-list only."""

    allowed = ALLOWED_FUNCTIONS


def _say(text: str, *, error: bool = False) -> None:
    """Print one line, with the code of whatever would not show.

    Names come from files made by others: a hidden character, or one that the
    terminal obeys, must not change what a ceremony's witnesses read.

    Args:
        text: The line.
        error: Whether it goes to the standard error.
    """
    print(visible(text), file=sys.stderr if error else sys.stdout)


def _ask_secret(prompt: str) -> bytes:
    """Ask for a secret at the terminal.

    Args:
        prompt: What to show.

    Returns:
        The secret.

    Raises:
        CommandError: If what is typed is not text.
    """
    try:
        return getpass.getpass(prompt).encode()
    except UnicodeEncodeError:
        raise CommandError(
            _("what you typed is not valid UTF-8 text: check the terminal's character encoding")
        ) from None


class CommandError(Exception):
    """A ceremony step cannot go on; the message says why."""


def _own_file_hint(store: str, chosen: str | None) -> str:
    """Point to the store's own file when the default configuration failed."""
    if chosen is not None:
        return ""
    try:
        return _(" (each signer reads its own file: write {path})").format(
            path=configs.path_of(store)
        )
    except configs.SignerConfigError:
        return ""


class _Context:
    """Settings and helpers shared by the subcommands."""

    def __init__(self, args: argparse.Namespace, *, require_secret_key: bool) -> None:
        # The store's own file, /etc/aineca-signer/<store>.toml, when there is
        # one: the application made later in this process reads it too.
        chosen = configs.environment(args.store, os.environ).get(f"{ENV_PREFIX}CONFIG")
        if chosen is not None:
            os.environ[f"{ENV_PREFIX}CONFIG"] = chosen
        try:
            self.settings = load_settings(require_secret_key=require_secret_key)
            self.stores = parse(self.settings["KEYSTORES"])
        except (ConfigError, StoreConfigError) as exc:
            raise CommandError(str(exc) + _own_file_hint(args.store, chosen)) from exc
        self.args = args
        self.demo: bool = self.settings["DEMO_MODE"]
        try:
            syslog.configure(self.settings)
        except syslog.SyslogConfigError as exc:
            raise CommandError(str(exc)) from exc
        actor = f"{_user_name(os.geteuid())} via aineca-signer {args.command}"
        self.audit: CeremonyAudit
        if args.audit_log:
            self.audit = JsonLinesAudit(Path(args.audit_log), actor)
        else:
            url = signer_database_url(self.settings)
            if not url:
                raise CommandError(
                    _(
                        "no database to record this step in: on an offline machine, "
                        "give --audit-log FILE (see the CA help page)"
                    )
                )
            self.audit = DatabaseAudit(create_engine(url, pool_pre_ping=True), actor)

    def config(self) -> StoreConfig:
        name: str = self.args.store
        if name not in self.stores:
            raise CommandError(
                _("no [keystores.{name}] table in the configuration").format(name=name)
            )
        return self.stores[name]

    def secret(self, config: StoreConfig, *, prompt: bool = True) -> bytes | None:
        found = read_secret(config)
        if found is not None or not prompt:
            return found
        if config.backend == "pkcs11":
            asked = _("PIN of key store {store}: ")
        else:
            asked = _("Passphrase of key store {store}: ")
        return _ask_secret(asked.format(store=config.name))

    @contextmanager
    def store(self) -> Iterator[KeyStore]:
        config = self.config()
        store = build(config, demo=self.demo)
        secret = self.secret(config, prompt=not self.demo_store(config))
        try:
            store.open(secret)
        except KeyStoreError as exc:
            # A wrong secret, or a PIN locked by wrong ones: kept in the log.
            with suppress(AuditUnavailableError, OSError):
                self.audit.write(
                    "keystore.open",
                    target=f"keystore:{config.name}",
                    outcome="failed",
                    details={"error": str(exc)},
                )
            raise CommandError(_(_STORE_FAILED).format(store=config.name, error=exc)) from exc
        try:
            yield store
        except KeyStoreError as exc:
            raise CommandError(_(_STORE_FAILED).format(store=config.name, error=exc)) from exc
        finally:
            store.close()

    def demo_store(self, config: StoreConfig) -> bool:
        if not self.demo or config.backend != "software" or config.directory is None:
            return False
        from aineca.keystore.software import is_unprotected  # noqa: PLC0415

        return is_unprotected(config.directory)


def _find_key(store: KeyStore, wanted: str) -> KeyHandle:
    """Find a key by identifier, or by label when only one key has it.

    Args:
        store: The open store.
        wanted: A key identifier or a label.

    Returns:
        The key.

    Raises:
        CommandError: If no key, or more than one, matches.
    """
    keys = store.list_keys()
    for key in keys:
        if key.key_id == wanted:
            return key
    labelled = [key for key in keys if key.label == wanted]
    if len(labelled) == 1:
        return labelled[0]
    if labelled:
        raise CommandError(
            _("{count} keys are labelled {label!r}: name one by identifier").format(
                count=len(labelled), label=wanted
            )
        )
    raise CommandError(
        _("no key {key!r} in key store {store}").format(key=wanted, store=store.name)
    )


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid {uid}"


# What failed with a file, by verb.
_FILE_FAILURES: Final = {
    "write": N_("cannot write {path}: {error} (running as {user})"),
    "read": N_("cannot read {path}: {error} (running as {user})"),
    "use": N_("cannot use {path}: {error} (running as {user})"),
}


def _file_error(verb: str, path: str | os.PathLike[str], exc: OSError) -> CommandError:
    """Explain a file that cannot be used, naming the user the command runs as.

    When the file, or the nearest directory above it that exists, belongs to
    another user and refused it, the message says which one to run the
    command as; for root, whom the packaged command never runs as, it points
    to a directory the signer's user can use instead.

    Args:
        verb: What failed: ``write``, ``read`` or ``use``.
        path: The file.
        exc: The error.

    Returns:
        The error to report.
    """
    target = Path(path)
    me = _user_name(os.geteuid())
    message = _(_FILE_FAILURES[verb]).format(path=target, error=exc.strerror, user=me)
    for place in (target, *target.parents):
        try:
            owner = _user_name(place.stat().st_uid)
        except OSError:
            continue
        # Only a refusal comes from the owner; a missing file or a read-only
        # disk does not, and a user without a name cannot be named in a command.
        if owner == me or exc.errno not in {errno.EACCES, errno.EPERM}:
            break
        if owner == "root":
            if me != "root" and not me.startswith("uid "):
                ceremony = STATE_DIRECTORY / "ceremony"
                message += _(
                    "; {place} belongs to root: work in a directory that {user} can use, "
                    "for example {ceremony}, made with: "
                    "sudo install -d -o {user} -g {user} -m 0700 {ceremony}"
                ).format(place=place, user=me, ceremony=ceremony)
        elif not owner.startswith("uid "):
            message += _(
                "; {place} belongs to {owner}: run the command as {owner}, "
                "for example with sudo -u {owner}"
            ).format(place=place, owner=owner)
        break
    return CommandError(message)


def _fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


@contextmanager
def _new_file(path: Path) -> Iterator[Callable[[bytes], None]]:
    """Take a public file that must not exist yet, before anything is signed for it.

    The file is removed again if the step fails.

    Args:
        path: The file.

    Yields:
        Writes the file's contents and syncs them: called within the step,
        so that a full disk is recorded as its failure.

    Raises:
        CommandError: If it exists or cannot be written.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        raise CommandError(_("{path} exists: choose another file").format(path=path)) from None
    except OSError as exc:
        raise _file_error("write", path, exc) from exc
    with os.fdopen(descriptor, "wb") as handle:

        def put(data: bytes) -> None:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

        try:
            yield put
        except BaseException:
            path.unlink(missing_ok=True)
            raise


_STORE_FAILED: Final = N_("key store {store}: {error}")
# A profile file for the other kind of CA, by the kind the command makes.
_PROFILE_KINDS: Final = {
    ca_profiles.ROOT: N_("{path} is a profile for a subordinate CA, not a root CA"),
    ca_profiles.SUBORDINATE: N_("{path} is a profile for a root CA, not a subordinate CA"),
}
_NOT_A_CERTIFICATE: Final = N_("{path} is not a PEM certificate")
_NOT_A_REQUEST: Final = N_("{path} is not a PEM certificate request")


def _read_pem(path: Path, loader: Callable[[bytes], Any], what: str) -> Any:
    try:
        return loader(path.read_bytes())
    except OSError as exc:
        raise _file_error("read", path, exc) from exc
    except ValueError:
        raise CommandError(_(what).format(path=path)) from None


def _report(lines: dict[str, str]) -> None:
    width = max(len(name) for name in lines)
    for name, value in lines.items():
        _say(f"{name.ljust(width)}  {value}")


def _key_lines(store: KeyStore, key: KeyHandle) -> dict[str, str]:
    return {
        "key store": store.name,
        "key id": key.key_id,
        "label": key.label,
        "algorithm": key.algorithm.value,
        "public key sha256": _fingerprint(store.public_key(key)),
    }


@contextmanager
def _requested(ctx: _Context, action: str, target: str, details: dict[str, Any]) -> Iterator[None]:
    """Record a step before it is carried out, and its failure.

    Nothing is done when the request cannot be recorded. The caller records
    the result.

    Args:
        ctx: The command's context.
        action: What happens.
        target: What it happens to.
        details: What is known beforehand.

    Raises:
        CommandError: If the request cannot be recorded, or the step fails.
    """
    try:
        ctx.audit.write(action, target=target, outcome="requested", details=details)
    except AuditUnavailableError as exc:
        raise CommandError(_("nothing was done, because {error}").format(error=exc)) from exc
    try:
        yield
    except BaseException as exc:
        error = str(exc) or type(exc).__name__
        with suppress(AuditUnavailableError, OSError):
            ctx.audit.write(
                action, target=target, outcome="failed", details={**details, "error": error}
            )
        if isinstance(exc, certs.CertificateError | KeyStoreError | ValueError):
            raise CommandError(error) from exc
        raise


def _profile(args: argparse.Namespace, kind: str) -> ca_profiles.ProfileFile | None:
    """Read the profile file given on the command line, if there is one.

    Args:
        args: The arguments.
        kind: The kind of CA that the command is about.

    Returns:
        The profile version, or None.

    Raises:
        CommandError: If the file is not the one expected, or is for the other
            kind of CA.
    """
    if args.profile is None and args.profile_sha256 is None:
        return None
    if args.profile is None or args.profile_sha256 is None:
        raise CommandError(
            _("give both --profile and --profile-sha256, as the profile's page shows them")
        )
    path = Path(args.profile)
    try:
        with path.open("rb") as handle:
            data = handle.read(ca_profiles.MAX_FILE + 1)
    except OSError as exc:
        raise _file_error("read", path, exc) from exc
    if len(data) > ca_profiles.MAX_FILE:
        raise CommandError(_("{path} is too large to be a profile").format(path=path))
    try:
        found = ca_profiles.read_file(data, args.profile_sha256)
    except ca_profiles.ProfileFileError as exc:
        raise CommandError(f"{path}: {exc}") from exc
    if found.spec.kind != kind:
        raise CommandError(_(_PROFILE_KINDS[kind]).format(path=path))
    return found


def _profile_lines(profile: ca_profiles.ProfileFile | None) -> dict[str, str]:
    """What the ceremony record and the audit chain say of the profile used.

    Args:
        profile: The profile, if any.

    Returns:
        The lines, none without a profile.
    """
    if profile is None:
        return {}
    return {
        "profile": f"{profile.name} version {profile.version}",
        "profile sha256": profile.sha256,
    }


def _certify(
    ctx: _Context,
    step: str,
    key: KeyHandle,
    subject: x509.Name,
    make: Callable[[], x509.Certificate],
    *,
    profile: ca_profiles.ProfileFile | None,
) -> None:
    """Issue a CA certificate, write it, and record it.

    Args:
        ctx: The command's context.
        step: The ceremony step.
        key: The signing key.
        subject: The certificate's subject.
        make: Signs the certificate.
        profile: The profile followed, if any.
    """
    target = f"ca:{subject.rfc4514_string()}"
    followed = _profile_lines(profile)
    details = {
        "key": key_target(key.store, key.key_id),
        **{name.replace(" ", "_"): value for name, value in followed.items()},
    }
    with _new_file(Path(ctx.args.out)) as out, _requested(ctx, f"ca.{step}", target, details):
        certificate = make()
        out(certificate.public_bytes(serialization.Encoding.PEM))
    der = certificate.public_bytes(serialization.Encoding.DER)
    signature_oid = certificate.signature_algorithm_oid
    lines = {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serial": f"{certificate.serial_number:x}",
        "not after": certificate.not_valid_after_utc.isoformat(),
        "signed with": f"{key.algorithm.value} ({signature_oid.dotted_string})",
        "certificate sha256": _fingerprint(der),
        **followed,
        "written to": str(ctx.args.out),
    }
    ctx.audit.write(
        f"ca.{step}",
        target=target,
        details={
            "key": key_target(key.store, key.key_id),
            **{name.replace(" ", "_"): value for name, value in lines.items()},
        },
    )
    _report(lines)


def _subject(text: str, profile: ca_profiles.ProfileFile | None) -> x509.Name:
    """Read a CA's name, and complete it with what the profile fixes.

    Args:
        text: The name, in RFC 4514 form.
        profile: The profile, if any.

    Returns:
        The name.

    Raises:
        CommandError: If it is not a name, or not one the profile allows.
    """
    try:
        name = certs.parse_subject(text)
        return ca_profiles.subject(profile.spec, name, complete=True) if profile else name
    except (certs.CertificateError, ca_profiles.SubjectRefusedError) as exc:
        raise CommandError(str(exc)) from exc


def _years(args: argparse.Namespace, profile: ca_profiles.ProfileFile | None, usual: int) -> int:
    """The validity asked for, else the profile's usual one, else AINECA's.

    Args:
        args: The arguments.
        profile: The profile, if any.
        usual: The validity without a profile.

    Returns:
        A number of years.
    """
    if args.years is not None:
        return int(args.years)
    return profile.spec.default_years if profile else usual


# Subcommands ----------------------------------------------------------------


def warn_about_roles(settings: Mapping[str, Any], signer_url: str) -> list[str]:
    """Log what weakens the separation of the database roles (ADR 0042).

    Args:
        settings: The application settings.
        signer_url: The signer's database URL.

    Returns:
        The warnings, as logged.
    """
    found = [
        f"the {what} uses the web tier's database role, which ADR 0042 forbids: "
        f"set {what}_database_url"
        for what in shared_roles(settings)
    ]
    web = web_role(settings)
    if signer_url and web:
        engine = create_engine(signer_url, pool_pre_ping=True)
        try:
            with engine.connect() as connection:
                owner = connection.scalar(
                    sql_text(
                        "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE "
                        "relnamespace = 'public'::regnamespace AND relname = 'audit_entries'"
                    )
                )
        except SQLAlchemyError:
            owner = None
        finally:
            engine.dispose()
        if owner == web and "owner" not in shared_roles(settings):
            found.append(
                f"the web tier's role {web} owns the audit chain: hand the tables over "
                "(aineca-manage db handover)"
            )
    for warning in found:
        log.warning("%s", warning)
    return found


class SignerWorker(StayRegistered, StopsPromptly, SimpleWorker):
    """A worker that lists its keys and publishes, at once and every ten minutes.

    Both may fail at first: after an upgrade, the signer starts before
    ``aineca-manage db upgrade`` has run.

    Jobs run in this process, one after the other, with the key store it
    opened: no process per job, which a PKCS#11 module would not follow
    either. Each job has its own application context, hence its own
    database session, closed when it ends.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """Make the worker, for the application of the current context."""
        super().__init__(*args, **kwargs)
        self.app: Flask = current_app._get_current_object()  # type: ignore[attr-defined]

    def execute_job(self, job: Job, queue: Queue) -> None:
        """Run one job, in an application context of its own.

        A job stuck past its time limit ends the signer (:func:`_backstop`),
        as RQ ended the job's process when it made one.
        """
        limit = job.timeout or queue.DEFAULT_TIMEOUT
        with _backstop(limit + STUCK_AFTER, f"job {job.id}"), self.app.app_context():
            super().execute_job(job, queue)

    def run_maintenance_tasks(self) -> None:
        """List the keys and queue what is due, besides RQ's own maintenance."""
        from aineca.signer import publication, service  # noqa: PLC0415

        super().run_maintenance_tasks()  # type: ignore[no-untyped-call]
        with self.app.app_context():
            store = service.current_store()
            if service.register_keys(store):
                publication.plan(store)
                publication.resume(store)


def _keep_alive(app: Any, name: str, stop: threading.Event) -> None:
    """List the keys again every few minutes, whether Valkey answers or not.

    Args:
        app: The application, for its database.
        name: The key store's name.
        stop: Set when the signer stops.
    """
    from aineca.signer import service  # noqa: PLC0415

    while not stop.wait(SIGN_OF_LIFE_EVERY):
        with app.app_context():
            service.still_here(name)


def _signer_app(ctx: _Context, store: KeyStore, signer_url: str) -> Any:
    """Make the application the signer runs its jobs in.

    Args:
        ctx: The command's context.
        store: The open store, closed again if the application cannot be made.
        signer_url: The signer's own database address; empty if it has none.

    Returns:
        The application.
    """
    from aineca import create_app  # noqa: PLC0415

    # The signer serves no page: a key of its own, never written anywhere,
    # instead of the web tier's.
    own: dict[str, Any] = {"SECRET_KEY": secrets.token_urlsafe(32)}
    try:
        app = create_app({**own, "DATABASE_URL": signer_url} if signer_url else own)
        warn_about_roles(ctx.settings, signer_url)
    except BaseException:
        store.close()
        raise
    return app


def _serve(args: argparse.Namespace) -> None:
    from aineca.jobs import SERIALIZER, get_redis  # noqa: PLC0415
    from aineca.signer import service  # noqa: PLC0415

    ctx = _Context(args, require_secret_key=False)
    config = ctx.config()
    store = build(config, demo=ctx.demo)
    secret = ctx.secret(config, prompt=False)
    if secret is None and not ctx.demo_store(config):
        raise CommandError(
            _(
                "no secret for key store {store}: give the service its keystore-secret "
                "credential (LoadCredentialEncrypted=, see the CA help page)"
            ).format(store=config.name)
        )
    target = f"keystore:{config.name}"
    try:
        check_closed(ctx.settings["REDIS_URL"])
    except ValkeyOpenError as exc:
        ctx.audit.write(
            "signer.start", target=target, outcome="refused", details={"error": "valkey open"}
        )
        raise CommandError(str(exc)) from exc
    except RedisError as exc:
        raise CommandError(_("Valkey is out of reach: {error}").format(error=exc)) from exc
    signer_url = signer_database_url(ctx.settings)
    # Before its keys are open: new code never signs on an old schema.
    try:
        schema.refuse_another_schema(
            f"key store {config.name}", signer_url or ctx.settings["DATABASE_URL"]
        )
    except SystemExit as exc:
        raise CommandError(str(exc.code)) from None
    try:
        store.open(secret)
    except KeyStoreError as exc:
        ctx.audit.write(
            "signer.start", target=target, outcome="failed", details={"error": str(exc)}
        )
        raise CommandError(_(_STORE_FAILED).format(store=config.name, error=exc)) from exc
    if service.state_dir() is None:
        what = (
            "its last audit checkpoint and CRLs"
            if ctx.settings["AUDIT_KEYSTORE"] == config.name
            else "its last CRLs"
        )
        log.warning(
            "no state directory (STATE_DIRECTORY): the signer cannot write down %s, "
            "so it cannot tell when the database lost them",
            what,
        )
    app = _signer_app(ctx, store, signer_url)
    alive = threading.Event()
    try:
        service.attach(store)
        keys = store.list_keys()
        log.info("key store %r open: %d keys", store.name, len(keys))
        for key in keys:
            log.info("key %s %r %s", key.key_id, key.label, key.algorithm.value)
        ctx.audit.write(
            "signer.start",
            target=target,
            details={"keys": [key_target(key.store, key.key_id) for key in keys]},
        )
        threading.Thread(
            target=_keep_alive, args=(app, store.name, alive), name="sign-of-life", daemon=True
        ).start()
        with app.app_context():
            worker = SignerWorker(
                [signer_queue(store.name)],
                connection=get_redis(),
                job_class=SignerJob,
                serializer=SERIALIZER,
                # The description comes from Valkey: never copied into the log as it is.
                log_job_description=False,
            )
            worker.work(with_scheduler=False)
    finally:
        alive.set()
        service.detach()
        store.close()
        ctx.audit.write("signer.stop", target=target)


def _init_store(args: argparse.Namespace) -> None:
    from aineca.keystore.software import SoftwareKeyStore  # noqa: PLC0415

    ctx = _Context(args, require_secret_key=False)
    config = ctx.config()
    if config.backend != "software":
        raise CommandError(
            _("init-store creates software key stores; initialise a token with its own tools")
        )
    if args.no_passphrase and not ctx.demo:
        raise CommandError(_("a key store without a passphrase needs demo mode (demo_mode = true)"))
    passphrase: bytes | None = None
    if not args.no_passphrase:
        passphrase = ctx.secret(config, prompt=False)
        if passphrase is None:
            passphrase = _ask_secret(
                _("New passphrase of key store {store}: ").format(store=config.name)
            )
            if _ask_secret(_("Repeat it: ")) != passphrase:
                raise CommandError(_("the passphrases differ"))
    if config.directory is None:
        raise CommandError(_("key store {store} has no directory").format(store=config.name))
    target = f"keystore:{config.name}"
    details = {"backend": config.backend, "protected": passphrase is not None}
    with _requested(ctx, "keystore.create", target, details):
        try:
            SoftwareKeyStore.create(config.name, config.directory, passphrase, demo=ctx.demo)
        except OSError as exc:
            raise _file_error("write", exc.filename or config.directory, exc) from exc
        except KeyStoreError as exc:
            raise CommandError(
                _("cannot create key store {store}: {error}").format(store=config.name, error=exc)
            ) from exc
    ctx.audit.write("keystore.create", target=target, details=details)
    _report({"key store": config.name, "directory": str(config.directory)})


def _change_passphrase(args: argparse.Namespace) -> None:
    from aineca.keystore.software import SoftwareKeyStore, check_passphrase  # noqa: PLC0415

    ctx = _Context(args, require_secret_key=False)
    config = ctx.config()
    if config.backend != "software" or config.directory is None:
        raise CommandError(
            _(
                "change-passphrase changes software key stores; "
                "change a token's PIN with its own tools"
            )
        )
    none = _("key store {store} has no passphrase").format(store=config.name)
    if ctx.demo_store(config):
        raise CommandError(none)
    old: bytes | None = (
        _ask_secret(_("Current passphrase of key store {store}: ").format(store=config.name))
        if args.ask_current
        else ctx.secret(config)
    )
    if not old:
        raise CommandError(none)
    new = _ask_secret(_("New passphrase of key store {store}: ").format(store=config.name))
    if _ask_secret(_("Repeat it: ")) != new:
        raise CommandError(_("the passphrases differ"))
    try:
        check_passphrase(new, demo=ctx.demo)
    except KeyStoreError as exc:
        raise CommandError(str(exc)) from exc
    if new == old:
        raise CommandError(_("the new passphrase is the current one"))
    store = SoftwareKeyStore(config.name, config.directory, demo=ctx.demo)
    target = f"keystore:{config.name}"
    with _requested(ctx, "keystore.passphrase", target, {}):
        try:
            count = store.change_passphrase(old, new)
        except OSError as exc:
            raise _file_error("write", exc.filename or config.directory, exc) from exc
    ctx.audit.write("keystore.passphrase", target=target, details={"keys": count})
    _report({"key store": config.name, "keys sealed again": str(count)})
    if read_secret(config) is not None:
        print(
            _(
                "The signer of {store} reads the old passphrase from a file or credential: "
                "write the new one there before starting it again."
            ).format(store=config.name)
        )


def _generate_key(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    if not is_line(args.label):
        raise CommandError(_("the label holds control or invisible characters"))
    with ctx.store() as store:
        details = {"label": args.label, "algorithm": args.algorithm}
        with _requested(ctx, "key.generate", f"keystore:{store.name}", details):
            key = store.generate_key(args.label, KeyAlgorithm(args.algorithm))
        lines = _key_lines(store, key)
        ctx.audit.write(
            "key.generate",
            target=key_target(key.store, key.key_id),
            details={name.replace(" ", "_"): value for name, value in lines.items()},
        )
        _report(lines)


def _list_keys(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    with ctx.store() as store:
        for key in store.list_keys():
            fingerprint = _fingerprint(store.public_key(key))
            _say(f"{key.key_id}  {key.algorithm.value:<10}  {fingerprint}  {key.label}")


def _destroy_key(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    with ctx.store() as store:
        key = _find_key(store, args.key)
        _report(_key_lines(store, key))
        confirm = args.confirm
        if confirm is None:
            confirm = input(_("This cannot be undone. Type the key id to destroy the key: "))
        try:
            store.destroy_key(key, confirm=confirm.strip(), reason=args.reason, audit=ctx.audit)
        except KeyStoreError as exc:
            raise CommandError(str(exc)) from exc
        print(_("key {key} destroyed").format(key=key.key_id))


def _create_root(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    profile = _profile(args, ca_profiles.ROOT)
    spec = profile.spec if profile else None
    subject, years = _subject(args.subject, profile), _years(args, profile, _ROOT_YEARS)
    with ctx.store() as store:
        key = _find_key(store, args.key)
        _certify(
            ctx,
            "create-root",
            key,
            subject,
            lambda: certs.create_root(store, key, subject, years, spec),
            profile=profile,
        )


def _create_request(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    profile = _profile(args, ca_profiles.SUBORDINATE)
    subject = _subject(args.subject, profile)
    with ctx.store() as store:
        key = _find_key(store, args.key)
        if profile and key.algorithm.value not in profile.spec.key_types:
            raise CommandError(
                _("the profile does not allow {algorithm} keys").format(algorithm=key.algorithm)
            )
        target = f"ca:{subject.rfc4514_string()}"
        followed = _profile_lines(profile)
        details = {
            "key": key_target(key.store, key.key_id),
            **{name.replace(" ", "_"): value for name, value in followed.items()},
        }
        with (
            _new_file(Path(args.out)) as out,
            _requested(ctx, "ca.create-request", target, details),
        ):
            csr = certs.create_request(store, key, subject)
            out(csr.public_bytes(serialization.Encoding.PEM))
        der = csr.public_bytes(serialization.Encoding.DER)
        lines = {
            "subject": csr.subject.rfc4514_string(),
            "public key sha256": _fingerprint(store.public_key(key)),
            "request sha256": _fingerprint(der),
            **followed,
            "written to": str(args.out),
        }
        ctx.audit.write(
            "ca.create-request",
            target=target,
            details={
                **details,
                **{name.replace(" ", "_"): value for name, value in lines.items()},
            },
        )
        _report(lines)


def _sign_subordinate(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    issuer = _read_pem(Path(args.issuer), readx509.certificate, _NOT_A_CERTIFICATE)
    request = _read_pem(Path(args.request), readx509.request, _NOT_A_REQUEST)
    received = _fingerprint(request.public_bytes(serialization.Encoding.DER))
    if received != args.request_sha256.strip().lower():
        raise CommandError(
            _(
                "the request's sha256 is {received}, not the one given: "
                "it is not the request made on the subordinate's key store"
            ).format(received=received)
        )
    profile = _profile(args, ca_profiles.SUBORDINATE)
    spec, years = profile.spec if profile else None, _years(args, profile, _SUBORDINATE_YEARS)
    if profile:
        try:
            ca_profiles.subject(profile.spec, request.subject, complete=False)
        except ca_profiles.SubjectRefusedError as exc:
            raise CommandError(
                _("the request's name is refused: {error}").format(error=exc)
            ) from exc
    with ctx.store() as store:
        key = _find_key(store, args.key)
        _certify(
            ctx,
            "sign-subordinate",
            key,
            request.subject,
            lambda: certs.sign_subordinate(store, key, issuer, request, years, spec),
            profile=profile,
        )


def _create_crl(args: argparse.Namespace) -> None:
    from aineca import revocation  # noqa: PLC0415
    from aineca.signer import status  # noqa: PLC0415

    ctx = _Context(args, require_secret_key=False)
    issuer = _read_pem(Path(args.issuer), readx509.certificate, _NOT_A_CERTIFICATE)
    if not 1 <= args.days <= _CRL_MAX_DAYS:
        raise CommandError(_("a CRL is valid for 1 to {days} days").format(days=_CRL_MAX_DAYS))
    moment = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    number, listed = 1, []
    if args.previous:
        try:
            data = Path(args.previous).read_bytes()
            previous, last = revocation.check_crl(data, issuer)
            listed = revocation.read_entries(previous)
        except OSError as exc:
            raise _file_error("read", args.previous, exc) from exc
        except revocation.RevocationError as exc:
            raise CommandError(f"{args.previous}: {exc}") from exc
        number = last + 1
    for path in args.revoke:
        certificate = _read_pem(Path(path), readx509.certificate, _NOT_A_CERTIFICATE)
        if not readx509.is_issued_by(certificate, issuer):
            raise CommandError(_("{path} was not issued by this CA").format(path=path))
        if certificate.serial_number in {entry.serial for entry in listed}:
            raise CommandError(_("{path} is revoked already").format(path=path))
        listed.append(revocation.Entry(certificate.serial_number, moment, args.reason))
    next_update = moment + datetime.timedelta(days=args.days)
    with ctx.store() as store:
        key = _find_key(store, args.key)
        target = f"ca:{issuer.subject.rfc4514_string()}"
        details = {
            "key": key_target(key.store, key.key_id),
            "number": number,
            "revoked": [f"{entry.serial:x}" for entry in listed],
        }
        with _new_file(Path(args.out)) as out, _requested(ctx, "ca.create-crl", target, details):
            crl = status.make_crl(
                store,
                key,
                issuer,
                listed,
                number=number,
                this_update=moment,
                next_update=next_update,
            )
            out(crl.public_bytes(serialization.Encoding.PEM))
        lines = {
            "issuer": issuer.subject.rfc4514_string(),
            "crl number": str(number),
            "revoked": str(len(listed)),
            "next update": next_update.isoformat(),
            "crl sha256": _fingerprint(crl.public_bytes(serialization.Encoding.DER)),
            "written to": str(args.out),
        }
        ctx.audit.write(
            "ca.create-crl",
            target=target,
            details={
                **details,
                "next_update": lines["next update"],
                "crl_sha256": lines["crl sha256"],
            },
        )
        _report(lines)


PROG = "aineca-signer"
_REQUEST_SHA256 = "9f2c4e0b7d1a5f8e3c6b2a9d4e7f1c0b8a5d2e9f6c3b0a7d4e1f8c5b2a9e6d3f"
_PROFILE_SHA256 = "3b8e1f6a0c9d4e7b2a5f8c1d6e9b0a3f7c2d5e8b1a4f9c6d0e3b7a2f5c8d1e4b"
# Validity without a profile and without --years.
_ROOT_YEARS = 20
_SUBORDINATE_YEARS = 10
# How long an offline CA's CRL lasts: until the next ceremony, with some margin.
_CRL_DAYS = 180
_CRL_MAX_DAYS = 400
_CRL_REASONS = (
    "unspecified",
    "ca_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
    "privilege_withdrawn",
)

# What each subcommand does, and real examples of it.
COMMANDS: dict[str, tuple[str, list[clitext.Example]]] = {
    "serve": (
        N_("Run the signer of a key store, as aineca-signer@<store> does."),
        [(N_("Run the signer of the store issuing in the foreground:"), f"{PROG} serve issuing")],
    ),
    "init-store": (
        N_("Create a software key store declared in aineca.toml; asks for its passphrase."),
        [
            (N_("Create the store root-p384:"), f"{PROG} init-store root-p384"),
            (
                N_("On the offline root machine, with the key event log on a USB key:"),
                f"{PROG} --audit-log /media/usb/key-events.jsonl init-store root-p384",
            ),
        ],
    ),
    "change-passphrase": (
        N_("Seal a software key store's keys under a new passphrase; asks for both."),
        [
            (
                N_(
                    "Stop the store's signer first; then write the new passphrase where "
                    "the signer reads it:"
                ),
                f"{PROG} change-passphrase issuing",
            ),
            (
                N_("The file already holds the new passphrase: type the current one:"),
                f"{PROG} change-passphrase issuing --ask-current",
            ),
        ],
    ),
    "generate-key": (
        N_("Generate a key in a store; prints its identifier and public key fingerprint."),
        [
            (N_("A P-384 root key:"), f"{PROG} generate-key root-p384 root-p384-2026 ec-p384"),
            (
                N_("An ML-DSA-87 root key, for the post-quantum hierarchy:"),
                f"{PROG} generate-key root-pqc root-mldsa87-2026 ml-dsa-87",
            ),
        ],
    ),
    "list-keys": (
        N_("List a store's keys: identifier, label, algorithm and fingerprint."),
        [(N_("List the keys of the store issuing:"), f"{PROG} list-keys issuing")],
    ),
    "destroy-key": (
        N_("Destroy a key for good, after typing its identifier to confirm."),
        [
            (
                N_("Destroy a replaced issuing key:"),
                f'{PROG} destroy-key issuing issuing-p384-2025 --reason "replaced by 2026"',
            ),
        ],
    ),
    "create-root": (
        N_("Self-sign a root CA certificate with a key of the store."),
        [
            (
                N_("A root valid for 25 years:"),
                f'{PROG} create-root root-p384 root-p384-2026 --subject "CN=Example Root '
                f'P-384,O=Example,C=FR" --years 25 --out root-p384.pem',
            ),
            (
                N_("The same, under a profile made in the web pages:"),
                f'{PROG} create-root root-p384 root-p384-2026 --subject "CN=Example Root P-384" '
                f"--profile root-v1.json --profile-sha256 {_PROFILE_SHA256} --out root-p384.pem",
            ),
        ],
    ),
    "create-request": (
        N_("Make a certificate request for a subordinate CA key; prints its SHA-256."),
        [
            (
                N_("The request of an issuing CA, to carry to the root machine:"),
                f'{PROG} create-request issuing issuing-p384 --subject "CN=Example Issuing '
                f'CA P-384,O=Example,C=FR" --out issuing-p384.csr',
            ),
        ],
    ),
    "sign-subordinate": (
        N_("Certify a subordinate CA from its request, checked against its SHA-256."),
        [
            (
                N_("Sign the issuing CA's request on the root machine:"),
                f"{PROG} sign-subordinate root-p384 root-p384-2026 --issuer root-p384.pem "
                f"--request issuing-p384.csr --request-sha256 {_REQUEST_SHA256} --years 10 "
                "--out issuing-p384.pem",
            ),
        ],
    ),
    "create-crl": (
        N_("Make the CRL of an offline CA: the subordinate CAs it revoked, if any."),
        [
            (
                N_("The first CRL of a root, which revokes nothing:"),
                f"{PROG} create-crl root-p384 root-p384-2026 --issuer root-p384.pem --first "
                "--out root-p384-1.crl",
            ),
            (
                N_("The next one, which revokes an issuing CA:"),
                f"{PROG} create-crl root-p384 root-p384-2026 --issuer root-p384.pem "
                "--previous root-p384-1.crl --revoke issuing-p384.pem --reason ca_compromise "
                "--out root-p384-2.crl",
            ),
        ],
    ),
}


def _crl_arguments(sub: argparse.ArgumentParser) -> None:
    """Add the options of ``create-crl``.

    Args:
        sub: The subcommand's parser.
    """
    clitext.complete(
        sub.add_argument(
            "--issuer", required=True, metavar=_("FILE"), help=_("the CA's PEM certificate")
        ),
        "file",
    )
    start = sub.add_mutually_exclusive_group(required=True)
    clitext.complete(
        start.add_argument(
            "--previous",
            metavar=_("FILE"),
            help=_("the CA's last CRL: what it lists stays revoked"),
        ),
        "file",
    )
    start.add_argument("--first", action="store_true", help=_("this CA never had a CRL"))
    clitext.complete(
        sub.add_argument(
            "--revoke",
            action="append",
            default=[],
            metavar=_("FILE"),
            help=_("the PEM certificate of a subordinate CA to revoke; may be repeated"),
        ),
        "file",
    )
    sub.add_argument(
        "--reason",
        choices=_CRL_REASONS,
        default="unspecified",
        metavar=_("REASON"),
        help=_("why they are revoked, one of: %(choices)s"),
    )
    sub.add_argument(
        "--days",
        type=int,
        default=_CRL_DAYS,
        metavar=_("DAYS"),
        help=_("validity in days: make the next CRL before it ends; %(default)s by default"),
    )


def parser() -> argparse.ArgumentParser:
    """The command line, help and examples translated by locale.

    Returns:
        The parser.
    """
    raw = clitext.HelpFormatter
    top = argparse.ArgumentParser(
        prog=PROG,
        description=_("AINECA signer service and key ceremonies."),
        formatter_class=raw,
    )
    clitext.examples(
        top,
        [
            (N_("List the keys of the store issuing:"), f"{PROG} list-keys issuing"),
            (N_("Show a command's options and examples:"), f"{PROG} generate-key --help"),
        ],
    )
    clitext.complete(
        top.add_argument(
            "--audit-log",
            metavar=_("FILE"),
            help=_(
                "on an offline machine: record each step in this key event log "
                "instead of the database's audit chain"
            ),
        ),
        "file",
    )
    commands = top.add_subparsers(
        dest="command",
        required=True,
        metavar=_("command"),
        title=_("commands"),
        help=_("one of these; each has its own --help"),
    )
    subs: dict[str, argparse.ArgumentParser] = {}
    for name, (text, examples) in COMMANDS.items():
        sub = commands.add_parser(
            name,
            help=_(text),
            description=_(text),
            formatter_class=raw,
        )
        clitext.examples(sub, examples)
        sub.set_defaults(handler=_HANDLERS[name])
        clitext.complete(
            sub.add_argument(
                "store", metavar=_("store"), help=_("key store name, a [keystores.<name>] table")
            ),
            "stores",
        )
        subs[name] = sub

    def key(sub: argparse.ArgumentParser, text: str = N_("key id or label")) -> None:
        clitext.complete(sub.add_argument("key", metavar=_("key"), help=_(text)), "keys")

    def out(sub: argparse.ArgumentParser) -> None:
        clitext.complete(
            sub.add_argument(
                "--out", required=True, metavar=_("FILE"), help=_("PEM file to write")
            ),
            "file",
        )

    def profile(sub: argparse.ArgumentParser) -> None:
        clitext.complete(
            sub.add_argument(
                "--profile",
                metavar=_("FILE"),
                help=_("a CA certificate profile, downloaded from the web pages"),
            ),
            "file",
        )
        sub.add_argument(
            "--profile-sha256",
            metavar="SHA256",
            help=_("the profile file's sha256, as its page shows it; needed with --profile"),
        )

    subs["init-store"].add_argument(
        "--no-passphrase", action="store_true", help=_("demo mode only: keys in clear")
    )
    subs["change-passphrase"].add_argument(
        "--ask-current",
        action="store_true",
        help=_("ask for the current passphrase instead of reading it where the signer reads it"),
    )
    sub = subs["generate-key"]
    sub.add_argument(
        "label", metavar=_("label"), help=_("a name for the key, such as root-p384-2026")
    )
    sub.add_argument(
        "algorithm",
        metavar=_("algorithm"),
        choices=[a.value for a in KeyAlgorithm],
        help=_("one of: %(choices)s"),
    )
    sub = subs["destroy-key"]
    key(sub)
    sub.add_argument(
        "--reason", required=True, metavar=_("TEXT"), help=_("why, for the key event log")
    )
    sub.add_argument("--confirm", metavar=_("KEY"), help=_("the key id; asked for when missing"))
    sub = subs["create-root"]
    key(sub)
    sub.add_argument(
        "--subject",
        required=True,
        metavar=_("NAME"),
        help=_('RFC 4514 name, such as "CN=Example Root,O=Example,C=FR"'),
    )
    sub.add_argument(
        "--years",
        type=int,
        metavar=_("YEARS"),
        help=_("validity in years; by default the profile's, or %(years)s without a profile")
        % {"years": _ROOT_YEARS},
    )
    profile(sub)
    out(sub)
    sub = subs["create-request"]
    key(sub)
    sub.add_argument("--subject", required=True, metavar=_("NAME"), help=_("RFC 4514 name"))
    profile(sub)
    out(sub)
    sub = subs["sign-subordinate"]
    key(sub, N_("the issuer's key id or label"))
    clitext.complete(
        sub.add_argument(
            "--issuer", required=True, metavar=_("FILE"), help=_("the issuer's PEM certificate")
        ),
        "file",
    )
    clitext.complete(
        sub.add_argument(
            "--request", required=True, metavar=_("FILE"), help=_("the subordinate's PEM request")
        ),
        "file",
    )
    sub.add_argument(
        "--request-sha256",
        required=True,
        metavar="SHA256",
        help=_("the request's sha256, as create-request printed it on the subordinate's side"),
    )
    sub.add_argument(
        "--years",
        type=int,
        metavar=_("YEARS"),
        help=_("validity in years; by default the profile's, or %(years)s without a profile")
        % {"years": _SUBORDINATE_YEARS},
    )
    profile(sub)
    out(sub)
    key(subs["create-crl"])
    _crl_arguments(subs["create-crl"])
    out(subs["create-crl"])
    return top


_HANDLERS: dict[str, Callable[[argparse.Namespace], None]] = {
    "serve": _serve,
    "init-store": _init_store,
    "change-passphrase": _change_passphrase,
    "generate-key": _generate_key,
    "list-keys": _list_keys,
    "destroy-key": _destroy_key,
    "create-root": _create_root,
    "create-request": _create_request,
    "sign-subordinate": _sign_subordinate,
    "create-crl": _create_crl,
}


def complete(kind: str, words: Sequence[str]) -> list[str]:
    """Values a shell offers for an argument, read without any secret.

    Args:
        kind: ``stores``, or ``keys`` with the store name first in ``words``.
        words: The positional arguments typed so far.

    Returns:
        The values, or nothing when they cannot be read (configuration or
        store out of reach of the current user).
    """
    if kind == "stores":
        found = set(configs.stores_with_files())
        with suppress(Exception):
            found |= set(parse(load_settings(require_secret_key=False)["KEYSTORES"]))
        return sorted(found)
    try:
        environ = configs.environment(words[0], os.environ) if words else None
        settings = load_settings(environ=environ, require_secret_key=False)
        stores = parse(settings["KEYSTORES"])
        if kind == "keys" and words and words[0] in stores:
            store = build(stores[words[0]], demo=settings["DEMO_MODE"])
            names = store.peek_keys()
            return sorted({n for pair in names for n in pair})
    except Exception:  # noqa: BLE001 (completion must never fail loudly)
        return []
    return []


def main(argv: Sequence[str] | None = None) -> int:
    """Run one ``aineca-signer`` subcommand.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.

    Returns:
        The exit status: 0 on success, 1 when the step was refused.
    """
    words = list(sys.argv[1:] if argv is None else argv)
    if words[:1] == ["__complete"]:
        kind = words[1] if len(words) > 1 else ""
        sys.stdout.write("".join(f"{value}\n" for value in complete(kind, words[2:])))
        return 0
    clitext.setup()
    args = parser().parse_args(words)
    if args.command == "serve":
        logjson.setup(f"aineca-signer@{args.store}")
    else:
        # A ceremony: a person reads what it says.
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        args.handler(args)
    except OSError as exc:
        # A key file or the key event log that cannot be written or read.
        error = _file_error("use", exc.filename, exc) if exc.filename else CommandError(str(exc))
        _say(f"aineca-signer {args.command}: {error}", error=True)
        return 1
    except AuditUnavailableError as exc:
        # A ceremony recorded its request first, so the step was carried out.
        what = "" if args.command == "serve" else _("done, but its result is not recorded: ")
        _say(f"aineca-signer {args.command}: {what}{exc}", error=True)
        return 1
    except CommandError as exc:
        _say(f"aineca-signer {args.command}: {exc}", error=True)
        return 1
    return 0

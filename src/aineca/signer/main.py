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
- ``sign-subordinate``: certify a subordinate CA from its request.

Ceremonies print what participants should record (identifiers, fingerprints)
and append every step to the key event log.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import logging
import os
import pwd
import sys
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from rq import Worker
from rq.job import Job
from sqlalchemy import create_engine

from aineca.audit import syslog
from aineca.config import ConfigError, load_settings
from aineca.cryptofloor import KeyAlgorithm
from aineca.keystore import KeyHandle, KeyStore, KeyStoreError
from aineca.signer import ALLOWED_FUNCTIONS, queue_name
from aineca.signer import certificates as certs
from aineca.signer.audit import CeremonyAudit, DatabaseAudit, JsonLinesAudit, key_target
from aineca.signer.stores import (
    StoreConfig,
    StoreConfigError,
    build,
    parse,
    read_secret,
)

log = logging.getLogger("aineca.signer")


class SignerJob(Job):
    """A job that runs only if its function is on the signer's allow-list."""

    def perform(self) -> Any:
        """Run the job's function, after checking it is allowed.

        The check reads the function's dotted name from the job data and runs
        before anything is imported.

        Returns:
            The function's return value.

        Raises:
            PermissionError: If the function is not on the allow-list.
        """
        if self.func_name not in ALLOWED_FUNCTIONS:
            log.error("refusing job %s: %s is not a signer function", self.id, self.func_name)
            raise PermissionError(f"{self.func_name} is not a signer function")
        return super().perform()


class CommandError(Exception):
    """A ceremony step cannot go on; the message says why."""


class _Context:
    """Settings and helpers shared by the subcommands."""

    def __init__(self, args: argparse.Namespace, *, require_secret_key: bool) -> None:
        try:
            self.settings = load_settings(require_secret_key=require_secret_key)
            self.stores = parse(self.settings["KEYSTORES"])
        except (ConfigError, StoreConfigError) as exc:
            raise CommandError(str(exc)) from exc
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
            url = self.settings["SIGNER_DATABASE_URL"] or self.settings["DATABASE_URL"]
            if not url:
                raise CommandError(
                    "no database to record this step in: on an offline machine, "
                    "give --audit-log FILE (see the CA help page)"
                )
            self.audit = DatabaseAudit(create_engine(url, pool_pre_ping=True), actor)

    def config(self) -> StoreConfig:
        name: str = self.args.store
        if name not in self.stores:
            raise CommandError(f"no [keystores.{name}] table in the configuration")
        return self.stores[name]

    def secret(self, config: StoreConfig, *, prompt: bool = True) -> bytes | None:
        found = read_secret(config)
        if found is not None or not prompt:
            return found
        what = "PIN" if config.backend == "pkcs11" else "passphrase"
        return getpass.getpass(f"{what.capitalize()} of key store {config.name}: ").encode()

    @contextmanager
    def store(self) -> Iterator[KeyStore]:
        config = self.config()
        store = build(config, demo=self.demo)
        secret = self.secret(config, prompt=not self.demo_store(config))
        try:
            with store.session(secret):
                yield store
        except KeyStoreError as exc:
            raise CommandError(f"key store {config.name}: {exc}") from exc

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
        raise CommandError(f"{len(labelled)} keys are labelled {wanted!r}: name one by identifier")
    raise CommandError(f"no key {wanted!r} in key store {store.name}")


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid {uid}"


def _file_error(verb: str, path: str | os.PathLike[str], exc: OSError) -> CommandError:
    """Explain a file that cannot be used, naming the user the command runs as.

    When the file, or the nearest directory above it that exists, belongs to
    another user, the message says which one to run the command as.

    Args:
        verb: What failed: ``write``, ``read`` or ``use``.
        path: The file.
        exc: The error.

    Returns:
        The error to report.
    """
    target = Path(path)
    me = _user_name(os.geteuid())
    message = f"cannot {verb} {target}: {exc.strerror} (running as {me})"
    for place in (target, *target.parents):
        try:
            owner = _user_name(place.stat().st_uid)
        except OSError:
            continue
        if owner != me:
            message += (
                f"; {place} belongs to {owner}: run the command as {owner}, "
                f"for example with sudo -u {owner}"
            )
        break
    return CommandError(message)


def _fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def _write_new(path: Path, data: bytes) -> None:
    """Write a public file that must not exist yet.

    Args:
        path: The file.
        data: Its contents.

    Raises:
        CommandError: If it exists or cannot be written.
    """
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError:
        raise CommandError(f"{path} exists: choose another file") from None
    except OSError as exc:
        raise _file_error("write", path, exc) from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _read_pem(path: Path, loader: Callable[[bytes], Any], what: str) -> Any:
    try:
        return loader(path.read_bytes())
    except OSError as exc:
        raise _file_error("read", path, exc) from exc
    except ValueError:
        raise CommandError(f"{path} is not a PEM {what}") from None


def _report(lines: dict[str, str]) -> None:
    width = max(len(name) for name in lines)
    for name, value in lines.items():
        print(f"{name.ljust(width)}  {value}")


def _key_lines(store: KeyStore, key: KeyHandle) -> dict[str, str]:
    return {
        "key store": store.name,
        "key id": key.key_id,
        "label": key.label,
        "algorithm": key.algorithm.value,
        "public key sha256": _fingerprint(store.public_key(key)),
    }


def _certificate_done(
    ctx: _Context, step: str, key: KeyHandle, certificate: x509.Certificate
) -> None:
    der = certificate.public_bytes(serialization.Encoding.DER)
    signature_oid = certificate.signature_algorithm_oid
    _write_new(Path(ctx.args.out), certificate.public_bytes(serialization.Encoding.PEM))
    lines = {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "serial": f"{certificate.serial_number:x}",
        "not after": certificate.not_valid_after_utc.isoformat(),
        "signed with": f"{key.algorithm.value} ({signature_oid.dotted_string})",
        "certificate sha256": _fingerprint(der),
        "written to": str(ctx.args.out),
    }
    ctx.audit.write(
        f"ca.{step}",
        target=f"ca:{certificate.subject.rfc4514_string()}",
        details={
            "key": key_target(key.store, key.key_id),
            **{name.replace(" ", "_"): value for name, value in lines.items()},
        },
    )
    _report(lines)


# Subcommands ----------------------------------------------------------------


def _serve(args: argparse.Namespace) -> None:
    from aineca import create_app  # noqa: PLC0415
    from aineca.jobs import SERIALIZER, get_redis  # noqa: PLC0415
    from aineca.signer import service  # noqa: PLC0415

    ctx = _Context(args, require_secret_key=True)
    config = ctx.config()
    store = build(config, demo=ctx.demo)
    secret = ctx.secret(config, prompt=False)
    if secret is None and not ctx.demo_store(config):
        raise CommandError(
            f"no secret for key store {config.name}: give the service its "
            "keystore-secret credential (LoadCredentialEncrypted=, see the CA help page)"
        )
    target = f"keystore:{config.name}"
    try:
        store.open(secret)
    except KeyStoreError as exc:
        ctx.audit.write(
            "signer.start", target=target, outcome="failed", details={"error": str(exc)}
        )
        raise CommandError(f"key store {config.name}: {exc}") from exc
    signer_url = ctx.settings["SIGNER_DATABASE_URL"]
    app = create_app({"DATABASE_URL": signer_url} if signer_url else None)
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
        with app.app_context():
            worker = Worker(
                [queue_name(store.name)],
                connection=get_redis(),
                job_class=SignerJob,
                serializer=SERIALIZER,
            )
            worker.work(with_scheduler=False)
    finally:
        service.detach()
        store.close()
        ctx.audit.write("signer.stop", target=target)


def _init_store(args: argparse.Namespace) -> None:
    from aineca.keystore.software import SoftwareKeyStore  # noqa: PLC0415

    ctx = _Context(args, require_secret_key=False)
    config = ctx.config()
    if config.backend != "software":
        raise CommandError(
            "init-store creates software key stores; initialise a token with its own tools"
        )
    if args.no_passphrase and not ctx.demo:
        raise CommandError("a key store without a passphrase needs demo mode (demo_mode = true)")
    passphrase: bytes | None = None
    if not args.no_passphrase:
        passphrase = ctx.secret(config, prompt=False)
        if passphrase is None:
            passphrase = getpass.getpass(f"New passphrase of key store {config.name}: ").encode()
            if getpass.getpass("Repeat it: ").encode() != passphrase:
                raise CommandError("the passphrases differ")
    if config.directory is None:
        raise CommandError(f"key store {config.name} has no directory")
    try:
        SoftwareKeyStore.create(config.name, config.directory, passphrase, demo=ctx.demo)
    except OSError as exc:
        raise _file_error("write", exc.filename or config.directory, exc) from exc
    except KeyStoreError as exc:
        raise CommandError(f"cannot create key store {config.name}: {exc}") from exc
    ctx.audit.write(
        "keystore.create",
        target=f"keystore:{config.name}",
        details={"backend": config.backend, "protected": passphrase is not None},
    )
    _report({"key store": config.name, "directory": str(config.directory)})


def _generate_key(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    with ctx.store() as store:
        try:
            key = store.generate_key(args.label, KeyAlgorithm(args.algorithm))
        except (KeyStoreError, ValueError) as exc:
            raise CommandError(str(exc)) from exc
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
            print(f"{key.key_id}  {key.algorithm.value:<10}  {fingerprint}  {key.label}")


def _destroy_key(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    with ctx.store() as store:
        key = _find_key(store, args.key)
        _report(_key_lines(store, key))
        confirm = args.confirm
        if confirm is None:
            confirm = input("This cannot be undone. Type the key id to destroy the key: ")
        try:
            store.destroy_key(key, confirm=confirm.strip(), reason=args.reason, audit=ctx.audit)
        except KeyStoreError as exc:
            raise CommandError(str(exc)) from exc
        print(f"key {key.key_id} destroyed")


def _create_root(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    with ctx.store() as store:
        key = _find_key(store, args.key)
        try:
            certificate = certs.create_root(
                store, key, certs.parse_subject(args.subject), args.years
            )
        except (certs.CertificateError, KeyStoreError) as exc:
            raise CommandError(str(exc)) from exc
        _certificate_done(ctx, "create-root", key, certificate)


def _create_request(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    with ctx.store() as store:
        key = _find_key(store, args.key)
        try:
            request = certs.create_request(store, key, certs.parse_subject(args.subject))
        except (certs.CertificateError, KeyStoreError) as exc:
            raise CommandError(str(exc)) from exc
        der = request.public_bytes(serialization.Encoding.DER)
        _write_new(Path(args.out), request.public_bytes(serialization.Encoding.PEM))
        lines = {
            "subject": request.subject.rfc4514_string(),
            "public key sha256": _fingerprint(store.public_key(key)),
            "request sha256": _fingerprint(der),
            "written to": str(args.out),
        }
        ctx.audit.write(
            "ca.create-request",
            target=f"ca:{request.subject.rfc4514_string()}",
            details={
                "key": key_target(key.store, key.key_id),
                **{name.replace(" ", "_"): value for name, value in lines.items()},
            },
        )
        _report(lines)


def _sign_subordinate(args: argparse.Namespace) -> None:
    ctx = _Context(args, require_secret_key=False)
    issuer = _read_pem(Path(args.issuer), x509.load_pem_x509_certificate, "certificate")
    request = _read_pem(Path(args.request), x509.load_pem_x509_csr, "certificate request")
    received = _fingerprint(request.public_bytes(serialization.Encoding.DER))
    if received != args.request_sha256.strip().lower():
        raise CommandError(
            f"the request's sha256 is {received}, not the one given: "
            "it is not the request made on the subordinate's key store"
        )
    with ctx.store() as store:
        key = _find_key(store, args.key)
        try:
            certificate = certs.sign_subordinate(store, key, issuer, request, args.years)
        except (certs.CertificateError, KeyStoreError) as exc:
            raise CommandError(str(exc)) from exc
        _certificate_done(ctx, "sign-subordinate", key, certificate)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aineca-signer",
        description="AINECA signer service and key ceremonies",
    )
    parser.add_argument(
        "--audit-log",
        metavar="FILE",
        help="on an offline machine: record each step in this key event log "
        "instead of the database's audit chain",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    def command(
        name: str, handler: Callable[[argparse.Namespace], None], text: str
    ) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=text, description=text)
        sub.set_defaults(handler=handler)
        sub.add_argument("store", help="key store name, a [keystores.<name>] table")
        return sub

    command("serve", _serve, "run the signer for a key store (aineca-signer@<store>)")
    sub = command("init-store", _init_store, "create a software key store")
    sub.add_argument("--no-passphrase", action="store_true", help="demo mode only: keys in clear")
    sub = command("generate-key", _generate_key, "generate a key in the store")
    sub.add_argument("label", help="a name for the key, such as root-p384-2026")
    sub.add_argument("algorithm", choices=[a.value for a in KeyAlgorithm])
    command("list-keys", _list_keys, "list the store's keys")
    sub = command("destroy-key", _destroy_key, "destroy a key for good")
    sub.add_argument("key", help="key id or label")
    sub.add_argument("--reason", required=True, help="why, for the key event log")
    sub.add_argument("--confirm", help="the key id; asked for when missing")
    sub = command("create-root", _create_root, "self-sign a root CA certificate")
    sub.add_argument("key", help="key id or label")
    sub.add_argument(
        "--subject", required=True, help='RFC 4514 name, such as "CN=Example Root,O=Example,C=FR"'
    )
    sub.add_argument("--years", type=int, default=20, help="validity, default %(default)s")
    sub.add_argument("--out", required=True, help="PEM file to write")
    sub = command("create-request", _create_request, "make a request for a subordinate CA key")
    sub.add_argument("key", help="key id or label")
    sub.add_argument("--subject", required=True, help="RFC 4514 name")
    sub.add_argument("--out", required=True, help="PEM file to write")
    sub = command(
        "sign-subordinate", _sign_subordinate, "certify a subordinate CA from its request"
    )
    sub.add_argument("key", help="the issuer's key id or label")
    sub.add_argument("--issuer", required=True, help="the issuer's PEM certificate")
    sub.add_argument("--request", required=True, help="the subordinate's PEM request")
    sub.add_argument(
        "--request-sha256",
        required=True,
        help="the request's sha256, as create-request printed it on the subordinate's side",
    )
    sub.add_argument("--years", type=int, default=10, help="validity, default %(default)s")
    sub.add_argument("--out", required=True, help="PEM file to write")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run one ``aineca-signer`` subcommand.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.

    Returns:
        The exit status: 0 on success, 1 when the step was refused.
    """
    args = _parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        args.handler(args)
    except OSError as exc:
        # A key file or the key event log that cannot be written or read.
        error = _file_error("use", exc.filename, exc) if exc.filename else CommandError(str(exc))
        print(f"aineca-signer {args.command}: {error}", file=sys.stderr)
        return 1
    except CommandError as exc:
        print(f"aineca-signer {args.command}: {exc}", file=sys.stderr)
        return 1
    return 0

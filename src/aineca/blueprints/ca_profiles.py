# SPDX-License-Identifier: GPL-3.0-or-later
"""Profiles for the CAs' own certificates: form editor, versions, files (ADR 0032)."""

from __future__ import annotations

from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_babel import gettext as _
from redis.exceptions import RedisError
from werkzeug.datastructures import MultiDict
from werkzeug.wrappers import Response as BaseResponse

from aineca import profiles
from aineca.auth import current_actor, public
from aineca.blueprints import _pki_labels as labels
from aineca.blueprints.profiles import read_int, read_subject
from aineca.db import get_session
from aineca.models.pki import CAProfile, CAProfileVersion
from aineca.profiles import ca as rules
from aineca.profiles import ca_store as store
from aineca.profiles import handover

bp = Blueprint("ca_profiles", __name__, url_prefix="/ca/ca-profiles")


@bp.context_processor
def _labels() -> dict[str, Any]:
    return {"labels": labels, "rules": rules, "download_minutes": handover.MINUTES}


def _load(name: str) -> CAProfile:
    profile = store.find(get_session(), name)
    if profile is None:
        abort(404)
    return profile


def _version(profile: CAProfile, number: int) -> CAProfileVersion:
    version = next((v for v in profile.versions if v.number == number), None)
    if version is None:
        abort(404)
    return version


def _content(form: MultiDict[str, str], kind: str) -> dict[str, Any]:
    """Read the profile form.

    Args:
        form: The form.
        kind: ``root`` or ``subordinate``.

    Returns:
        The content, for :func:`aineca.profiles.ca.parse`.
    """
    path_length = form.get("path_length", "")
    return {
        "title": form.get("title", ""),
        "description": form.get("description", "").replace("\r\n", "\n"),
        "kind": kind,
        "key_types": form.getlist("key_types"),
        "subject": read_subject(form),
        "path_length": read_int(path_length, wrong=-1) if path_length else None,
        "max_years": read_int(form.get("max_years", "")),
        "default_years": read_int(form.get("default_years", "")),
        "crl_url": form.get("crl_url", ""),
        "issuer_url": form.get("issuer_url", ""),
    }


def _form_page(
    content: dict[str, Any],
    *,
    profile: CAProfile | None = None,
    base: int = 0,
    name: str = "",
    problems: list[profiles.Problem] | None = None,
    message: str = "",
) -> str:
    errors: dict[str, str] = {}
    for problem in problems or []:
        errors.setdefault(problem.field, str(labels.PROBLEM_LABELS[problem.code]))
    return render_template(
        "ca_profiles/form.html",
        profile=profile,
        base=base,
        name=name,
        content=content,
        errors=errors,
        message=message,
        known=profiles,
    )


@bp.get("/")
def index() -> str:
    """List the CA certificate profiles.

    Returns:
        The page.
    """
    found = store.list_all(get_session())
    return render_template(
        "ca_profiles/index.html", profiles=[(p, rules.load(p.current.content)) for p in found]
    )


@bp.route("/new/<kind>", methods=["GET", "POST"])
def create(kind: str) -> str | tuple[str, int] | BaseResponse:
    """Create a profile for a root or for subordinate CAs.

    Args:
        kind: ``root`` or ``subordinate``.

    Returns:
        The form, or a redirect to the new profile.
    """
    if kind not in rules.KINDS:
        abort(404)
    if request.method == "GET":
        content = rules.template(kind)
        content["title"] = str(labels.CA_KIND_LABELS[kind])
        return _form_page(content)
    session = get_session()
    name, content = request.form.get("name", ""), _content(request.form, kind)
    try:
        profile = store.create(session, actor=current_actor(), name=name, content=content)
    except profiles.ProfileError as exc:
        session.rollback()
        return _form_page(content, name=name, problems=exc.problems), 400
    session.commit()
    return redirect(url_for("ca_profiles.show", name=profile.name, done="created"), code=303)


@bp.get("/<name>")
def show(name: str) -> str:
    """Show a profile, as it is now, and how to use it in a ceremony.

    Args:
        name: The profile's name.

    Returns:
        The page.
    """
    profile = _load(name)
    return render_template(
        "ca_profiles/show.html",
        profile=profile,
        spec=rules.load(profile.current.content),
        file=store.file_of(profile, profile.current),
        versions=profile.versions,
    )


@bp.get("/<name>/versions/<int:number>")
def show_version(name: str, number: int) -> str:
    """Show a version of a profile.

    Args:
        name: The profile's name.
        number: The version's number.

    Returns:
        The page.
    """
    profile = _load(name)
    return _version_page(profile, _version(profile, number))


def _version_page(profile: CAProfile, version: CAProfileVersion, **context: Any) -> str:
    return render_template(
        "ca_profiles/version.html",
        profile=profile,
        version=version,
        spec=rules.load(version.content),
        file=store.file_of(profile, version),
        **context,
    )


@bp.get("/<name>/versions/<int:number>/file")
def download(name: str, number: int) -> Response:
    """Download a version as the file that the ceremony command reads.

    Args:
        name: The profile's name.
        number: The version's number.

    Returns:
        The file.
    """
    profile = _load(name)
    if not profile.active:
        abort(404)
    return _file_response(store.file_of(profile, _version(profile, number)))


def _file_response(file: rules.ProfileFile) -> Response:
    response = Response(file.dump(), mimetype="application/json")
    response.headers.set("Content-Disposition", "attachment", filename=file.filename)
    return response


@bp.post("/<name>/versions/<int:number>/command")
def download_command(name: str, number: int) -> str | tuple[str, int]:
    """Make a command that downloads a version once, without signing in.

    Args:
        name: The profile's name.
        number: The version's number.

    Returns:
        The version's page with the command, which is not shown again.
    """
    profile = _load(name)
    version = _version(profile, number)
    session = get_session()
    try:
        found = handover.allow(session, profile, version, actor=current_actor())
    except handover.HandoverError as exc:
        session.rollback()
        message = {
            "disabled": _("This profile is disabled: its file is not offered."),
            "address": _("Set public_url in the configuration file first: the command needs it."),
        }[exc.code]
        return _version_page(profile, version, command_error=message), 409
    except RedisError:
        session.rollback()
        current_app.logger.exception("cannot keep a download token in Valkey")
        message = _("The command cannot be made now: Valkey is out of reach.")
        return _version_page(profile, version, command_error=message), 503
    session.commit()
    return _version_page(profile, version, command=found.command)


@bp.get("/<name>/versions/<int:number>/<filename>.json")
@public
def fetch(name: str, number: int, filename: str) -> Response:
    """Download a version with a token that works once.

    Args:
        name: The profile's name.
        number: The version's number.
        filename: The file's name, which ``curl -O`` would give it.

    Returns:
        The file, or a refusal in plain text.
    """
    if request.method == "HEAD":
        abort(405)  # it would use the token up for nothing
    scheme, _space, token = request.headers.get("Authorization", "").partition(" ")
    allowed_by = handover.claim(token.strip(), name, number) if scheme.lower() == "bearer" else None
    if allowed_by is None:
        text = "This command was used already, or is too old: make another on the profile's page.\n"
        refused = Response(text, status=401, mimetype="text/plain")
        refused.headers["WWW-Authenticate"] = "Bearer"
        return refused
    profile = _load(name)
    file = store.file_of(profile, _version(profile, number))
    if not profile.active or file.filename != f"{filename}.json":
        abort(404)
    session = get_session()
    handover.fetched(session, profile, file, actor=current_actor(), allowed_by=allowed_by)
    session.commit()
    return _file_response(file)


@bp.route("/<name>/edit", methods=["GET", "POST"])
def edit(name: str) -> str | tuple[str, int] | BaseResponse:
    """Change a profile, as a new version; ``?from=N`` starts from version N.

    Args:
        name: The profile's name.

    Returns:
        The form, or a redirect to the profile.
    """
    profile = _load(name)
    if request.method == "GET":
        number = request.args.get("from", profile.version, type=int)
        spec = rules.load(_version(profile, number).content)
        return _form_page(spec.content(), profile=profile, base=profile.version)
    session = get_session()
    kind = profile.current.content["kind"]
    content, base = _content(request.form, kind), read_int(request.form.get("base", ""))
    try:
        store.update(session, profile, actor=current_actor(), base=base, content=content)
    except profiles.ProfileError as exc:
        session.rollback()
        page = _form_page(content, profile=_load(name), base=base, problems=exc.problems)
        return page, 400
    except store.StaleVersionError:
        session.rollback()
        message = _(
            "Someone else changed this profile while you were editing it. Nothing was saved. "
            "Open the profile in another tab, compare, then start again from its new version."
        )
        return _form_page(content, profile=_load(name), base=base, message=message), 409
    except store.UnchangedError:
        session.rollback()
        return redirect(url_for("ca_profiles.show", name=name, done="unchanged"), code=303)
    session.commit()
    return redirect(url_for("ca_profiles.show", name=name, done="saved"), code=303)


@bp.post("/<name>/state")
def set_state(name: str) -> BaseResponse:
    """Enable or disable a profile.

    Args:
        name: The profile's name.

    Returns:
        A redirect to the profile.
    """
    session = get_session()
    active = request.form.get("active") == "1"
    store.set_active(session, _load(name), actor=current_actor(), active=active)
    session.commit()
    done = "enabled" if active else "disabled"
    return redirect(url_for("ca_profiles.show", name=name, done=done), code=303)

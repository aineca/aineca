# SPDX-License-Identifier: GPL-3.0-or-later
"""Certificate profiles: list, form editor, versions (ADR 0020, ADR 0029)."""

from __future__ import annotations

from typing import Any

from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_babel import gettext as _
from sqlalchemy import select
from werkzeug.wrappers import Response

from aineca import authorities, officers, profiles, registration, settings
from aineca.auth import current_actor
from aineca.blueprints import _inputs as inputs
from aineca.blueprints import _pki_labels as labels
from aineca.db import get_session
from aineca.models.pki import Profile, ProfileVersion
from aineca.profiles import store, templates

bp = Blueprint("profiles", __name__, url_prefix="/ca/profiles")


@bp.context_processor
def _labels() -> dict[str, Any]:
    return {"labels": labels}


def _load(name: str) -> Profile:
    profile = store.find(get_session(), name)
    if profile is None:
        abort(404)
    return profile


def _version(profile: Profile, number: int) -> ProfileVersion:
    version = next((v for v in profile.versions if v.number == number), None)
    if version is None:
        abort(404)
    return version


def read_subject() -> dict[str, dict[str, str]]:
    """Read the rules of the subject attributes in a profile form.

    Returns:
        For each attribute, its rule and its value.
    """
    return {
        a: {
            "rule": inputs.line(f"subject-{a}-rule", default="forbidden"),
            "value": inputs.line(f"subject-{a}-value"),
        }
        for a in profiles.SUBJECT_ATTRIBUTES
    }


def _content() -> dict[str, Any]:
    """Read the profile form.

    Returns:
        The content, for :func:`aineca.profiles.parse`.
    """
    return {
        "title": inputs.line("title"),
        "description": inputs.prose("description"),
        "authorities": {h: inputs.line(f"authority-{h}") for h in profiles.HIERARCHIES},
        "key_types": inputs.several("key_types"),
        "legacy_key_types": inputs.several("legacy_key_types"),
        "legacy_reason": inputs.prose("legacy_reason"),
        "key_usage": inputs.several("key_usage"),
        "extended_key_usage": inputs.several("extended_key_usage"),
        "subject": read_subject(),
        "san": {k: inputs.line(f"san-{k}", default="forbidden") for k in profiles.SAN_TYPES},
        "domains": inputs.prose("domains").split(),
        "wildcards": inputs.ticked("wildcards"),
        "self_approval": inputs.ticked("self_approval"),
        "max_days": inputs.whole("max_days"),
        "default_days": inputs.whole("default_days"),
    }


def _form_page(
    content: dict[str, Any],
    *,
    profile: Profile | None = None,
    base: int = 0,
    name: str = "",
    problems: list[profiles.Problem] | None = None,
    message: str = "",
) -> str:
    errors: dict[str, str] = {}
    for problem in problems or []:
        errors.setdefault(problem.field, str(labels.PROBLEM_LABELS[problem.code]))
    return render_template(
        "profiles/form.html",
        profile=profile,
        base=base,
        name=name,
        content=content,
        errors=errors,
        message=message,
        issuing=authorities.issuing(get_session()),
        known=profiles,
    )


@bp.get("/")
def index() -> str:
    """List the profiles.

    Returns:
        The page.
    """
    session = get_session()
    found = session.scalars(select(Profile).order_by(Profile.name)).all()
    return render_template(
        "profiles/index.html",
        profiles=[(p, store.spec_of(p.current), registration.unready(session, p)) for p in found],
    )


@bp.route("/new", methods=["GET", "POST"])
def create() -> str | tuple[str, int] | Response:
    """Choose a template, then fill the form in.

    Returns:
        The templates, the form, or a redirect to the new profile.
    """
    if request.method == "POST":
        session = get_session()
        name, content = inputs.line("name"), _content()
        try:
            profile = store.create(session, actor=current_actor(), name=name, content=content)
        except profiles.ProfileError as exc:
            session.rollback()
            return _form_page(content, name=name, problems=exc.problems), 400
        session.commit()
        return redirect(url_for("profiles.show", name=profile.name, done="created"), code=303)
    template = inputs.query("template")
    if not template:
        return render_template("profiles/new.html")
    if template not in templates.TEMPLATES:
        abort(404)
    issuing: dict[str, list[str]] = {}
    for ca in authorities.issuing(get_session()):
        issuing.setdefault(ca.hierarchy, []).append(ca.name)
    content = templates.content(template, issuing or ("classical",))
    # The only possible choice is made already.
    content["authorities"] = {h: names[0] for h, names in issuing.items() if len(names) == 1}
    content["title"] = str(labels.TEMPLATE_LABELS[template][0])
    return _form_page(content)


@bp.get("/<name>")
def show(name: str) -> str:
    """Show a profile, as it is now.

    Args:
        name: The profile's name.

    Returns:
        The page.
    """
    return _page(name)


def _page(name: str, error: str = "") -> str:
    profile, session = _load(name), get_session()
    every, chosen = officers.everywhere(session), officers.chosen(session, profile)
    approvals = profile.approvals
    if error:  # what was typed, not what is stored
        approvals = inputs.whole("approvals")
        names = inputs.several("officers")
        chosen = {o.id for o in officers.list_all(session) if o.username in names}
    return render_template(
        "profiles/show.html",
        profile=profile,
        version=profile.current,
        spec=store.spec_of(profile.current),
        self_approval=settings.self_approval(session),
        versions=profile.versions,
        officers=officers.list_all(session),
        every=every,
        chosen=chosen,
        approvals=approvals,
        enough=len(officers.attached(session, profile)) >= profile.approvals,
        unready=registration.unready(session, profile),
        error=error,
    )


@bp.post("/<name>/approval")
def set_approval(name: str) -> str | tuple[str, int] | Response:
    """Set who decides under a profile, and how many of them must approve.

    Args:
        name: The profile's name.

    Returns:
        A redirect to the profile, or its page with an error.
    """
    session = get_session()
    try:
        officers.set_approval(
            session,
            _load(name),
            actor=current_actor(),
            approvals=inputs.whole("approvals"),
            names=inputs.several("officers"),
        )
    except officers.OfficerError as exc:
        session.rollback()
        return _page(name, labels.officer_error(exc)), 409
    session.commit()
    return redirect(url_for("profiles.show", name=name, done="approval"), code=303)


@bp.get("/<name>/versions/<int:number>")
def show_version(name: str, number: int) -> str:
    """Show an earlier version of a profile.

    Args:
        name: The profile's name.
        number: The version's number.

    Returns:
        The page.
    """
    profile = _load(name)
    version = _version(profile, number)
    return render_template(
        "profiles/version.html",
        profile=profile,
        version=version,
        spec=store.spec_of(version),
        self_approval=settings.self_approval(get_session()),
    )


@bp.route("/<name>/edit", methods=["GET", "POST"])
def edit(name: str) -> str | tuple[str, int] | Response:
    """Change a profile, as a new version; ``?from=N`` starts from version N.

    Args:
        name: The profile's name.

    Returns:
        The form, or a redirect to the profile.
    """
    profile = _load(name)
    if request.method != "POST":
        number = inputs.query_whole("from", profile.version)
        spec = store.spec_of(_version(profile, number))
        return _form_page(spec.content(), profile=profile, base=profile.version)
    session = get_session()
    content, base = _content(), inputs.whole("base")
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
        return redirect(url_for("profiles.show", name=name, done="unchanged"), code=303)
    session.commit()
    return redirect(url_for("profiles.show", name=name, done="saved"), code=303)


@bp.post("/<name>/state")
def set_state(name: str) -> Response:
    """Enable or disable a profile.

    Args:
        name: The profile's name.

    Returns:
        A redirect to the profile.
    """
    session = get_session()
    active = inputs.ticked("active")
    store.set_active(session, _load(name), actor=current_actor(), active=active)
    session.commit()
    done = "enabled" if active else "disabled"
    return redirect(url_for("profiles.show", name=name, done=done), code=303)

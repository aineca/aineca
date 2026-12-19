# SPDX-License-Identifier: GPL-3.0-or-later
"""Where the web application reads what browsers and programs send (ADR 0035).

Every request is checked once before any view runs: addresses, forms, JSON and
file names hold usable characters only. Views then read each field through the
functions below, which know what kind of value it is. They never use
``request.form`` and the like themselves: a unit test refuses it.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any, Final
from urllib.parse import quote, urlencode

from flask import Flask, current_app, request
from werkzeug.datastructures import FileStorage, MultiDict
from werkzeug.exceptions import BadRequest

from aineca import inputs
from aineca.inputs import whole as _whole

# Deeper than any document the API reads.
_DEPTH: Final = 20
# Any character goes in a password; it is hashed, never stored or shown.
_SECRETS: Final = frozenset({"password", "confirm", "current"})
_MAX_FILENAME: Final = 200
# An address of AINECA's, as browsers send it in ``Referer``.
_ADDRESS: Final = 8 * inputs.LINE


class RefusedInputError(BadRequest):
    """A field that cannot be used; answered with 400."""

    def __init__(self, field: str, why: str) -> None:
        """Create the error.

        Args:
            field: The field's name; it may come from outside too.
            why: What is wrong, without the value.
        """
        self.field = inputs.visible(field)[:100]
        super().__init__(f"{self.field}: {why}")
        # Where flask-smorest looks for the message of an API error.
        self.data = {"message": self.description}


def _pairs(values: MultiDict[str, str]) -> Iterator[tuple[str, str]]:
    for name, value in values.items(multi=True):
        yield name, name
        if name not in _SECRETS:
            yield name, value


def _json_texts(document: Any) -> Iterator[tuple[str, str]]:
    waiting = [("body", document, 0)]
    while waiting:
        place, value, depth = waiting.pop()
        if depth > _DEPTH:
            raise RefusedInputError(place, "nested too deeply")
        if isinstance(value, str):
            yield place, value
        elif isinstance(value, list):
            waiting += [(place, item, depth + 1) for item in value]
        elif isinstance(value, dict):
            for name, item in value.items():
                yield place, name
                waiting.append((name, item, depth + 1))


def _texts() -> Iterator[tuple[str, str]]:
    """Every text of the request, with the name of its field."""
    for name, value in (request.view_args or {}).items():
        if isinstance(value, str):
            yield name, value
    yield from _pairs(request.args)
    yield from _pairs(request.form)
    for name, upload in request.files.items(multi=True):
        yield name, name
        yield name, upload.filename or ""
    if request.is_json:
        yield from _json_texts(_json_body())


def _json_body() -> Any:
    try:
        return json.loads(request.get_data())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None  # the view says what is wrong
    except RecursionError:
        raise RefusedInputError("body", "nested too deeply") from None
    except ValueError:
        raise RefusedInputError("body", "a number with too many digits") from None


def check_shape() -> None:
    """Refuse a request that the libraries cannot read (``before_request``).

    Raises:
        RefusedInputError: If its ``Host`` header is not a host, or if a part
            of its form has no name, which Flask-WTF does not expect.
    """
    if not inputs.is_host(request.host):
        raise RefusedInputError("Host", "not a host name or address")
    if any(name is None for name in (*request.form, *request.files)):
        raise RefusedInputError("body", "a field without a name")


def check_request() -> None:
    """Refuse a request holding unusable characters (``before_request``).

    Raises:
        RefusedInputError: If it does.
    """
    if request.endpoint is None:
        return
    for name, text in _texts():
        if not inputs.is_usable(text):
            raise RefusedInputError(name, "characters that cannot be used")


def log_refusal(error: RefusedInputError) -> None:
    """Log that an input was refused: the field, never its value.

    Args:
        error: The refusal.
    """
    current_app.logger.warning(
        "input refused: %s (%s %s from %s)",
        error.description,
        request.method,
        request.endpoint,
        request.remote_addr,
    )


# What browsers send in Sec-Fetch-Site (Fetch Metadata).
FETCH_SITES: Final = frozenset({"same-origin", "same-site", "cross-site", "none"})


def fetch_site() -> str | None:
    """Read ``Sec-Fetch-Site``, which browsers send and other clients do not.

    Returns:
        One of :data:`FETCH_SITES`, or None when the header is absent.

    Raises:
        RefusedInputError: If it holds anything else.
    """
    value = request.headers.get("Sec-Fetch-Site")
    if value is not None and value not in FETCH_SITES:
        raise RefusedInputError("Sec-Fetch-Site", "not a value browsers send")
    return value


def path_as_sent() -> str | None:
    """Read the path as the client wrote it, before any decoding.

    Returns:
        The path, without the query, or None if the server does not say.
    """
    sent = request.environ.get("RAW_URI") or request.environ.get("REQUEST_URI")
    if not isinstance(sent, str):
        return None
    return sent.partition("?")[0]


def origin() -> str | None:
    """Read ``Origin``, which browsers send with writes and other clients do not.

    Returns:
        The header, or None when it is absent.

    Raises:
        RefusedInputError: If it is longer than a line or holds unusable
            characters.
    """
    value = request.headers.get("Origin")
    if value is not None and (len(value) > inputs.LINE or not inputs.is_usable(value)):
        raise RefusedInputError("Origin", "not an origin")
    return value


def referrer() -> str | None:
    """Read ``Referer``, which browsers send in place of ``Origin`` at times.

    Returns:
        The header, or None when it is absent.

    Raises:
        RefusedInputError: If it is too long or holds unusable characters.
    """
    value = request.headers.get("Referer")
    if value is not None and (len(value) > _ADDRESS or not inputs.is_usable(value)):
        raise RefusedInputError("Referer", "not an address")
    return value


def bearer() -> str | None:
    """Read the secret of an ``Authorization: Bearer`` header.

    Returns:
        None when there is no such header, an empty text when it is not a
        bearer secret, else the secret.

    Raises:
        RefusedInputError: If the header is longer than a line or holds
            unusable characters.
    """
    value = request.headers.get("Authorization")
    if not value:
        return None
    if len(value) > inputs.LINE or not inputs.is_usable(value):
        raise RefusedInputError("Authorization", "not a bearer secret")
    scheme, _space, secret = value.partition(" ")
    return secret.strip() if scheme.lower() == "bearer" else ""


def is_htmx(target: str | None = None) -> bool:
    """Tell whether htmx sent the request, for a part of the page.

    Args:
        target: The element it must be meant for, or None for any.

    Returns:
        Whether ``HX-Request`` is ``true`` (and ``HX-Target`` is the target).
    """
    sent = request.headers.get("HX-Request") == "true"
    return sent and (target is None or request.headers.get("HX-Target") == target)


def language(known: tuple[str, ...], cookie: str) -> tuple[str | None, str | None]:
    """Read the language asked for in the address, and the one remembered.

    Each is compared with the known languages; anything else counts as none.

    Args:
        known: The languages AINECA speaks.
        cookie: The name of the cookie that remembers one.

    Returns:
        The language of ``?lang=``, and the cookie's.
    """
    asked, kept = request.args.get("lang"), request.cookies.get(cookie)
    return (asked if asked in known else None, kept if kept in known else None)


def browser_language(known: tuple[str, ...]) -> str | None:
    """Pick the best of the known languages from ``Accept-Language``.

    Args:
        known: The languages AINECA speaks.

    Returns:
        One of them, or None.
    """
    return request.accept_languages.best_match(known)


def body(limit: int) -> bytes | None:
    """Read the body as it came, such as a DER request.

    Args:
        limit: The most bytes it may have.

    Returns:
        The body, or None if it is larger.
    """
    if (request.content_length or 0) > limit:
        return None
    found = request.get_data(cache=False)
    return None if len(found) > limit else found  # a chunked body says no length


def json_text(limit: int) -> str:
    """Read a JSON body as text, for a library that parses it itself.

    Args:
        limit: The most bytes it may have.

    Returns:
        The text.

    Raises:
        RefusedInputError: If it is larger, or not UTF-8.
    """
    if (request.content_length or 0) > limit or len(request.get_data()) > limit:
        raise RefusedInputError("body", "too large")
    try:
        text = request.get_data().decode("utf-8")
    except UnicodeDecodeError:
        raise RefusedInputError("body", "not UTF-8") from None
    if not inputs.is_usable(text):
        raise RefusedInputError("body", "characters that cannot be used")
    return text


# Digits beyond these are larger than any column holds.
_LARGEST_DIGITS: Final = 19


def query_number(name: str, largest: int) -> int | None:
    """Read a number of the address that only says where a list starts.

    A list whose address was changed by hand still opens, from its start.

    Args:
        name: The argument's name.
        largest: The largest number it may give.

    Returns:
        The number, at most ``largest``; None without the argument, or when
        it is not written with the digits 0 to 9 only.
    """
    text = request.args.get(name)
    if text is None or not (text.isascii() and text.isdigit()):
        return None
    return largest if len(text) > _LARGEST_DIGITS else min(int(text), largest)


def line(name: str, limit: int = inputs.LINE, default: str = "") -> str:
    """Read a form field of one line.

    Args:
        name: The field's name.
        limit: The most characters it may have.
        default: The value of a missing field.

    Returns:
        The text.
    """
    return _line(request.form, name, limit, default)


def same_page(**changed: str) -> str:
    """The address of this page with some arguments changed, the others kept.

    Each argument is encoded again: the page that reads it has checked it, and
    the link only carries it.

    Args:
        **changed: The arguments to set.

    Returns:
        The path and its arguments.
    """
    kept = [(k, v) for k, v in request.args.items(multi=True) if k not in changed]
    # One slash first, the rest encoded: "//host" or "/\\host" would lead elsewhere.
    path = "/" + quote(request.path.lstrip("/"))
    return f"{path}?{urlencode([*kept, *changed.items()])}"


def query(name: str, limit: int = inputs.LINE, default: str = "") -> str:
    """Read an argument of the address, of one line.

    Args:
        name: The argument's name.
        limit: The most characters it may have.
        default: The value of a missing argument.

    Returns:
        The text.
    """
    return _line(request.args, name, limit, default)


def _line(values: MultiDict[str, str], name: str, limit: int, default: str) -> str:
    try:
        return inputs.line(values.get(name, default), limit)
    except inputs.InputError as exc:
        raise RefusedInputError(name, str(exc)) from None


def prose(name: str, limit: int = inputs.PROSE) -> str:
    """Read a form field that may have several lines.

    Args:
        name: The field's name.
        limit: The most characters it may have.

    Returns:
        The text.
    """
    try:
        return inputs.prose(request.form.get(name, ""), limit)
    except inputs.InputError as exc:
        raise RefusedInputError(name, str(exc)) from None


def secret(name: str) -> str:
    """Read a password, or a code: nothing about it is changed.

    Args:
        name: The field's name.

    Returns:
        The text.
    """
    text = request.form.get(name, "")
    if len(text) > inputs.PROSE:
        raise RefusedInputError(name, f"at most {inputs.PROSE} characters")
    return text


def several(name: str, limit: int = inputs.LINE) -> list[str]:
    """Read a form field sent several times, such as boxes to tick.

    Args:
        name: The field's name.
        limit: The most characters that each value may have.

    Returns:
        The values.
    """
    values = request.form.getlist(name)
    if len(values) > inputs.LIST:
        raise RefusedInputError(name, f"at most {inputs.LIST} values")
    try:
        return [inputs.line(value, limit) for value in values]
    except inputs.InputError as exc:
        raise RefusedInputError(name, str(exc)) from None


def ticked(name: str) -> bool:
    """Whether a box of the form is ticked.

    Args:
        name: The field's name.

    Returns:
        Whether its value is 1.
    """
    return request.form.get(name) == "1"


def whole(name: str, wrong: int = 0) -> int:
    """Read a whole number of the form.

    Args:
        name: The field's name.
        wrong: What anything else gives.

    Returns:
        The number.
    """
    return _whole(request.form.get(name, "").strip(), wrong)


def query_whole(name: str, default: int) -> int:
    """Read a whole number of the address.

    Args:
        name: The argument's name.
        default: What a missing argument gives.

    Returns:
        The number; 0 if it is not one.
    """
    return _whole(request.args[name]) if name in request.args else default


def upload(name: str, limit: int) -> bytes:
    """Read a file of the form.

    Args:
        name: The field's name.
        limit: The most bytes it may have.

    Returns:
        Its first bytes, one more than the limit if it is larger; nothing if
        no file was chosen.
    """
    found = request.files.get(name)
    return found.read(limit + 1) if found and found.filename else b""


def upload_name(name: str, default: str = "") -> str:
    """The name of a file of the form, without its folders.

    Args:
        name: The field's name.
        default: The name of a file without one.

    Returns:
        The name, for a log.
    """
    return filename(request.files.get(name), default)


def filename(found: FileStorage | None, default: str = "") -> str:
    """The name of a file, without its folders.

    Args:
        found: The file.
        default: The name of a file without one.

    Returns:
        The name, for a log.
    """
    name = (found.filename if found else "") or default
    return inputs.visible(name.replace("\\", "/").rsplit("/", 1)[-1])[:_MAX_FILENAME]


def prepare(app: Flask) -> None:
    """Check the shape of every request, before any library reads it.

    Args:
        app: The application.
    """
    app.before_request(check_shape)


def init_app(app: Flask) -> None:
    """Check every request, once its sender is known and allowed.

    Args:
        app: The application.
    """
    app.before_request(check_request)

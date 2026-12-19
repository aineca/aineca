# SPDX-License-Identifier: GPL-3.0-or-later
"""What a form just did, said once on the page it leads to.

The page reads it from the session, never from its address: a link cannot
make a page say that something was done.
"""

from __future__ import annotations

from typing import Any, Final

from flask import flash, get_flashed_messages, redirect, session, url_for
from werkzeug.wrappers import Response

from aineca import auth

# The flash category of these codes.
CATEGORY: Final = "done"


def remember(what: str) -> None:
    """Say on the next page what was done.

    Args:
        what: The code of what was done, which the page turns into a message.
    """
    # Only the last one: a page not shown since says nothing of an earlier form.
    session["_flashes"] = [f for f in session.get("_flashes", []) if f[0] != CATEGORY]
    flash(what, CATEGORY)


def redirect_done(what: str, endpoint: str, **values: Any) -> Response:
    """Go to a page, which says what was done.

    Args:
        what: The code of what was done.
        endpoint: The page.
        **values: Its arguments.

    Returns:
        A redirect, with "See Other".
    """
    remember(what)
    return redirect(url_for(endpoint, **values), code=303)


def last() -> str:
    """The code of what was just done, read once.

    Returns:
        The code, or an empty text; nothing for a page asking again by itself,
        which shows only a part and would lose the message.
    """
    if auth.polling():
        return ""
    found = get_flashed_messages(category_filter=[CATEGORY])
    return str(found[-1]) if found else ""

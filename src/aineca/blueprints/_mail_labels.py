# SPDX-License-Identifier: GPL-3.0-or-later
"""Why a message could not be sent, in words that say what to check."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from flask_babel import gettext as _


def explain(outcome: Mapping[str, Any]) -> str:
    """Explain an outcome that the job worker recorded.

    Args:
        outcome: From :func:`aineca.jobs.mail.outcome`.

    Returns:
        A sentence, or an empty string if the server accepted the message.
    """
    if outcome["ok"]:
        return ""
    where = {key: outcome.get(key, "") for key in ("host", "port", "detail")}
    texts = {
        "config": _(
            "The job worker does not have the same configuration as the web pages. Restart "
            "aineca-worker."
        ),
        "name": _(
            "This machine cannot find the server %(host)s: check its name, and the DNS.", **where
        ),
        "refused": _(
            "%(host)s refuses connections on port %(port)s: check the port, and that the mail "
            "server listens on this address.",
            **where,
        ),
        "timeout": _(
            "%(host)s does not answer on port %(port)s. A firewall may block it, or the "
            "encryption chosen is not the one for this port.",
            **where,
        ),
        "unreachable": _("This machine has no route to %(host)s.", **where),
        "certificate": _(
            "The certificate of %(host)s is not accepted: %(detail)s. The server's name must be "
            "in it, and this machine must trust the CA that issued it.",
            **where,
        ),
        "tls": _(
            "The encrypted connection to %(host)s on port %(port)s failed. If the port expects "
            "STARTTLS, choose STARTTLS instead of TLS.",
            **where,
        ),
        "starttls": _(
            "%(host)s does not offer STARTTLS on port %(port)s. Try TLS from the start, often "
            "on port 465.",
            **where,
        ),
        "no-login": _(
            "%(host)s asks for no login on port %(port)s: leave the user name empty, or use "
            "another port.",
            **where,
        ),
        "login": _(
            "The server refuses the user name or the password. If you have just changed the "
            "password, restart aineca-worker. %(detail)s",
            **where,
        ),
        "sender": _("The server refuses the sender's address. %(detail)s", **where),
        "recipient": _("The server refuses the recipient's address. %(detail)s", **where),
        "closed": _("%(host)s closed the connection on port %(port)s.", **where),
        "reply": _("The server refuses the message. %(detail)s", **where),
    }
    # An unknown code: what an earlier version recorded, or an unusual error.
    known: str = texts.get(outcome.get("code", ""), "").strip()
    return known or str(
        _("not sent: %(error)s", error=outcome.get("detail") or outcome.get("error", ""))
    )

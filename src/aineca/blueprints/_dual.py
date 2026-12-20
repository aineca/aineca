# SPDX-License-Identifier: GPL-3.0-or-later
"""What the pages say about actions that two CA administrators take (ADR 0040)."""

from __future__ import annotations

from flask_babel import gettext as _

from aineca.dual import DualError


def refusal(error: DualError) -> str:
    """The message for a proposal refused.

    Args:
        error: The refusal.

    Returns:
        What to tell the user.
    """
    messages = {
        "not-ca": _("Only an active CA administrator may do this."),
        "open": _("This is proposed already: it waits for a second CA administrator."),
        "own": _("A second CA administrator approves it, not the one who proposed it."),
        "too-new": _(
            "You became a CA administrator after it was proposed: another one approves it."
        ),
        "given-by-proposer": _(
            "The one who proposed it gave you your role: another CA administrator approves it."
        ),
        "closed": _("This proposal is no longer open."),
        "not-own": _("Only the one who proposed it may withdraw it."),
        "changed": _("The profile changed since it was proposed: propose it again."),
        "no-exception": _("This content allows no key type below the floor."),
        "same-issuer": _("This certificate keeps the CA's issuer: no second is needed."),
        "stale": _(
            "The CA or its new issuer changed since it was proposed, and the certificate is "
            "refused now. Nothing was done: the one who proposed it withdraws it."
        ),
        "opened": _(
            "Your account was opened or last reset by the one who proposed it, or reset since: "
            "another CA administrator approves it."
        ),
        "opened-proposer": _(
            "You opened or last reset the account of the one who proposed it: another CA "
            "administrator approves it."
        ),
        "yours": _("It is about your own account: another CA administrator approves it."),
        "not-admin": _("Only an active administrator may propose this."),
        "self": _(
            "You cannot change your own roles or reset your own account here: another "
            "administrator does it, or the server with aineca-manage."
        ),
        "has-role": _("This account is a CA administrator already."),
        "not-ca-admin": _("This account is not a CA administrator."),
        "entry": _("The audit log does not hold this proposal as it should. Nothing was done."),
        "missing": _("The audit log does not hold this approval. Nothing was done."),
    }
    return str(messages.get(error.code, str(error)))

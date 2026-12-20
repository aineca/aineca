# SPDX-License-Identifier: GPL-3.0-or-later
"""What the pages say when an account is refused, worded once for all of them."""

from __future__ import annotations

from typing import Final

from flask_babel import gettext as _

from aineca.auth.accounts import AccountError
from aineca.signup import SignupError


def account_error(error: AccountError, **own: str) -> str:
    """The sentence for a refused account, in the reader's language.

    Args:
        error: The refusal.
        **own: Sentences a page words its own way, by code (``email_taken``
            for ``email-taken``).

    Returns:
        The sentence.
    """
    mine = own.get(error.code.replace("-", "_"))
    if mine is not None:
        return mine
    return str(
        {
            "username": _(
                "A user name has 1 to 64 lower-case letters, digits, dots, dashes or "
                "underscores, and starts with a letter or a digit."
            ),
            "exists": _("This user name is taken."),
            "display-name": _("This name is too long, or holds control or invisible characters."),
            "email": _("This is not an e-mail address AINECA can write to."),
            "role": _("Unknown role."),
            "self": _("You cannot disable your own account."),
            "self-roles": _(
                "You cannot change your own roles: another administrator does it, or the "
                "server with aineca-manage."
            ),
            "ca-agreement": _(
                "The CA administrator role is given, and a CA administrator reset, once "
                "another CA administrator agrees, or on the server with aineca-manage."
            ),
            "last-admin": _("AINECA needs at least one active administrator."),
            "email-taken": _(
                "Another account has confirmed this address. Use another one: "
                "ana+admin@example.org, with +, is another address."
            ),
            "confirm": _("Tick the box to confirm: the reset cannot be undone."),
            "profile": _("This profile does not exist, or you are not attached to it."),
            "no-profile": _("Choose at least one of your profiles."),
        }[error.code]
    )


#: The HTTP status when a new account's setup link cannot go by e-mail, by
#: reason; any other reason is 503: nothing can be sent now.
SETUP_MAIL_STATUS: Final = {"closed": 409, "roles": 400, "address": 400, "often": 429}


def setup_mail_error(error: SignupError) -> tuple[str, int]:
    """The sentence and status when a new account's setup link cannot go by e-mail.

    Args:
        error: The refusal, raised before the account was committed.

    Returns:
        The sentence, in the reader's language, and the HTTP status.
    """
    known = {
        "closed": _("Setup links do not go by e-mail: an administrator allows it in the settings."),
        "roles": _(
            "Only a subscriber's setup link goes by e-mail. Untick the box: you give the "
            "link to this account yourself."
        ),
        "address": _("Type the e-mail address the setup link goes to."),
        "often": _(
            "Too many messages went to this address in the last hour. Try again later, or "
            "untick the box and give the link yourself."
        ),
    }
    sentence = known.get(error.code) or _(
        "The message cannot be sent now. Try again later, or untick the box and give "
        "the link yourself."
    )
    return str(sentence), SETUP_MAIL_STATUS.get(error.code, 503)

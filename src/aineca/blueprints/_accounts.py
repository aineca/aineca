# SPDX-License-Identifier: GPL-3.0-or-later
"""What the pages say when an account is refused, worded once for all of them."""

from __future__ import annotations

from flask_babel import gettext as _

from aineca.auth.accounts import AccountError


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
            "self": _("You cannot remove your own administrator role or disable your own account."),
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

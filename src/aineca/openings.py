# SPDX-License-Identifier: GPL-3.0-or-later
"""Who opened an account for its owner, and so counts as its owner for a while.

Whoever creates or resets an account gets its setup link: for
:data:`OPENED_FOR` after, their approval of the owner's requests counts as the
owner's own under a profile that asks for one approval, and needs another
officer's beside it under a profile that asks for several (ADR 0037). The web
application and the signer both ask here.
"""

from __future__ import annotations

import datetime
from collections.abc import Collection, Mapping
from typing import Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca.models.auth import AccountOpening

OPENED_FOR: Final = datetime.timedelta(days=14)


def openers(session: Session, user_id: int, at: datetime.datetime) -> set[int]:
    """The accounts that opened an account in the :data:`OPENED_FOR` up to a time.

    Args:
        session: The database session.
        user_id: The account opened.
        at: The time, such as that of an approval.

    Returns:
        The ids of those who created or reset it in that time.
    """
    found = session.scalars(
        select(AccountOpening.opened_by_id).where(
            AccountOpening.user_id == user_id,
            AccountOpening.at > at - OPENED_FOR,
            AccountOpening.at <= at,
            AccountOpening.opened_by_id.is_not(None),
        )
    )
    return {opener for opener in found if opener is not None}


def opened_when(
    session: Session, user_id: int, approvals: Mapping[int, datetime.datetime]
) -> set[int]:
    """Of the officers who approved, those who had opened the account when they did.

    Args:
        session: The database session.
        user_id: The requester's account.
        approvals: When each officer approved, by account id.

    Returns:
        Their ids.
    """
    return {
        officer for officer, at in approvals.items() if officer in openers(session, user_id, at)
    }


def refusal(
    owner: int,
    approvers: Collection[int],
    opened: Collection[int],
    *,
    required: int,
    alone: bool,
    complete: bool = True,
) -> str:
    """Whether approvals stand under the rules on one's own requests.

    The requester approves only under a profile that asks for one approval
    and lets them (``alone``). So does an officer who opened their account
    lately; under a profile that asks for several approvals, that officer may
    be one of the approvers, but never without an officer who did not open it.

    Args:
        owner: The requester's account id.
        approvers: The officers who approved, or approve now.
        opened: Those of them who had opened the requester's account then.
        required: The approvals the request needs.
        alone: Whether the administrators and the profile allow self-approval.
        complete: Whether ``approvers`` are all the approvals: if not, the
            officer who did not open the account may still come.

    Returns:
        ``""`` if they stand; ``"self-approval"`` if the requester's own
        approval does not count; ``"opened-account"`` if an opener's does not
        under a profile that asks for one approval; ``"opened-only"`` if,
        under one that asks for several, no officer who did not open the
        account approved.
    """
    given = set(approvers)
    if owner in given and (required > 1 or not alone):
        return "self-approval"
    openers_among = set(opened) & given
    if not openers_among:
        return ""
    if required <= 1:
        return "" if alone else "opened-account"
    if complete and not given - openers_among - {owner}:
        return "opened-only"
    return ""

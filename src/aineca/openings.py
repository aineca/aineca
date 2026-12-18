# SPDX-License-Identifier: GPL-3.0-or-later
"""Who opened an account for its owner, and so counts as its owner for a while.

Whoever creates or resets an account gets its setup link: for
:data:`OPENED_FOR` after, their approval of the owner's requests counts as the
owner's own (ADR 0037). The web application and the signer both ask here.
"""

from __future__ import annotations

import datetime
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

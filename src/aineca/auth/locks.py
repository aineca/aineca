# SPDX-License-Identifier: GPL-3.0-or-later
"""Sign-in locks per account and client address (ADR 0038).

After :data:`FREE_FAILURES` failures in a row for one account from one
address, that pair is locked for 1, 2, 4 and up to 60 minutes. Other
addresses are not locked out. Each failure is counted in one SQL statement,
so that attempts sent at the same time are all counted.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from typing import Final

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from aineca.audit import chain
from aineca.models.auth import SigninFailures

FREE_FAILURES: Final = 5
LONGEST_LOCK_MINUTES: Final = 60
# A pair is forgotten after a day without failure, once its lock has run out.
FORGET: Final = datetime.timedelta(hours=24)
# Wrong second factors allowed after one right password.
SECOND_FACTOR_TRIES: Final = 3

_COUNT = text(
    """
    INSERT INTO signin_failures AS f
        (account, address, failures, second_failures, locked_until, last_failure)
    VALUES (:account, :address, 1, :second, NULL, :now)
    ON CONFLICT (account, address) DO UPDATE SET
        failures = CASE WHEN f.last_failure < :forget
                         AND (f.locked_until IS NULL OR f.locked_until <= :now)
                        THEN 1 ELSE f.failures + 1 END,
        second_failures = CASE WHEN f.last_failure < :forget
                                AND (f.locked_until IS NULL OR f.locked_until <= :now)
                               THEN :second ELSE f.second_failures + :second END,
        last_failure = :now
    RETURNING failures, second_failures
    """
)


@dataclass(frozen=True)
class Count:
    """A pair's failures, after one more."""

    failures: int
    second_failures: int
    locked_until: datetime.datetime | None


def locked(session: Session, account: str, address: str) -> bool:
    """Whether a pair is locked now.

    Args:
        session: The database session.
        account: The name as typed, or ``-``.
        address: The client's key (:func:`aineca.proxies.limit_key`).

    Returns:
        True while the lock runs.
    """
    row = session.get(SigninFailures, (account, address))
    return bool(row and row.locked_until and row.locked_until > chain.now())


def failed(session: Session, account: str, address: str, *, second: bool = False) -> Count:
    """Count one failure of a pair, and lock it when there are too many.

    Args:
        session: The database session; the caller commits.
        account: The name as typed, or ``-``.
        address: The client's key.
        second: Whether the second factor failed, after a right password.

    Returns:
        The pair's counts.
    """
    now = chain.now()
    session.execute(
        delete(SigninFailures).where(
            SigninFailures.last_failure < now - FORGET,
            (SigninFailures.locked_until.is_(None)) | (SigninFailures.locked_until <= now),
        )
    )
    failures, second_failures = session.execute(
        _COUNT,
        {
            "account": account,
            "address": address,
            "second": int(second),
            "now": now,
            "forget": now - FORGET,
        },
    ).one()
    until = None
    if failures >= FREE_FAILURES:
        minutes = min(2 ** min(failures - FREE_FAILURES, 6), LONGEST_LOCK_MINUTES)
        until = now + datetime.timedelta(minutes=minutes)
        session.execute(
            update(SigninFailures)
            .where(SigninFailures.account == account, SigninFailures.address == address)
            .values(locked_until=until)
        )
    session.expire_all()
    return Count(failures, second_failures, until)


def second_factor_spent(session: Session, account: str, address: str) -> bool:
    """Whether a pair used up its second-factor tries since its last password.

    Args:
        session: The database session.
        account: The account's name.
        address: The client's key.

    Returns:
        True when the password must be given again.
    """
    row = session.get(SigninFailures, (account, address))
    return bool(row and row.second_failures >= SECOND_FACTOR_TRIES)


def password_accepted(session: Session, account: str, address: str) -> None:
    """Give a pair its second-factor tries again, after a right password.

    Args:
        session: The database session; the caller commits.
        account: The account's name.
        address: The client's key.
    """
    session.execute(
        update(SigninFailures)
        .where(SigninFailures.account == account, SigninFailures.address == address)
        .values(second_failures=0)
    )


def succeeded(session: Session, account: str, address: str) -> None:
    """Forget a pair's failures after a sign-in.

    Args:
        session: The database session; the caller commits.
        account: The account's name.
        address: The client's key.
    """
    session.execute(
        delete(SigninFailures).where(
            SigninFailures.account == account, SigninFailures.address == address
        )
    )


def addresses_failing_second_factor(session: Session, account: str) -> int:
    """Count the addresses that gave an account a wrong second factor lately.

    Args:
        session: The database session.
        account: The account's name.

    Returns:
        How many, within the last day.
    """
    return int(
        session.scalar(
            select(func.count()).where(
                SigninFailures.account == account,
                SigninFailures.second_failures > 0,
                SigninFailures.last_failure > chain.now() - FORGET,
            )
        )
        or 0
    )


def forget_account(session: Session, account: str) -> None:
    """Drop every lock of an account, when an administrator resets it.

    Args:
        session: The database session; the caller commits.
        account: The account's name.
    """
    session.execute(delete(SigninFailures).where(SigninFailures.account == account))

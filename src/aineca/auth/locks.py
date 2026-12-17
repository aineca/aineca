# SPDX-License-Identifier: GPL-3.0-or-later
"""Sign-in locks per account and client address (ADR 0038).

After :data:`FREE_FAILURES` failures in a row for one account from one
address, that pair is locked for 1, 2, 4 and up to 60 minutes. Other
addresses are not locked out of the password. Wrong second factors, which
only someone who has the password can give, are also counted for the whole
account, so that many addresses cannot share the guessing of a code.

Each attempt first holds its pair's row (:func:`hold`) until the caller
commits, so that attempts sent at the same time are checked and counted one
after the other.
"""

from __future__ import annotations

import datetime
import hashlib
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
# The address of the row that counts an account's wrong second factors from
# everywhere; no client key looks like it.
EVERYWHERE: Final = "*"
# Wrong second factors allowed to an account from everywhere, before its
# second factor is locked like a pair.
FREE_SECOND_FACTOR_FAILURES: Final = 10
# Rows forgotten at most at each failure.
_PURGE_BATCH: Final = 100

_HOLD = text(
    """
    INSERT INTO signin_failures (account, address, failures, second_failures, last_failure)
    VALUES (:account, :address, 0, 0, :now)
    ON CONFLICT (account, address) DO NOTHING
    """
)

_COUNT = text(
    """
    UPDATE signin_failures AS f SET
        failures = CASE WHEN f.last_failure < :forget
                         AND (f.locked_until IS NULL OR f.locked_until <= :now)
                        THEN 1 ELSE f.failures + 1 END,
        second_failures = CASE WHEN f.last_failure < :forget
                                AND (f.locked_until IS NULL OR f.locked_until <= :now)
                               THEN :second ELSE f.second_failures + :second END,
        last_failure = :now
    WHERE f.account = :account AND f.address = :address
    RETURNING failures, second_failures, locked_until
    """
)

# Rows of other pairs that nobody holds; never waits for one.
_PURGE = text(
    """
    DELETE FROM signin_failures WHERE ctid IN (
        SELECT ctid FROM signin_failures
        WHERE last_failure < :forget
          AND (locked_until IS NULL OR locked_until <= :now)
          AND challenge_sha256 IS NULL
        LIMIT :batch
        FOR UPDATE SKIP LOCKED
    )
    """
)


@dataclass(frozen=True)
class Count:
    """A pair's failures, after one more."""

    failures: int
    second_failures: int


def hold(session: Session, account: str, address: str) -> SigninFailures:
    """Hold a pair's row until the caller commits, creating it if missing.

    Every check and count of the pair goes through it, so that attempts sent
    at the same time wait for each other.

    Args:
        session: The database session.
        account: The name as typed, or ``-``.
        address: The client's key (:func:`aineca.proxies.limit_key`), or
            :data:`EVERYWHERE`.

    Returns:
        The row, as it is now.
    """
    session.execute(_HOLD, {"account": account, "address": address, "now": chain.now()})
    return session.scalars(
        select(SigninFailures)
        .where(SigninFailures.account == account, SigninFailures.address == address)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one()


def is_locked(row: SigninFailures) -> bool:
    """Whether a held row's lock runs now.

    Args:
        row: The row from :func:`hold`.

    Returns:
        True while the lock runs.
    """
    return row.locked_until is not None and row.locked_until > chain.now()


def failed(session: Session, account: str, address: str, *, second: bool = False) -> Count:
    """Count one failure of a held pair, and lock it when there are too many.

    A lock that runs is not made longer: the failures meanwhile only make
    the next one longer.

    Args:
        session: The database session; the caller holds the pair and commits.
        account: The name as typed, or ``-``.
        address: The client's key, or :data:`EVERYWHERE`.
        second: Whether the second factor failed, after a right password.

    Returns:
        The pair's counts.
    """
    now = chain.now()
    session.execute(_PURGE, {"forget": now - FORGET, "now": now, "batch": _PURGE_BATCH})
    failures, second_failures, running = session.execute(
        _COUNT,
        {
            "account": account,
            "address": address,
            "second": int(second),
            "now": now,
            "forget": now - FORGET,
        },
    ).one()
    free = FREE_SECOND_FACTOR_FAILURES if address == EVERYWHERE else FREE_FAILURES
    if failures >= free and (running is None or running <= now):
        minutes = min(2 ** min(failures - free, 6), LONGEST_LOCK_MINUTES)
        session.execute(
            update(SigninFailures)
            .where(SigninFailures.account == account, SigninFailures.address == address)
            .values(locked_until=now + datetime.timedelta(minutes=minutes))
        )
    session.expire_all()
    return Count(failures, second_failures)


def password_accepted(session: Session, account: str, address: str) -> None:
    """Give a held pair its second-factor tries again, after a right password.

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


def keep_challenge(row: SigninFailures, challenge: bytes) -> None:
    """Remember, on a held pair, the WebAuthn challenge sent to it.

    Args:
        row: The row from :func:`hold`; the caller commits.
        challenge: The challenge.
    """
    row.challenge_sha256 = hashlib.sha256(challenge).digest()


def take_challenge(row: SigninFailures, challenge: bytes) -> bool:
    """Take the pair's WebAuthn challenge, once.

    Args:
        row: The row from :func:`hold`; the caller commits.
        challenge: The challenge the browser's cookie names.

    Returns:
        True if it was the pair's, and not taken before.
    """
    kept, row.challenge_sha256 = row.challenge_sha256, None
    return kept is not None and kept == hashlib.sha256(challenge).digest()


def succeeded(session: Session, account: str, address: str) -> None:
    """Forget a pair's failures, and its account's second factors, after a sign-in.

    Args:
        session: The database session; the caller commits.
        account: The account's name.
        address: The client's key.
    """
    session.execute(
        delete(SigninFailures).where(
            SigninFailures.account == account,
            SigninFailures.address.in_((address, EVERYWHERE)),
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
                SigninFailures.address != EVERYWHERE,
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
    # In the order sign-ins hold them (the account's row first), so that
    # none waits on the other.
    session.execute(
        text(
            "DELETE FROM signin_failures WHERE ctid IN (SELECT ctid FROM signin_failures"
            " WHERE account = :account ORDER BY address = :everywhere DESC, address"
            " FOR UPDATE)"
        ),
        {"account": account, "everywhere": EVERYWHERE},
    )

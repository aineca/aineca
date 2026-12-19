# SPDX-License-Identifier: GPL-3.0-or-later
"""Every refusal of an account has its sentence, on the pages and in the API."""

from __future__ import annotations

import re
from pathlib import Path

from flask import Flask

import aineca
from aineca import create_app
from aineca.auth.accounts import AccountError
from aineca.blueprints._accounts import account_error
from aineca.blueprints.api_users import ERRORS

SOURCE = Path(aineca.__file__).parent
RAISED = re.compile(r'AccountError\(\s*"([a-z-]+)"')


def _codes(*paths: Path) -> set[str]:
    return {code for path in paths for code in RAISED.findall(path.read_text())}


def test_every_refusal_has_a_sentence_on_the_pages(tmp_path: Path) -> None:
    codes = _codes(*SOURCE.rglob("*.py"))
    assert {"username", "email-taken", "no-profile", "confirm"} <= codes
    app: Flask = create_app({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"})
    for language in ("en", "fr"):
        with app.test_request_context(f"/?lang={language}"):
            sentences = {account_error(AccountError(code, "")) for code in codes}
        assert len(sentences) == len(codes)


def test_a_page_words_a_refusal_its_own_way() -> None:
    app: Flask = create_app({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"})
    with app.test_request_context("/"):
        refusal = AccountError("email-taken", "")
        assert account_error(refusal, email_taken="mine") == "mine"
        assert account_error(refusal).startswith("Another account has confirmed")


def test_every_refusal_of_the_accounts_api_has_a_sentence() -> None:
    assert _codes(SOURCE / "auth" / "accounts.py") <= set(ERRORS)


def test_the_api_gives_the_whole_user_name_rule() -> None:
    assert ERRORS["username"].endswith("and starts with a letter or a digit")

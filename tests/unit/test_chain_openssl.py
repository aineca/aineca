# SPDX-License-Identifier: GPL-3.0-or-later
"""OpenSSL accepts the chains AINECA makes, in its strict mode.

One of the exit criteria of phase 1. Chains of ML-DSA keys need OpenSSL 3.5
or later; an older one skips them, except in CI.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from aineca.keystore import KeyAlgorithm
from aineca.keystore.software import SoftwareKeyStore
from tests.chains import HOST, SECRET, make_chain, make_store


@pytest.fixture(scope="module")
def openssl() -> str:
    path = shutil.which("openssl")
    if path is None:
        if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
            pytest.fail("openssl is not installed")
        pytest.skip("openssl is not installed")
    return path


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SoftwareKeyStore]:
    opened = make_store(tmp_path_factory.mktemp("chains") / "store")
    with opened.session(SECRET):
        yield opened


def _verify(
    openssl: str, trusted: Path, issuing: Path, server: Path
) -> subprocess.CompletedProcess[str]:
    arguments = [openssl, "verify", "-x509_strict", "-purpose", "sslserver"]
    arguments += ["-verify_hostname", HOST, "-CAfile", str(trusted)]
    arguments += ["-untrusted", str(issuing), str(server)]
    return subprocess.run(arguments, capture_output=True, text=True, check=False)


@pytest.mark.parametrize(
    "algorithm", [KeyAlgorithm.EC_P384, KeyAlgorithm.RSA_3072, KeyAlgorithm.ML_DSA_87], ids=str
)
def test_openssl_accepts_the_chain(
    openssl: str, store: SoftwareKeyStore, tmp_path: Path, algorithm: KeyAlgorithm
) -> None:
    if algorithm.family == "ml-dsa":
        known = subprocess.run(
            [openssl, "list", "-signature-algorithms"], capture_output=True, text=True, check=True
        ).stdout
        if "ML-DSA" not in known.upper():
            if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
                pytest.fail("this OpenSSL does not know ML-DSA")
            pytest.skip("this OpenSSL does not know ML-DSA")
    paths = make_chain(store, algorithm).write(tmp_path)
    result = _verify(openssl, paths["root"], paths["issuing"], paths["server"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip().endswith(": OK")
    # Not without its root: the check means something.
    refused = _verify(openssl, paths["issuing"], paths["issuing"], paths["server"])
    assert refused.returncode != 0

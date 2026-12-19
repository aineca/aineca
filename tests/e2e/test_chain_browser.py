# SPDX-License-Identifier: GPL-3.0-or-later
"""A browser trusts a server whose certificate AINECA made, once it trusts the root.

One of the exit criteria of phase 1. Chromium reads the roots it trusts
from an NSS database in its home directory, filled here with ``certutil``
(Debian's libnss3-tools).
"""

from __future__ import annotations

import http.server
import os
import shutil
import ssl
import subprocess
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from playwright.sync_api import Error, Playwright

from aineca.keystore import KeyAlgorithm
from aineca.keystore.software import SoftwareKeyStore
from tests.chains import HOST, SECRET, make_chain, make_store


@pytest.fixture(scope="module")
def certutil() -> str:
    path = shutil.which("certutil")
    if path is None:
        if os.environ.get("TEST_REQUIRE_SERVICES") == "1":
            pytest.fail("certutil is not installed")
        pytest.skip("certutil is not installed")
    return path


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SoftwareKeyStore]:
    opened = make_store(tmp_path_factory.mktemp("chains") / "store")
    with opened.session(SECRET):
        yield opened


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        """Say nothing."""


@pytest.fixture
def serve(tmp_path: Path) -> Iterator[Callable[[Path, Path], int]]:
    servers: list[http.server.ThreadingHTTPServer] = []

    def start(chain: Path, key: Path) -> int:
        (tmp_path / "site").mkdir()
        (tmp_path / "site" / "index.html").write_text("<title>served</title>")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(chain, key)

        def handler(*args: object) -> _Quiet:
            return _Quiet(*args, directory=str(tmp_path / "site"))  # type: ignore[arg-type]

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_address[1]

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _visit(playwright: Playwright, home: Path, port: int) -> str:
    """Open the server's page with HOME as Chromium's home; say what happened."""
    browser = playwright.chromium.launch(
        env={**os.environ, "HOME": str(home)},
        args=[f"--host-resolver-rules=MAP {HOST} 127.0.0.1"],
    )
    try:
        page = browser.new_page()
        try:
            response = page.goto(f"https://{HOST}:{port}/")
        except Error as error:
            return str(error).splitlines()[0]
        assert response is not None
        return f"{response.status} {page.title()}"
    finally:
        browser.close()


@pytest.mark.parametrize("algorithm", [KeyAlgorithm.EC_P384, KeyAlgorithm.RSA_3072], ids=str)
def test_a_browser_trusts_the_chain_through_its_root(  # noqa: PLR0917
    playwright: Playwright,
    certutil: str,
    store: SoftwareKeyStore,
    serve: Callable[[Path, Path], int],
    tmp_path: Path,
    algorithm: KeyAlgorithm,
) -> None:
    paths = make_chain(store, algorithm).write(tmp_path)
    port = serve(paths["chain"], paths["key"])
    home = tmp_path / "home"
    database = home / ".pki" / "nssdb"
    database.mkdir(parents=True)
    nss = f"sql:{database}"
    subprocess.run([certutil, "-N", "-d", nss, "--empty-password"], check=True)
    assert "ERR_CERT_AUTHORITY_INVALID" in _visit(playwright, home, port)
    subprocess.run(
        [
            certutil,
            "-A",
            "-d",
            nss,
            "-n",
            "AINECA test root",
            "-t",
            "C,,",
            "-i",
            str(paths["root"]),
        ],
        check=True,
    )
    assert _visit(playwright, home, port) == "200 served"

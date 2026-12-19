# SPDX-License-Identifier: GPL-3.0-or-later
"""The subscribers' and officers' pages and API."""

from __future__ import annotations

import inspect
import io
import re
from collections.abc import Iterator
from typing import Any

import pytest
from cryptography import x509
from flask import Flask
from flask.testing import FlaskClient

from aineca import registration, settings
from aineca.auth import accounts, tokens
from aineca.blueprints import _certificates
from aineca.blueprints import _pki_labels as labels
from aineca.db import get_session
from aineca.profiles import identity
from aineca.profiles import store as profile_store
from aineca.signer import service
from tests.conftest import api_headers, done_code, sign_in
from tests.registration import (
    SignerStore,
    add_profile,
    allow,
    approve,
    attach_everywhere,
    certificate_of,
    file_request,
    install,
    make_csr,
    run_signer,
    signer_store,
)

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Iterator[Flask]:
    db_app.config["WTF_CSRF_ENABLED"] = False
    install(db_app, keys)
    add_profile(db_app)
    _client(db_app, "olga", "ra")
    yield db_app
    service.detach()


def _client(app: Flask, username: str, *roles: str) -> FlaskClient:
    client = app.test_client()
    sign_in(app, client, username, roles)
    if "ra" in roles:
        attach_everywhere(app, username)
    return client


@pytest.fixture
def sam(app: Flask) -> FlaskClient:
    client = _client(app, "sam", "subscriber")
    allow(app, "sam", ["web"])
    return client


@pytest.fixture
def rita(app: Flask) -> FlaskClient:
    return _client(app, "rita", "ra")


def _officer_headers(app: Flask) -> dict[str, str]:
    headers = api_headers(app, "ra-bot", ("ra",))
    attach_everywhere(app, "ra-bot")
    return headers


def _issued(app: Flask, username: str = "sam") -> int:
    number = file_request(app, username, CSR)
    approve(app, number, "rita")
    run_signer(app)
    return number


# Pages ---------------------------------------------------------------------------------


def test_the_whole_way_through_the_pages(app: Flask, sam: FlaskClient, rita: FlaskClient) -> None:
    form = sam.get("/my/requests/new").get_data(as_text=True)
    assert 'name="san-dns"' in form
    assert 'name="san-email"' not in form
    response = sam.post(
        "/my/requests/new",
        data={
            "profile": "web",
            "file": (io.BytesIO(CSR), "www.csr"),
            "san-dns": "api.example.org\r\n",
            "days": "30",
            "comment": "For the <b>new</b> site",
        },
    )
    assert response.status_code == 303
    location = response.headers["Location"]
    page = sam.get(location).get_data(as_text=True)
    assert "www.example.org, api.example.org" in page
    assert "&lt;b&gt;new" in page

    queue = rita.get("/ra/").get_data(as_text=True)
    assert "/ra/requests/1" in queue
    page = rita.get("/ra/requests/1").get_data(as_text=True)
    assert "issuing-classical" in page
    assert "Approve and issue" in page
    response = rita.post("/ra/requests/1/approve", data={"version": "1", "reason": "By phone"})
    assert done_code(rita) == "approved"
    assert 'hx-trigger="every 2s"' in rita.get("/ra/requests/1").get_data(as_text=True)
    assert rita.post("/ra/requests/1/send").status_code == 303
    run_signer(app)
    page = sam.get("/my/requests/1").get_data(as_text=True)
    assert "hx-trigger" not in page
    assert "/my/certificates/1" in page
    assert "By phone" in page
    assert "rita" not in page

    chain = sam.get("/my/certificates/1/chain")
    assert chain.headers["Content-Disposition"].endswith('-chain.pem"')
    subjects = [c.subject.rfc4514_string() for c in x509.load_pem_x509_certificates(chain.data)]
    assert subjects == ["CN=www.example.org", "CN=Issuing classical,O=AINECA Tests,C=FR"]
    assert x509.load_der_x509_certificate(sam.get("/my/certificates/1/crt").data)
    assert sam.get("/my/certificates/1/p12").status_code == 404
    assert "/my/certificates/1" in sam.get("/my/").get_data(as_text=True)

    assert rita.post("/ra/certificates/1/revoke", data={"reason": ""}).status_code == 409
    response = rita.post("/ra/certificates/1/revoke", data={"reason": "superseded"})
    assert response.status_code == 303
    page = sam.get("/my/certificates/1").get_data(as_text=True)
    assert "This certificate is revoked" in page
    # Issued with no validation address set: it names nowhere to check it.
    assert "names no place where its revocation is published" in page


def test_subscribers_only_see_their_own(app: Flask, sam: FlaskClient, rita: FlaskClient) -> None:
    _issued(app)
    waiting = file_request(app, "sam", CSR)
    other = _client(app, "oscar", "subscriber")
    for path in ("/my/requests/1", "/my/certificates/1", "/my/certificates/1/pem"):
        assert sam.get(path).status_code == 200
        assert other.get(path).status_code == 404
        assert rita.get(path).status_code == 403
    assert other.post(f"/my/requests/{waiting}/cancel").status_code == 404
    assert "www.example.org" not in other.get("/my/").get_data(as_text=True)
    headers = api_headers(app, "oscar-bot", ("subscriber",))
    client = app.test_client()
    for path in ("requests/1", "certificates/1"):
        assert client.get(f"/api/v1/my/{path}", headers=headers).status_code == 404
    assert client.get("/api/v1/my/certificates", headers=headers).get_json() == []
    assert client.get("/api/v1/registration/requests", headers=headers).status_code == 403
    assert client.get("/api/v1/subscribers", headers=headers).status_code == 403


def test_a_refused_request_keeps_the_form(app: Flask, sam: FlaskClient) -> None:
    data = {"profile": "web", "csr": CSR.decode(), "san-dns": "*.example.org", "days": "9"}
    response = sam.post("/my/requests/new", data=data)
    html = response.get_data(as_text=True)
    assert response.status_code == 400
    assert "DNS names: *.example.org: The profile does not allow wildcard names." in html
    assert "BEGIN CERTIFICATE REQUEST" in html
    assert 'value="9"' in html
    for days in ("x", "-1", "999999"):
        response = sam.post("/my/requests/new", data={**data, "san-dns": "", "days": days})
        assert response.status_code == 400
    secret = "-----BEGIN PRIVATE KEY-----\nMIG2AgEA\n-----END PRIVATE KEY-----"
    html = sam.post("/my/requests/new", data={**data, "csr": secret}).get_data(as_text=True)
    assert "This holds a private key" in html
    assert "MIG2AgEA" not in html
    assert sam.post("/my/requests/new", data={"profile": "web"}).status_code == 400
    assert sam.post("/my/requests/new", data={**data, "profile": "no"}).status_code == 404
    assert "No request." in sam.get("/my/requests").get_data(as_text=True)


def test_choosing_among_profiles(app: Flask, sam: FlaskClient) -> None:
    add_profile(app, "client", "tls-client")
    allow(app, "sam", ["client", "web"])
    html = sam.get("/my/requests/new").get_data(as_text=True)
    assert "profile=client" in html
    assert "profile=web" in html
    assert "Profile client" in sam.get("/my/requests/new?profile=client").get_data(as_text=True)
    allow(app, "sam", [])
    assert "You cannot request certificates yet" in sam.get("/my/").get_data(as_text=True)


def test_lookalike_letters_are_shown(app: Flask, sam: FlaskClient, rita: FlaskClient) -> None:
    """A name that passes for another one is accepted, and everyone is told."""
    name = "xn--pple-43d.example.org"
    csr = make_csr("www.example.org", ["www.example.org", name])
    with app.app_context():
        user = accounts.find(get_session(), "sam")
        assert user is not None
        user.display_name = "S@m".replace("@", chr(0x430))
        get_session().commit()
    number = file_request(app, "sam", csr)
    page = sam.get(f"/my/requests/{number}").get_data(as_text=True)
    assert "CYRILLIC SMALL LETTER A" in page
    assert f"<bdi>{chr(0x430)}pple.example.org</bdi>" in page
    assert "Change it if you did not mean it" in page
    page = rita.get(f"/ra/requests/{number}").get_data(as_text=True)
    assert page.count("CYRILLIC SMALL LETTER A") == 2  # the request's, and the subscriber's
    assert "before you approve" in page
    for address in ("/ra/", "/ra/subscribers/", "/ra/subscribers/sam"):
        assert "Lookalike letters" in rita.get(address).get_data(as_text=True), address
    assert "Lookalike letters" in sam.get("/my/").get_data(as_text=True)

    approve(app, number, "rita")
    run_signer(app)
    for client, address in ((sam, "/my/certificates/1"), (rita, "/ra/certificates")):
        assert "Lookalike letters" in client.get(address).get_data(as_text=True)

    headers = _officer_headers(app)
    answer = app.test_client().get(f"/api/v1/registration/requests/{number}", headers=headers)
    assert answer.json["lookalikes"] == [
        {
            "field": "dns",
            "text": name,
            "shown": f"{chr(0x430)}pple.example.org",
            "letters": [{"code": "U+0430", "name": "CYRILLIC SMALL LETTER A", "looks_like": "a"}],
        }
    ]
    answer = app.test_client().get("/api/v1/subscribers/sam", headers=headers)
    assert [item["field"] for item in answer.json["lookalikes"]] == ["display_name"]


def test_rejecting_and_withdrawing(app: Flask, sam: FlaskClient, rita: FlaskClient) -> None:
    first = file_request(app, "sam", CSR)
    second = file_request(app, "sam", CSR, comment="another")
    assert rita.post(f"/ra/requests/{first}/reject", data={"reason": " "}).status_code == 409
    response = rita.post(f"/ra/requests/{first}/reject", data={"reason": "Unknown host"})
    assert response.status_code == 303
    assert "Unknown host" in sam.get(f"/my/requests/{first}").get_data(as_text=True)
    assert sam.post(f"/my/requests/{first}/cancel").status_code == 409
    assert sam.post(f"/my/requests/{second}/cancel").status_code == 303
    html = rita.post(f"/ra/requests/{second}/approve", data={"version": "1"})
    assert html.status_code == 409
    assert "decided or withdrawn already" in html.get_data(as_text=True)
    assert "No request is waiting" in rita.get("/ra/").get_data(as_text=True)
    assert "Other requests with the same key" in rita.get("/ra/requests/1").get_data(as_text=True)
    assert rita.get("/ra/?status=bogus").status_code == 404
    assert rita.get("/ra/?status=all").get_data(as_text=True).count("/ra/requests/") == 2


def test_own_request_needs_another_officer(app: Flask) -> None:
    both = _client(app, "both", "ra", "subscriber")
    add_profile(app, "lax", self_approval=True)
    allow(app, "both", ["web", "lax"])
    strict, lax = file_request(app, "both", CSR), file_request(app, "both", CSR, "lax")
    html = both.get(f"/ra/requests/{strict}").get_data(as_text=True)
    assert "another registration officer must approve it" in html
    assert "Approve and issue" not in html
    response = both.post(f"/ra/requests/{strict}/approve", data={"version": "1"})
    assert response.status_code == 409
    html = both.get(f"/ra/requests/{lax}").get_data(as_text=True)
    assert "The profile lets you approve it" in html
    assert both.post(f"/ra/requests/{lax}/approve", data={"version": "1"}).status_code == 303
    assert "The requester approved" in both.get(f"/ra/requests/{lax}").get_data(as_text=True)


def test_ca_administrators_choose_self_approval(app: Flask, rita: FlaskClient) -> None:
    carole = _client(app, "carole", "ca")
    assert 'name="self_approval"' not in carole.get("/ca/profiles/web/edit").get_data(as_text=True)
    assert 'name="self_approval"' in carole.get("/ca/profiles/web").get_data(as_text=True)
    # Officers no longer choose it.
    assert rita.post("/ra/subscribers/-/self-approval", data={"profiles": "web"}).status_code in {
        404,
        405,
    }
    assert "Approving your own requests" not in rita.get("/ra/subscribers/").get_data(as_text=True)
    path = "/ca/profiles/web/approval"
    one = {"approvals": "1", "officers": ["olga", "rita"], "self_approval": "1"}
    assert carole.post(path, data=one).status_code == 303
    assert "but administrators do not allow it" in carole.get("/ca/profiles/web").get_data(
        as_text=True
    )
    page = rita.get("/ra/subscribers/").get_data(as_text=True)
    assert "administrators do not allow self-approval" in page
    with app.app_context():
        settings.put(get_session(), settings.SELF_APPROVAL, True)
        get_session().commit()
    shown = carole.get("/ca/profiles/web").get_data(as_text=True)
    assert "may approve their own requests under this profile" in shown
    assert "Profile web (web)" in rita.get("/ra/subscribers/").get_data(as_text=True)
    two = {"approvals": "2", "officers": ["olga", "rita"], "self_approval": "1"}
    refused = carole.post(path, data=two)
    assert refused.status_code == 409
    assert "untick self-approval" in refused.get_data(as_text=True)
    del two["self_approval"]
    assert carole.post(path, data=two).status_code == 303
    with app.app_context():
        profile = profile_store.find(get_session(), "web")
        assert profile is not None
        assert (profile.approvals, profile.self_approval) == (2, False)
    client = app.test_client()
    api = "/api/v1/registration/self-approval-profiles"
    assert client.get(api, headers=_officer_headers(app)).json == {"profiles": []}


def test_certificate_search(app: Flask, sam: FlaskClient, rita: FlaskClient) -> None:
    _issued(app)
    for text, found in (("www", True), ("SAM", True), ("nobody", False), ("%", False)):
        html = rita.get("/ra/certificates", query_string={"q": text}).get_data(as_text=True)
        assert ("/ra/certificates/1" in html) is found, text


def test_officers_invite_subscribers(app: Flask, rita: FlaskClient) -> None:
    data = {"username": "nina", "display_name": "Nina", "profiles": ["web"], "roles": ["admin"]}
    html = rita.post("/ra/subscribers/new", data=data).get_data(as_text=True)
    assert "/setup/" in html
    page = rita.get("/ra/subscribers/nina").get_data(as_text=True)
    assert re.search(r'id="profile-web"[^>]* checked', page)
    assert rita.post("/ra/subscribers/new", data=data).status_code == 400
    assert rita.post("/ra/subscribers/nina", data={"display_name": "N"}).status_code == 303
    assert "disabled" in rita.get("/ra/subscribers/").get_data(as_text=True)
    assert rita.post("/ra/subscribers/nina/profiles", data={}).status_code == 303
    assert rita.post("/ra/subscribers/nina/profiles", data={"profiles": "x"}).status_code == 400
    # Disabled above: reset all the same, its link waits until it is enabled.
    reset = rita.post("/ra/subscribers/nina/reset", data={"confirm": "1"}).get_data(as_text=True)
    assert "/setup/" in reset
    assert "the link opens only once you enable it" in reset


def test_officers_cannot_touch_other_accounts(app: Flask, rita: FlaskClient) -> None:
    _client(app, "boss", "admin")
    _client(app, "mixed", "admin", "subscriber")
    assert rita.get("/ra/subscribers/boss").status_code == 404
    assert rita.post("/ra/subscribers/boss/reset", data={"confirm": "1"}).status_code == 404
    page = rita.get("/ra/subscribers/mixed").get_data(as_text=True)
    assert "only an administrator can change or reset it" in page
    assert rita.post("/ra/subscribers/mixed/reset", data={"confirm": "1"}).status_code == 403
    assert rita.post("/ra/subscribers/mixed", data={"active": "0"}).status_code == 403
    assert rita.post("/ra/subscribers/mixed/profiles", data={"profiles": "web"}).status_code == 303
    client, headers = app.test_client(), _officer_headers(app)
    base = "/api/v1/subscribers/mixed"
    assert (
        client.post(f"{base}/reset", headers=headers, content_type="application/json").status_code
        == 403
    )
    assert client.patch(base, headers=headers, json={"active": False}).status_code == 403
    assert client.patch(base, headers=headers, json={"roles": ["ra"]}).status_code == 422


# API -----------------------------------------------------------------------------------


def test_the_whole_way_through_the_api(app: Flask) -> None:
    client = app.test_client()
    officer = {"headers": _officer_headers(app)}
    other = {"headers": api_headers(app, "ra-other", ("ra",))}
    attach_everywhere(app, "ra-other")
    created = client.post(
        "/api/v1/subscribers", json={"username": "bot", "profiles": ["web"]}, **officer
    )
    assert created.status_code == 201
    assert created.get_json()["subscriber"]["profiles"] == ["web"]
    again = client.post("/api/v1/subscribers", json={"username": "bot"}, **officer)
    assert again.status_code == 409
    mine = {"headers": api_headers(app, "bot")}
    assert [p["name"] for p in client.get("/api/v1/my/profiles", **mine).get_json()] == ["web"]
    body: dict[str, Any] = {"profile": "web", "csr": CSR.decode(), "names": {"dns": ["*.x.org"]}}
    refused = client.post("/api/v1/my/requests", json=body, **mine)
    assert refused.status_code == 422
    assert "wildcard" in refused.get_json()["errors"]["san.dns"][0]
    body["names"] = {}
    filed = client.post("/api/v1/my/requests", json=body, **mine).get_json()
    assert filed["status"] == "pending"
    assert "decided_by" not in filed
    url = f"/api/v1/registration/requests/{filed['id']}"
    stale = client.post(f"{url}/approval", json={"profile_version": 9}, **officer)
    assert stale.status_code == 409
    # The officer who created the account gave out its link: another approves.
    opened = client.post(f"{url}/approval", json={"profile_version": 1}, **officer)
    assert opened.status_code == 409
    approved = client.post(f"{url}/approval", json={"profile_version": 1}, **other)
    assert approved.status_code == 202
    assert (
        client.post(f"{url}/signing", **officer, content_type="application/json").status_code == 202
    )
    run_signer(app)
    assert (
        client.post(f"{url}/signing", **officer, content_type="application/json").status_code == 409
    )
    done = client.get(f"/api/v1/my/requests/{filed['id']}", **mine).get_json()
    assert done["status"] == "issued"
    certificate = client.get(f"/api/v1/my/certificates/{done['certificate']}", **mine).get_json()
    assert certificate["chain"].startswith(certificate["certificate"])
    assert certificate["state"] == "valid"
    url = f"/api/v1/registration/certificates/{done['certificate']}"
    bad = client.post(f"{url}/revocation", json={"reason": "certificate_hold"}, **officer)
    assert bad.status_code == 422
    revoked = client.post(f"{url}/revocation", json={"reason": "key_compromise"}, **officer)
    assert revoked.get_json()["state"] == "revoked"
    again = client.post(f"{url}/revocation", json={"reason": "key_compromise"}, **officer)
    assert again.status_code == 409
    assert client.post("/api/v1/my/requests", json=body, **mine).status_code == 422
    listed = client.get("/api/v1/registration/requests?status=issued", **officer).get_json()
    assert [r["decided_by"] for r in listed] == ["ra-other"]


def test_api_rejection_and_withdrawal(app: Flask, sam: FlaskClient) -> None:
    client, officer = app.test_client(), {"headers": _officer_headers(app)}
    mine = {"headers": api_headers(app, "sam")}
    first = file_request(app, "sam", CSR)
    second = file_request(app, "sam", CSR, comment="another")
    url = f"/api/v1/registration/requests/{first}/rejection"
    assert client.post(url, json={"reason": ""}, **officer).status_code == 422
    assert client.post(url, json={"reason": "No"}, **officer).get_json()["status"] == "rejected"
    url = f"/api/v1/my/requests/{second}/withdrawal"
    assert (
        client.post(url, **mine, content_type="application/json").get_json()["status"]
        == "cancelled"
    )
    assert client.post(url, **mine, content_type="application/json").status_code == 409


# Messages ------------------------------------------------------------------------------


def test_every_refusal_has_a_message(app: Flask) -> None:
    source = inspect.getsource(identity) + inspect.getsource(registration)
    codes = set(re.findall(r'Problem\(\s*f?"[^"]+",\s*"([a-z-]+)"', source))
    codes |= set(re.findall(r'(?:yield|return name,|return value,) "([a-z-]+)", "', source))
    codes |= set(identity._MESSAGES) | {"country"}
    assert codes == set(labels.REQUEST_PROBLEM_LABELS)
    errors = set(re.findall(r'RegistrationError\(\s*"([a-z-]+)"', source))
    with app.test_request_context():
        for code in errors | {"revoked", "expired"}:
            assert _certificates.message(registration.RegistrationError(code, ""))


def test_networks_through_the_form_and_the_api(app: Flask, sam: FlaskClient) -> None:
    from tests.unit.test_dual import _form

    with app.app_context():
        profile = profile_store.find(get_session(), "web")
        assert profile is not None
        base, content = profile.version, dict(profile.current.content)
    content["san"] = {**content["san"], "ip": "optional"}
    carole = _client(app, "carole", "ca")
    refused = carole.post(
        "/ca/profiles/web/edit", data=_form({**content, "networks": ["192.0.2.1/24"]}, base)
    )
    assert refused.status_code == 400
    assert "Write one network per line" in refused.get_data(as_text=True)
    done = carole.post(
        "/ca/profiles/web/edit", data=_form({**content, "networks": ["192.0.2.0/24"]}, base)
    )
    assert done.status_code == 303
    assert "192.0.2.0/24" in carole.get("/ca/profiles/web").get_data(as_text=True)
    assert "192.0.2.0/24" in sam.get("/my/requests/new").get_data(as_text=True)
    headers = api_headers(app, "carla", ("ca",))
    client = app.test_client()
    shown = client.get("/api/v1/profiles/web", headers=headers).get_json()
    assert shown["content"]["networks"] == ["192.0.2.0/24"]
    wider = {**shown["content"], "networks": ["2001:db8::/32"]}
    put = client.put(
        "/api/v1/profiles/web",
        json={"base_version": shown["version"], "content": wider},
        headers=headers,
    )
    assert put.status_code == 200, put.get_json()
    assert put.get_json()["content"]["networks"] == ["2001:db8::/32"]


def test_the_officer_sees_what_the_certificate_may_be_used_for(
    app: Flask, sam: FlaskClient, rita: FlaskClient
) -> None:
    number = file_request(app, "sam", CSR)
    page = rita.get(f"/ra/requests/{number}").get_data(as_text=True)
    assert "<dt>Purposes</dt><dd>TLS server</dd>" in page
    assert "Digital signature" in page
    approve(app, number, "rita")
    page = rita.get(f"/ra/requests/{number}").get_data(as_text=True)
    assert "<dt>Purposes</dt><dd>TLS server</dd>" in page


def _no_longer_subscriber(app: Flask, username: str) -> FlaskClient:
    with app.app_context():
        session = get_session()
        user = accounts.find(session, username)
        assert user is not None
        accounts.update(session, user, actor="admin", acting_user=None, roles=[])
        session.commit()
    return _client(app, username)


def test_a_former_subscriber_keeps_its_certificates(app: Flask, rita: FlaskClient) -> None:
    _client(app, "sam", "subscriber")
    allow(app, "sam", ["web"])
    number = _issued(app)
    certificate = certificate_of(app, number).id
    sam = _no_longer_subscriber(app, "sam")
    page = sam.get("/my/").get_data(as_text=True)
    assert "is no longer a subscriber" in page
    assert 'href="/my/requests/new"' not in page
    assert 'href="/my/"' in sam.get("/").get_data(as_text=True)  # in the menu and the portal
    assert sam.get(f"/my/certificates/{certificate}").status_code == 200
    assert sam.get(f"/my/certificates/{certificate}/pem").status_code == 200
    asked = sam.post(
        f"/my/certificates/{certificate}/revocation", data={"reason": "key_compromise"}
    )
    assert asked.status_code == 303
    # Filing a new request stays a subscriber's.
    assert sam.get("/my/requests/new").status_code == 403
    assert sam.post("/my/requests/new", data={"profile": "web"}).status_code == 403
    # The officer reads the holder's name, not a link to a page that no longer opens.
    for path in (f"/ra/requests/{number}", f"/ra/certificates/{certificate}"):
        shown = rita.get(path).get_data(as_text=True)
        assert "/ra/subscribers/sam" not in shown, path


def test_a_token_keeps_to_its_roles(app: Flask, rita: FlaskClient) -> None:
    _client(app, "sam", "subscriber", "auditor")
    allow(app, "sam", ["web"])
    certificate = certificate_of(app, _issued(app)).id
    with app.app_context():
        session = get_session()
        user = accounts.find(session, "sam")
        assert user is not None
        _token, secret = tokens.create(session, user, "audit only", 1, ["auditor"])
        session.commit()
    scoped = {"Authorization": f"Bearer {secret}"}
    for path in ("/api/v1/my/certificates", f"/api/v1/my/certificates/{certificate}"):
        assert app.test_client().get(path, headers=scoped).status_code == 403
    asked = app.test_client().post(
        f"/api/v1/my/certificates/{certificate}/revocation-requests",
        headers=scoped,
        json={"reason": "key_compromise"},
    )
    assert asked.status_code == 403


def test_a_page_asking_again_leaves_the_message(
    app: Flask, sam: FlaskClient, rita: FlaskClient
) -> None:
    certificate = certificate_of(app, _issued(app)).id
    waiting = file_request(app, "sam", make_csr("other.example.org", ["other.example.org"]))
    approve(app, waiting, "rita")
    revoked = rita.post(f"/ra/certificates/{certificate}/revoke", data={"reason": "superseded"})
    assert revoked.status_code == 303
    # Another tab polls a request the signer has not done yet.
    rita.get(f"/ra/requests/{waiting}", headers={"HX-Request": "true", "HX-Target": "progress"})
    page = rita.get(f"/ra/certificates/{certificate}").get_data(as_text=True)
    assert "Certificate revoked." in page


def test_an_account_without_certificates_still_needs_the_role(app: Flask) -> None:
    nobody = _client(app, "nina")
    assert nobody.get("/my/").status_code == 403
    assert 'href="/my/"' not in nobody.get("/").get_data(as_text=True)


def test_a_link_cannot_say_something_was_done(
    app: Flask, sam: FlaskClient, rita: FlaskClient
) -> None:
    number = _issued(app)
    certificate = certificate_of(app, number).id
    page = rita.get(f"/ra/certificates/{certificate}?done=revoked").get_data(as_text=True)
    assert "Certificate revoked." not in page
    page = rita.get(f"/ra/requests/{number}?done=rejected").get_data(as_text=True)
    assert "Request rejected." not in page
    page = sam.get(f"/my/certificates/{certificate}?done=asked").get_data(as_text=True)
    assert "Request sent." not in page
    # Said once, after the form.
    revoked = rita.post(f"/ra/certificates/{certificate}/revoke", data={"reason": "superseded"})
    assert revoked.status_code == 303
    assert "Certificate revoked." in rita.get(f"/ra/certificates/{certificate}").get_data(
        as_text=True
    )
    assert "Certificate revoked." not in rita.get(f"/ra/certificates/{certificate}").get_data(
        as_text=True
    )


def test_the_whole_page_follows_once_the_signer_is_done(
    app: Flask, sam: FlaskClient, rita: FlaskClient
) -> None:
    polling = {"HX-Request": "true", "HX-Target": "progress"}
    waiting = file_request(app, "sam", CSR)
    approve(app, waiting, "rita")
    for client, path in ((rita, "/ra/requests"), (sam, "/my/requests")):
        answer = client.get(f"{path}/{waiting}", headers=polling)
        assert "HX-Retarget" not in answer.headers  # the state only, while the signer works
    run_signer(app)
    for client, path in ((rita, "/ra/requests"), (sam, "/my/requests")):
        answer = client.get(f"{path}/{waiting}", headers=polling)
        assert answer.headers["HX-Retarget"] == "#main"
        assert answer.headers["HX-Reselect"] == "#main"
        assert 'id="main"' in (text := answer.get_data(as_text=True))
        assert '<p role="status" tabindex="-1" autofocus>' in text  # focus follows the state
        assert "HX-Retarget" not in client.get(f"{path}/{waiting}").headers

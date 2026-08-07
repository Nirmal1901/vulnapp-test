"""Unit tests for backend/app.py (VulnShop).

Purpose of this suite
---------------------
This gate runs AFTER a security fix and exists to prove the fix did NOT
accidentally break the legitimate behavior of the app: valid inputs still
succeed and every /api/* endpoint that `frontend/static/app.js`,
`frontend/index.html`, and the README "how to trigger" steps depend on still
returns its documented response shape.

Scope decisions
---------------
* The 13 planted vulnerabilities ([VULN-n]) are deliberately NOT re-triggered
  here. SonarQube already confirmed the fixes; testing the exploit would be
  re-testing the vulnerability, which is out of scope for this gate.
* Instead, the tests pin down the *legitimate* contract of the fixed file:
  - the new CSRF same-origin gate (app.py `_csrf_same_origin_check`) must
    still let real browser requests from http://localhost:5000 through AND
    the curl-style requests without Origin/Referer that the README trigger
    steps use;
  - the narrowed CORS allowlist (VULN-2 fix) must still answer localhost
    browser origins with the CORS header the frontend relies on;
  - the MD5 -> SHA-256 change in `/api/hash-demo` (VULN-12 fix) must still
    return a valid, well-formed digest with the same response shape.
* Critical flows named in the project context are covered end-to-end:
  /api/login, /api/search, /api/comments/<product_id> (GET+POST),
  /api/register, /api/profile/<id>.
* Deliberately not covered: /api/ping (shells out to `ping`, environment-
  dependent output), /api/download (hardcoded path inside the repo tree,
  would write into the checkout during tests), /api/cart/restore (its only
  input path is the insecure-deserialization payload itself - re-triggering
  VULN-11 is out of scope). These are not on the README's must-not-break
  list. The `.scannerwork/*` files (SonarQube-generated artifacts) contain no
  application behavior and are therefore not unit-tested.

Run with:  pytest backend/test_app.py  (from the repo root)
"""

import hashlib
import os
import sys

import pytest
import jwt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import app as app_module

LOCALHOST_ORIGIN = "http://localhost:5000"
LOCALHOST_127_ORIGIN = "http://127.0.0.1:5000"
FOREIGN_ORIGIN = "http://evil.example"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Isolated app test client backed by a throwaway SQLite DB."""
    monkeypatch.setattr(app_module, "DB_PATH", str(tmp_path / "vulnshop.db"))
    app_module.init_db()
    app_module.app.config["TESTING"] = True
    with app_module.app.test_client() as c:
        yield c


# ---------------------------------------------------------------------------
# Frontend static passthrough (the app serves the whole demo from one process)
# ---------------------------------------------------------------------------
def test_index_serves_frontend_html(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "text/html" in res.content_type


def test_static_app_js_served(client):
    res = client.get("/static/app.js")
    assert res.status_code == 200
    assert "javascript" in res.content_type


# ---------------------------------------------------------------------------
# /api/register - the frontend Register section and README trigger depend on
# the {"status": "registered"} shape.
# ---------------------------------------------------------------------------
def test_register_valid_user_returns_registered(client):
    res = client.post(
        "/api/register",
        json={"username": "bob", "password": "bobpw", "email": "bob@vulnshop.test"},
    )
    assert res.status_code == 200
    assert res.get_json() == {"status": "registered"}


def test_register_duplicate_username_returns_400(client):
    res = client.post(
        "/api/register",
        json={"username": "alice", "password": "whatever", "email": "a@b.test"},
    )
    assert res.status_code == 400
    assert res.get_json() == {"error": "username taken"}


# CSRF gate (new security fix) must not block legitimate browser requests
# carrying a same-origin header.
def test_register_accepts_same_origin_browser_request(client):
    res = client.post(
        "/api/register",
        headers={"Origin": LOCALHOST_ORIGIN},
        json={"username": "carol", "password": "cpw", "email": "c@vulnshop.test"},
    )
    assert res.status_code == 200
    assert res.get_json() == {"status": "registered"}


def test_register_accepts_same_origin_127_browser_request(client):
    res = client.post(
        "/api/register",
        headers={"Origin": LOCALHOST_127_ORIGIN},
        json={"username": "dave", "password": "dpw", "email": "d@vulnshop.test"},
    )
    assert res.status_code == 200


def test_register_accepts_same_origin_referer(client):
    res = client.post(
        "/api/register",
        headers={"Referer": LOCALHOST_ORIGIN + "/index.html"},
        json={"username": "erin", "password": "epw", "email": "e@vulnshop.test"},
    )
    assert res.status_code == 200


def test_register_accepts_no_origin_curl_style_request(client):
    """README trigger steps POST with curl, which sends no Origin/Referer."""
    res = client.post(
        "/api/register",
        json={"username": "frank", "password": "fpw", "email": "f@vulnshop.test"},
    )
    assert res.status_code == 200
    assert res.get_json() == {"status": "registered"}


# ---------------------------------------------------------------------------
# /api/login - the single most important flow: JWT issuance for the frontend.
# ---------------------------------------------------------------------------
def test_login_valid_credentials_returns_token_and_username(client):
    res = client.post("/api/login", json={"username": "alice", "password": "alicepw"})
    assert res.status_code == 200
    body = res.get_json()
    assert set(body) == {"token", "username"}
    assert body["username"] == "alice"
    assert body["token"]


def test_login_invalid_credentials_returns_401(client):
    res = client.post("/api/login", json={"username": "alice", "password": "wrong"})
    assert res.status_code == 401
    assert res.get_json() == {"error": "invalid credentials"}


def test_login_token_is_well_formed_jwt_with_expected_claims(client):
    res = client.post("/api/login", json={"username": "alice", "password": "alicepw"})
    token = res.get_json()["token"]
    payload = jwt.decode(token, app_module.JWT_SECRET, algorithms=["HS256"])
    assert payload["username"] == "alice"
    assert payload["is_admin"] == 0
    assert isinstance(payload["user_id"], int)


def test_login_works_for_newly_registered_user(client):
    """End-to-end register -> login with a fresh, known credential set."""
    client.post(
        "/api/register",
        json={"username": "grace", "password": "gpw", "email": "g@vulnshop.test"},
    )
    res = client.post("/api/login", json={"username": "grace", "password": "gpw"})
    assert res.status_code == 200
    assert res.get_json()["username"] == "grace"


def test_login_accepts_same_origin_browser_request(client):
    res = client.post(
        "/api/login",
        headers={"Origin": LOCALHOST_ORIGIN},
        json={"username": "alice", "password": "alicepw"},
    )
    assert res.status_code == 200
    assert res.get_json()["username"] == "alice"


# ---------------------------------------------------------------------------
# /api/search - README-named flow; frontend expects a JSON array of products.
# ---------------------------------------------------------------------------
def test_search_matching_query_returns_products(client):
    res = client.get("/api/search?q=Mouse")
    assert res.status_code == 200
    rows = res.get_json()
    assert isinstance(rows, list)
    assert len(rows) == 1
    assert rows[0]["name"] == "Wireless Mouse"
    assert rows[0]["price"] == 19.99


def test_search_empty_query_returns_all_seed_products(client):
    res = client.get("/api/search?q=")
    assert res.status_code == 200
    rows = res.get_json()
    assert [r["name"] for r in rows] == [
        "Wireless Mouse",
        "Mechanical Keyboard",
        "USB-C Hub",
    ]


# ---------------------------------------------------------------------------
# /api/comments/<product_id> - README-named flow, GET+POST round trip.
# ---------------------------------------------------------------------------
def test_comments_post_returns_status_posted(client):
    res = client.post(
        "/api/comments/1",
        json={"author": "alice", "body": "solid build quality"},
    )
    assert res.status_code == 200
    assert res.get_json() == {"status": "posted"}


def test_comments_get_roundtrips_posted_comment(client):
    client.post(
        "/api/comments/1",
        json={"author": "alice", "body": "solid build quality"},
    )
    res = client.get("/api/comments/1")
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert html.startswith("<ul>")
    assert "alice" in html
    assert "solid build quality" in html


def test_comments_get_product_with_no_comments_returns_empty_list(client):
    res = client.get("/api/comments/999")
    assert res.status_code == 200
    assert res.get_data(as_text=True) == "<ul></ul>"


# ---------------------------------------------------------------------------
# /api/profile/<user_id> - frontend Fetch Profile section relies on the full
# user-row JSON shape.
# ---------------------------------------------------------------------------
def test_profile_returns_user_row_shape(client):
    res = client.get("/api/profile/1")
    assert res.status_code == 200
    row = res.get_json()
    assert set(row) == {"id", "username", "password", "email", "is_admin"}
    assert row["id"] == 1
    assert row["username"] == "admin"
    assert row["email"] == "admin@vulnshop.test"
    assert row["is_admin"] == 1


def test_profile_unknown_id_returns_404(client):
    res = client.get("/api/profile/99999")
    assert res.status_code == 404
    assert res.get_json() == {"error": "not found"}


# ---------------------------------------------------------------------------
# /api/hash-demo - VULN-12 fix changed MD5 -> SHA-256. The response shape
# ({"sha256": <hex digest>}) must be preserved and the digest valid.
# ---------------------------------------------------------------------------
def test_hash_demo_returns_sha256_digest(client):
    res = client.post("/api/hash-demo", json={"value": "hello"})
    assert res.status_code == 200
    body = res.get_json()
    assert set(body) == {"sha256"}
    assert body["sha256"] == hashlib.sha256(b"hello").hexdigest()
    assert len(body["sha256"]) == 64


# ---------------------------------------------------------------------------
# CORS (VULN-2 fix): allowlist narrowed to localhost origins. The frontend
# must still get CORS headers when calling from http://localhost:5000.
# ---------------------------------------------------------------------------
def test_cors_allows_localhost_origin(client):
    res = client.get("/api/search?q=Mouse", headers={"Origin": LOCALHOST_ORIGIN})
    assert res.status_code == 200
    assert res.headers.get("Access-Control-Allow-Origin") == LOCALHOST_ORIGIN


def test_cors_does_not_grant_foreign_origin(client):
    res = client.get("/api/search?q=Mouse", headers={"Origin": FOREIGN_ORIGIN})
    assert res.status_code == 200
    acao = res.headers.get("Access-Control-Allow-Origin")
    assert acao != FOREIGN_ORIGIN


# ---------------------------------------------------------------------------
# CSRF gate (new security fix): same-origin and no-origin requests pass;
# cross-site requests are rejected. These pin the *intended* behavior of the
# fixed file without re-triggering the planted vulnerabilities.
# ---------------------------------------------------------------------------
def test_csrf_rejects_cross_site_origin_post(client):
    res = client.post(
        "/api/register",
        headers={"Origin": FOREIGN_ORIGIN},
        json={"username": "mallory", "password": "x", "email": "m@evil.test"},
    )
    assert res.status_code == 403
    assert res.get_json() == {"error": "cross-site request rejected"}


def test_csrf_rejects_cross_site_referer_post(client):
    res = client.post(
        "/api/register",
        headers={"Referer": FOREIGN_ORIGIN + "/index.html"},
        json={"username": "mallory", "password": "x", "email": "m@evil.test"},
    )
    assert res.status_code == 403

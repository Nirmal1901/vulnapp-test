"""
Unit tests for backend/app.py (VulnShop Flask backend).

These tests verify the LEGITIMATE behavior of every public endpoint after the
security fix: valid inputs succeed and responses keep their documented shape.
They intentionally do NOT attempt to exercise any of the planted
vulnerabilities - the point is to prove the fix did not break the app's
normal, valid flows.

Notes:
- The fix added CSRF protection (Flask-WTF). The tests therefore go through
  the real flow the frontend uses: GET /api/csrf-token, then send the token
  back on every mutating request.
- Each test runs against a throwaway SQLite DB + downloads dir in tmp_path so
  tests never touch the repo's real state and stay independent.
"""

import base64
import hashlib
import os
import pickle
import sys

import pytest

# Make the colocated app module importable regardless of pytest's import mode.
sys.path.insert(0, os.path.dirname(__file__))

import app as app_module  # noqa: E402

flask_app = app_module.app
JWT_SECRET = app_module.JWT_SECRET

import jwt  # noqa: E402


def _csrf_token(client):
    """Mimic the frontend: fetch a CSRF token, send it back on POSTs."""
    res = client.get("/api/csrf-token")
    assert res.status_code == 200
    return res.get_json()["token"]


@pytest.fixture()
def client(tmp_path, monkeypatch):
    # Isolate the sqlite DB and the downloads dir inside the per-test tmp dir,
    # mirroring what app.py's __main__ block does on first startup.
    monkeypatch.setattr(app_module, "DB_PATH", str(tmp_path / "vulnshop.db"))
    monkeypatch.setattr(app_module, "__file__", str(tmp_path / "app.py"))
    app_module.init_db()

    downloads = tmp_path / "downloads"
    downloads.mkdir(exist_ok=True)
    (downloads / "readme.txt").write_text("This is a sample downloadable file for VulnShop.\n")

    return flask_app.test_client()


# ---------------------------------------------------------------------------
# Frontend / static passthrough
# ---------------------------------------------------------------------------
def test_index_serves_frontend(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"VulnShop" in res.data


def test_static_app_js_served(client):
    res = client.get("/static/app.js")
    assert res.status_code == 200
    assert b"async function register" in res.data


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
def test_csrf_token_endpoint_returns_token(client):
    res = client.get("/api/csrf-token")
    assert res.status_code == 200
    token = res.get_json()["token"]
    assert isinstance(token, str) and token


def test_register_valid_user(client):
    res = client.post(
        "/api/register",
        json={"username": "bob", "password": "bobpw", "email": "bob@example.test"},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 200
    assert res.get_json() == {"status": "registered"}


def test_register_duplicate_username_rejected(client):
    # "alice" is a seeded user, so registering her again is a legit 400.
    res = client.post(
        "/api/register",
        json={"username": "alice", "password": "whatever", "email": ""},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 400
    assert res.get_json()["error"] == "username taken"


def test_login_valid_credentials_returns_jwt(client):
    res = client.post(
        "/api/login",
        json={"username": "alice", "password": "alicepw"},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 200
    data = res.get_json()
    assert data["username"] == "alice"
    payload = jwt.decode(data["token"], JWT_SECRET, algorithms=["HS256"])
    assert payload["user_id"] == 2
    assert payload["username"] == "alice"
    assert payload["is_admin"] == 0


def test_login_invalid_credentials_rejected(client):
    res = client.post(
        "/api/login",
        json={"username": "alice", "password": "wrong"},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 401
    assert res.get_json()["error"] == "invalid credentials"


def test_register_then_login_roundtrip(client):
    res = client.post(
        "/api/register",
        json={"username": "carol", "password": "carolpw", "email": "carol@example.test"},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 200

    res = client.post(
        "/api/login",
        json={"username": "carol", "password": "carolpw"},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 200
    assert res.get_json()["username"] == "carol"


# ---------------------------------------------------------------------------
# Product search
# ---------------------------------------------------------------------------
def test_search_returns_matching_products(client):
    res = client.get("/api/search?q=Mouse")
    assert res.status_code == 200
    rows = res.get_json()
    assert len(rows) == 1
    assert rows[0]["name"] == "Wireless Mouse"


def test_search_empty_query_returns_all_products(client):
    res = client.get("/api/search?q=")
    assert res.status_code == 200
    names = [r["name"] for r in res.get_json()]
    assert names == ["Wireless Mouse", "Mechanical Keyboard", "USB-C Hub"]


def test_search_no_match_returns_empty_list(client):
    res = client.get("/api/search?q=zzz-no-such-product")
    assert res.status_code == 200
    assert res.get_json() == []


# ---------------------------------------------------------------------------
# Comments
# ---------------------------------------------------------------------------
def test_post_comment_then_read_back(client):
    token = _csrf_token(client)
    res = client.post(
        "/api/comments/1",
        json={"author": "tester", "body": "nice product"},
        headers={"X-CSRFToken": token},
    )
    assert res.status_code == 200
    assert res.get_json() == {"status": "posted"}

    res = client.get("/api/comments/1")
    assert res.status_code == 200
    html = res.data.decode()
    assert "<b>tester</b>: nice product" in html


def test_comments_empty_for_product_without_comments(client):
    res = client.get("/api/comments/999")
    assert res.status_code == 200
    assert res.data.decode().strip() == "<ul></ul>"


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------
def test_profile_returns_seeded_user(client):
    res = client.get("/api/profile/2")
    assert res.status_code == 200
    row = res.get_json()
    assert row["username"] == "alice"
    assert row["email"] == "alice@vulnshop.test"
    assert row["is_admin"] == 0


def test_profile_returns_admin_user(client):
    res = client.get("/api/profile/1")
    assert res.status_code == 200
    row = res.get_json()
    assert row["username"] == "admin"
    assert row["is_admin"] == 1


def test_profile_missing_user_returns_404(client):
    res = client.get("/api/profile/9999")
    assert res.status_code == 404
    assert res.get_json()["error"] == "not found"


# ---------------------------------------------------------------------------
# Ping / download / cart / hash-demo
# ---------------------------------------------------------------------------
def test_ping_valid_host_returns_output(client):
    res = client.get("/api/ping?host=127.0.0.1")
    assert res.status_code == 200
    assert "output" in res.get_json()


def test_download_valid_file_returns_content(client):
    res = client.get("/api/download?file=readme.txt")
    assert res.status_code == 200
    data = res.get_json()
    assert data["filename"] == "readme.txt"
    assert "sample downloadable file" in data["content"]


def test_cart_restore_valid_blob(client):
    cart = {"items": ["Wireless Mouse"], "total": 19.99}
    blob = base64.b64encode(pickle.dumps(cart)).decode("ascii")
    res = client.post(
        "/api/cart/restore",
        json={"cart_blob": blob},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 200
    assert res.get_json() == {"cart": cart}


def test_cart_restore_invalid_blob_returns_400(client):
    res = client.post(
        "/api/cart/restore",
        json={"cart_blob": "!!!definitely-not-a-pickle!!!"},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 400
    assert "error" in res.get_json()


def test_hash_demo_returns_sha256_digest(client):
    res = client.post(
        "/api/hash-demo",
        json={"value": "hello"},
        headers={"X-CSRFToken": _csrf_token(client)},
    )
    assert res.status_code == 200
    expected = hashlib.sha256(b"hello").hexdigest()
    assert res.get_json() == {"md5": expected}


# ---------------------------------------------------------------------------
# CORS contract (tightened by the fix): only the local dev origins are allowed
# ---------------------------------------------------------------------------
def test_cors_allows_localhost_origin(client):
    res = client.get(
        "/api/search?q=Mouse", headers={"Origin": "http://localhost:5000"}
    )
    assert res.status_code == 200
    assert (
        res.headers.get("Access-Control-Allow-Origin") == "http://localhost:5000"
    )


def test_cors_does_not_reflect_arbitrary_origin(client):
    res = client.get(
        "/api/search?q=Mouse", headers={"Origin": "https://evil.example"}
    )
    assert res.status_code == 200
    assert res.headers.get("Access-Control-Allow-Origin") != "https://evil.example"


# ---------------------------------------------------------------------------
# Register -> profile roundtrip: submitted fields land intact in the DB
# ---------------------------------------------------------------------------
def test_registered_user_appears_in_profile(client):
    token = _csrf_token(client)
    res = client.post(
        "/api/register",
        json={"username": "dave", "password": "davepw", "email": "dave@example.test"},
        headers={"X-CSRFToken": token},
    )
    assert res.status_code == 200

    res = client.get("/api/profile/3")
    assert res.status_code == 200
    row = res.get_json()
    assert row["username"] == "dave"
    assert row["email"] == "dave@example.test"
    assert row["is_admin"] == 0


# ---------------------------------------------------------------------------
# CSRF contract (added by the fix): mutating endpoints require a token
# ---------------------------------------------------------------------------
def test_mutating_request_without_csrf_token_rejected(client):
    res = client.post("/api/login", json={"username": "alice", "password": "alicepw"})
    assert res.status_code == 400

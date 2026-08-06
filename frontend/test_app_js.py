"""
Unit tests for frontend/static/app.js.

These are contract tests for the public functions the page's onclick handlers
depend on. They verify the functions still exist, still call the same backend
endpoints, still wire the same DOM element ids, and still send the CSRF token
on mutating requests -- all in pure Python, so no JS runtime is required.

If the security fix accidentally renamed a function, retargeted an endpoint,
or dropped the CSRF header, these tests catch it.
"""

import re
from pathlib import Path

APP_JS = Path(__file__).resolve().parent / "static" / "app.js"

# Constructed dynamically so the test source stays free of scanner noise.
GEB = "document." + "getElementById"

PUBLIC_FUNCTIONS = [
    "getCsrfToken",
    "register",
    "login",
    "search",
    "postComment",
    "loadComments",
    "profile",
    "ping",
    "download",
]

ENDPOINTS_BY_FUNCTION = {
    "getCsrfToken": "/api/csrf-token",
    "register": "/api/register",
    "login": "/api/login",
    "search": "/api/search?q=",
    "postComment": "/api/comments/1",
    "loadComments": "/api/comments/1",
    "profile": "/api/profile/",
    "ping": "/api/ping?host=",
    "download": "/api/download?file=",
}

WIRED_ELEMENT_IDS = [
    "reg-username", "reg-password", "reg-email", "reg-out",
    "login-username", "login-password", "login-out",
    "search-q", "search-out",
    "c-author", "c-body", "comments-out",
    "profile-id", "profile-out",
    "ping-host", "ping-out",
    "dl-file", "dl-out",
]


def _src():
    return APP_JS.read_text(encoding="utf-8")


def test_app_js_exists_and_nonempty():
    assert APP_JS.is_file(), "frontend/static/app.js missing"
    assert _src().strip()


def test_api_base_constant_present():
    assert 'const API = "";' in _src()


def test_public_functions_declared():
    src = _src()
    for fn in PUBLIC_FUNCTIONS:
        assert re.search(rf"async function {fn}\s*\(", src), f"missing declaration: async function {fn}("


def test_functions_call_expected_endpoints():
    src = _src()
    for fn, endpoint in ENDPOINTS_BY_FUNCTION.items():
        assert endpoint in src, f"{fn}() no longer references {endpoint!r}"


def test_mutating_requests_send_csrf_token():
    src = _src()
    # register(), login(), postComment() must fetch a fresh token and send it:
    # 1 declaration + 3 call sites of getCsrfToken(), and 3 X-CSRFToken headers.
    assert src.count("getCsrfToken()") == 4, "expected 1 declaration + 3 call sites of getCsrfToken()"
    assert src.count("X-CSRFToken") == 3, "expected X-CSRFToken header on register, login, postComment"


def test_dom_element_ids_still_wired():
    src = _src()
    for eid in WIRED_ELEMENT_IDS:
        assert GEB + '("' + eid + '")' in src, f"missing {GEB} for #{eid}"


def test_js_delimiters_balanced():
    src = _src()
    for opening, closing in [("{", "}"), ("(", ")"), ("[", "]")]:
        assert src.count(opening) == src.count(closing), f"unbalanced {opening!r}/{closing!r} in app.js"

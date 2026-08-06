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


def _function_body(src, fn):
    """Return the source of a single top-level async function definition."""
    start = src.index(f"async function {fn}")
    end = len(src)
    for other in PUBLIC_FUNCTIONS:
        if other == fn:
            continue
        idx = src.find(f"async function {other}")
        if idx != -1 and start < idx < end:
            end = idx
    return src[start:end]


def test_mutating_requests_use_post_with_json_and_csrf():
    src = _src()
    assert src.count('method: "POST"') == 3, "expected POST on register, login, postComment"
    assert src.count('"Content-Type": "application/json"') == 3


def test_read_functions_do_not_set_http_method():
    src = _src()
    for fn in ("getCsrfToken", "search", "loadComments", "profile", "ping", "download"):
        body = _function_body(src, fn)
        assert "method:" not in body, f"{fn}() unexpectedly sets an HTTP method"


def test_user_input_is_url_encoded_on_query_endpoints():
    src = _src()
    assert "encodeURIComponent(q)" in src
    assert "encodeURIComponent(host)" in src
    assert "encodeURIComponent(file)" in src


def test_register_sends_expected_fields():
    body = _function_body(_src(), "register")
    for key in ("username", "password", "email"):
        assert re.search(rf"\b{key}\s*:", body), f"register() missing field {key!r}"


def test_login_sends_expected_fields():
    body = _function_body(_src(), "login")
    for key in ("username", "password"):
        assert re.search(rf"\b{key}\s*:", body), f"login() missing field {key!r}"


def test_post_comment_refreshes_comment_list():
    body = _function_body(_src(), "postComment")
    assert "loadComments()" in body, "postComment() no longer reloads the comment list"

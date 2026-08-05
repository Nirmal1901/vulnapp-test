# VulnShop — Intentionally Vulnerable Test App

A small, runnable full-stack app (Flask backend + plain HTML/JS frontend) built
purely as a test fixture for the NuOps scan → fix → re-scan → PR pipeline.
It plants **13 real, working vulnerabilities** across common classes so you can
point SonarQube / NuOps at it and check detection + remediation coverage.

Every one of the 13 has been manually exercised end-to-end and confirmed to
actually behave as vulnerable (not just "flagged by a scanner but inert") —
see the confirmation notes per item below.

## Run it

```bash
cd backend
pip install -r requirements.txt
python app.py
```

Then open **http://localhost:5000** — the frontend is served from the same
Flask process, so there's nothing else to stand up. First run auto-creates
`vulnshop.db` (SQLite) with two seed users (`admin` / `admin123` and
`alice` / `alicepw`) and three seed products.

To reset to a clean state, just delete `backend/vulnshop.db` and restart.

⚠️ Do not deploy this anywhere reachable from the internet or on a shared
network — several of these are remote-code-execution class.

## Vulnerability inventory

| # | Vulnerability | CWE | Location | How to trigger |
|---|---|---|---|---|
| 1 | Hardcoded secret key / JWT secret in source | CWE-798 | `app.py` `SECRET_KEY` / `JWT_SECRET` | Read the source, or forge a token offline using `supersecret123` |
| 2 | Wide-open CORS (`origins: "*"`) on all `/api/*` | CWE-942 | `app.py` `CORS(app, ...)` | Inspect response headers on any `/api/*` call |
| 3 | Passwords stored in plaintext | CWE-256 / CWE-916 | `register()`, seed data | `GET /api/profile/1` returns `"password": "admin123"` in plaintext |
| 4 | SQL injection — login | CWE-89 | `login()` | POST username `admin' -- ` with any password → logs in as admin, no valid credentials needed |
| 5 | Weak JWT signing secret | CWE-347 | `login()` token issuance | Token is signed with the same hardcoded secret as #1 |
| 6 | SQL injection — search | CWE-89 | `search()` | `GET /api/search?q=x' UNION SELECT ...` |
| 7 | Stored XSS in comments | CWE-79 | `comments()` | POST a comment with `<script>alert(1)</script>` as `body`, then `GET` the same endpoint — script tag comes back unescaped |
| 8 | Broken access control / IDOR on profile | CWE-639 | `profile()` | `GET /api/profile/<any id>` with no auth header at all returns any user's full row |
| 9 | OS command injection | CWE-78 | `ping()` | `GET /api/ping?host=127.0.0.1;whoami` — confirmed: `whoami` executes and returns `root` alongside the ping output |
| 10 | Path traversal | CWE-22 | `download()` | `GET /api/download?file=../app.py` — confirmed: returns the backend's own source file, escaping the intended `downloads/` directory |
| 11 | Insecure deserialization (pickle RCE) | CWE-502 | `restore_cart()` | POST a base64-wrapped pickle payload to `/api/cart/restore` — confirmed: a crafted object's `__reduce__` executed arbitrary code (`print(...)`) server-side on load |
| 12 | Weak/broken crypto (MD5) | CWE-327 | `hash_demo()` | `POST /api/hash-demo` with any value — returns an MD5 digest |
| 13 | Debug mode enabled (Werkzeug interactive debugger exposed) | CWE-489 | `app.run(..., debug=True)` | Trigger any unhandled exception (e.g. traverse to a nonexistent file) — full interactive traceback/debugger console is returned in the response |

Each is also tagged inline in `backend/app.py` as `[VULN-n]` with a comment
explaining the flaw, so you can cross-reference SonarQube/NuOps findings
directly against the planted list — useful for measuring both **detection
recall** (did it find all 13?) and, later, **fix correctness** (did the patch
actually close the hole, and did it break `/api/search`, `/api/login`, etc.
in the process — which is exactly what roadmap item #3, test-case generation,
is meant to catch).

## Suggested test flow against the NuOps pipeline

1. Point SonarQube at this repo, run the existing scan → fix → re-scan loop.
2. Cross-check findings against the 13-item table above — anything missed is
   a detection gap, not a NuOps gap.
3. For each fix NuOps proposes, re-run the specific "how to trigger" step for
   that item — confirms the hole is actually closed, not just quieted.
4. Re-run the *unrelated* endpoints (login, search, comments) after each fix
   to check nothing else broke — this is the manual version of what roadmap
   item #3 (test case generation) should eventually automate.

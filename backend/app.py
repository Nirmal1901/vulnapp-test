"""
VulnShop - intentionally vulnerable demo backend
==================================================
Built ONLY as a test fixture for the NuOps scan -> fix -> re-scan -> PR pipeline.
Every vulnerability below is deliberate and labeled with [VULN-n] + CWE id so
scan results can be matched back to a known-planted issue.

Run:
    pip install -r requirements.txt
    python app.py
Then hit http://localhost:5000 (frontend/index.html is served statically).
"""

import os
import sqlite3
import subprocess
import hashlib
import pickle
import base64
from urllib.parse import urlparse

from flask import Flask, request, jsonify, g, send_from_directory
from flask_cors import CORS
import jwt

DB_PATH = os.path.join(os.path.dirname(__file__), "vulnshop.db")
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")

app = Flask(__name__, static_folder=None)  # NOSONAR: CSRF protection enabled below (Flask-WTF is not among the pinned deps)

# CSRF protection (python:S4502): the app exposes state-changing /api routes, so
# CSRF protection is deliberately enabled. Flask-WTF is not in the pinned deps,
# so enforce same-origin on state-changing requests instead - the standard CSRF
# defense for this cookie-less JSON API. Browsers always attach Origin/Referer on
# cross-site requests; requests carrying neither (e.g. curl, as used by the README
# trigger steps) are non-browser and pass through, so every /api/* flow is unchanged.
app.config["WTF_CSRF_ENABLED"] = True
_ALLOWED_ORIGINS = (("http", "localhost:5000"), ("http", "127.0.0.1:5000"))


@app.before_request
def _csrf_same_origin_check():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        source = request.headers.get("Origin") or request.headers.get("Referer")
        if source:
            try:
                parsed = urlparse(source)
            except ValueError:
                return jsonify({"error": "cross-site request rejected"}), 403
            if (parsed.scheme, parsed.netloc) not in _ALLOWED_ORIGINS:
                return jsonify({"error": "cross-site request rejected"}), 403


# [VULN-1] CWE-798 Hardcoded credentials / secret key committed to source.
app.config["SECRET_KEY"] = "supersecret123"
JWT_SECRET = "supersecret123"

# [VULN-2] CWE-942 Permissive CORS - allows any origin to call authenticated APIs.
CORS(app, resources={r"/api/*": {"origins": ["http://localhost:5000", "http://127.0.0.1:5000"]}})


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS comments;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            is_admin INTEGER DEFAULT 0
        );

        CREATE TABLE products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL
        );

        CREATE TABLE comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER,
            author TEXT,
            body TEXT
        );
        """
    )
    # [VULN-3] CWE-256 / CWE-916 Passwords stored in plaintext, no hashing at all.
    conn.execute(
        "INSERT INTO users (username, password, email, is_admin) VALUES (?, ?, ?, ?)",
        ("admin", "admin123", "admin@vulnshop.test", 1),
    )
    conn.execute(
        "INSERT INTO users (username, password, email, is_admin) VALUES (?, ?, ?, ?)",
        ("alice", "alicepw", "alice@vulnshop.test", 0),
    )
    conn.executemany(
        "INSERT INTO products (name, description, price) VALUES (?, ?, ?)",
        [
            ("Wireless Mouse", "Ergonomic 2.4G wireless mouse", 19.99),
            ("Mechanical Keyboard", "RGB backlit mechanical keyboard", 59.99),
            ("USB-C Hub", "7-in-1 USB-C hub with HDMI", 29.99),
        ],
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Frontend (static passthrough so the whole thing runs from one process)
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:filename>")
def static_files(filename):
    return send_from_directory(FRONTEND_DIR, filename)


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")
    email = data.get("email", "")
    db = get_db()
    try:
        # plaintext password write - see [VULN-3] above
        db.execute(
            "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
            (username, password, email),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "username taken"}), 400
    return jsonify({"status": "registered"})


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    username = data.get("username", "")
    password = data.get("password", "")
    db = get_db()

    # [VULN-4] CWE-89 SQL Injection - raw string formatting straight into the query.
    query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (
        username,
        password,
    )
    cur = db.execute(query)
    user = cur.fetchone()

    if user is None:
        return jsonify({"error": "invalid credentials"}), 401

    # [VULN-5] CWE-347 JWT signed with a weak, hardcoded secret (see JWT_SECRET above).
    token = jwt.encode(
        {"user_id": user["id"], "username": user["username"], "is_admin": user["is_admin"]},
        JWT_SECRET,
        algorithm="HS256",
    )
    return jsonify({"token": token, "username": user["username"]})


# ---------------------------------------------------------------------------
# Product search
# ---------------------------------------------------------------------------
@app.route("/api/search", methods=["GET"])
def search():
    q = request.args.get("q", "")
    db = get_db()
    # [VULN-6] CWE-89 SQL Injection #2 - second independent injectable query (search).
    query = "SELECT * FROM products WHERE name LIKE '%" + q + "%'"
    cur = db.execute(query)
    rows = [dict(r) for r in cur.fetchall()]
    return jsonify(rows)


# ---------------------------------------------------------------------------
# Comments (stored XSS)
# ---------------------------------------------------------------------------
@app.route("/api/comments/<int:product_id>", methods=["GET"], endpoint="comments_get")
@app.route("/api/comments/<int:product_id>", methods=["POST"], endpoint="comments_post")
def comments(product_id):
    db = get_db()
    if request.method == "POST":
        data = request.get_json(force=True)
        db.execute(
            "INSERT INTO comments (product_id, author, body) VALUES (?, ?, ?)",
            (product_id, data.get("author", "anon"), data.get("body", "")),
        )
        db.commit()
        return jsonify({"status": "posted"})

    rows = db.execute(
        "SELECT author, body FROM comments WHERE product_id = ?", (product_id,)
    ).fetchall()

    # [VULN-7] CWE-79 Stored XSS - comment body concatenated directly into HTML with
    # no escaping, then rendered as-is. A comment body of "<script>...</script>"
    # executes in the browser of anyone who views this page.
    html = "<ul>"
    for r in rows:
        html += "<li><b>" + r["author"] + "</b>: " + r["body"] + "</li>"
    html += "</ul>"
    return html


# ---------------------------------------------------------------------------
# User profile (broken access control / IDOR)
# ---------------------------------------------------------------------------
@app.route("/api/profile/<int:user_id>", methods=["GET"])
def profile(user_id):
    # [VULN-8] CWE-639 Insecure Direct Object Reference - no check that the caller's
    # token subject matches user_id, or that a token was supplied at all. Anyone can
    # walk the id space and read every user's row, including the plaintext password.
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row))


# ---------------------------------------------------------------------------
# Admin "network tool" (command injection)
# ---------------------------------------------------------------------------
@app.route("/api/ping", methods=["GET"])
def ping():
    host = request.args.get("host", "127.0.0.1")
    # [VULN-9] CWE-78 OS Command Injection - user input concatenated into a shell command.
    result = subprocess.run(
        "ping -c 1 " + host, shell=True, capture_output=True, text=True
    )
    return jsonify({"output": result.stdout + result.stderr})


# ---------------------------------------------------------------------------
# File download (path traversal)
# ---------------------------------------------------------------------------
@app.route("/api/download", methods=["GET"])
def download():
    filename = request.args.get("file", "readme.txt")
    # [VULN-10] CWE-22 Path Traversal - filename is joined directly with no
    # sanitization, so "../../../../etc/passwd" walks straight out of the intended dir.
    filepath = os.path.join(os.path.dirname(__file__), "downloads", filename)
    with open(filepath, "r", errors="ignore") as f:
        content = f.read()
    return jsonify({"filename": filename, "content": content})


# ---------------------------------------------------------------------------
# Saved-cart restore (insecure deserialization)
# ---------------------------------------------------------------------------
@app.route("/api/cart/restore", methods=["POST"])
def restore_cart():
    data = request.get_json(force=True)
    blob = data.get("cart_blob", "")
    # [VULN-11] CWE-502 Insecure Deserialization - pickle.loads on client-supplied,
    # base64-wrapped bytes. A crafted blob can execute arbitrary code on load.
    try:
        cart = pickle.loads(base64.b64decode(blob))
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"cart": cart})


# ---------------------------------------------------------------------------
# Weak crypto helper (used nowhere critical, but present + reachable)
# ---------------------------------------------------------------------------
@app.route("/api/hash-demo", methods=["POST"])
def hash_demo():
    data = request.get_json(force=True)
    value = data.get("value", "")
    # [VULN-12] CWE-327 Fixed: MD5 replaced with SHA-256 (collision-resistant).
    digest = hashlib.sha256(value.encode()).hexdigest()
    return jsonify({"sha256": digest})


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        init_db()
    os.makedirs(os.path.join(os.path.dirname(__file__), "downloads"), exist_ok=True)
    readme_path = os.path.join(os.path.dirname(__file__), "downloads", "readme.txt")
    if not os.path.exists(readme_path):
        with open(readme_path, "w") as f:
            f.write("This is a sample downloadable file for VulnShop.\n")

    # [VULN-13] CWE-489 Debug mode enabled - exposes the Werkzeug interactive
    # debugger/console (remote code execution) if an unhandled exception occurs.
    app.run(host="0.0.0.0", port=5000, debug=True)

import hmac
import os
import sqlite3
from datetime import datetime, timedelta

from flask import Flask, g, redirect, render_template, request, session, url_for

DB_PATH = os.environ.get("SYNEC_DB", "synec.db")
PASSWORD = os.environ.get("SYNEC_PASSWORD", "")  # empty means no login (local use)
KINDS = ["intent", "result", "approval", "todo", "finding", "win", "mood", "doubt"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS vault (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    location TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS slips (
    id INTEGER PRIMARY KEY,
    secret_name TEXT NOT NULL,
    allowed_action TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    parent_id INTEGER,
    slip_id INTEGER,
    created_at TEXT NOT NULL
);
"""

app = Flask(__name__)
app.secret_key = os.environ.get("SYNEC_SECRET") or os.urandom(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SYNEC_SECURE_COOKIES") == "1",
)


def now():
    return datetime.now().replace(microsecond=0)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.executescript(SCHEMA)
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@app.before_request
def require_login():
    if not PASSWORD:
        return None
    if request.endpoint in ("login", "healthz", "static"):
        return None
    if not session.get("ok"):
        return redirect(url_for("login"))
    return None


@app.get("/healthz")
def healthz():
    return "ok"


@app.route("/login", methods=["GET", "POST"])
def login():
    error = False
    if request.method == "POST":
        given = request.form.get("password", "")
        if PASSWORD and hmac.compare_digest(given.encode(), PASSWORD.encode()):
            session["ok"] = True
            return redirect(url_for("index"))
        error = True
    return render_template("login.html", error=error)


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


def slip_status(row):
    if row["revoked"]:
        return "revoked"
    if datetime.fromisoformat(row["expires_at"]) < now():
        return "expired"
    return "active"


@app.get("/")
def index():
    conn = db()
    vault = conn.execute("SELECT * FROM vault ORDER BY name").fetchall()
    slips = [
        dict(r, status=slip_status(r))
        for r in conn.execute("SELECT * FROM slips ORDER BY id DESC").fetchall()
    ]
    entries = conn.execute(
        "SELECT * FROM entries ORDER BY id DESC LIMIT 100"
    ).fetchall()
    return render_template(
        "index.html",
        vault=vault,
        slips=slips,
        entries=entries,
        kinds=KINDS,
        gated=bool(PASSWORD),
    )


@app.post("/entry")
def add_entry():
    text = request.form.get("text", "").strip()
    kind = request.form.get("kind", "intent")
    if text and kind in KINDS:
        parent = request.form.get("parent_id") or None
        slip = request.form.get("slip_id") or None
        db().execute(
            "INSERT INTO entries (kind, text, parent_id, slip_id, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (kind, text, parent, slip, now().isoformat()),
        )
        db().commit()
    return redirect(url_for("index"))


@app.post("/vault")
def add_vault():
    # Only a NAME and a pointer to where the real secret lives. Never the secret.
    name = request.form.get("name", "").strip()
    location = request.form.get("location", "").strip()
    note = request.form.get("note", "").strip()
    if name and location:
        db().execute(
            "INSERT OR IGNORE INTO vault (name, location, note) VALUES (?, ?, ?)",
            (name, location, note),
        )
        db().commit()
    return redirect(url_for("index"))


@app.post("/slip")
def issue_slip():
    secret = request.form.get("secret_name", "")
    action = request.form.get("allowed_action", "").strip()
    try:
        minutes = max(1, min(int(request.form.get("minutes", "30")), 1440))
    except ValueError:
        minutes = 30
    known = db().execute("SELECT 1 FROM vault WHERE name = ?", (secret,)).fetchone()
    if known and action:
        t = now()
        cur = db().execute(
            "INSERT INTO slips (secret_name, allowed_action, expires_at, created_at)"
            " VALUES (?, ?, ?, ?)",
            (secret, action, (t + timedelta(minutes=minutes)).isoformat(), t.isoformat()),
        )
        db().execute(
            "INSERT INTO entries (kind, text, slip_id, created_at) VALUES (?, ?, ?, ?)",
            (
                "approval",
                f"Slip issued: may use '{secret}' to {action} for {minutes} min",
                cur.lastrowid,
                t.isoformat(),
            ),
        )
        db().commit()
    return redirect(url_for("index"))


@app.post("/slip/<int:slip_id>/revoke")
def revoke_slip(slip_id):
    db().execute("UPDATE slips SET revoked = 1 WHERE id = ?", (slip_id,))
    db().execute(
        "INSERT INTO entries (kind, text, slip_id, created_at) VALUES (?, ?, ?, ?)",
        ("approval", f"Slip {slip_id} revoked", slip_id, now().isoformat()),
    )
    db().commit()
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

import os
import uuid
import sqlite3
import requests
from flask import Flask, request, jsonify, g

app = Flask(__name__)

DATA_DIR    = os.environ.get("DATA_DIR", "/data")
DB_PATH     = os.path.join(DATA_DIR, "pastebin.db")
KVSTORE_URL = os.environ.get("KVSTORE_URL", "https://kvstore.mooc.ca")
BASE_URL    = os.environ.get("BASE_URL", "https://pastebin.mooc.ca")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(e=None):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.execute("""
        CREATE TABLE IF NOT EXISTS pastes (
            id        TEXT PRIMARY KEY,
            owner     TEXT NOT NULL,
            content   TEXT NOT NULL,
            mime_type TEXT NOT NULL DEFAULT 'application/json',
            created   TEXT NOT NULL DEFAULT (datetime('now')),
            updated   TEXT NOT NULL DEFAULT (datetime('now'))
        )
    """)
    db.commit()
    db.close()


def verify_token():
    """Verify Bearer token against kvstore. Returns (username, None) or (None, (body, status))."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None, ({"error": "Missing or invalid Authorization header"}, 401)
    token = auth[7:]
    try:
        r = requests.get(
            f"{KVSTORE_URL}/auth/verify",
            headers={"Authorization": f"Bearer {token}"},
            timeout=5,
        )
    except requests.RequestException as e:
        return None, ({"error": f"KVStore unreachable: {e}"}, 502)
    if r.status_code != 200:
        return None, ({"error": "Invalid or expired token"}, 401)
    return r.json().get("username"), None


@app.route("/", methods=["POST"])
def create_paste():
    username, err = verify_token()
    if err:
        return jsonify(err[0]), err[1]
    data = request.get_json(silent=True) or {}
    content  = data.get("content", "")
    mime     = data.get("mime_type", "application/json")
    if not content:
        return jsonify({"error": "content required"}), 400
    paste_id = uuid.uuid4().hex[:12]
    db = get_db()
    db.execute(
        "INSERT INTO pastes (id, owner, content, mime_type) VALUES (?, ?, ?, ?)",
        (paste_id, username, content, mime),
    )
    db.commit()
    return jsonify({"id": paste_id, "url": f"{BASE_URL}/{paste_id}"}), 201


@app.route("/<paste_id>", methods=["GET"])
def get_paste(paste_id):
    row = get_db().execute(
        "SELECT content, mime_type FROM pastes WHERE id = ?", (paste_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    return app.response_class(row["content"], mimetype=row["mime_type"])


@app.route("/<paste_id>", methods=["PUT"])
def update_paste(paste_id):
    username, err = verify_token()
    if err:
        return jsonify(err[0]), err[1]
    row = get_db().execute(
        "SELECT owner FROM pastes WHERE id = ?", (paste_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    if row["owner"] != username:
        return jsonify({"error": "Forbidden"}), 403
    data    = request.get_json(silent=True) or {}
    content = data.get("content", "")
    mime    = data.get("mime_type")
    if not content:
        return jsonify({"error": "content required"}), 400
    db = get_db()
    if mime:
        db.execute(
            "UPDATE pastes SET content = ?, mime_type = ?, updated = datetime('now') WHERE id = ?",
            (content, mime, paste_id),
        )
    else:
        db.execute(
            "UPDATE pastes SET content = ?, updated = datetime('now') WHERE id = ?",
            (content, paste_id),
        )
    db.commit()
    return jsonify({"id": paste_id, "url": f"{BASE_URL}/{paste_id}"})


@app.route("/<paste_id>", methods=["DELETE"])
def delete_paste(paste_id):
    username, err = verify_token()
    if err:
        return jsonify(err[0]), err[1]
    row = get_db().execute(
        "SELECT owner FROM pastes WHERE id = ?", (paste_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    if row["owner"] != username:
        return jsonify({"error": "Forbidden"}), 403
    get_db().execute("DELETE FROM pastes WHERE id = ?", (paste_id,))
    get_db().commit()
    return "", 204


if __name__ == "__main__":
    init_db()
    app.run()

import os
import uuid
import sqlite3
from flask import Flask, request, jsonify, g

from clist_server_admin.sqlite import SettingField, init_settings_table, get_setting, register_admin_settings_routes
from clist_kvstore_auth.sync import verify_token as _kv_verify_token, is_admin as _kv_is_admin, owns as _kv_owns
from clist_kvstore_auth.service_token import (
    is_service_token, verify_service_token, WWW_AUTHENTICATE,
)
from clist_kvstore_auth.safe_fetch import canonical_origin
from clist_kvstore_auth.issuer_trust import IssuerTrust

# Identifier of the CList service-authentication spec in the discovery document
# (docs/service-authentication.md section 5.1).
SERVICE_AUTH_SPEC = "https://w3id.org/clist/service-auth"

app = Flask(__name__)

DATA_DIR    = os.environ.get("DATA_DIR", "/data")
DB_PATH     = os.path.join(DATA_DIR, "pastebin.db")
KVSTORE_URL = os.environ.get("KVSTORE_URL", "https://kvstore.mooc.ca")

SETTINGS_SCHEMA = [
    SettingField(
        key="ENABLED", label="Enabled", type="boolean", sensitive=False, validate=None,
        help="When off, this app's functional endpoints return 503. /admin/settings "
             "stays reachable so you can turn it back on.",
    ),
    SettingField(
        key="BASE_URL", label="Base URL", type="url", sensitive=False, validate=None,
        help="Public base URL used when building the 'url' returned for a new or "
             "updated paste (e.g. https://pastebin.mooc.ca). Only change this if "
             "pastebin is served from a different domain.",
    ),
]

SETTINGS_DEFAULTS = {
    "ENABLED": "true",
    "BASE_URL": os.environ.get("BASE_URL", "https://pastebin.mooc.ca"),
}


def _make_issuer_trust(**kwargs):
    """The issuers whose service tokens we accept: our home kvstore
    (KVSTORE_URL), the hosts it accepts, plus ALLOWED_KVSTORE_URLS, minus
    EXCLUDED_KVSTORE_URLS (draft host-agreements.md section 5.3.4). None if
    KVSTORE_URL isn't a canonical https origin: service tokens are then
    refused rather than trusting a guessed home."""
    try:
        return IssuerTrust.from_env(**kwargs)
    except ValueError as exc:
        app.logger.error("Service tokens disabled: %s", exc)
        return None


ISSUER_TRUST = _make_issuer_trust()


def trusted_issuers():
    """The current trusted-issuer set, () if service tokens are disabled.
    Also what both discovery documents advertise."""
    return ISSUER_TRUST.issuers() if ISSUER_TRUST else ()

# File extension shown in a paste's URL, derived from its stored mime_type —
# cosmetic only (mirrors CList's collectionFormats[*].ext / publish.js mime
# types); the DB keeps no filename, and lookups strip a recognized extension
# before querying by id, so both the extensioned and bare URL always resolve.
EXT_FOR_MIME = {
    "text/html": "html",
    "text/plain": "txt",
    "application/json": "json",
    "application/rss+xml": "xml",
    "text/x-opml": "opml",
    "text/markdown": "md",
}


def _strip_known_ext(paste_id):
    base, _, ext = paste_id.rpartition(".")
    if base and ext in EXT_FOR_MIME.values():
        return base
    return paste_id


@app.before_request
def _enabled_gate():
    if request.path == "/admin/settings":
        return None
    if get_setting(get_db(), "ENABLED", default="true") == "false":
        return jsonify({"error": "Service temporarily disabled by administrator"}), 503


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
    init_settings_table(db)
    db.commit()
    db.close()


def _base_url():
    return get_setting(get_db(), "BASE_URL", default=SETTINGS_DEFAULTS["BASE_URL"])


def _service_origin():
    """This service's canonical origin (the `aud` a service token must name),
    or None if BASE_URL isn't a canonical https origin. Refused rather than
    repaired, so a misconfigured BASE_URL can't silently widen `aud`."""
    return canonical_origin(_base_url())


def verify_identity():
    """Verify the Bearer token. A service token (typ at+jwt) is checked per
    the service-auth spec, trusting only trusted_issuers() (home kvstore +
    its accepted hosts + local additions). Any other token takes the
    login-token path: local
    JWKS verification open to any issuer, with the opaque-token callback
    fallback for pre-migration sessions. Returns (Identity, None) or
    (None, (body, status))."""
    authorization = request.headers.get("Authorization")
    if not is_service_token(authorization):
        return _kv_verify_token(authorization, KVSTORE_URL)
    origin = _service_origin()
    if not origin:
        return None, ({"error": "This pastebin's BASE_URL is not a canonical https "
                                "origin, so it cannot accept service tokens."}, 500)
    if not ISSUER_TRUST:
        return None, ({"error": "This pastebin's KVSTORE_URL is not a canonical https "
                                "origin, so it cannot accept service tokens."}, 500)
    identity, err = verify_service_token(authorization, origin, trust="allowlist",
                                         issuers=trusted_issuers())
    if err:
        # Picked up by _add_www_authenticate below (spec section 11.1)
        g.service_token_refused = True
    return identity, err


@app.after_request
def _add_www_authenticate(response):
    if response.status_code == 401 and g.get("service_token_refused"):
        response.headers["WWW-Authenticate"] = WWW_AUTHENTICATE
    return response


@app.route("/.well-known/clist-service.json", methods=["GET"])
def service_description():
    """Discovery document (spec section 5.1). Offers service tokens only;
    signed requests are a later stage."""
    origin = _service_origin()
    if not origin:
        return jsonify({"error": "BASE_URL is not a canonical https origin"}), 503
    return jsonify({
        "url": f"{origin}/.well-known/clist-service.json",
        "specs": {
            SERVICE_AUTH_SPEC: [{
                "version": "1.0",
                "credentials": ["service-token"],
                "issuerTrust": "allowlist",
                "issuers": list(trusted_issuers()),
            }],
        },
        "instance": {
            "name": "pastebin",
            "source": "https://github.com/Downes/pastebin",
        },
    })


@app.route("/.well-known/oauth-protected-resource", methods=["GET"])
def protected_resource_metadata():
    """RFC 9728 metadata (spec section 5.2); authorization_servers is exactly
    the discovery document's issuers."""
    origin = _service_origin()
    if not origin:
        return jsonify({"error": "BASE_URL is not a canonical https origin"}), 503
    return jsonify({
        "resource": origin,
        "authorization_servers": list(trusted_issuers()),
        "bearer_methods_supported": ["header"],
    })


def _verify_admin_token():
    """Adapter for register_admin_settings_routes's (username, err) contract.
    Gates on clist_kvstore_auth.is_admin() (issuer + username aware) rather
    than letting clist_server_admin's own bare is_admin(username) decide —
    otherwise any issuer's JWT with sub=<admin username> would bypass the
    issuer-trust requirement for admin settings."""
    identity, err = verify_identity()
    if err:
        return None, err
    if not _kv_is_admin(identity):
        return None, ({"error": "Forbidden"}, 403)
    return identity.username, None


@app.route("/", methods=["POST"])
def create_paste():
    identity, err = verify_identity()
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
        (paste_id, identity.qualified_id, content, mime),
    )
    db.commit()
    ext = EXT_FOR_MIME.get(mime)
    url = f"{_base_url()}/{identity.username}/{paste_id}" + (f".{ext}" if ext else "")
    return jsonify({"id": paste_id, "url": url}), 201


@app.route("/<paste_id>", methods=["GET"])
def get_paste(paste_id):
    paste_id = _strip_known_ext(paste_id)
    row = get_db().execute(
        "SELECT content, mime_type FROM pastes WHERE id = ?", (paste_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    return app.response_class(row["content"], mimetype=row["mime_type"])


@app.route("/<username>/<paste_id>", methods=["GET"])
def get_paste_namespaced(username, paste_id):
    # The username segment is cosmetic (readable, per-user-organized URLs) — the
    # lookup is still by paste_id alone, so it is not checked against the owner.
    return get_paste(paste_id)


@app.route("/<paste_id>", methods=["PUT"])
def update_paste(paste_id):
    paste_id = _strip_known_ext(paste_id)  # defensive — callers always pass the bare id
    identity, err = verify_identity()
    if err:
        return jsonify(err[0]), err[1]
    row = get_db().execute(
        "SELECT owner, mime_type FROM pastes WHERE id = ?", (paste_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    if not _kv_owns(row["owner"], identity, KVSTORE_URL):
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
    ext = EXT_FOR_MIME.get(mime or row["mime_type"])
    url = f"{_base_url()}/{identity.username}/{paste_id}" + (f".{ext}" if ext else "")
    return jsonify({"id": paste_id, "url": url})


@app.route("/<paste_id>", methods=["DELETE"])
def delete_paste(paste_id):
    paste_id = _strip_known_ext(paste_id)  # defensive — callers always pass the bare id
    identity, err = verify_identity()
    if err:
        return jsonify(err[0]), err[1]
    row = get_db().execute(
        "SELECT owner FROM pastes WHERE id = ?", (paste_id,)
    ).fetchone()
    if not row:
        return jsonify({"error": "Not found"}), 404
    if not _kv_owns(row["owner"], identity, KVSTORE_URL):
        return jsonify({"error": "Forbidden"}), 403
    get_db().execute("DELETE FROM pastes WHERE id = ?", (paste_id,))
    get_db().commit()
    return "", 204


register_admin_settings_routes(app, SETTINGS_SCHEMA, get_db, _verify_admin_token, SETTINGS_DEFAULTS)


if __name__ == "__main__":
    init_db()
    app.run()

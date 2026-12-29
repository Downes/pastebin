# pastebin (/srv/apps/pastebin)

## Overview
Tiny Flask app — stores arbitrary text content (JSON, OPML, HTML) publicly readable
at a short URL. Used by CList to publish collections and other structured content.

## Container
- Name: `pastebin`  Port: 5001 (internal only)
- Domain: pastebin.mooc.ca — proxied by Caddy

## Database
- SQLite at `/data/pastebin.db` (Docker volume `pastebin_data`)
- Single table: `pastes (id, owner, content, mime_type, created, updated)`
- Initialised automatically on startup via `init_db()` in `app.py`

## Auth
- Write endpoints (POST, PUT, DELETE) require `Authorization: Bearer <token>`
- Token verification is local JWT/JWKS ("Pattern B") via the shared
  `clist-kvstore-auth` package (`clist_kvstore_auth.sync`), pinned by commit
  SHA in `requirements.txt` (github.com/Downes/clist-kvstore-auth). A JWT's
  `iss` claim names the kvstore instance that signed it; we fetch *that*
  instance's own `/.well-known/jwks.json` and verify the signature — open to
  any issuer, no allowlist (anyone can run their own kvstore and interoperate).
  Opaque (pre-migration) tokens still fall back to the old
  `GET {KVSTORE_URL}/auth/verify` callback, since kvstore holds the hash and
  it can't be verified locally.
- Owner enforcement: `pastes.owner` stores the qualified identity
  (`did:web:<kvstore-host>:users:<username>`), not a bare username — a bare
  username is not a complete identity once any kvstore instance can mint
  one. PUT/DELETE compare via `owns()`, which also accepts a legacy
  bare-username match for pre-migration rows whose owner was recorded before
  this change, as long as the token's issuer is this app's own `KVSTORE_URL`.
- `ADMIN_USERNAMES`-gated `/admin/settings` additionally requires the
  token's issuer to be in `ALLOWED_KVSTORE_URLS` (falls back to
  `KVSTORE_URL` if unset) — admin rights are scoped to issuer(s) this app
  trusts, unlike ordinary auth above, which is open to any issuer.

## Endpoints
| Method | Path             | Auth          | Description                     |
|--------|------------------|---------------|----------------------------------|
| POST   | /                | Bearer        | Create paste → `{id, url}` (`url` is `{BASE_URL}/{username}/{id}`) |
| GET    | /{id}            | none          | Serve paste content publicly    |
| GET    | /{username}/{id} | none          | Same as above; `username` is cosmetic (not checked against owner) — lets URLs be organized per-user without changing the lookup key |
| PUT    | /{id}            | Bearer        | Update paste (owner only)       |
| DELETE | /{id}            | Bearer        | Delete paste (owner only)       |
| GET    | /admin/settings  | Bearer, admin | `{schema, values}` — see below  |
| PUT    | /admin/settings  | Bearer, admin | Partial key→value map           |

### POST / body (JSON)
```json
{ "content": "...", "mime_type": "application/json" }
```
`mime_type` defaults to `application/json` if omitted.

## Admin settings
Generic admin-editable runtime settings — imported from the shared
`clist-server-admin` package (`clist_server_admin.sqlite`), pinned by commit
SHA in `requirements.txt` (github.com/Downes/clist-server-admin). No local
`admin_settings.py` copy anymore. `ADMIN_USERNAMES` (`.env`, comma-separated) gates `/admin/settings`
(Bearer token + username in that set, else 403). Currently exposes two fields:
`ENABLED` (boolean) and `BASE_URL` (non-sensitive). A value saved through `PUT /admin/settings` lives
in the `app_settings` DB table and takes effect immediately, no restart —
`get_setting()` is read fresh on every request and overrides the `.env`
value, which stays the fallback until an admin explicitly saves an override.

`ENABLED` (boolean, default `true`) is a kill switch: when set to `false`,
a `before_request` hook returns `503 {"error": "Service temporarily
disabled by administrator"}` for every route except `/admin/settings`
(so it can always be turned back on without SSH/restart).

`SETTINGS_DEFAULTS` (in `app.py`) holds the same `.env`-sourced fallback each
field's point-of-use `get_setting()` call uses, and is passed to
`register_admin_settings_routes(...)` so `GET /admin/settings` shows the
actual effective value instead of a blank field when no override has been
saved yet. Each `SettingField` also carries a `help` string, surfaced by
CList's "Help" link/modal in the App Settings panel.

## Rebuild
```bash
cd /srv/apps/pastebin
docker compose build && docker compose up -d
docker compose logs -f pastebin
```
Never rebuild without stating the exact command, confirming no data loss,
and receiving explicit user confirmation.

## Environment variables (.env)
- `SECRET_KEY`      — Flask secret key
- `BASE_URL`        — Public base URL (default: https://pastebin.mooc.ca) — fallback; overridden by `app_settings.BASE_URL` once an admin saves one
- `KVSTORE_URL`     — this app's own default kvstore instance — used for the
                      opaque-token fallback and as the trusted admin issuer
                      when `ALLOWED_KVSTORE_URLS` is unset (default: https://kvstore.mooc.ca)
- `DATA_DIR`         — Path to SQLite DB directory (default: /data)
- `ADMIN_USERNAMES` — Comma-separated kvstore usernames allowed to use `/admin/settings`
- `ALLOWED_KVSTORE_URLS` — Comma-separated kvstore instances trusted to vouch
                      for an admin (optional — falls back to `KVSTORE_URL`
                      if unset). Does NOT gate ordinary token verification,
                      which is open to any issuer.

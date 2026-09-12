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
- Token verified via `GET https://kvstore.mooc.ca/auth/verify`
- Owner enforcement: PUT/DELETE require the token holder to match the paste `owner`

## Endpoints
| Method | Path       | Auth     | Description                     |
|--------|------------|----------|---------------------------------|
| POST   | /          | Bearer   | Create paste → `{id, url}`      |
| GET    | /{id}      | none     | Serve paste content publicly    |
| PUT    | /{id}      | Bearer   | Update paste (owner only)       |
| DELETE | /{id}      | Bearer   | Delete paste (owner only)       |

### POST / body (JSON)
```json
{ "content": "...", "mime_type": "application/json" }
```
`mime_type` defaults to `application/json` if omitted.

## Rebuild
```bash
cd /srv/apps/pastebin
docker compose build && docker compose up -d
docker compose logs -f pastebin
```
Never rebuild without stating the exact command, confirming no data loss,
and receiving explicit user confirmation.

## Environment variables (.env)
- `SECRET_KEY`   — Flask secret key
- `BASE_URL`     — Public base URL (default: https://pastebin.mooc.ca)
- `KVSTORE_URL`  — kvstore instance for token verification (default: https://kvstore.mooc.ca)
- `DATA_DIR`     — Path to SQLite DB directory (default: /data)

# Service-token support in pastebin (CList service-authentication spec v1.0,
# docs/service-authentication.md). The library's own tests cover the token
# checks in depth; these check pastebin's wiring: dispatch by token type,
# allowlist from env, audience from BASE_URL, ownership, the 401 header and
# the two discovery documents.
#
# Run:
#   docker run --rm -v /srv/apps/pastebin:/app:ro -w /app \
#     -e PYTHONDONTWRITEBYTECODE=1 pastebin-pastebin \
#     python -m unittest discover -s tests

import json
import os
import tempfile
import time
import unittest

ISS = "https://kvstore.example.org"
ORIGIN = "https://pastebin.example.org"

_tmp = tempfile.mkdtemp()
os.environ.update({
    "DATA_DIR": _tmp,
    "BASE_URL": ORIGIN,
    "KVSTORE_URL": ISS,
    "ALLOWED_KVSTORE_URLS": "",
    "ADMIN_USERNAMES": "",
})

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from jwt.algorithms import ECAlgorithm  # noqa: E402

from clist_kvstore_auth import issuer_keys  # noqa: E402
from clist_kvstore_auth.safe_fetch import FetchError  # noqa: E402

import app as pastebin  # noqa: E402

pastebin.init_db()


class FakeIssuer:
    """Stands in for issuer_keys.fetch, serving one issuer's metadata and JWKS
    and recording what was requested."""

    def __init__(self, jwk):
        self.requested = []
        self.docs = {
            f"{ISS}/.well-known/oauth-authorization-server": {
                "issuer": ISS, "jwks_uri": f"{ISS}/.well-known/jwks.json",
                "token_endpoint": f"{ISS}/auth/token"},
            f"{ISS}/.well-known/jwks.json": {"keys": [jwk]},
        }

    def __call__(self, url):
        self.requested.append(url)
        if url not in self.docs:
            raise FetchError("not found")
        return self.docs[url]


class Base(unittest.TestCase):
    def setUp(self):
        issuer_keys.clear_cache()
        self.private = ec.generate_private_key(ec.SECP256R1())
        jwk = json.loads(ECAlgorithm.to_jwk(self.private.public_key()))
        jwk["kid"] = "k1"
        self.fake = FakeIssuer(jwk)
        self._orig_fetch = issuer_keys.fetch
        issuer_keys.fetch = self.fake
        self.client = pastebin.app.test_client()

    def tearDown(self):
        issuer_keys.fetch = self._orig_fetch
        issuer_keys.clear_cache()
        os.environ["ALLOWED_KVSTORE_URLS"] = ""

    def token(self, sub="alice", iss=ISS, aud=ORIGIN):
        now = int(time.time())
        claims = {"iss": iss, "sub": sub, "aud": aud, "iat": now, "exp": now + 600,
                  "jti": f"j{now}{sub}", "client_id": "clist"}
        return jwt.encode(claims, self.private, algorithm="ES256",
                          headers={"kid": "k1", "typ": "at+jwt"})

    def auth(self, token):
        return {"Authorization": f"Bearer {token}"}

    def create(self, token, content="hello"):
        return self.client.post("/", json={"content": content, "mime_type": "text/plain"},
                                headers=self.auth(token))


class ServiceTokenWrites(Base):
    def test_create_stores_qualified_owner(self):
        resp = self.create(self.token())
        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        self.assertEqual(body["url"], f"{ORIGIN}/alice/{body['id']}.txt")
        db = pastebin.sqlite3.connect(pastebin.DB_PATH)
        owner = db.execute("SELECT owner FROM pastes WHERE id = ?", (body["id"],)).fetchone()[0]
        db.close()
        self.assertEqual(owner, "did:web:kvstore.example.org:users:alice")

    def test_owner_can_update_and_delete(self):
        paste_id = self.create(self.token()).get_json()["id"]
        resp = self.client.put(f"/{paste_id}", json={"content": "changed"},
                               headers=self.auth(self.token()))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self.client.get(f"/{paste_id}").get_data(as_text=True), "changed")
        resp = self.client.delete(f"/{paste_id}", headers=self.auth(self.token()))
        self.assertEqual(resp.status_code, 204)

    def test_other_user_forbidden(self):
        paste_id = self.create(self.token()).get_json()["id"]
        resp = self.client.delete(f"/{paste_id}", headers=self.auth(self.token(sub="mallory")))
        self.assertEqual(resp.status_code, 403)
        self.assertNotIn("WWW-Authenticate", resp.headers)


class ServiceTokenRefusals(Base):
    def assert_invalid_token(self, resp):
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(resp.headers.get("WWW-Authenticate"), 'Bearer error="invalid_token"')

    def test_token_for_another_service(self):
        self.assert_invalid_token(self.create(self.token(aud="https://other.example.org")))

    def test_unlisted_issuer_refused_without_fetch(self):
        self.assert_invalid_token(self.create(self.token(iss="https://evil.example.net")))
        self.assertEqual(self.fake.requested, [])

    def test_allowed_list_replaces_kvstore_url(self):
        os.environ["ALLOWED_KVSTORE_URLS"] = "https://other-kvstore.example.org"
        self.assert_invalid_token(self.create(self.token()))
        self.assertEqual(self.fake.requested, [])

    def test_allowed_list_including_issuer(self):
        os.environ["ALLOWED_KVSTORE_URLS"] = f"https://other-kvstore.example.org,{ISS}"
        self.assertEqual(self.create(self.token()).status_code, 201)

    def test_login_token_failure_has_no_header(self):
        # Not at+jwt, so it takes the unchanged login-token path
        resp = self.create("not-a-jwt-but-long-enough-to-look-opaque")
        self.assertNotIn("WWW-Authenticate", resp.headers)

    def test_non_canonical_base_url(self):
        saved = pastebin.SETTINGS_DEFAULTS["BASE_URL"]
        pastebin.SETTINGS_DEFAULTS["BASE_URL"] = ORIGIN + "/"
        try:
            self.assertEqual(self.create(self.token()).status_code, 500)
            self.assertEqual(self.client.get("/.well-known/clist-service.json").status_code, 503)
            self.assertEqual(self.client.get("/.well-known/oauth-protected-resource").status_code, 503)
        finally:
            pastebin.SETTINGS_DEFAULTS["BASE_URL"] = saved


class Discovery(Base):
    def test_service_description(self):
        resp = self.client.get("/.well-known/clist-service.json")
        self.assertEqual(resp.status_code, 200)
        doc = resp.get_json()
        self.assertEqual(doc["url"], f"{ORIGIN}/.well-known/clist-service.json")
        entry = doc["specs"]["https://w3id.org/clist/service-auth"]
        self.assertEqual(entry, [{"version": "1.0", "credentials": ["service-token"],
                                  "issuerTrust": "allowlist", "issuers": [ISS]}])
        self.assertEqual(doc["instance"]["name"], "pastebin")

    def test_protected_resource_metadata(self):
        doc = self.client.get("/.well-known/oauth-protected-resource").get_json()
        self.assertEqual(doc, {"resource": ORIGIN, "authorization_servers": [ISS],
                               "bearer_methods_supported": ["header"]})

    def test_issuers_match_between_documents(self):
        os.environ["ALLOWED_KVSTORE_URLS"] = f"{ISS},https://b.example.org,http://bad"
        desc = self.client.get("/.well-known/clist-service.json").get_json()
        meta = self.client.get("/.well-known/oauth-protected-resource").get_json()
        issuers = desc["specs"]["https://w3id.org/clist/service-auth"][0]["issuers"]
        self.assertEqual(issuers, [ISS, "https://b.example.org"])
        self.assertEqual(meta["authorization_servers"], issuers)

    def test_well_known_not_shadowed_by_paste_routes(self):
        resp = self.client.get("/.well-known/clist-service.json")
        self.assertEqual(resp.mimetype, "application/json")
        self.assertIn("specs", resp.get_json())


if __name__ == "__main__":
    unittest.main()

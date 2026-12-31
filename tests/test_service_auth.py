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
    "EXCLUDED_KVSTORE_URLS": "",
    "ADMIN_USERNAMES": "",
})

B = "https://kvstore.b.example"
HOST_AGREEMENTS = "https://w3id.org/clist/host-agreements"

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from jwt.algorithms import ECAlgorithm  # noqa: E402

from clist_kvstore_auth import issuer_keys  # noqa: E402
from clist_kvstore_auth.safe_fetch import FetchError  # noqa: E402

import app as pastebin  # noqa: E402

pastebin.init_db()


class FakeIssuer:
    """Stands in for issuer_keys.fetch and the trust set's fetch. Serves
    issuers' metadata and JWKS (ISS, and B with the same key) and the home
    issuer's (ISS's) host document, and records what was requested."""

    def __init__(self, jwk):
        self.requested = []
        self.docs = {}
        for iss in (ISS, B):
            self.docs[f"{iss}/.well-known/oauth-authorization-server"] = {
                "issuer": iss, "jwks_uri": f"{iss}/.well-known/jwks.json",
                "token_endpoint": f"{iss}/auth/token"}
            self.docs[f"{iss}/.well-known/jwks.json"] = {"keys": [jwk]}
        self.home_accepts([])

    def home_accepts(self, accepts):
        self.docs[f"{ISS}/.well-known/clist-service.json"] = {
            "url": f"{ISS}/.well-known/clist-service.json",
            "specs": {HOST_AGREEMENTS: [{"version": "1.0", "accepts": accepts}]}}

    def key_requests(self):
        return [u for u in self.requested if not u.endswith("/clist-service.json")]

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
        self._orig_trust = pastebin.ISSUER_TRUST
        self.reload_trust()
        self.client = pastebin.app.test_client()

    def reload_trust(self):
        # The trust set reads its environment once, as at app start
        pastebin.ISSUER_TRUST = pastebin._make_issuer_trust(fetch=self.fake, background=False)

    def tearDown(self):
        issuer_keys.fetch = self._orig_fetch
        issuer_keys.clear_cache()
        pastebin.ISSUER_TRUST = self._orig_trust
        os.environ["ALLOWED_KVSTORE_URLS"] = ""
        os.environ["EXCLUDED_KVSTORE_URLS"] = ""
        os.environ["KVSTORE_URL"] = ISS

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
        self.assertEqual(self.fake.key_requests(), [])

    def test_home_issuer_always_trusted(self):
        # Before the host agreements, ALLOWED_KVSTORE_URLS replaced
        # KVSTORE_URL; now it only adds to the home issuer
        os.environ["ALLOWED_KVSTORE_URLS"] = "https://other-kvstore.example.org"
        self.reload_trust()
        self.assertEqual(self.create(self.token()).status_code, 201)

    def test_local_addition_trusted(self):
        os.environ["ALLOWED_KVSTORE_URLS"] = B
        self.reload_trust()
        self.assertEqual(self.create(self.token(iss=B)).status_code, 201)

    def test_host_accepted_by_home_trusted(self):
        self.assert_invalid_token(self.create(self.token(iss=B)))
        self.fake.home_accepts([B])
        self.reload_trust()
        self.assertEqual(self.create(self.token(iss=B)).status_code, 201)

    def test_excluded_host_refused_without_fetch(self):
        self.fake.home_accepts([B])
        os.environ["ALLOWED_KVSTORE_URLS"] = B
        os.environ["EXCLUDED_KVSTORE_URLS"] = B
        self.reload_trust()
        self.assert_invalid_token(self.create(self.token(iss=B)))
        self.assertEqual(self.fake.key_requests(), [])

    def test_accepted_host_gets_no_admin_rights(self):
        # An agreement lets B's users in, but admin rights still need the
        # issuer in ALLOWED_KVSTORE_URLS / KVSTORE_URL. Checked on the issuer
        # gate itself: clist_server_admin reads ADMIN_USERNAMES only at import,
        # so the /admin/settings route can't be exercised from here.
        os.environ["ADMIN_USERNAMES"] = "alice"
        try:
            self.fake.home_accepts([B])
            self.reload_trust()
            for iss, admin in ((B, False), (ISS, True)):
                with pastebin.app.test_request_context(headers=self.auth(self.token(iss=iss))):
                    identity, err = pastebin.verify_identity()
                self.assertIsNone(err)
                self.assertEqual(pastebin._kv_is_admin(identity), admin, iss)
        finally:
            os.environ["ADMIN_USERNAMES"] = ""

    def test_non_canonical_kvstore_url(self):
        os.environ["KVSTORE_URL"] = ISS + "/"
        with self.assertLogs(pastebin.app.logger, "ERROR"):
            self.reload_trust()
        self.assertEqual(self.create(self.token()).status_code, 500)
        desc = self.client.get("/.well-known/clist-service.json").get_json()
        self.assertEqual(desc["specs"]["https://w3id.org/clist/service-auth"][0]["issuers"], [])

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
        self.fake.home_accepts([B])
        os.environ["ALLOWED_KVSTORE_URLS"] = f"{ISS},https://c.example.org,http://bad"
        self.reload_trust()
        desc = self.client.get("/.well-known/clist-service.json").get_json()
        meta = self.client.get("/.well-known/oauth-protected-resource").get_json()
        issuers = desc["specs"]["https://w3id.org/clist/service-auth"][0]["issuers"]
        self.assertEqual(issuers, [ISS, B, "https://c.example.org"])
        self.assertEqual(meta["authorization_servers"], issuers)

    def test_well_known_not_shadowed_by_paste_routes(self):
        resp = self.client.get("/.well-known/clist-service.json")
        self.assertEqual(resp.mimetype, "application/json")
        self.assertIn("specs", resp.get_json())


if __name__ == "__main__":
    unittest.main()

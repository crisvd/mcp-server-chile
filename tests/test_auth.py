"""Unit tests for the OAuth pieces that need no network: token verification, the local authorization server's
protocol logic, sessions. The end-to-end and attack tests over real HTTP are in test_http.py."""
import base64
import hashlib
import json
import unittest

from mcp_chile import auth
from mcp_chile.auth import (AuthError, Authenticator, HS256Verifier, Principal, b64u_decode, b64u_encode, load_secret,
                            require_secure_url, sign_hs256, www_authenticate)
from mcp_chile.authserver import (AuthorizationServer, AuthzRequestError, TokenError, check_password, hash_password)
from mcp_chile.httpserver import SessionStore, _decode_mcp_name
from mcp_chile.protocol import MODERN, Context, Server
from mcp_chile.settings import Settings

SECRET = b"k" * 48
OTHER = b"z" * 48
ISS = "http://127.0.0.1:9001"
RES = "http://127.0.0.1:9002/mcp"
NOW = 1_800_000_000.0


def claims(**over):
    c = {"iss": ISS, "sub": "user-ana", "aud": RES, "scope": "chile:read chile:orders:read", "client_id": "test-client",
         "iat": int(NOW), "nbf": int(NOW), "exp": int(NOW) + 300, "jti": "abc123"}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def verifier(**kw):
    return HS256Verifier(SECRET, ISS, RES, clock=lambda: NOW, **kw)


def forge_header(header: dict, payload: dict, signature: bytes = b"") -> str:
    h = b64u_encode(json.dumps(header).encode())
    p = b64u_encode(json.dumps(payload).encode())
    return f"{h}.{p}.{b64u_encode(signature)}"


class TestHS256Verifier(unittest.TestCase):
    def reject(self, token, fragment):
        with self.assertRaises(AuthError) as cm:
            verifier().verify(token)
        self.assertEqual((cm.exception.status, cm.exception.error), (401, "invalid_token"))
        self.assertIn(fragment, cm.exception.description)

    def test_good_token(self):
        p = verifier().verify(sign_hs256(claims(), SECRET))
        self.assertEqual((p.sub, p.client_id, p.jti), ("user-ana", "test-client", "abc123"))
        self.assertEqual(p.scopes, frozenset({"chile:read", "chile:orders:read"}))

    def test_audience_must_be_this_server_and_a_list_is_accepted(self):
        self.reject(sign_hs256(claims(aud="http://127.0.0.1:9999/other"), SECRET), "not issued for this resource")
        self.reject(sign_hs256(claims(aud=ISS), SECRET), "not issued for this resource")           # a token for the AS itself
        self.reject(sign_hs256(claims(aud=None), SECRET), "not issued for this resource")
        self.assertEqual(verifier().verify(sign_hs256(claims(aud=["x", RES]), SECRET)).sub, "user-ana")
        self.reject(sign_hs256(claims(aud=RES + "/"), SECRET), "not issued for this resource")     # exact match, no trailing slash

    def test_signature_and_algorithm(self):
        self.reject(sign_hs256(claims(), OTHER), "signature verification failed")
        good = sign_hs256(claims(), SECRET).rsplit(".", 1)[0]
        self.reject(good + "." + b64u_encode(b"\0" * 32), "signature verification failed")
        self.reject(good + ".", "malformed")                        # an HS256 token with an empty signature
        # alg=none, with and without a signature part, and case variants
        for alg in ("none", "None", "NONE", "RS256", "HS384", "hs256", "ES256", ""):
            self.reject(forge_header({"alg": alg, "typ": "JWT"}, claims()), "unsupported signature algorithm")
        # key confusion: an HS256 MAC computed with a public-key-looking value must not verify under another alg label
        self.reject(sign_hs256(claims(), SECRET, alg="RS256"), "unsupported signature algorithm")

    def test_key_injection_headers_are_refused(self):
        for extra in ({"jku": "http://evil/jwks"}, {"jwk": {"kty": "oct", "k": "AA"}}, {"x5u": "http://evil"},
                      {"x5c": ["AA"]}, {"crit": ["exp"]}):
            h = b64u_encode(json.dumps({"alg": "HS256", **extra}).encode())
            p = b64u_encode(json.dumps(claims()).encode())
            import hmac
            sig = hmac.new(SECRET, f"{h}.{p}".encode(), hashlib.sha256).digest()      # validly signed, still refused
            self.reject(f"{h}.{p}.{b64u_encode(sig)}", "unsupported header parameter")

    def test_kid_selects_a_key_and_unknown_kid_is_refused(self):
        v = HS256Verifier({"k1": SECRET, "k2": OTHER}, ISS, RES, clock=lambda: NOW)
        self.assertEqual(v.verify(sign_hs256(claims(), OTHER, kid="k2")).sub, "user-ana")
        with self.assertRaises(AuthError):
            v.verify(sign_hs256(claims(), SECRET, kid="nope"))
        with self.assertRaises(AuthError):
            v.verify(sign_hs256(claims(), SECRET))                                      # no kid while keys are named

    def test_time_claims(self):
        self.reject(sign_hs256(claims(exp=int(NOW) - 60, iat=int(NOW) - 400), SECRET), "expired")
        self.assertEqual(verifier().verify(sign_hs256(claims(exp=int(NOW) - 2), SECRET)).sub, "user-ana")  # inside 5 s leeway
        self.reject(sign_hs256(claims(nbf=int(NOW) + 3600), SECRET), "not yet valid")
        self.reject(sign_hs256(claims(iat=int(NOW) + 3600, exp=int(NOW) + 3900, nbf=None), SECRET), "not yet valid")
        self.reject(sign_hs256(claims(exp=int(NOW) + 86_400), SECRET), "lifetime exceeds policy")        # a day-long token
        self.reject(sign_hs256(claims(exp=None), SECRET), "missing exp")
        self.reject(sign_hs256(claims(iat=None), SECRET), "missing iat")
        self.reject(sign_hs256(claims(exp=True), SECRET), "missing exp")

    def test_issuer_subject_jti_and_scope_shape(self):
        self.reject(sign_hs256(claims(iss="http://evil"), SECRET), "wrong issuer")
        self.reject(sign_hs256(claims(sub=""), SECRET), "missing sub")
        self.reject(sign_hs256(claims(sub=None), SECRET), "missing sub")
        self.reject(sign_hs256(claims(sub="x" * 200), SECRET), "missing sub")
        self.reject(sign_hs256(claims(jti=None), SECRET), "missing jti")
        self.reject(sign_hs256(claims(scope=["chile:read"]), SECRET), "malformed scope")

    def test_garbage(self):
        for t in ("", "abc", "a.b", "a.b.c.d", "....", "é.é.é", "x" * 5000, "eyJ.eyJ.sig"):
            with self.assertRaises(AuthError):
                verifier().verify(t)

    def test_short_secrets_are_refused(self):
        with self.assertRaises(ValueError):
            HS256Verifier(b"short", ISS, RES)


class TestAuthenticator(unittest.TestCase):
    def setUp(self):
        self.a = Authenticator(verifier())

    def test_missing_and_malformed_credentials(self):
        with self.assertRaises(AuthError) as cm:
            self.a.authenticate(None)
        self.assertEqual((cm.exception.status, cm.exception.error, cm.exception.scope), (401, None, "chile:read"))
        for h in ("Basic abc", "Bearer", "Bearer ", "token abc", "bearer"):
            with self.assertRaises(AuthError) as cm:
                self.a.authenticate(h)
            self.assertEqual(cm.exception.status, 401)

    def test_scheme_is_case_insensitive(self):
        self.assertEqual(self.a.authenticate("bearer " + sign_hs256(claims(), SECRET)).sub, "user-ana")

    def test_require_gives_403_with_the_needed_scope(self):
        p = Principal("u", frozenset({"chile:read"}))
        with self.assertRaises(AuthError) as cm:
            Authenticator.require(p, "chile:orders:refund")
        self.assertEqual((cm.exception.status, cm.exception.error, cm.exception.scope), (403, "insufficient_scope", "chile:orders:refund"))

    def test_www_authenticate_cannot_be_broken_out_of(self):
        e = AuthError(401, "invalid_token", 'x", error="none\\', scope="chile:read")
        h = www_authenticate("http://m/.well-known/oauth-protected-resource/mcp", e)
        self.assertIn('resource_metadata="http://m/.well-known/oauth-protected-resource/mcp"', h)
        import re
        # a successful break-out would show up as an EXTRA attribute (a second error=...) parsed out of the description
        self.assertEqual([k for k, _ in re.findall(r'(\w+)="([^"]*)"', h)],
                         ["realm", "error", "error_description", "scope", "resource_metadata"])


class TestConfigHelpers(unittest.TestCase):
    def test_https_unless_loopback(self):
        for ok in ("https://mcp.example.com/mcp", "http://127.0.0.1:8800/mcp", "http://localhost/mcp"):
            require_secure_url(ok, "x")
        for bad in ("http://mcp.example.com/mcp", "mcp.example.com", "https://a/b#frag", "ftp://x/y", "javascript:alert(1)"):
            with self.assertRaises(ValueError):
                require_secure_url(bad, "x")

    def test_secret_loading(self):
        import os
        import tempfile
        with self.assertRaises(ValueError):
            load_secret(None, env="NO_SUCH_VAR_XYZ")
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "k")
            with open(f, "wb") as fh:
                fh.write(b"s" * 40 + b"\n")
            self.assertEqual(load_secret(f), b"s" * 40)
            with open(f, "wb") as fh:
                fh.write(b"short")
            with self.assertRaises(ValueError):
                load_secret(f)

    def test_secret_file_keeps_every_byte_except_a_trailing_line_break(self):
        """Regression: a random binary secret that started/ended with a whitespace byte was silently altered by
        .strip(), so the server verified with a different key than the one that signed (caught by CI, ~5% of runs)."""
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "k")
            for secret in (b" " + b"s" * 40, b"s" * 40 + b"\t", b"\x0b" + b"s" * 40 + b"\x0c", b"\x00" + b"s" * 40):
                with open(f, "wb") as fh:
                    fh.write(secret)
                self.assertEqual(load_secret(f), secret)
                with open(f, "wb") as fh:
                    fh.write(secret + b"\r\n")
                self.assertEqual(load_secret(f), secret, "a trailing line break is ignored, nothing else")

    def test_b64u_is_strict(self):
        self.assertEqual(b64u_decode(b64u_encode(b"\xff\xfe")), b"\xff\xfe")
        for bad in ("", "a=b", "a b", "a+b", "a/b"):
            with self.assertRaises(ValueError):
                b64u_decode(bad)


class FakeClock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


def pkce():
    verifier_ = b64u_encode(b"v" * 32)
    return verifier_, b64u_encode(hashlib.sha256(verifier_.encode()).digest())


REDIRECT = "http://127.0.0.1:9/callback"


def make_as(clock=None, **kw):
    accounts = [{"username": "ana", "sub": "user-ana", "password": hash_password("pw-ana"),
                 "scopes": ["chile:read", "chile:orders:read"]}]
    return AuthorizationServer(ISS, RES, SECRET, accounts=accounts, clock=clock or FakeClock(), **kw)


def request(**over):
    _, challenge = pkce()
    q = {"response_type": "code", "client_id": "test-client", "redirect_uri": REDIRECT, "code_challenge": challenge,
         "code_challenge_method": "S256", "resource": RES, "scope": "chile:read chile:orders:read", "state": "st"}
    q.update(over)
    return {k: v for k, v in q.items() if v is not None}


class TestAuthorizationServer(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.az = make_as(self.clock)

    def code_for(self, **over):
        req = self.az.validate_authorize(request(**over))
        return self.az.issue_code(req, self.az.accounts["ana"])

    def token_form(self, code, **over):
        v, _ = pkce()
        f = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": "test-client",
             "code_verifier": v, "resource": RES}
        f.update(over)
        return {k: x for k, x in f.items() if x is not None}

    def test_happy_path_and_token_shape(self):
        tok = self.az.exchange(self.token_form(self.code_for()))
        self.assertEqual((tok["token_type"], tok["expires_in"]), ("Bearer", 300))
        self.assertNotIn("refresh_token", tok)                       # none issued: stated limit
        p = HS256Verifier(SECRET, ISS, RES, clock=self.clock).verify(tok["access_token"])
        self.assertEqual((p.sub, p.client_id), ("user-ana", "test-client"))

    def test_metadata_advertises_s256_only_and_iss(self):
        m = self.az.metadata()
        self.assertEqual(m["code_challenge_methods_supported"], ["S256"])
        self.assertTrue(m["authorization_response_iss_parameter_supported"])
        self.assertEqual(m["token_endpoint_auth_methods_supported"], ["none"])
        self.assertNotIn("registration_endpoint", m)

    def test_pkce_is_mandatory_and_s256_only(self):
        for over in ({"code_challenge": None}, {"code_challenge_method": "plain"}, {"code_challenge_method": None},
                     {"code_challenge": "short"}):
            with self.assertRaises(AuthzRequestError) as cm:
                self.az.validate_authorize(request(**over))
            self.assertEqual((cm.exception.error, cm.exception.redirect), ("invalid_request", True), over)

    def test_wrong_verifier_fails_and_burns_the_code(self):
        code = self.code_for()
        with self.assertRaises(TokenError) as cm:
            self.az.exchange(self.token_form(code, code_verifier="x" * 43))
        self.assertEqual(cm.exception.error, "invalid_grant")
        with self.assertRaises(TokenError):                          # even the RIGHT verifier fails now: single use
            self.az.exchange(self.token_form(code))

    def test_code_is_single_use(self):
        code = self.code_for()
        self.az.exchange(self.token_form(code))
        with self.assertRaises(TokenError) as cm:
            self.az.exchange(self.token_form(code))
        self.assertEqual(cm.exception.error, "invalid_grant")

    def test_code_expires_after_60_seconds(self):
        code = self.code_for()
        self.clock.t += 61
        with self.assertRaises(TokenError):
            self.az.exchange(self.token_form(code))

    def test_code_is_bound_to_client_redirect_and_resource(self):
        for over in ({"client_id": "demo-client"}, {"redirect_uri": "http://127.0.0.1:9/other"}):
            with self.assertRaises(TokenError):
                self.az.exchange(self.token_form(self.code_for(), **over))
        with self.assertRaises(TokenError) as cm:
            self.az.exchange(self.token_form(self.code_for(), resource="http://127.0.0.1:1/other"))
        self.assertEqual(cm.exception.error, "invalid_target")

    def test_unregistered_or_lookalike_redirect_uris_never_redirect(self):
        for uri in ("http://evil.example/callback", REDIRECT + "/x", REDIRECT + "?a=b", "http://127.0.0.1:9/callbac",
                    "HTTP://127.0.0.1:9/callback", REDIRECT + "#f", "", None):
            with self.assertRaises(AuthzRequestError) as cm:
                self.az.validate_authorize(request(redirect_uri=uri))
            self.assertFalse(cm.exception.redirect, uri)
        with self.assertRaises(AuthzRequestError) as cm:
            self.az.validate_authorize(request(client_id="nobody"))
        self.assertFalse(cm.exception.redirect)

    def test_resource_is_required_and_exact(self):
        for res in (None, "", RES + "/", "http://127.0.0.1:1/other", ISS):
            with self.assertRaises(AuthzRequestError) as cm:
                self.az.validate_authorize(request(resource=res))
            self.assertEqual(cm.exception.error, "invalid_target", res)

    def test_scope_cannot_exceed_the_client_or_the_account(self):
        with self.assertRaises(AuthzRequestError) as cm:
            self.az.validate_authorize(request(scope="chile:read admin"))
        self.assertEqual(cm.exception.error, "invalid_scope")
        req = self.az.validate_authorize(request(scope="chile:read chile:orders:refund"))
        code = self.az.issue_code(req, self.az.accounts["ana"])         # ana's account has no refund scope
        tok = self.az.exchange(self.token_form(code))
        self.assertEqual(tok["scope"], "chile:read")
        req = self.az.validate_authorize(request(scope="chile:orders:refund"))
        with self.assertRaises(AuthzRequestError) as cm:
            self.az.issue_code(req, self.az.accounts["ana"])
        self.assertEqual(cm.exception.error, "access_denied")

    def test_response_type_and_grant_type(self):
        with self.assertRaises(AuthzRequestError):
            self.az.validate_authorize(request(response_type="token"))
        with self.assertRaises(TokenError) as cm:
            self.az.exchange({"grant_type": "password", "username": "ana", "password": "pw-ana"})
        self.assertEqual(cm.exception.error, "unsupported_grant_type")
        with self.assertRaises(TokenError):
            self.az.exchange({"grant_type": "refresh_token", "refresh_token": "x"})

    def test_login_and_throttle(self):
        self.assertIsNone(self.az.login("ana", "wrong"))
        self.assertIsNone(self.az.login("nobody", "pw-ana"))
        self.assertEqual(self.az.login("ana", "pw-ana")["sub"], "user-ana")
        for _ in range(5):
            self.az.login("ana", "wrong")
        self.assertIsNone(self.az.login("ana", "pw-ana"), "after 5 failures even the right password is refused for a minute")
        self.clock.t += 61
        self.assertEqual(self.az.login("ana", "pw-ana")["sub"], "user-ana")

    def test_redirect_carries_issuer_and_state(self):
        url = self.az.redirect_url(self.az.validate_authorize(request()), code="C")
        self.assertIn("iss=" + "http%3A%2F%2F127.0.0.1%3A9001", url)
        self.assertIn("state=st", url)

    def test_password_hashes(self):
        h = hash_password("secret")
        self.assertTrue(check_password("secret", h))
        self.assertFalse(check_password("Secret", h))
        self.assertNotEqual(h, hash_password("secret"))              # salted
        self.assertFalse(check_password("x", "garbage"))

    def test_insecure_configuration_is_refused_at_startup(self):
        with self.assertRaises(ValueError):
            AuthorizationServer("http://auth.example.com", RES, SECRET, accounts=[])
        with self.assertRaises(ValueError):
            AuthorizationServer(ISS, RES, b"short", accounts=[])
        with self.assertRaises(ValueError):
            AuthorizationServer(ISS, RES, SECRET, accounts=[],
                                clients={"c": {"redirect_uris": ["http://evil.example/cb"], "scopes": []}})


class TestSessionsAndHeaders(unittest.TestCase):
    def test_session_is_bound_to_its_subject(self):
        s = SessionStore(60, 10, clock=FakeClock(0))
        sid, state = s.create("user-ana")
        self.assertIs(s.get(sid, "user-ana"), state)
        self.assertIsNone(s.get(sid, "user-bruno"))                  # somebody else's: same answer as unknown
        self.assertIsNone(s.get("nope", "user-ana"))
        self.assertFalse(s.delete(sid, "user-bruno"))
        self.assertTrue(s.delete(sid, "user-ana"))
        self.assertIsNone(s.get(sid, "user-ana"))

    def test_session_expiry_and_cap(self):
        clock = FakeClock(0)
        s = SessionStore(60, 3, clock=clock)
        sid, _ = s.create("a")
        clock.t = 61
        self.assertIsNone(s.get(sid, "a"))
        ids = [s.create("a")[0] for _ in range(5)]
        self.assertIsNone(s.get(ids[0], "a"), "oldest sessions are evicted past the cap")
        self.assertIsNotNone(s.get(ids[-1], "a"))

    def test_session_ids_are_unguessable(self):
        s = SessionStore(60, 100)
        ids = {s.create("a")[0] for _ in range(50)}
        self.assertEqual(len(ids), 50)
        self.assertTrue(all(len(i) >= 30 for i in ids))

    def test_mcp_name_base64_sentinel(self):
        self.assertEqual(_decode_mcp_name("get_order_status"), "get_order_status")
        enc = "=?base64?" + base64.b64encode("Dólar".encode()).decode() + "?="
        self.assertEqual(_decode_mcp_name(enc), "Dólar")
        self.assertIsNone(_decode_mcp_name("=?base64?!!!?="))
        self.assertIsNone(_decode_mcp_name("=?base64?" + base64.b64encode(b"\xff\xfe").decode() + "?="))


class TestCoreIdentityDefenceInDepth(unittest.TestCase):
    """R3 is closed by two independent layers: (1) the session schema has no identity argument, (2) whatever reaches the
    handler has its identity OVERWRITTEN with the token's. This test removes layer 1 on purpose and shows layer 2 holds."""

    META = {"io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {}}

    def setUp(self):
        self.s = Server(Settings(allow_write=True), customers={"user-ana": "ana.rojas@example.cl", "user-bruno": "bruno.diaz@example.cl"})
        for t in self.s.tools:                                       # simulate a regression: identity argument allowed again
            t.session_schema = None

    def call(self, sub, args):
        p = Principal(sub, frozenset({"chile:read", "chile:orders:read", "chile:orders:refund"}))
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "get_order_status", "arguments": args, "_meta": self.META}}
        return self.s.handle(msg, Context(principal=p))["result"]

    def test_token_identity_overrides_a_supplied_email(self):
        r = self.call("user-ana", {"order_number": "20001", "customer_email": "bruno.diaz@example.cl"})   # Bruno's order, his email
        self.assertTrue(r["isError"], "the supplied e-mail must NOT be honoured: Ana is the caller")
        r = self.call("user-ana", {"order_number": "10001", "customer_email": "bruno.diaz@example.cl"})   # Ana's order, Bruno's email
        self.assertFalse(r["isError"], "the token's identity (Ana) decides, not the argument")
        self.assertEqual(r["structuredContent"]["number"], "10001")


if __name__ == "__main__":
    unittest.main()

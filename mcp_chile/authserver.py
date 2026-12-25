"""A deliberately small, LOCAL OAuth 2.1 authorization server, for the demo and the tests.

It is NOT an identity provider and must not be used as one. It exists so the whole flow (discovery -> login -> code ->
token -> MCP call) can be exercised offline, at no cost, against the resource server in httpserver.py. It implements
only what an MCP client needs, and refuses the rest:

  authorization code grant with PKCE, method S256 only ("plain" and a missing challenge are rejected)
  `resource` (RFC 8707) is REQUIRED and must equal the MCP server's canonical URI; the token's `aud` is that URI
  redirect URIs must match a registered one EXACTLY (no prefix, no wildcard); https or loopback http only
  authorization codes are single-use, short-lived (60 s) and bound to client, redirect URI, challenge and resource
  `iss` is returned in the authorization response (RFC 9207, mix-up defence)
  access tokens are short-lived (default 300 s) JWTs (HS256, see auth.py); NO refresh tokens are issued
  pre-registered public clients only (no dynamic registration, no client-id metadata documents)
  login by username/password stored as scrypt hashes; a per-user throttle slows guessing

Run:  python -m mcp_chile.authserver --issuer http://127.0.0.1:8801 --resource http://127.0.0.1:8800/mcp --secret-file KEY
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import json
import secrets
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from .auth import ALL_SCOPES, SCOPE_READ, b64u_encode, load_secret, require_secure_url, sign_hs256

DATA = Path(__file__).resolve().parent.parent / "data"
CODE_TTL_S = 60
MAX_FORM_BYTES = 8192
SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
THROTTLE_FAILS, THROTTLE_WINDOW_S = 5, 60


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    return salt.hex() + "$" + hashlib.scrypt(password.encode(), salt=salt, **SCRYPT).hex()


def check_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$")
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **SCRYPT)
        return hmac.compare_digest(digest, bytes.fromhex(digest_hex))
    except (ValueError, TypeError):
        return False


DEFAULT_CLIENTS = {
    "demo-client": {"redirect_uris": ["http://127.0.0.1:8765/callback", "http://localhost:8765/callback"],
                    "scopes": list(ALL_SCOPES)},
    # the tests drive the flow without a browser; nothing listens on this redirect URI
    "test-client": {"redirect_uris": ["http://127.0.0.1:9/callback"], "scopes": list(ALL_SCOPES)},
}


class AuthzRequestError(Exception):
    """An authorization-endpoint problem. `redirect` says whether it may be reported through the redirect URI."""

    def __init__(self, error: str, description: str, redirect: bool = True):
        super().__init__(description)
        self.error, self.description, self.redirect = error, description, redirect


class TokenError(Exception):
    def __init__(self, error: str, description: str, status: int = 400):
        super().__init__(description)
        self.error, self.description, self.status = error, description, status


class AuthorizationServer:
    """The protocol logic, independent of HTTP (so the tests can poke it directly)."""

    def __init__(self, issuer: str, resource: str, secret: bytes, accounts: list[dict] | None = None,
                 clients: dict | None = None, token_ttl_s: int = 300, clock=time.time, kid: str | None = None):
        require_secure_url(issuer, "issuer")
        require_secure_url(resource, "resource")
        if len(secret) < 32:
            raise ValueError("the signing secret must be at least 32 bytes")
        self.issuer, self.resource, self.secret, self.kid = issuer.rstrip("/"), resource, secret, kid
        self.accounts = {a["username"]: a for a in (accounts if accounts is not None else _load_accounts())}
        self.clients = clients or DEFAULT_CLIENTS
        for cid, c in self.clients.items():
            for uri in c["redirect_uris"]:
                require_secure_url(uri, f"redirect URI of {cid}")
        self.token_ttl, self.clock = token_ttl_s, clock
        self._codes: dict[str, dict] = {}
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------------------------------ discovery
    def metadata(self) -> dict:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.issuer + "/authorize",
            "token_endpoint": self.issuer + "/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": list(ALL_SCOPES),
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": False,
        }

    # ------------------------------------------------------------------------------------------ /authorize
    def validate_authorize(self, q: dict[str, str]) -> dict:
        """Validate an authorization request. Returns the normalised request or raises AuthzRequestError."""
        client = self.clients.get(q.get("client_id", ""))
        if client is None:
            raise AuthzRequestError("invalid_request", "unknown client_id", redirect=False)
        if q.get("redirect_uri") not in client["redirect_uris"]:        # exact match, never a prefix
            raise AuthzRequestError("invalid_request", "redirect_uri is not registered for this client", redirect=False)
        if q.get("response_type") != "code":
            raise AuthzRequestError("unsupported_response_type", "only response_type=code is supported")
        challenge = q.get("code_challenge", "")
        if q.get("code_challenge_method") != "S256" or not (43 <= len(challenge) <= 128):
            raise AuthzRequestError("invalid_request", "PKCE with code_challenge_method=S256 is required")
        if q.get("resource") != self.resource:
            raise AuthzRequestError("invalid_target", "resource must be the canonical URI of the MCP server")
        requested = q.get("scope", SCOPE_READ).split()
        if not requested or any(s not in client["scopes"] for s in requested):
            raise AuthzRequestError("invalid_scope", "unknown or not permitted scope")
        return {"client_id": q["client_id"], "redirect_uri": q["redirect_uri"], "code_challenge": challenge,
                "resource": q["resource"], "scope": requested, "state": q.get("state")}

    def login(self, username: str, password: str) -> dict | None:
        now = self.clock()
        with self._lock:
            recent = [t for t in self._fails.get(username, []) if now - t < THROTTLE_WINDOW_S]
            if len(recent) >= THROTTLE_FAILS:
                self._fails[username] = recent
                return None
        acct = self.accounts.get(username)
        # Always run scrypt (against a dummy hash for unknown users) so timing does not reveal which usernames exist.
        ok = check_password(password, acct["password"] if acct else hash_password("x", b"\0" * 16))
        if acct and ok:
            return acct
        with self._lock:
            self._fails[username] = recent + [now]
        return None

    def issue_code(self, req: dict, account: dict) -> str:
        granted = [s for s in req["scope"] if s in account["scopes"]]
        if not granted:
            raise AuthzRequestError("access_denied", "the account has none of the requested scopes")
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._codes[code] = {**req, "scope": granted, "sub": account["sub"], "exp": self.clock() + CODE_TTL_S}
        return code

    def redirect_url(self, req: dict, **params) -> str:
        q = {**{k: v for k, v in params.items() if v is not None}, "iss": self.issuer}
        if req.get("state") is not None:
            q["state"] = req["state"]
        return req["redirect_uri"] + ("&" if "?" in req["redirect_uri"] else "?") + urlencode(q)

    # ------------------------------------------------------------------------------------------ /token
    def exchange(self, f: dict[str, str]) -> dict:
        if f.get("grant_type") != "authorization_code":
            raise TokenError("unsupported_grant_type", "only authorization_code is supported")
        with self._lock:
            entry = self._codes.pop(f.get("code", ""), None)        # single use: gone whether or not the rest checks out
        if entry is None:
            raise TokenError("invalid_grant", "invalid, expired or already used authorization code")
        if self.clock() >= entry["exp"]:
            raise TokenError("invalid_grant", "invalid, expired or already used authorization code")
        if f.get("client_id") != entry["client_id"] or f.get("redirect_uri") != entry["redirect_uri"]:
            raise TokenError("invalid_grant", "code was issued to a different client or redirect URI")
        if "resource" in f and f["resource"] != entry["resource"]:
            raise TokenError("invalid_target", "resource does not match the authorization request")
        verifier = f.get("code_verifier", "")
        if not (43 <= len(verifier) <= 128):
            raise TokenError("invalid_grant", "code_verifier is required (43 to 128 characters)")
        expected = b64u_encode(hashlib.sha256(verifier.encode("ascii", "replace")).digest())
        if not hmac.compare_digest(expected, entry["code_challenge"]):
            raise TokenError("invalid_grant", "PKCE verification failed")
        now = int(self.clock())
        claims = {"iss": self.issuer, "sub": entry["sub"], "aud": entry["resource"], "scope": " ".join(entry["scope"]),
                  "client_id": entry["client_id"], "iat": now, "nbf": now, "exp": now + self.token_ttl, "jti": uuid.uuid4().hex}
        return {"access_token": sign_hs256(claims, self.secret, kid=self.kid), "token_type": "Bearer",
                "expires_in": self.token_ttl, "scope": claims["scope"]}


def _load_accounts() -> list[dict]:
    return json.loads((DATA / "accounts.json").read_text(encoding="utf-8"))["accounts"]


# ------------------------------------------------------------------------------------------------ HTTP layer
_FORM = """<!doctype html><meta charset="utf-8"><title>Sign in</title>
<style>body{{font:16px system-ui;max-width:26rem;margin:3rem auto}}input{{display:block;margin:.4rem 0;width:100%;padding:.4rem}}</style>
<h1>Sign in (local demo server)</h1>
<p><b>{client}</b> asks for: <code>{scopes}</code></p>{error}
<form method="post" action="/authorize">{hidden}
<label>User <input name="username" autocomplete="username" required></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required></label>
<button>Authorize</button></form>
<p><small>Demo only: this is not an identity provider.</small></p>"""
_FIELDS = ("response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "resource", "scope", "state")


class _Handler(BaseHTTPRequestHandler):
    server_version = "mcp-chile-authserver"
    timeout = 10

    def log_message(self, fmt, *args):  # quiet by default; stderr only
        if self.server.verbose:  # type: ignore[attr-defined]
            sys.stderr.write("authserver: " + fmt % args + "\n")

    @property
    def az(self) -> AuthorizationServer:
        return self.server.az  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, ctype: str, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict, headers: dict | None = None) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json", headers)

    def _page(self, status: int, text: str) -> None:
        self._send(status, text.encode(), "text/html; charset=utf-8",
                   {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                    "X-Frame-Options": "DENY"})

    def _form(self) -> dict[str, str] | None:
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return None
        if n < 0 or n > MAX_FORM_BYTES:
            return None
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _render(self, q: dict, error: str = "", status: int = 200) -> None:
        hidden = "".join(f'<input type="hidden" name="{k}" value="{html.escape(q.get(k, ""), quote=True)}">'
                         for k in _FIELDS if k in q)
        err = f'<p style="color:#b00">{html.escape(error)}</p>' if error else ""
        self._page(status, _FORM.format(client=html.escape(q.get("client_id", "")), scopes=html.escape(q.get("scope", SCOPE_READ)),
                                        hidden=hidden, error=err))

    def do_GET(self):  # noqa: N802
        url = urlsplit(self.path)
        if url.path == "/.well-known/oauth-authorization-server":
            return self._json(200, self.az.metadata())
        if url.path == "/authorize":
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            try:
                self.az.validate_authorize(q)
            except AuthzRequestError as e:
                return self._fail_authorize(q, e)
            return self._render(q)
        self._json(404, {"error": "not_found"})

    def do_POST(self):  # noqa: N802
        url = urlsplit(self.path)
        f = self._form()
        if f is None:
            return self._json(400, {"error": "invalid_request", "error_description": "bad or oversized form body"})
        if url.path == "/token":
            try:
                return self._json(200, self.az.exchange(f))
            except TokenError as e:
                return self._json(e.status, {"error": e.error, "error_description": e.description})
        if url.path == "/authorize":
            try:
                req = self.az.validate_authorize(f)         # re-validate: the hidden fields are user-controlled
            except AuthzRequestError as e:
                return self._fail_authorize(f, e)
            acct = self.az.login(f.get("username", ""), f.get("password", ""))
            if acct is None:
                return self._render(f, "Wrong user or password (or too many attempts).", 401)
            try:
                code = self.az.issue_code(req, acct)
            except AuthzRequestError as e:
                return self._redirect(self.az.redirect_url(req, error=e.error, error_description=e.description))
            return self._redirect(self.az.redirect_url(req, code=code))
        self._json(404, {"error": "not_found"})

    def _redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _fail_authorize(self, q: dict, e: AuthzRequestError) -> None:
        if not e.redirect:   # unregistered client or redirect URI: NEVER redirect (open-redirect defence)
            return self._page(400, "<!doctype html><meta charset=utf-8><h1>Authorization error</h1><p>"
                                   + html.escape(e.description) + "</p>")
        self._redirect(self.az.redirect_url({"redirect_uri": q["redirect_uri"], "state": q.get("state")},
                                            error=e.error, error_description=e.description))


def make_http_server(az: AuthorizationServer, host: str, port: int, verbose: bool = False) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), _Handler)
    srv.az, srv.verbose, srv.daemon_threads = az, verbose, True  # type: ignore[attr-defined]
    return srv


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcp_chile.authserver", description="Local demo OAuth 2.1 authorization server")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8801)
    p.add_argument("--issuer", default=None, help="issuer URL (default http://HOST:PORT)")
    p.add_argument("--resource", required=True, help="canonical URI of the MCP server, e.g. http://127.0.0.1:8800/mcp")
    p.add_argument("--secret-file", default=None, help="file holding the HS256 signing secret (or env MCP_CHILE_JWT_SECRET)")
    p.add_argument("--token-ttl", type=int, default=300, help="access-token lifetime in seconds")
    p.add_argument("--verbose", action="store_true")
    a = p.parse_args(argv)
    az = AuthorizationServer(a.issuer or f"http://{a.host}:{a.port}", a.resource, load_secret(a.secret_file), token_ttl_s=a.token_ttl)
    srv = make_http_server(az, a.host, a.port, a.verbose)
    print(f"authserver ready: issuer={az.issuer} resource={az.resource} token_ttl={az.token_ttl}s", file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""OAuth 2.1 resource-server side: access-token validation, identity, scopes.

What the MCP spec (2026-07-28, basic/authorization) requires of an MCP server on HTTP, and where it lives here:

  * tokens are validated on EVERY request                          -> Authenticator.authenticate()
  * the token must have been issued FOR THIS server (audience, RFC 8707) -> Verifier checks `aud` == our canonical URI
  * invalid/expired tokens -> 401, insufficient scope -> 403, both with WWW-Authenticate (RFC 6750 / RFC 9728)
  * the server must NOT accept or forward tokens meant for someone else (no token passthrough)
  * identity comes from the token (`sub`), never from tool arguments                 -> Principal

Token verification is PLUGGABLE (`Verifier`). The only implementation shipped is HS256 (shared secret), because it
needs nothing outside the standard library and lets the demo and the tests run offline. A shared secret means anyone
who can verify tokens can also mint them, so in production the verifier should check an asymmetric signature (RS256 or
ES256) against the identity provider's published keys (JWKS). That is a different Verifier, not a different server.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit

# Scopes. Least privilege: reading public computations, reading the caller's own orders and filing a refund request
# are three separate grants, so a client that only needs RUT/IVA maths never holds a token that can touch orders.
SCOPE_READ = "chile:read"
SCOPE_ORDERS = "chile:orders:read"
SCOPE_REFUND = "chile:orders:refund"
ALL_SCOPES = [SCOPE_READ, SCOPE_ORDERS, SCOPE_REFUND]

MAX_TOKEN_BYTES = 4096


class AuthError(Exception):
    """Authentication or authorization failure, with what the HTTP layer needs to answer correctly."""

    def __init__(self, status: int, error: str | None, description: str, scope: str | None = None):
        super().__init__(description)
        self.status, self.error, self.description, self.scope = status, error, description, scope


@dataclass(frozen=True)
class Principal:
    sub: str
    scopes: frozenset
    client_id: str | None = None
    jti: str | None = None
    exp: float = 0.0
    extra: dict = field(default_factory=dict, compare=False)

    def has(self, scope: str) -> bool:
        return scope in self.scopes


# ------------------------------------------------------------------------------------------------ JWT (HS256)
def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not text or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign_hs256(claims: dict, secret: bytes, kid: str | None = None, alg: str = "HS256") -> str:
    """Mint a token. Used by the local authorization server and by the tests (to forge bad tokens on purpose)."""
    header = {"alg": alg, "typ": "at+jwt"}
    if kid:
        header["kid"] = kid
    signing_input = (b64u_encode(json.dumps(header, separators=(",", ":")).encode())
                     + "." + b64u_encode(json.dumps(claims, separators=(",", ":")).encode()))
    sig = hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + b64u_encode(sig)


class Verifier(Protocol):
    def verify(self, token: str) -> Principal:  # raises AuthError(401, "invalid_token", ...)
        ...


class HS256Verifier:
    """Validates a JWT access token (RFC 9068 profile) signed with a shared secret.

    Everything below is a deliberate refusal, each with a test in tests/test_http.py:
      alg other than exactly "HS256"  (blocks alg=none and RS256/HS256 key-confusion)
      unexpected header fields jku/x5u/jwk/x5c/crit (key-injection tricks)
      wrong issuer · audience that does not contain THIS server's canonical URI · expired · not yet valid
      missing sub/jti/exp/iat · a lifetime longer than max_lifetime_s (long-lived tokens turn a leak into a long incident)
    """

    def __init__(self, keys: dict[str, bytes] | bytes, issuer: str, audience: str, leeway_s: int = 5,
                 max_lifetime_s: int = 3600, clock=time.time):
        self.keys = keys if isinstance(keys, dict) else {"": keys}
        if any(len(k) < 32 for k in self.keys.values()):
            raise ValueError("HS256 secrets must be at least 32 bytes")
        self.issuer, self.audience, self.leeway, self.max_lifetime, self.clock = issuer, audience, leeway_s, max_lifetime_s, clock

    def _bad(self, why: str) -> AuthError:
        return AuthError(401, "invalid_token", why)

    def verify(self, token: str) -> Principal:
        if len(token) > MAX_TOKEN_BYTES:
            raise self._bad("token too large")
        parts = token.split(".")
        if len(parts) != 3:
            raise self._bad("not a JWT")
        try:
            header, claims = json.loads(b64u_decode(parts[0])), json.loads(b64u_decode(parts[1]))
        except (ValueError, UnicodeDecodeError):
            raise self._bad("malformed token") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise self._bad("malformed token")
        # The algorithm is decided by US, before the signature is even looked at: the token's own `alg` is only ever
        # compared against the one we accept, never used to choose how to verify (alg=none, RS256 key confusion).
        if header.get("alg") != "HS256":
            raise self._bad("unsupported signature algorithm")
        if any(k in header for k in ("jku", "x5u", "jwk", "x5c", "crit")):
            raise self._bad("unsupported header parameter")
        try:
            sig = b64u_decode(parts[2])
        except ValueError:
            raise self._bad("malformed token") from None
        kid = header.get("kid", "")
        key = self.keys.get(kid) if isinstance(kid, str) else None
        if key is None:
            raise self._bad("unknown signing key")
        expected = hmac.new(key, (parts[0] + "." + parts[1]).encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            raise self._bad("signature verification failed")
        return self._check_claims(claims)

    def _check_claims(self, c: dict) -> Principal:
        now = self.clock()
        if c.get("iss") != self.issuer:
            raise self._bad("wrong issuer")
        aud = c.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        # Exact string equality with our own canonical URI. A token minted for another resource server is refused
        # even though its signature is perfectly valid: that is what stops token passthrough / confused-deputy abuse.
        if self.audience not in auds:
            raise self._bad("token was not issued for this resource")
        for name in ("exp", "iat"):
            if not isinstance(c.get(name), (int, float)) or isinstance(c.get(name), bool):
                raise self._bad(f"missing {name}")
        if c["exp"] <= now - self.leeway:
            raise self._bad("token expired")
        if c["iat"] > now + self.leeway or (isinstance(c.get("nbf"), (int, float)) and c["nbf"] > now + self.leeway):
            raise self._bad("token not yet valid")
        if c["exp"] - c["iat"] > self.max_lifetime:
            raise self._bad("token lifetime exceeds policy")
        sub, jti = c.get("sub"), c.get("jti")
        if not isinstance(sub, str) or not sub or len(sub) > 128:
            raise self._bad("missing sub")
        if not isinstance(jti, str) or not jti:
            raise self._bad("missing jti")
        scope = c.get("scope", "")
        if not isinstance(scope, str):
            raise self._bad("malformed scope")
        cid = c.get("client_id")
        return Principal(sub=sub, scopes=frozenset(scope.split()), client_id=cid if isinstance(cid, str) else None,
                         jti=jti, exp=float(c["exp"]))


# ------------------------------------------------------------------------------------------------ request level
class Authenticator:
    """Turns an HTTP Authorization header into a Principal, or raises the AuthError the spec asks for."""

    def __init__(self, verifier: Verifier, challenge_scope: str = SCOPE_READ):
        self.verifier, self.challenge_scope = verifier, challenge_scope

    def authenticate(self, authorization: str | None) -> Principal:
        if not authorization:
            # RFC 6750 3.1: no credentials -> no `error` attribute, but guide the client with the scope.
            raise AuthError(401, None, "authorization required", scope=self.challenge_scope)
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthError(401, "invalid_request", "expected 'Authorization: Bearer <token>'", scope=self.challenge_scope)
        try:
            return self.verifier.verify(token.strip())
        except AuthError as e:
            e.scope = e.scope or self.challenge_scope
            raise

    @staticmethod
    def require(principal: Principal, scope: str) -> None:
        if not principal.has(scope):
            raise AuthError(403, "insufficient_scope", f"scope '{scope}' is required for this operation", scope=scope)


def www_authenticate(metadata_url: str, err: AuthError) -> str:
    """The challenge the client uses to find the authorization server (RFC 9728 5.1) and what to ask for."""
    parts = ['realm="mcp-server-chile"']
    if err.error:
        parts.append(f'error="{err.error}"')
        # header values are quoted strings: strip anything that could break out of them
        parts.append('error_description="' + err.description.replace('"', "'").replace("\\", "")[:160] + '"')
    if err.scope:
        parts.append(f'scope="{err.scope}"')
    parts.append(f'resource_metadata="{metadata_url}"')
    return "Bearer " + ", ".join(parts)


# ------------------------------------------------------------------------------------------------ configuration helpers
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def require_secure_url(url: str, what: str) -> str:
    """OAuth 2.1 / MCP: endpoints and redirect URIs must be https, except for loopback (local development)."""
    u = urlsplit(url)
    if u.fragment or not u.hostname or u.scheme not in ("http", "https"):
        raise ValueError(f"{what} must be an absolute http(s) URL without a fragment: {url!r}")
    if u.scheme == "http" and u.hostname not in LOOPBACK:
        raise ValueError(f"{what} must use https unless it is a loopback address: {url!r}")
    return url


def load_secret(path: str | None = None, env: str = "MCP_CHILE_JWT_SECRET") -> bytes:
    """The HS256 key comes from a file or an environment variable, never from a command-line argument (visible in `ps`)."""
    raw = None
    if path:
        with open(path, "rb") as fh:
            # Only a trailing line break is ignored (editors add one). Any other byte is part of the secret: stripping
            # all whitespace would silently change a binary secret that starts or ends with a space-like byte.
            raw = fh.read().rstrip(b"\r\n")
    elif os.getenv(env):
        raw = os.environ[env].encode()
    if not raw:
        raise ValueError(f"no signing secret: pass --secret-file or set {env}")
    if len(raw) < 32:
        raise ValueError("the signing secret must be at least 32 bytes")
    return raw

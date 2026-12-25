"""MCP over Streamable HTTP, as an OAuth 2.1 resource server (standard library only).

Spec basis (verified 2026-12-25 against https://modelcontextprotocol.io/specification/2026-07-28/): basic/transports/
streamable-http, basic/authorization, authorization-server-discovery, security-considerations. See docs/PROTOCOL.md.

One endpoint (default /mcp) accepts POST. Per request, in this order, and each step fails closed:

  1. Host and Origin are checked                 -> 403   (DNS rebinding; the spec says MUST for Origin)
  2. The bearer token is validated               -> 401 / 403 with WWW-Authenticate (RFC 6750 + RFC 9728)
        signature, issuer, audience == this server's canonical URI, expiry, lifetime policy, a known scope
  3. Only now is the body read and parsed        (no unauthenticated body processing)
  4. Header/body consistency (2026-07-28)        -> 400 HeaderMismatch -32020
  5. Era and session:
        2026-07-28 is STATELESS: no Mcp-Session-Id is minted, an incoming one is ignored; identity is the token, every time.
        2025-xx keeps the initialize handshake: a Mcp-Session-Id is minted at `initialize` and BOUND to the token's
        subject; another user presenting that id gets the same 404 as an unknown id (no oracle, no hijack).
  6. The JSON-RPC core runs under one lock, with the authenticated Principal. Identity inside tools comes from it.

Not here: TLS (put a reverse proxy in front for anything that is not loopback), refresh tokens, token revocation or
introspection, SSE streaming and subscriptions (every reply is a single JSON object, which the spec allows).
"""
from __future__ import annotations

import argparse
import base64
import json
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .auth import (ALL_SCOPES, SCOPE_READ, AuthError, Authenticator, HS256Verifier, Verifier, load_secret,
                   require_secure_url, www_authenticate)
from .protocol import (INVALID_REQUEST, META_VERSION, PARSE_ERROR, SUPPORTED, UNSUPPORTED_VERSION, Context, LegacyState,
                       Server)
from .settings import Settings

DATA = Path(__file__).resolve().parent.parent / "data"
HEADER_MISMATCH = -32020
METHOD_NOT_FOUND = -32601
NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}   # methods that need Mcp-Name


@dataclass
class HttpConfig:
    resource: str                                   # canonical URI of THIS server: also the required token audience
    authorization_servers: list[str]                # issuers advertised in the protected-resource metadata
    host: str = "127.0.0.1"
    port: int = 8800
    allowed_origins: frozenset = frozenset()        # browsers' Origin values we accept; empty = no browser origin
    extra_hosts: frozenset = frozenset()            # more acceptable Host header values (behind a proxy)
    max_body: int = 1_000_000
    session_ttl_s: int = 3600
    max_sessions: int = 1000
    verbose: bool = False
    path: str = field(init=False, default="/mcp")

    def __post_init__(self):
        require_secure_url(self.resource, "resource")
        for a in self.authorization_servers:
            require_secure_url(a, "authorization server")
        self.path = urlsplit(self.resource).path or "/"
        if self.path == "/":
            raise ValueError("the resource URI needs a path (for example http://127.0.0.1:8800/mcp)")

    @property
    def allowed_hosts(self) -> frozenset:
        return frozenset({urlsplit(self.resource).netloc}) | self.extra_hosts


class SessionStore:
    """2025-era sessions. Each is bound to the subject that created it."""

    def __init__(self, ttl_s: int, cap: int, clock=time.monotonic):
        self.ttl, self.cap, self.clock = ttl_s, cap, clock
        self._s: dict[str, dict] = {}
        self._lock = threading.Lock()

    def create(self, sub: str) -> tuple[str, LegacyState]:
        sid, state = secrets.token_urlsafe(24), LegacyState()
        with self._lock:
            self._purge()
            while len(self._s) >= self.cap:                 # oldest out: bounded memory
                self._s.pop(next(iter(self._s)))
            self._s[sid] = {"sub": sub, "state": state, "last": self.clock()}
        return sid, state

    def get(self, sid: str, sub: str) -> LegacyState | None:
        """None for unknown, expired AND somebody else's session: the three are indistinguishable on purpose."""
        with self._lock:
            self._purge()
            e = self._s.get(sid)
            if e is None or e["sub"] != sub:
                return None
            e["last"] = self.clock()
            return e["state"]

    def delete(self, sid: str, sub: str) -> bool:
        with self._lock:
            e = self._s.get(sid)
            if e is None or e["sub"] != sub:
                return False
            del self._s[sid]
            return True

    def _purge(self) -> None:
        now = self.clock()
        for k in [k for k, e in self._s.items() if now - e["last"] > self.ttl]:
            del self._s[k]


def _decode_mcp_name(value: str) -> str | None:
    """Mcp-Name may carry the base64 sentinel =?base64?...?= (spec, Value Encoding)."""
    if value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
    return value


class McpHttpServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, cfg: HttpConfig, core: Server, verifier: Verifier):
        super().__init__((cfg.host, cfg.port), _Handler)
        self.cfg, self.core = cfg, core
        self.auth = Authenticator(verifier, SCOPE_READ)
        self.sessions = SessionStore(cfg.session_ttl_s, cfg.max_sessions)
        self.lock = threading.Lock()                        # serialises the core: sqlite, limiters, audit file

    @property
    def metadata_url(self) -> str:
        u = urlsplit(self.cfg.resource)
        return f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource{u.path}"

    def protected_resource_metadata(self) -> dict:
        return {"resource": self.cfg.resource, "authorization_servers": self.cfg.authorization_servers,
                "scopes_supported": list(ALL_SCOPES), "bearer_methods_supported": ["header"],
                "resource_name": "mcp-server-chile",
                "resource_documentation": "https://github.com/crisvd/mcp-server-chile"}


class _Handler(BaseHTTPRequestHandler):
    server_version = "mcp-server-chile"
    timeout = 10                                            # a stalled client cannot hold a thread forever

    def log_message(self, fmt, *args):                      # never logs headers, so never an Authorization token
        if self.server.cfg.verbose:                         # type: ignore[attr-defined]
            sys.stderr.write("http: " + fmt % args + "\n")

    @property
    def srv(self) -> McpHttpServer:
        return self.server  # type: ignore[return-value]

    # ------------------------------------------------------------------------------------------ plumbing
    def _send(self, status: int, obj: dict | None = None, headers: dict | None = None) -> None:
        body = b"" if obj is None else json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _rpc_error(self, status: int, code: int, message: str, rid=None, data=None, headers: dict | None = None) -> None:
        e = {"code": code, "message": message}
        if data is not None:
            e["data"] = data
        self._send(status, {"jsonrpc": "2.0", "id": rid, "error": e}, headers)

    def _auth_failure(self, err: AuthError, principal_sub: str | None = None) -> None:
        self.srv.core.audit.write("http", f"auth_{err.status}_{err.error or 'no_credentials'}", {}, 0.0, None,
                                  who={"sub": principal_sub} if principal_sub else None)
        self._send(err.status, {"error": err.error or "unauthorized", "error_description": err.description},
                   {"WWW-Authenticate": www_authenticate(self.srv.metadata_url, err)})

    # ------------------------------------------------------------------------------------------ routing
    def _route(self) -> str | None:
        path = urlsplit(self.path).path
        cfg = self.srv.cfg
        if path == cfg.path:
            return "mcp"
        if path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource" + cfg.path):
            return "metadata"
        return None

    def _guard_host_origin(self) -> bool:
        cfg = self.srv.cfg
        host = self.headers.get("Host", "")
        if host not in cfg.allowed_hosts:                   # DNS rebinding: the attacker's name arrives in Host
            self._rpc_error(403, INVALID_REQUEST, "Forbidden host")
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin not in cfg.allowed_origins:
            self._rpc_error(403, INVALID_REQUEST, "Forbidden origin")
            return False
        return True

    def _dispatch(self, kind: str | None) -> None:
        if kind is None:
            return self._send(404, {"error": "not_found"})
        if not self._guard_host_origin():
            return
        if kind == "metadata":
            if self.command not in ("GET", "HEAD"):
                return self._send(405, {"error": "method_not_allowed"}, {"Allow": "GET"})
            return self._send(200, self.srv.protected_resource_metadata())
        # --- the MCP endpoint: authenticate before anything else
        try:
            principal = self.srv.auth.authenticate(self.headers.get("Authorization"))
            if not principal.scopes & set(ALL_SCOPES):
                raise AuthError(403, "insufficient_scope", "the token carries none of this server's scopes", scope=SCOPE_READ)
        except AuthError as e:
            return self._auth_failure(e)
        if self.command == "POST":
            return self._post(principal)
        if self.command == "DELETE":
            sid = self.headers.get("Mcp-Session-Id")
            if not sid:
                return self._send(405, {"error": "method_not_allowed"}, {"Allow": "POST"})
            ok = self.srv.sessions.delete(sid, principal.sub)
            return self._send(204) if ok else self._send(404, {"error": "unknown session"})
        # GET would open the standalone SSE stream of the 2025 revisions: not offered (the spec allows 405)
        self._send(405, {"error": "method_not_allowed"}, {"Allow": "POST, DELETE"})

    do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_HEAD = do_OPTIONS = lambda self: self._dispatch(self._route())  # noqa: E731

    # ------------------------------------------------------------------------------------------ POST /mcp
    def _read_json(self):
        ctype = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._rpc_error(415, INVALID_REQUEST, "Content-Type must be application/json")
            return None
        accept = self.headers.get("Accept", "")
        if accept and not any(t in accept for t in ("application/json", "*/*")):
            self._rpc_error(406, INVALID_REQUEST, "Accept must allow application/json")
            return None
        try:
            n = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._rpc_error(411, INVALID_REQUEST, "Content-Length is required")
            return None
        if n < 0 or n > self.srv.cfg.max_body:
            self._rpc_error(413, INVALID_REQUEST, "request body too large")
            return None
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._rpc_error(400, PARSE_ERROR, "Parse error")
            return None

    def _post(self, principal) -> None:
        msg = self._read_json()
        if msg is None:
            return
        if not isinstance(msg, dict):                       # batching is not supported (and not allowed on this transport)
            return self._rpc_error(400, INVALID_REQUEST, "a single JSON-RPC message is required")
        method, params, rid = msg.get("method"), msg.get("params"), msg.get("id")
        params = params if isinstance(params, dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        header_version = self.headers.get("MCP-Protocol-Version")
        out_headers: dict = {}
        sid_new = None

        if META_VERSION in meta:                            # ---- 2026-07-28: stateless, per-request metadata
            if header_version is None:
                return self._rpc_error(400, HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version is required", rid)
            if header_version not in SUPPORTED:
                return self._rpc_error(400, UNSUPPORTED_VERSION, "Unsupported protocol version", rid,
                                       {"supported": SUPPORTED, "requested": header_version})
            if meta[META_VERSION] != header_version:
                return self._rpc_error(400, HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version does not match _meta", rid)
            bad = self._check_mirrored_headers(method, params)
            if bad:
                return self._rpc_error(400, HEADER_MISMATCH, "Header mismatch: " + bad, rid)
            ctx = Context(principal=principal)              # a fresh state: nothing carries over between requests
        else:                                               # ---- 2025-xx: initialize handshake + Mcp-Session-Id
            if method == "initialize":
                sid_new, state = self.srv.sessions.create(principal.sub)
                ctx = Context(principal=principal, state=state)
            else:
                sid = self.headers.get("Mcp-Session-Id")
                if not sid:
                    return self._rpc_error(400, INVALID_REQUEST, "Mcp-Session-Id is required (or use protocol 2026-07-28)", rid)
                state = self.srv.sessions.get(sid, principal.sub)
                if state is None:
                    return self._rpc_error(404, INVALID_REQUEST, "Unknown session", rid)
                if header_version and state.version and header_version != state.version:
                    return self._rpc_error(400, INVALID_REQUEST, "MCP-Protocol-Version does not match the session", rid)
                ctx = Context(principal=principal, state=state)

        try:
            with self.srv.lock:
                resp = self.srv.core.handle(msg, ctx)
        except AuthError as e:
            if sid_new:
                self.srv.sessions.delete(sid_new, principal.sub)
            return self._auth_failure(e, principal.sub)
        except Exception as e:  # noqa: BLE001
            print(f"http: unexpected {type(e).__name__}: {e}", file=sys.stderr)
            return self._rpc_error(500, -32603, "Internal error", rid)
        if resp is None:                                    # a notification
            return self._send(202)
        if sid_new and "result" in resp:
            out_headers["Mcp-Session-Id"] = sid_new
        elif sid_new:                                       # initialize failed: do not leave a half-made session behind
            self.srv.sessions.delete(sid_new, principal.sub)
        code = resp.get("error", {}).get("code")
        status = {METHOD_NOT_FOUND: 404, PARSE_ERROR: 400, INVALID_REQUEST: 400, UNSUPPORTED_VERSION: 400}.get(code, 200)
        self._send(status, resp, out_headers)

    def _check_mirrored_headers(self, method, params: dict) -> str | None:
        """2026-07-28 Server Validation: the headers must equal the body, or the request is refused."""
        if self.headers.get("Mcp-Method") != method:
            return "Mcp-Method is missing or does not match the method"
        field_name = NAMED.get(method)
        if field_name:
            raw = self.headers.get("Mcp-Name")
            if raw is None:
                return "Mcp-Name is required for " + method
            if _decode_mcp_name(raw) != params.get(field_name):
                return "Mcp-Name does not match the request body"
        return None


def build_server(cfg: HttpConfig, secret: bytes | dict, settings: Settings | None = None, verifier: Verifier | None = None,
                 customers: dict[str, str] | None = None, issuer: str | None = None) -> McpHttpServer:
    if customers is None:
        customers = {c["sub"]: c["email"] for c in json.loads((DATA / "customers.json").read_text(encoding="utf-8"))["customers"]}
    core = Server(settings or Settings().validate(), customers=customers)
    verifier = verifier or HS256Verifier(secret, issuer or cfg.authorization_servers[0], cfg.resource)
    return McpHttpServer(cfg, core, verifier)


def main(argv: list[str] | None = None) -> int:
    base = Settings.from_env()
    p = argparse.ArgumentParser(prog="mcp_chile --http", description="MCP server over Streamable HTTP with OAuth 2.1")
    p.add_argument("--host", default="127.0.0.1", help="bind address (default loopback). Anything else needs TLS in front")
    p.add_argument("--port", type=int, default=8800)
    p.add_argument("--resource", default=None, help="canonical URI of this server (default http://HOST:PORT/mcp)")
    p.add_argument("--issuer", required=True, help="the authorization server's issuer URL (required token `iss`)")
    p.add_argument("--secret-file", default=None, help="HS256 secret shared with the authorization server (or env MCP_CHILE_JWT_SECRET)")
    p.add_argument("--allowed-origin", action="append", default=[], help="a browser Origin to accept (repeatable). Default: none")
    p.add_argument("--allowed-host", action="append", default=[], help="extra Host header value to accept (behind a proxy)")
    p.add_argument("--allow-write", action="store_true", default=base.allow_write)
    p.add_argument("--audit", default=base.audit_path)
    p.add_argument("--db", default=base.db_path)
    p.add_argument("--rate-limit", type=int, default=base.rate_limit_per_min, help="tool calls per minute, PER USER")
    p.add_argument("--write-rate-limit", type=int, default=base.write_rate_limit_per_min, help="write calls per minute, PER USER")
    p.add_argument("--verbose", action="store_true")
    a = p.parse_args(argv)
    if a.host not in ("127.0.0.1", "localhost", "::1") and not a.resource:
        p.error("a non-loopback --host needs an explicit https --resource")
    cfg = HttpConfig(resource=a.resource or f"http://{a.host}:{a.port}/mcp", authorization_servers=[a.issuer], host=a.host,
                     port=a.port, allowed_origins=frozenset(a.allowed_origin), extra_hosts=frozenset(a.allowed_host),
                     verbose=a.verbose)
    settings = Settings(allow_write=a.allow_write, online=False, audit_path=a.audit, db_path=a.db,
                        rate_limit_per_min=a.rate_limit, write_rate_limit_per_min=a.write_rate_limit,
                        max_output_chars=base.max_output_chars).validate()
    srv = build_server(cfg, load_secret(a.secret_file), settings, issuer=a.issuer)
    print(f"mcp-server-chile (http) ready: resource={cfg.resource} issuer={a.issuer} write={settings.allow_write} "
          f"tools={[t.name for t in srv.core.tools]}", file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

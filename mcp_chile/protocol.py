"""MCP server core: JSON-RPC 2.0 over stdio, dual era.

* MODERN  (spec 2026-07-28): stateless. Every request carries `_meta` with the protocol version and client
  capabilities; methods: server/discover, tools/list, tools/call. No initialize, no ping.
* LEGACY  (2025-06-18 / 2025-11-25): initialize -> notifications/initialized -> requests; ping supported.
  Selected only when a client opens with `initialize`.

Rules that matter on stdio: one JSON message per line, nothing but protocol messages on stdout (logs go to stderr),
exit when stdin closes. Verified against https://modelcontextprotocol.io/specification/2026-07-28/ (see docs/PROTOCOL.md).
"""
from __future__ import annotations

import json
import sys
import time
from dataclasses import dataclass, field
from typing import TextIO

from . import __version__
from .audit import AuditLog
from .auth import AuthError, Principal
from .errors import RpcError
from .primitives import Primitives
from .indicators import MindicadorProvider, SampleProvider
from .orders import OrderService
from .ratelimit import RateLimiter
from .schema import validate
from .settings import Settings
from .tools import Tool, ToolError, build_registry

MODERN = "2026-07-28"
LEGACY = ["2025-11-25", "2025-06-18"]
SUPPORTED = [MODERN, *LEGACY]

META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPS = "io.modelcontextprotocol/clientCapabilities"
META_SERVER = "io.modelcontextprotocol/serverInfo"

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = -32700, -32600, -32601, -32602, -32603
UNSUPPORTED_VERSION = -32022

CAPABILITIES = {"tools": {}, "resources": {}, "prompts": {}}
CAPABILITIES_LEGACY = {"tools": {"listChanged": False}, "resources": {"listChanged": False, "subscribe": False},
                       "prompts": {"listChanged": False}}
SERVER_INFO = {"name": "mcp-server-chile", "title": "Chile utilities (RUT, IVA, indicators, orders)", "version": __version__}
INSTRUCTIONS = (
    "Tools for Chilean business tasks. Money maths and RUT checks are exact: prefer these tools over mental arithmetic. "
    "Indicator values may be synthetic samples (check is_sample). Order tools only return data for the owning customer. "
    "request_refund (when present) only creates a request that a person must approve."
)


@dataclass
class LegacyState:
    """Per-connection state of the 2025 protocol (initialize handshake). On stdio there is one; on HTTP each
    Mcp-Session-Id has its own, so two users can never share or overwrite each other's negotiated version."""
    version: str | None = None
    ready: bool = False


@dataclass
class Context:
    """Who is calling and on which connection. Absent (None) on stdio, where the OS process is the only identity."""
    principal: Principal | None = None
    state: LegacyState = field(default_factory=LegacyState)


def _ok(rid, result) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _err(rid, code: int, message: str, data=None) -> dict:
    e = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": e}


class Server:
    def __init__(self, settings: Settings | None = None, provider=None, orders: OrderService | None = None,
                 clock=time.monotonic, log: TextIO | None = None, customers: dict[str, str] | None = None):
        self.settings = (settings or Settings()).validate()
        self.provider = provider or (MindicadorProvider() if self.settings.online else SampleProvider())
        self.orders = orders or OrderService(self.settings.db_path)
        self.tools: list[Tool] = build_registry(self.settings, self.provider, self.orders)
        self._by_name = {t.name: t for t in self.tools}
        self.audit = AuditLog(self.settings.audit_path)
        self._clock = clock
        self.limiter = RateLimiter(self.settings.rate_limit_per_min, self.settings.write_rate_limit_per_min, clock)
        self._user_limiters: dict[str, RateLimiter] = {}   # HTTP: one budget per authenticated subject
        self.primitives = Primitives(self.orders, customers)
        self.log = log or sys.stderr
        self._stdio = Context()

    # the stdio connection's negotiated state (kept as attributes: the stdio tests and callers read them)
    @property
    def legacy_version(self) -> str | None:
        return self._stdio.state.version

    @property
    def legacy_ready(self) -> bool:
        return self._stdio.state.ready

    def _limiter_for(self, ctx: Context) -> RateLimiter:
        if ctx.principal is None:
            return self.limiter
        lim = self._user_limiters.get(ctx.principal.sub)
        if lim is None:
            lim = self._user_limiters[ctx.principal.sub] = RateLimiter(
                self.settings.rate_limit_per_min, self.settings.write_rate_limit_per_min, self._clock)
        return lim

    # ------------------------------------------------------------------ wire level
    def handle_line(self, line: str) -> str | None:
        """Process one raw line. Returns the response line, or None (notifications / nothing to say)."""
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            return self._dump(_err(None, PARSE_ERROR, "Parse error"))
        resp = self.handle(msg)
        return None if resp is None else self._dump(resp)

    @staticmethod
    def _dump(obj: dict) -> str:
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))  # never contains a raw newline

    def handle(self, msg, ctx: Context | None = None) -> dict | None:
        ctx = ctx or self._stdio
        if isinstance(msg, list):
            return _err(None, INVALID_REQUEST, "JSON-RPC batching is not supported")
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return _err(msg.get("id") if isinstance(msg, dict) and isinstance(msg.get("id"), (int, str)) else None,
                        INVALID_REQUEST, "Invalid Request")
        method, params = msg["method"], msg.get("params")
        if "id" not in msg:  # notification: never answered
            self._notification(method, ctx)
            return None
        rid = msg["id"]
        if isinstance(rid, bool) or not isinstance(rid, (int, str)):
            return _err(None, INVALID_REQUEST, "id must be a string or integer")
        if params is not None and not isinstance(params, dict):
            return _err(rid, INVALID_PARAMS, "params must be an object")
        try:
            return _ok(rid, self._dispatch(method, params or {}, ctx))
        except RpcError as e:
            return _err(rid, e.code, e.message, e.data)
        except AuthError:
            raise   # not a JSON-RPC error: the HTTP layer answers 401/403 with WWW-Authenticate
        except Exception as e:  # noqa: BLE001  (never leak internals to the client)
            print(f"internal error in {method}: {type(e).__name__}: {e}", file=self.log)
            return _err(rid, INTERNAL_ERROR, "Internal error")

    def _notification(self, method: str, ctx: Context) -> None:
        if method == "notifications/initialized" and ctx.state.version:
            ctx.state.ready = True
        # notifications/cancelled and anything else: nothing to do (calls are synchronous and short)

    # ------------------------------------------------------------------ era selection
    def _era(self, method: str, params: dict, state: LegacyState) -> str:
        meta = params.get("_meta")
        if method == "initialize":
            return "legacy-init"
        if isinstance(meta, dict) and META_VERSION in meta:
            version = meta[META_VERSION]
            if version != MODERN:
                raise RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                               {"supported": SUPPORTED, "requested": version})
            if not isinstance(meta.get(META_CAPS), dict):
                raise RpcError(INVALID_PARAMS, f"_meta['{META_CAPS}'] is required (use {{}} if none)")
            return "modern"
        if state.version:
            return "legacy"
        raise RpcError(INVALID_PARAMS,
                       f"missing _meta['{META_VERSION}']. Send it on every request (2026-07-28), "
                       "or open with 'initialize' for the 2025 protocol")

    # ------------------------------------------------------------------ methods
    def _dispatch(self, method: str, params: dict, ctx: Context) -> dict:
        era = self._era(method, params, ctx.state)
        if era == "legacy-init":
            return self._initialize(params, ctx.state)
        if method == "ping":
            if era != "legacy":
                raise RpcError(METHOD_NOT_FOUND, "Method not found: ping was removed in 2026-07-28")
            return {}
        if method == "server/discover":
            return self._discover(era)
        scope = "private" if ctx.principal else "public"   # a per-user answer must not sit in a shared cache
        if method == "tools/list":
            p = ctx.principal
            tools = [t for t in self.tools if p is None or p.has(t.oauth_scope)]
            return self._complete(era, {"tools": [t.listing(session=p is not None) for t in tools],
                                        "ttlMs": 60_000, "cacheScope": scope})
        if method == "tools/call":
            return self._complete(era, self._call_tool(params, ctx))
        if method == "resources/list":
            return self._complete(era, {"resources": self.primitives.list_resources(ctx.principal),
                                        "ttlMs": 60_000, "cacheScope": scope})
        if method == "resources/templates/list":
            return self._complete(era, {"resourceTemplates": self.primitives.list_templates(ctx.principal),
                                        "ttlMs": 60_000, "cacheScope": scope})
        if method == "resources/read":
            return self._complete(era, {"contents": self.primitives.read(params.get("uri"), ctx.principal),
                                        "ttlMs": 0, "cacheScope": "private" if ctx.principal else "public"})
        if method == "prompts/list":
            return self._complete(era, {"prompts": self.primitives.list_prompts(), "ttlMs": 3_600_000, "cacheScope": "public"})
        if method == "prompts/get":
            return self._complete(era, self.primitives.get_prompt(params.get("name"), params.get("arguments")))
        raise RpcError(METHOD_NOT_FOUND, f"Method not found: {method}")

    @staticmethod
    def _complete(era: str, result: dict) -> dict:
        return {"resultType": "complete", **result} if era == "modern" else result

    def _initialize(self, params: dict, state: LegacyState) -> dict:
        requested = params.get("protocolVersion")
        if not isinstance(requested, str):
            raise RpcError(INVALID_PARAMS, "protocolVersion is required")
        state.version = requested if requested in LEGACY else LEGACY[0]
        state.ready = False
        return {"protocolVersion": state.version, "capabilities": CAPABILITIES_LEGACY,
                "serverInfo": SERVER_INFO, "instructions": INSTRUCTIONS}

    def _discover(self, era: str) -> dict:
        return self._complete(era, {
            "supportedVersions": SUPPORTED, "capabilities": CAPABILITIES, "instructions": INSTRUCTIONS,
            "_meta": {META_SERVER: SERVER_INFO}, "ttlMs": 3_600_000, "cacheScope": "public"})

    # ------------------------------------------------------------------ tools/call
    def _call_tool(self, params: dict, ctx: Context) -> dict:
        name, args = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str):
            raise RpcError(INVALID_PARAMS, "params.name is required")
        tool = self._by_name.get(name)
        if tool is None:
            raise RpcError(INVALID_PARAMS, f"Unknown tool: {name}")
        p = ctx.principal
        if p is not None and not p.has(tool.oauth_scope):
            # Authorization is decided BEFORE anything runs. The HTTP layer turns this into 403 + WWW-Authenticate.
            self.audit.write(name, "forbidden_scope", {}, 0.0, tool.scope, who=self._who(p))
            raise AuthError(403, "insufficient_scope", f"scope '{tool.oauth_scope}' is required for {name}", scope=tool.oauth_scope)
        t0 = time.perf_counter()
        who = self._who(p)

        def done(outcome: str, text: str, structured=None, is_error=False) -> dict:
            self.audit.write(name, outcome, args, (time.perf_counter() - t0) * 1000, tool.scope, who=who)
            res = {"content": [{"type": "text", "text": text}], "isError": is_error}
            if structured is not None:
                res["structuredContent"] = structured
            return res

        if not isinstance(args, dict):
            return done("invalid_args", "arguments must be an object", is_error=True)
        # In an authenticated session the schema has NO identity argument, so supplying `customer_email` (the R3
        # attack: "act as another customer") fails validation like any unknown argument.
        problems = validate(args, tool.session_schema if (p is not None and tool.session_schema is not None) else tool.input_schema)
        if problems:  # tool execution error, not a protocol error: lets the model self-correct
            return done("invalid_args", "Invalid arguments: " + "; ".join(problems), is_error=True)
        wait = self._limiter_for(ctx).check(tool.scope == "write")
        if wait is not None:
            return done("rate_limited", f"Rate limit exceeded. Retry in about {int(wait)} seconds.", is_error=True)
        call_args = args
        if p is not None and tool.identity_bound:
            email = self.primitives.email_of(p)
            if email is None:
                return done("no_customer", "This account has no customer profile.", is_error=True)
            call_args = {**args, "customer_email": email}  # identity comes from the token, resolved server-side
            if "idempotency_key" in call_args:             # keys are per customer: no cross-user collision/oracle
                call_args["idempotency_key"] = f"{p.sub}:{call_args['idempotency_key']}"[:120]
        try:
            data = tool.handler(call_args)
        except ToolError as e:
            return done("error", str(e), is_error=True)
        except Exception as e:  # noqa: BLE001
            print(f"tool {name} crashed: {type(e).__name__}: {e}", file=self.log)
            return done("error", "The tool failed unexpectedly.", is_error=True)
        text = json.dumps(data, ensure_ascii=False)
        if len(text) > self.settings.max_output_chars:
            return done("error", "Result exceeds the configured size limit.", is_error=True)
        return done("ok", text, structured=data)


    @staticmethod
    def _who(p: Principal | None) -> dict | None:
        return None if p is None else {"sub": p.sub, "client_id": p.client_id, "jti": p.jti}


def serve(server: Server, stdin: TextIO, stdout: TextIO) -> None:
    """Blocking loop. Returns on EOF (the spec asks servers to exit promptly when stdin closes)."""
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        out = server.handle_line(line)
        if out is not None:
            stdout.write(out + "\n")
            stdout.flush()

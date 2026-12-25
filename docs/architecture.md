# Architecture

```mermaid
flowchart LR
    H[AI host<br/>Claude Code / Desktop / any MCP client] -- "stdio: one JSON message per line" --> P[protocol.py<br/>JSON-RPC, era selection]
    P -->|"server/discover, tools/list"| R[tool registry<br/>built from Settings]
    P -->|tools/call| V[schema.py<br/>validate arguments]
    V -->|invalid| E1[isError result<br/>actionable text]
    V --> L[ratelimit.py]
    L -->|exceeded| E2[isError result<br/>retry hint]
    L --> T[tool handler]
    T --> D1[rut.py / tax.py<br/>pure functions]
    T --> D2[indicators.py<br/>Sample or Mindicador]
    T --> D3[orders.py<br/>ownership check + SQLite]
    T --> A[audit.py<br/>masked JSONL]
    A -.-> F[(audit file)]
    D2 -. "--online only" .-> N[(mindicador.cl)]
    P -. "logs" .-> S[stderr]
```

## Module map

| Module | Responsibility |
|--------|----------------|
| `protocol.py` | Parse lines, select era (modern `_meta` vs legacy `initialize`), dispatch, map errors; never leaks internals |
| `tools.py` | Declares each tool (schemas, annotations, scope) and wires handlers; builds the registry from `Settings` |
| `schema.py` | JSON-Schema subset validator (no dependency) |
| `rut.py`, `tax.py` | Exact domain logic |
| `indicators.py` | Provider interface: `SampleProvider` (default) / `MindicadorProvider` (opt-in) |
| `orders.py` | Ownership-checked lookup; idempotent refund *requests* in SQLite |
| `audit.py`, `ratelimit.py` | Masked JSONL trail; sliding-window limiter |
| `settings.py` | Flags/env, validated, secure defaults |
| `__main__.py` | CLI; configures UTF-8/LF stdio |

## Request lifecycle for `tools/call`

1. Parse JSON → reject malformed (`-32700`), batches (`-32600`).
2. Select era from `_meta` or the legacy handshake; reject missing/unsupported versions.
3. Unknown tool → `-32602`.
4. Validate arguments against the tool's `inputSchema` → on failure return an `isError` result describing every problem.
5. Rate-limit check (global, plus write bucket for write tools).
6. Run the handler; expected failures (`ToolError`) become `isError` results; crashes become a generic `isError` and a stderr log.
7. Enforce the output size cap; write the audit line; return `content` (JSON text) and `structuredContent`.

## Why these design choices

| Choice | Reason |
|--------|--------|
| No SDK, zero dependencies | Everything security-relevant is visible and reviewable; no supply-chain exposure; shows protocol understanding |
| Tools are absent when not enabled | An unlisted tool cannot be invoked by a manipulated model |
| Validation errors as tool results | Matches the spec and lets the model repair its call without protocol failures |
| `structuredContent` plus a text copy | Machine-readable output for modern clients, text for older ones (the spec recommends both) |
| Pure functions for money | Deterministic, testable, no float drift |
| Provider interface for indicators | Offline default for tests and demos; real source behind a flag |
| Per-call ownership check | The server does not trust the model's claims about whose data it is |

## Production path

- ~~Authenticated HTTP transport (OAuth) and per-user identity from the session~~ — done in 0.2 (see below); still to do: a JWKS/asymmetric verifier, TLS termination, revocation.
- Real order/ERP client with a least-privilege service credential; secrets from a manager.
- Tamper-evident audit storage; metrics (calls, errors, rate-limit hits).
- Contract tests against the official MCP conformance tooling when available.

# 0.2: Streamable HTTP + OAuth 2.1

```mermaid
flowchart LR
    C[MCP client] -->|POST /mcp + Bearer| G{Host / Origin<br/>allow-lists}
    G -->|bad| X1[403]
    G --> A{auth.py<br/>validate token:<br/>sig, iss, aud, exp,<br/>lifetime, scope}
    A -->|missing / invalid| X2[401 + WWW-Authenticate]
    A --> B[read body<br/>header/body check<br/>era + session]
    B -->|mismatch| X3[400 -32020]
    B --> P[protocol.py<br/>Server.handle with Context:<br/>Principal + session state]
    P -->|scope missing| X4[403 insufficient_scope]
    P --> T[tool / resource / prompt<br/>identity = token subject]
    C -.->|"GET /.well-known/oauth-protected-resource"| M[metadata RFC 9728]
    C -.->|"authorization code + PKCE"| AS[authserver.py<br/>local DEMO]
    AS -.->|"access token (aud = this server)"| C
```

| Module | Responsibility |
|--------|----------------|
| `auth.py` | `Verifier` interface and the HS256 implementation; `Principal`; scopes; `WWW-Authenticate` builder; URL and secret checks |
| `httpserver.py` | Streamable HTTP endpoint (`ThreadingHTTPServer`), Host/Origin guard, per-request authentication, header/body validation, 2025-era sessions bound to the subject, protected-resource metadata |
| `authserver.py` | Local demo OAuth 2.1 server: authorization code + PKCE S256, `resource`, exact redirect URIs, single-use codes, scrypt logins |
| `primitives.py` | Resources and prompts; personal resources resolve identity from the principal |
| `errors.py` | `RpcError`, shared to avoid an import cycle |
| `protocol.py` | Now takes a `Context` (principal + per-connection legacy state); scope check before the tool runs; identity injected from the token; per-user rate limiter |

Design decisions that matter:

| Choice | Reason |
|--------|--------|
| The core (`Server.handle`) is transport-agnostic and receives a `Context` | stdio keeps working unchanged (the 55 original tests still pass, with one assertion updated because `resources/list` is no longer "method not found"); HTTP adds identity without forking the logic |
| Identity is resolved **server-side** from `sub` through a directory | The token says who signed in, not which customer that is, so a token can never name a customer |
| Two independent identity layers (schema without the argument; overwrite at the handler) | One bug in either must not reopen R3; the second layer has its own test |
| Authentication before reading the body | No parsing of unauthenticated input |
| Foreign session id = unknown session id (404) | No oracle, no hijack |
| One lock around the core | `sqlite3`, the limiters and the audit file are not thread-safe; simple and correct, at the price of serialising calls |
| The verifier is an interface, HS256 is the only implementation | Standard library only; the limits of a shared secret are stated, and an asymmetric verifier is a drop-in, not a rewrite |

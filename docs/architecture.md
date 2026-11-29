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

- Authenticated HTTP transport (OAuth) and per-user identity from the session, not from tool arguments.
- Real order/ERP client with a least-privilege service credential; secrets from a manager.
- Per-user quotas; tamper-evident audit storage; metrics (calls, errors, rate-limit hits).
- Resources (e.g., tax policy documents) and prompts, if useful for the agent.
- Contract tests against the official MCP conformance tooling when available.

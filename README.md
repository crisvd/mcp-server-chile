# mcp-server-chile — A Least-Privilege MCP Server for Chilean Business Tasks

![CI](https://github.com/crisvd/mcp-server-chile/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0-green)
![MCP](https://img.shields.io/badge/MCP-2026--07--28%20%2B%202025%20compat-purple)

🇪🇸 Resumen en español: [README.es.md](README.es.md)

> An [MCP](https://modelcontextprotocol.io) server that gives AI agents **exact, auditable tools** (RUT validation, IVA maths, economic indicators, order lookup, refund *requests*) instead of letting models guess. Built from scratch on the wire protocol (no SDK, zero dependencies) so every security decision is visible, and designed around **least privilege**: read-only by default, writes only on request, and even then the agent *proposes* while a person *decides*.

## Why this project

Agents become dangerous when they get tools. This repo shows how to expose tools responsibly: validated inputs, honest annotations, scoped capabilities, rate limits, masked audit logs and no existence leaks, plus a protocol implementation that is current (spec **2026-07-28**) **and** compatible with the 2025 clients still in the wild.

## Tools

| Tool | Scope | What it does |
|------|-------|--------------|
| `validate_rut` | read | Modulo-11 check digit; normalises/format RUTs. Invalid RUT = normal result, not an error |
| `calculate_iva` | read | Net/IVA/total from a net or gross amount, exact integer arithmetic |
| `check_invoice_totals` | read | IVA = 19% of net (±1 peso) and net + exempt + IVA = total |
| `get_economic_indicator` | read | UF, dólar, euro, UTM, IPC. **Offline = synthetic sample** (`is_sample: true`); `--online` uses mindicador.cl |
| `convert_uf_to_clp` | read | UF → CLP at a date's UF value, `Decimal` half-up |
| `get_order_status` | read | Status of an order **only if it belongs to the customer**; missing and foreign look identical. Over stdio the customer is an argument; over HTTP it is the signed-in user (see below) |
| `request_refund` | **write** (needs `--allow-write`) | Creates a refund **request** pending human approval. `confirm=true` + idempotency key. Never moves money |

**Resources** (`resources/list`, `resources/read`): `chile://reference/iva`, `chile://reference/indicators`, and, over HTTP with the orders scope, the personal `chile://me/orders` and the template `chile://orders/{number}`. **Prompts** (`prompts/list`, `prompts/get`): `review_invoice`, `order_status_reply`. Prompt arguments are matched against a strict pattern before they are interpolated, so an argument cannot smuggle instructions into the text the model reads.

## Try it (no keys, no cost)

```bash
python examples/client_demo.py --allow-write       # spawns the server and talks to it over stdio
python examples/http_demo.py                       # OAuth 2.1 + Streamable HTTP, end to end, with the attacks it stops
python -m unittest discover -s tests -t .          # 144 tests (55 stdio/core, 36 OAuth units, 53 over real HTTP)
```

```text
connected: modern (2026-07-28), server=mcp-server-chile
tools: ['calculate_iva', 'check_invoice_totals', ..., 'request_refund', 'validate_rut']

check_invoice_totals(100000, 19000, 120000)
  -> {"consistent": false, "expected_iva": 19000, "expected_total": 119000, "problems": ["net + exempt + IVA = 119000, but total says 120000"]}

get_order_status(20001, someone else's order)
  -> ERROR "order not found for that customer"

request_refund(...)  -> {"status": "pending_human_approval", "replayed": false, ...}
same call again      -> {"status": "pending_human_approval", "replayed": true, ...}
```

## Connect it to an AI host

```bash
pip install -e .                                   # makes `python -m mcp_chile` work from anywhere
claude mcp add chile -- python -m mcp_chile        # Claude Code (verify syntax for your version)
```

Claude Desktop / other hosts: see [`examples/claude_desktop_config.json`](examples/claude_desktop_config.json) and [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Remote use: Streamable HTTP + OAuth 2.1 (closes risk R3)

stdio trusts whoever launched the process, and `get_order_status` used to trust the e-mail the *model* typed (risk **R3**, "identity spoofing through tool arguments", was documented as unsolved). For anything remote the server now also speaks Streamable HTTP as an **OAuth 2.1 resource server**, and **the customer is the authenticated subject, never an argument**.

```text
 client ──(1) POST /mcp, no token──────────────► MCP server  ──► 401 + WWW-Authenticate: resource_metadata=…   (RFC 9728)
        ──(2) GET /.well-known/oauth-protected-resource ──────► {authorization_servers, scopes_supported}
        ──(3) authorization code + PKCE S256 + resource=<this server> ─► authorization server ─► access token (aud = this server)
        ──(4) POST /mcp  Authorization: Bearer …  ─────────────► validates signature, iss, aud, exp, lifetime, scope on EVERY request
                                                                  identity = token `sub` → server-side directory → the customer
```

```bash
python -c "import secrets; open('key','w').write(secrets.token_urlsafe(48))"        # shared HS256 secret (text, >= 32 bytes)
python -m mcp_chile.authserver --resource http://127.0.0.1:8800/mcp --secret-file key          # local DEMO authorization server :8801
python -m mcp_chile --http --issuer http://127.0.0.1:8801 --secret-file key --allow-write      # the MCP server on :8800
```

| What the spec (2026-07-28) requires of a protected MCP server | Here | Test that fails if it is removed |
|---|---|---|
| Validate the token on every request; invalid/expired → **401** with `WWW-Authenticate`; wrong scope → **403** `insufficient_scope` | `auth.py`, `httpserver.py` | `TestTokenAttacks`, `test_insufficient_scope_is_403…` |
| Token must be issued **for this server** (audience, RFC 8707); no token passthrough | exact match of `aud` with the canonical URI | `test_token_for_another_audience`, `test_token_passthrough_is_not_possible` |
| Protected-resource metadata (RFC 9728) | `/.well-known/oauth-protected-resource[/mcp]` | `test_protected_resource_metadata_rfc9728` |
| Token only in the `Authorization` header, never in the URI | query-string tokens ignored | `test_token_in_the_query_string_is_ignored` |
| Validate `Origin` (DNS rebinding) → 403; bind to loopback by default | Origin allow-list (empty by default) **and** a Host allow-list | `test_hostile_origin_is_403…`, `test_dns_rebinding_host_header_is_refused` |
| 2026-07-28: mirrored headers must equal the body → 400 `-32020` | `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` | `test_header_body_mismatch_is_rejected` |
| 2026-07-28: **no protocol-level sessions** | stateless: identity is re-proven by the token on every request; no `Mcp-Session-Id` is minted or trusted | `test_modern_era_is_stateless` |
| 2025 era keeps `initialize` + `Mcp-Session-Id` | session **bound to the subject**; another user's id gets the same 404 as an unknown id | `test_another_users_session_id_is_useless` |

**Identity, the point of this change.** The token says *who* signed in (`sub`); a server-side directory (`data/customers.json`, the stand-in for the order system's customer table) says *which customer that is*. In an authenticated session the tool schemas **have no identity argument**, so "act as Bruno" is not a thing the model can even express, and as a second, independent layer any identity that reached the handler is overwritten with the token's (`TestCoreIdentityDefenceInDepth` removes the first layer on purpose and shows the second holds). Another customer's order returns the same error as a missing one, for tools and for resources alike.

| Scope | Grants |
|---|---|
| `chile:read` | RUT, IVA, invoice totals, indicators, UF conversion; reference resources; prompts |
| `chile:orders:read` | `get_order_status`, `chile://me/orders`, `chile://orders/{n}` |
| `chile:orders:refund` | `request_refund` (also needs `--allow-write`) |

`tools/list` shows a caller only the tools its token may call. Rate limits are **per user**, so one user cannot starve another. The audit log names the subject and client (never the token).

**Every defence above was checked by mutation**: I disabled each one in turn (19 mutations: audience, algorithm, signature, expiry, lifetime policy, both identity layers, session binding, Origin, Host, scope, rate limit, header/body checks, PKCE, code reuse, exact redirect URIs, `resource`, query-string tokens, foreign-resource read) and the suite failed every time, on the tests meant to catch it. The first pass caught 17: one mutation survived (a genuine coverage gap: the second identity layer had no test of its own, which led to `TestCoreIdentityDefenceInDepth`) and one pattern in my mutation script was wrong. After fixing both, all 19 were caught.

**What this is NOT** (read before you trust it):
- The **authorization server is a local demo**, not an identity provider: demo accounts in a JSON file (scrypt-hashed), a login form instead of a real consent screen, pre-registered clients only (no dynamic registration, no client-ID metadata documents), **no refresh tokens**, a per-process login throttle keyed by username (which also lets an attacker lock a known username out for a minute).
- Tokens are **HS256 with a shared secret**: whoever can verify tokens can mint them. Production should verify an asymmetric signature (RS256/ES256) against an identity provider's JWKS. `Verifier` is a plug-in interface for that, but I did not write the JWKS verifier.
- **No revocation or introspection**: a stolen token works until it expires (default 5 minutes; the server refuses any token living longer than 1 hour). `jti` replay is not tracked.
- **No TLS.** The server refuses to start with a non-loopback `http://` resource or issuer, but terminating TLS (reverse proxy) is on you.
- One lock serialises every tool call: a slow tool delays all users. No SSE, no `subscriptions/listen`, no multi-round-trip requests, no resource subscriptions.
- Verified against the **2026-07-28** spec pages on 2026-12-25; the **2025-era HTTP session behaviour is implemented from that spec's backward-compatibility section, not from the 2025 pages**. I tested only with my own HTTP client; **not with a third-party MCP client or SDK**.

## Protocol: dual era

| | Modern (**2026-07-28**) | Legacy (2025-06-18 / 2025-11-25) |
|--|-------------------------|-----------------------------------|
| Opening | None. Every request carries `_meta` (version + capabilities) | `initialize` → `notifications/initialized` |
| Discovery | `server/discover` (required by the spec) | `initialize` result |
| Methods | `server/discover`, `tools/list`, `tools/call` | + `ping` |
| Results | include `resultType: "complete"`, list results carry `ttlMs`/`cacheScope` | classic shape |
| Version error | `-32022` with `{supported, requested}` | negotiated down in `initialize` |
| Over HTTP | stateless; headers mirror the body (`-32020` on mismatch) | `Mcp-Session-Id` bound to the token's subject |
| Primitives | tools, resources, prompts | tools, resources, prompts |

Stdio rules honoured: newline-delimited JSON, **nothing but protocol on stdout** (logs → stderr), UTF-8, exit on stdin EOF, LF line endings even on Windows (tested end-to-end). Details and what I verified against the spec: [docs/PROTOCOL.md](docs/PROTOCOL.md).

## Security model (summary: [docs/SECURITY.md](docs/SECURITY.md))

| Threat | Control (each has tests) |
|--------|--------------------------|
| Excessive agency | Read-only by default; write tool absent (not merely "denied") unless `--allow-write`; it only creates a request |
| Hallucinated/unsafe arguments | Strict JSON-Schema validation (`additionalProperties: false`, patterns, ranges) before any handler runs; errors are **tool errors** with actionable text so the model self-corrects |
| Runaway agent loops / abuse | Sliding-window rate limits (all calls, and a tighter one for writes) |
| Double actions on retry | Idempotency keys; same key + different params is rejected |
| Confused deputy / data leak | Ownership check on every order; missing and foreign orders return the same error |
| Prompt injection in arguments | Free text is stored and never interpreted; nothing in the server executes it |
| SSRF via the model | Online provider builds URLs from a whitelist of codes and a strict date; no model-controlled host or path |
| Leaky errors | Crashes return a generic message; details go to stderr only |
| PII in logs | Audit JSONL masks e-mails/RUTs and reduces free text to its length |
| Mislabelled tools | Annotations are honest (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) and the description of the write tool says it does *not* refund |
| Output flooding | Result size cap |
| Identity spoofing through arguments (R3) | HTTP: identity from the validated token; no identity argument in the schema; overwritten if one slips through |
| Token abuse (wrong audience, expired, forged, `alg=none`, key confusion, over-long lifetime, query-string) | Verified on every request; each case has a test |
| DNS rebinding / hostile web page | Origin and Host allow-lists, loopback bind, 403 before authentication |
| Cross-user session reuse | Sessions bound to the subject; foreign id = unknown id |

## Docs

[PRD](docs/PRD.md) · [Architecture](docs/architecture.md) · [Protocol](docs/PROTOCOL.md) · [Security & threat model](docs/SECURITY.md) · [Configuration](docs/CONFIGURATION.md) · [Enterprise Q&A](docs/enterprise-qa.md) · [Risk matrix](docs/risk-matrix.md)

## Limitations (honest list)

- **stdio is still unauthenticated** (the OS user is the identity, and the customer is still a tool argument there). R3 is closed **for the HTTP transport**; the stdio mode keeps its documented limit.
- **HTTP/OAuth caveats** are listed in the section above (demo authorization server, HS256, no revocation, no TLS, one lock, not tested with a third-party client).
- No sampling, tasks, subscriptions or notifications.
- The MCP spec moves fast. Verified against 2026-07-28 on the date in [docs/PROTOCOL.md](docs/PROTOCOL.md); legacy-era details (2025-11-25 tools page) are only partially verified. Re-check before relying on it.
- Offline indicators are **synthetic**. `--online` uses a third-party free API (mindicador.cl) whose terms and format you should verify; it is tested only with a fake transport.
- Orders are a fixture; a real deployment would use the company's order API with a service credential of minimal scope.
- Rate limiting is per user over HTTP and per process over stdio (which serves exactly one host session).
- Free-text `reason` is stored as submitted; a downstream human UI must escape it.

## License

MIT

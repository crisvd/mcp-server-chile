# What Companies Ask, Require and Need to Understand

## Security & access

| Question | Answer here | Honest gap |
|----------|-------------|------------|
| What can the agent do with these tools? | Read exact calculations and its own customers' orders; optionally **request** a refund (needs `--allow-write`) | Writes are off by default; turning them on needs your review |
| Can it move money or change records? | No. The write tool only creates a pending request in a table | A real integration must keep the same "propose, don't execute" rule |
| Can it see other customers' data? | Ownership is checked on every call; foreign and missing orders look the same. **Over HTTP the customer is the authenticated token subject, not an argument** (R3 closed, tested, mutation-checked) | Over **stdio** identity is still a tool argument; use HTTP, or bind identity at the host. A tool call over HTTP is only as trustworthy as the identity provider behind the tokennticated session |
| How are tool inputs controlled? | Strict schemas, ranges, patterns; unknown fields rejected | Validation is syntactic; business rules beyond the schema live in handlers |
| Can it be manipulated by injected text? | Valid calls can't do anything dangerous: no execution of free text, writes are pending | The host and model are outside this server's control; keep host approvals on for write tools |
| Who can call it? | stdio: whoever runs the process. HTTP: a client holding a valid, unexpired token issued **for this server** with the right scope | The shipped authorization server is a local demo, not an identity provider |
| Is there an audit trail? | JSONL per call: tool, outcome, masked args, latency, scope | Not tamper-evident |
| What about secrets? | None in code; `.env.example` pattern; online mode needs no key | A real order API token must come from a secret manager |
| Third-party code? | Zero dependencies | The host/client is separate software |

## Privacy & compliance (Chile)

| Topic | Position |
|-------|----------|
| Personal data | Only order data tied to an e-mail; audit masks e-mails and RUTs; free text reduced to its length. *Ley 21.719: define retention, access and deletion for the refund-request table and audit file; verify the law's current status; consult counsel* |
| Outbound data | Offline by default. `--online` sends only an indicator code and a date to mindicador.cl |
| Automated decisions | Refunds are decided by people, not by the agent |

## Reliability & operations

| Question | Answer |
|----------|--------|
| What if the indicators service is down? | Clean tool error (`IndicatorError`); offline mode is always available |
| Can an agent loop and hammer it? | Per-minute limits (global and write) with retry hints |
| Retries causing duplicates? | Idempotency keys |
| How is it deployed? | One process per host session over stdio; no ports, no server to patch |
| How do we update it when the MCP spec changes? | Versions are constants in `protocol.py`; dual-era support limits breaking changes; re-verify against the spec (see [PROTOCOL.md](PROTOCOL.md)) |
| Monitoring? | Audit file and stderr; add metrics when moving to a service |

## Value & cost

| Question | Answer |
|----------|--------|
| Cost? | $0 to run (no model, no dependencies). The agent's own LLM usage is separate and typically dominates |
| Why not let the model do the maths? | Models are unreliable at modulo-11 and rounding; these tools are exact and testable |
| Why MCP rather than a custom plugin? | Open standard: the same tools work across hosts and models |
| What is the integration effort for a real company? | Replace the order fixture with the real API client, add identity from the session, choose the transport (stdio local or authenticated HTTP) |

## Things a good PM/architect should be able to explain

1. What MCP is (tools/resources/prompts over JSON-RPC) and why 2026-07-28 made it stateless.
2. Why least privilege for tools matters more than clever prompts.
3. Why validation errors are tool results, not protocol errors.
4. Why "tool arguments are not identity".
5. The difference between annotations (hints) and enforcement (code).
6. Why the write tool proposes instead of executes, and how idempotency protects against retries.
7. What stdio does *not* give you (authentication, multi-user isolation).

## Remote use: HTTP + OAuth 2.1

| Question | Answer here | Honest gap |
|----------|-------------|------------|
| Does it follow the MCP authorization spec? | Protected-resource metadata (RFC 9728), `WWW-Authenticate` challenges, audience binding (RFC 8707), PKCE S256, Origin validation, header/body validation. Spec read on 2026-12-25 | I did not read the client-registration page or the 2025 pages, and **did not test with a third-party MCP client or SDK** |
| Which identity provider does it work with? | Anything that issues a JWT with `iss`, `aud` = our URI, `sub`, `scope`, `jti`, `exp`, `iat` | Today only HS256 (shared secret) is implemented. **An RS256/ES256 + JWKS verifier is not written**; the interface is ready |
| How do we log a user out / revoke a token? | We cannot: tokens live 5 min by default and the server refuses > 1 h | No revocation or introspection. Put a short lifetime in your IdP and accept the window |
| Could a stolen token be replayed? | Yes, until it expires, from anywhere | No DPoP/mTLS, no `jti` replay cache |
| Can one user starve another? | Rate limits are per user | One lock serialises every call, so a slow call delays everybody |
| Can another user hijack a session? | The 2026-07-28 era has no sessions; in the 2025 era a session id is bound to the creator and a foreign id looks unknown | Session ids are not rotated |
| Can a web page in the user's browser call it? | Not unless its exact Origin is allow-listed; Host is also checked (DNS rebinding) | CORS headers are not emitted, so browser clients need a proxy that adds them |
| Where does the customer identity come from? | The token's `sub`, mapped by a server-side directory to the customer | In production this mapping needs its own lifecycle (R24) |
| What does the audit log contain? | Tool, outcome, masked args, **subject and client**, latency; failed authentications too | Never the token. Not tamper-evident |
| What does it cost? | $0: standard library only; no hosted identity provider | A real IdP has its own cost |
| What would you do before production? | TLS proxy; real IdP + JWKS verifier; real order API; real customer mapping; a third-party client conformance run | See the launch conditions in the risk matrix |

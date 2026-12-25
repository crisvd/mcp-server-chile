# PRD — MCP Tools for Chilean Business Agents

**Status:** v1 prototype · **Risk tier:** Limited (the only write tool creates a pending request for a human)

## 1. Problem
Agents that handle invoices, quotes and customer questions in Chile repeatedly get the same things wrong when they improvise: RUT check digits, 19% IVA with rounding, UF/dólar conversions, and order data that belongs to someone else. Companies also hesitate to give agents tools because of what could go wrong (acting on another customer's data, double actions, being manipulated by injected text).

**Hypothesis:** a small set of exact, auditable tools exposed over the open MCP standard, with least-privilege defaults, lets any MCP-capable agent do these tasks correctly and safely.

## 2. Users
| Persona | Need |
|---------|------|
| Agent builder / FDE | Drop-in tools for Chilean tasks, usable from any MCP host |
| Finance/ops team | Numbers they can trust; evidence of how they were computed |
| Security / compliance | Proof that tools cannot be abused; audit trail; ability to turn writes off |
| End customer | Their data is returned only to them |

## 3. Stories & acceptance criteria
| ID | Story | Acceptance |
|----|-------|------------|
| US1 | Validate a RUT | Modulo-11 correct on valid, invalid and malformed inputs; invalid = normal result |
| US2 | Compute IVA / check invoice totals | Exact integer arithmetic; invariants hold across a range of amounts |
| US3 | Get UF/dólar/etc. | Works offline (clearly labelled synthetic) and online (whitelisted) |
| US4 | Look up an order | Only for its owner; missing and foreign orders indistinguishable |
| US5 | Request a refund | Creates a pending request; idempotent; needs explicit confirmation; no money moves |
| US6 | Operate safely | Read-only default; rate limits; masked audit log; no leaks in errors |
| US7 | Work with any host | Current spec (2026-07-28) **and** 2025 clients, over stdio |
| US8 | Be understandable | Docs state what is verified, what is not, and what the limits are |

## 4. Non-goals (v1)
Sampling, tasks, subscriptions, real payment or order systems, real-time market data guarantees. *(Resources, prompts, the HTTP transport and OAuth were non-goals of v1 and were added in 0.2, see section 7.)*

## 5. Success metrics
| Metric | Target |
|--------|--------|
| Tests green incl. real stdio subprocess | 100% |
| Tool results conform to declared `outputSchema` | 100% in tests |
| Dependencies | 0 |
| Unauthorised data returned in tests | 0 |
| Side effects without explicit enablement | 0 |

## 6. Open questions
- ~~Where should identity come from in production?~~ Decided in 0.2: from the validated token, never from an argument (over HTTP).
- Which real order/ERP API will back `get_order_status` and what is its minimal credential scope?
- Is the free indicators API acceptable for the company's compliance (terms, availability)?
- Should the host require human confirmation for `request_refund`, and how is that surfaced?

## 7. v0.2 — remote use with OAuth (added)

| ID | Story | Acceptance |
|----|-------|------------|
| US9 | Serve MCP over HTTP safely | Every request authenticated; Origin/Host guarded; header/body validated; 2026-07-28 stateless, 2025 sessions bound to the user |
| US10 | A user can only ever act as themselves | Identity comes from the token; no identity argument exists in a session; foreign orders look missing, for tools and resources (risk R3 closed over HTTP) |
| US11 | Least-privilege grants | Three scopes; the grant is request ∩ client ∩ account; `tools/list` shows only what the token may call |
| US12 | Try the whole flow for free | A local demo authorization server (code + PKCE) and `examples/http_demo.py`, offline |
| US13 | Offer context and reusable instructions | Two resources, two personal resources, two prompts with strict argument patterns |

**Acceptance evidence:** 144 tests (53 over real HTTP, 43 of them attack, identity or limit checks), each of 19 defences disabled in turn and caught by the suite.
**Not claimed:** production readiness. The authorization server is a demo, tokens are HS256 with a shared secret, there is no revocation or TLS, and no third-party MCP client was used.

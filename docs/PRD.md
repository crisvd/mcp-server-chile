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
Resources/prompts/sampling, HTTP transport and OAuth, multi-tenant identity, real payment or order systems, real-time market data guarantees.

## 5. Success metrics
| Metric | Target |
|--------|--------|
| Tests green incl. real stdio subprocess | 100% |
| Tool results conform to declared `outputSchema` | 100% in tests |
| Dependencies | 0 |
| Unauthorised data returned in tests | 0 |
| Side effects without explicit enablement | 0 |

## 6. Open questions
- Where should identity come from in production (session token vs. tool argument)?
- Which real order/ERP API will back `get_order_status` and what is its minimal credential scope?
- Is the free indicators API acceptable for the company's compliance (terms, availability)?
- Should the host require human confirmation for `request_refund`, and how is that surfaced?

# What Companies Ask, Require and Need to Understand

## Security & access

| Question | Answer here | Honest gap |
|----------|-------------|------------|
| What can the agent do with these tools? | Read exact calculations and its own customers' orders; optionally **request** a refund (needs `--allow-write`) | Writes are off by default; turning them on needs your review |
| Can it move money or change records? | No. The write tool only creates a pending request in a table | A real integration must keep the same "propose, don't execute" rule |
| Can it see other customers' data? | Ownership is checked on every call; foreign and missing orders look the same | Identity currently comes from a tool argument; production must bind it to the authenticated session |
| How are tool inputs controlled? | Strict schemas, ranges, patterns; unknown fields rejected | Validation is syntactic; business rules beyond the schema live in handlers |
| Can it be manipulated by injected text? | Valid calls can't do anything dangerous: no execution of free text, writes are pending | The host and model are outside this server's control; keep host approvals on for write tools |
| Who can call it? | Whoever runs the process (stdio) | No authentication at the protocol level; use OS isolation, or add authenticated HTTP |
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

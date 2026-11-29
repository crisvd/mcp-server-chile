# Security & Threat Model

An MCP server is an **API whose caller is a language model**. Treat every argument as untrusted input from a confused or manipulated client, and every tool as a privilege you grant to anything that can influence the model (including web pages and documents the model reads).

## Assets
1. Customer data reachable through tools (orders, e-mails).
2. Actions the tools can trigger (refund requests).
3. Availability and cost (runaway loops, outbound calls).
4. The integrity of numbers returned to the model (taxes, conversions).

## Trust boundaries
```text
 web page / e-mail / document ──► MODEL ──► MCP host ──► [stdio] ──► this server ──► data / APIs
   (untrusted, may contain         (can be      (user              (validates,        (least-privilege
    instructions)                   steered)     approves?)         limits, audits)     credentials)
```
The server cannot know whether the model was manipulated. So it enforces its rules **regardless of what the model asks**.

## Threats and mitigations

| # | Threat | Mitigation | Test |
|---|--------|------------|------|
| T1 | **Excessive agency**: model uses a powerful tool it should not have | Read-only default; write tool is *absent* (unknown-tool error), not just forbidden, unless `--allow-write` | `test_write_tool_absent_by_default_and_uncallable` |
| T2 | **Indirect prompt injection** steering the model to misuse tools | Tools cannot do anything dangerous with valid input: the write tool only creates a pending request; humans approve | `test_prompt_injection_in_reason_is_just_stored_text` |
| T3 | **Confused deputy**: tool acts with server privileges on another user's data | Per-call ownership check (order must belong to the e-mail given) | `test_cannot_request_refund_for_foreign_order` |
| T4 | **Enumeration / existence oracle** | Missing and foreign orders return the identical error | `test_foreign_and_missing_orders_are_indistinguishable` |
| T5 | Malformed / hostile arguments (type confusion, extra fields, huge values) | JSON-Schema validation: types (bool ≠ int), ranges, patterns, `additionalProperties: false` | `TestSchema`, `test_extra_arguments_are_rejected`, `test_confirm_must_be_literally_true` |
| T6 | **Duplicate side effects** from agent retries | Idempotency key (unique in DB); same key + different params rejected | `test_refund_request_is_pending_and_idempotent` |
| T7 | Runaway loops, brute-force probing | Rate limits (global and write) per minute | `test_write_rate_limit`, `test_global_rate_limit_protects_read_tools` |
| T8 | **SSRF**: model steers outbound requests | Online provider builds URLs only from a code whitelist and a strictly parsed date; fixed host; response size capped | `test_online_provider_rejects_unknown_codes_without_any_request` |
| T9 | Information leak through errors | Generic message to the client, details to stderr | `test_handler_crash_does_not_leak_internals` |
| T10 | PII in logs | Masked audit; free text reduced to its length; audit never on stdout | `test_audit_file_has_no_personal_data` |
| T11 | **Tool poisoning / mislabelled tools** (description or annotations lie) | Honest annotations; the write tool's description states it does not refund; controls live in code, not in labels | `test_write_tool_listed_with_honest_annotations_when_enabled` |
| T12 | "Rug pull": tool definitions change after approval | Definitions are static per process and derived from settings; deterministic ordering; `listChanged: false` | `test_tools_list_is_sorted…` |
| T13 | Output flooding the model's context | Result size cap | `test_output_size_cap` |
| T14 | Protocol confusion (stdout pollution, batching, bad ids) | Strict message handling; logs on stderr; batch rejected | `TestModernProtocol.test_malformed_messages` |
| T15 | Supply chain | **Zero third-party dependencies**; small auditable code base | `pyproject.toml` |
| T16 | Wrong numbers influencing money decisions | Integer/`Decimal` arithmetic; invariants tested over ranges; synthetic data labelled `is_sample` | `test_breakdown_invariants_over_a_range` |

## What this server does **not** protect against

- **A malicious host/user of the same OS account**: stdio has no authentication; whoever launches the process can call every tool. Use OS permissions; for remote use, add an authenticated HTTP transport.
- **Weak customer identity**: `get_order_status` trusts the e-mail the model supplies. In production the identity must come from the authenticated session of the host application, not from model-provided arguments (see the "tool arguments are not identity" note below).
- **Tamper-evident audit**: the log is a plain file.
- **Dangerous host behaviour**: if the host auto-approves every tool call, the human-in-the-loop that MCP hosts usually provide is gone. The write tool's own safety (pending request) is the backstop.
- **Per-user quotas**: limits are per process.

## Design principles to reuse

1. **Tool arguments are not identity.** Anything the model can type can be forged; bind identity to the session, not to a parameter.
2. **Propose, don't execute.** Irreversible effects need a human or an out-of-band control.
3. **Make it absent, not just denied.** A tool that is not listed cannot be talked into running.
4. **Validate at the door, explain errors well.** Good error text lets the model fix itself without retries that hit the backend.
5. **Never leak existence.** Same answer for "not yours" and "not there".
6. **Exact tools beat model arithmetic**, but label synthetic data so nobody mistakes it for real.
7. **Annotate honestly, enforce in code.**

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
- **Weak customer identity over stdio**: there `get_order_status` still trusts the e-mail the model supplies (risk R3). **Over the HTTP transport this is closed**: the customer is the authenticated token subject (T25 below). If you cannot use HTTP, bind identity at the host.
- **Tamper-evident audit**: the log is a plain file.
- **Dangerous host behaviour**: if the host auto-approves every tool call, the human-in-the-loop that MCP hosts usually provide is gone. The write tool's own safety (pending request) is the backstop.
- **Per-user quotas over stdio**: limits are per process there (per user over HTTP).

## Design principles to reuse

1. **Tool arguments are not identity.** Anything the model can type can be forged; bind identity to the session, not to a parameter.
2. **Propose, don't execute.** Irreversible effects need a human or an out-of-band control.
3. **Make it absent, not just denied.** A tool that is not listed cannot be talked into running.
4. **Validate at the door, explain errors well.** Good error text lets the model fix itself without retries that hit the backend.
5. **Never leak existence.** Same answer for "not yours" and "not there".
6. **Exact tools beat model arithmetic**, but label synthetic data so nobody mistakes it for real.
7. **Annotate honestly, enforce in code.**

# HTTP transport: OAuth 2.1 resource server (added in 0.2)

Everything above still applies. Over HTTP the attacker is no longer only "a manipulated model on my machine": it is anything that can reach the port, plus any web page the user has open, plus anyone who obtains a token. Spec basis: `basic/authorization`, `authorization-server-discovery`, `security-considerations` and `basic/transports/streamable-http` of 2026-07-28, read on 2026-12-25.

```text
 browser page / network attacker ─► [Host+Origin guard] ─► [token validation] ─► [body] ─► [header/body check] ─► [scope] ─► [identity from token] ─► tool
        (any of them fails closed: 403 / 401 / 400 / 403 before the next step runs)
```

| # | Threat | Mitigation | Test |
|---|--------|------------|------|
| T17 | **Token for another audience / token passthrough / confused deputy** | `aud` must contain this server's exact canonical URI; the authorization server refuses any other `resource`; the server makes no upstream calls with the caller's token | `test_token_for_another_audience`, `test_token_passthrough_is_not_possible`, `test_audience_must_be_this_server_and_a_list_is_accepted` |
| T18 | **Forged tokens**: `alg=none`, RS256-for-HS256 key confusion, key-injection headers (`jku`, `jwk`, `x5u`, `x5c`, `crit`), wrong key, unknown `kid` | The algorithm is decided by the server (exactly `HS256`) before the signature is read; those headers are refused; constant-time MAC compare | `test_alg_none_and_algorithm_confusion`, `test_key_injection_headers_are_refused`, `test_token_signed_with_another_key` |
| T19 | **Expired or over-long tokens** | `exp` enforced (5 s leeway); a token whose lifetime exceeds 1 h is refused even if it is validly signed; the demo issuer gives 5 min | `test_expired_token`, `test_long_lived_token_is_refused_by_policy` |
| T20 | **Token theft / replay** | Only reduced: short life, header-only, never logged. **Not mitigated**: no revocation, no sender-constraining (DPoP/mTLS), no `jti` replay cache | `test_audit_records_who_without_tokens_or_raw_emails` (no token in the log) |
| T21 | Token in the URL (ends up in logs and referrers) | Only the `Authorization` header is read; the query string is ignored | `test_token_in_the_query_string_is_ignored` |
| T22 | **DNS rebinding / hostile web page calling a local server** | `Origin` must be allow-listed (empty by default) and `Host` must be one of ours, both checked **before** authentication; loopback bind by default | `test_hostile_origin_is_403_even_with_a_valid_token`, `test_dns_rebinding_host_header_is_refused`, `test_origin_is_checked_before_authentication` |
| T23 | **Header/body desync** (a gateway routes on the header, the server executes the body) | `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` must equal the body, else 400 `-32020` | `test_header_body_mismatch_is_rejected` |
| T24 | **Session hijack / cross-user session reuse** (2025 era) | `Mcp-Session-Id` is random (24 bytes), bound to the creator's `sub`, capped and expiring; somebody else's id is indistinguishable from an unknown id (404). The 2026-07-28 era has no sessions at all | `test_another_users_session_id_is_useless`, `test_session_is_bound_to_its_subject`, `test_modern_era_is_stateless` |
| T25 | **Identity spoofing through tool arguments (R3)** | Layer 1: in a session the schemas have no identity argument. Layer 2: identity reaching the handler is overwritten with the token's, resolved through a server-side `sub → customer` directory. Foreign and missing orders return the same error | `TestIdentityBinding`, `TestCoreIdentityDefenceInDepth` |
| T26 | **Resource URI abuse**: traversal, `file://`, SSRF-looking URIs, somebody else's order | A closed grammar of three URIs; everything else is "Resource not found"; personal resources have no user parameter | `test_resource_uri_attacks_are_all_not_found`, `test_resource_of_another_customer_is_not_found_and_indistinguishable` |
| T27 | **Instruction smuggling through prompt arguments** | Each argument must match a strict pattern (digits) before it is interpolated; unknown arguments are refused | `test_prompt_arguments_cannot_smuggle_instructions` |
| T28 | **Scope escalation** | Three separate scopes; the grant is the intersection of request, client and account; checked before the tool runs (403 + needed scope); `tools/list` hides what the token cannot call | `test_insufficient_scope_is_403_with_the_needed_scope`, `test_requesting_more_scope_than_the_account_has_does_not_grant_it` |
| T29 | **Authorization-code interception / injection / mix-up** (authorization server) | PKCE `S256` mandatory (`plain` refused), code single-use and burnt by any failed attempt, 60 s life, bound to client + redirect + challenge + resource; `iss` in the response | `test_pkce_is_mandatory_and_s256_only`, `test_code_is_single_use`, `test_wrong_verifier_fails_and_burns_the_code` |
| T30 | **Open redirect / phishing via redirect URI** | Exact match against registered URIs (no prefix, no wildcard, no case folding); an unregistered URI is never redirected to; the form escapes what it echoes and forbids framing | `test_unregistered_or_lookalike_redirect_uris_never_redirect`, `test_form_page_escapes_what_it_echoes` |
| T31 | **Credential guessing** (authorization server) | scrypt hashes; constant-work check for unknown users; 5 failures per minute per username. Side effect: an attacker can lock a known username out for a minute | `test_login_and_throttle` |
| T32 | **Resource exhaustion** | Body cap (1 MB) refused from `Content-Length` before reading; 10 s socket timeout; token size cap; session cap; per-user rate limits. **Not mitigated**: one lock serialises all calls | `test_body_hygiene`, `test_rate_limit_is_per_user` |
| T33 | **Unauthenticated parsing surface** | Authentication happens before the body is read | `test_unauthenticated_requests_are_not_parsed` |
| T34 | **No TLS** | The server refuses to start with a non-loopback `http://` resource, issuer or redirect URI; TLS termination is the operator's job | `test_https_unless_loopback`, `test_insecure_configuration_is_refused_at_startup` |

**How these were checked.** Beyond the tests passing, each defence was **disabled in turn** (19 mutations) and the suite had to fail on the tests named above. The first pass found one genuine hole in the tests (layer 2 of T25 had no test of its own); that is why `TestCoreIdentityDefenceInDepth` exists.

**Not covered over HTTP:** revocation/introspection, DPoP or mTLS, JWKS-based asymmetric verification (the `Verifier` interface is there, the implementation is not), a real consent screen, dynamic client registration, audit tamper-evidence, SSE/subscriptions, protection of the shared HS256 secret beyond "file or environment variable, at least 32 bytes".

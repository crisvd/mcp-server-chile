# Risk Matrix & Compliance Mapping

**Tier:** Limited. Scale: L × S (1–5): ≤5 low · 6–12 medium · ≥13 high. Scores are my own judgement for the prototype.

| # | Risk | L | S | Inherent | Control | Evidence | Residual |
|---|------|---|---|---------:|---------|----------|---------:|
| R1 | Agent performs unintended write actions | 3 | 5 | 15 | Write tool absent by default; pending-request design; confirm flag; rate limit | T1 tests, `test_confirm_must_be_literally_true` | 3 |
| R2 | Cross-customer data disclosure | 3 | 5 | 15 | Ownership check; identical errors | `TestOrders`, T3/T4 | 6 *(identity is model-supplied)* |
| R3 | Identity spoofing through tool arguments | 4 | 5 | 20 | **Not solved**: needs session-bound identity | Documented | 16 |
| R4 | Prompt injection steering tool use | 4 | 4 | 16 | Tools safe for any valid input; humans approve requests | T2 | 6 |
| R5 | Duplicate actions on retry | 4 | 3 | 12 | Idempotency keys | `test_refund_request_is_pending_and_idempotent` | 2 |
| R6 | Runaway loops / cost | 3 | 3 | 9 | Rate limits; output cap | T7, T13 | 3 |
| R7 | SSRF via online provider | 2 | 4 | 8 | URL from whitelist + strict date; fixed host | T8 | 1 |
| R8 | PII in logs | 3 | 4 | 12 | Masking; free text length only | T10 | 3 |
| R9 | Wrong numbers drive a financial decision | 3 | 4 | 12 | Exact arithmetic; invariants; synthetic data labelled | T16 | 4 |
| R10 | Third-party indicator API wrong/unavailable | 3 | 3 | 9 | Clean errors; offline mode; verify terms | `test_online_provider_failures…` | 4 |
| R11 | Spec drift breaks compatibility | 4 | 3 | 12 | Dual-era support; constants; documented verification date | `TestLegacyProtocol`, `TestModernProtocol` | 6 |
| R12 | Unauthenticated local process (stdio) | 2 | 4 | 8 | OS-level isolation; document the limit | SECURITY.md | 6 |
| R13 | Audit tampering | 2 | 3 | 6 | **Not covered** | Documented | 6 |
| R14 | Stored free text rendered unsafely downstream | 3 | 3 | 9 | Documented; consumers must escape | README | 6 |

**Launch conditions for real use:** close R3 (session-bound identity) and use a real order API with a minimum-scope credential. Review R13 if audit evidence matters.

## Ley 21.719 (Chile) *(educational; verify status; consult counsel)*
- **Minimisation:** tools return only the fields needed; audit stores masked values.
- **Purpose limitation:** order data is used only to answer the owner's own lookup.
- **Rights:** define retention and deletion for refund requests and audit logs.
- **No automated significant decisions:** a person approves refunds.

## NIST AI RMF
| Function | Implementation |
|----------|----------------|
| Govern | Defaults, documented limits, rollout phases |
| Map | Threat model T1–T16, trust boundaries |
| Measure | 55 tests including real stdio; schema conformance of outputs |
| Manage | Feature scoping (writes off), rate limits, audit, idempotency |

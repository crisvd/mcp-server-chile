# Risk Matrix & Compliance Mapping

**Tier:** Limited. Scale: L × S (1–5): ≤5 low · 6–12 medium · ≥13 high. Scores are my own judgement for the prototype.

| # | Risk | L | S | Inherent | Control | Evidence | Residual |
|---|------|---|---|---------:|---------|----------|---------:|
| R1 | Agent performs unintended write actions | 3 | 5 | 15 | Write tool absent by default; pending-request design; confirm flag; rate limit | T1 tests, `test_confirm_must_be_literally_true` | 3 |
| R2 | Cross-customer data disclosure | 3 | 5 | 15 | Ownership check; identical errors; **over HTTP the identity comes from the token (see R3)** | `TestOrders`, T3/T4, `TestIdentityBinding` | 3 over HTTP · 6 over stdio *(identity is model-supplied there)* |
| R3 | Identity spoofing through tool arguments | 4 | 5 | 20 | **Closed over HTTP**: identity = validated token subject, resolved server-side; no identity argument in the session schema; any identity reaching the handler is overwritten. **Still open over stdio** (the OS user is the identity; the customer stays an argument) | `TestIdentityBinding` (11 tests), `TestCoreIdentityDefenceInDepth`; mutation: removing either layer fails the suite | **4 over HTTP** · 16 over stdio |
| R4 | Prompt injection steering tool use | 4 | 4 | 16 | Tools safe for any valid input; humans approve requests | T2 | 6 |
| R5 | Duplicate actions on retry | 4 | 3 | 12 | Idempotency keys | `test_refund_request_is_pending_and_idempotent` | 2 |
| R6 | Runaway loops / cost | 3 | 3 | 9 | Rate limits; output cap | T7, T13 | 3 |
| R7 | SSRF via online provider | 2 | 4 | 8 | URL from whitelist + strict date; fixed host | T8 | 1 |
| R8 | PII in logs | 3 | 4 | 12 | Masking; free text length only | T10 | 3 |
| R9 | Wrong numbers drive a financial decision | 3 | 4 | 12 | Exact arithmetic; invariants; synthetic data labelled | T16 | 4 |
| R10 | Third-party indicator API wrong/unavailable | 3 | 3 | 9 | Clean errors; offline mode; verify terms | `test_online_provider_failures…` | 4 |
| R11 | Spec drift breaks compatibility | 4 | 3 | 12 | Dual-era support; constants; documented verification date | `TestLegacyProtocol`, `TestModernProtocol` | 6 |
| R12 | Unauthenticated local process (stdio) | 2 | 4 | 8 | OS-level isolation; document the limit. Over HTTP every request is authenticated | SECURITY.md | 6 (stdio) |
| R13 | Audit tampering | 2 | 3 | 6 | **Not covered** | Documented | 6 |
| R14 | Stored free text rendered unsafely downstream | 3 | 3 | 9 | Documented; consumers must escape | README | 6 |

**Launch conditions for real use:** use the HTTP transport (R3 is closed there, not over stdio) **behind TLS**, with an **external identity provider** and an asymmetric (JWKS) verifier in place of the demo HS256 setup (R16, R21), a real order API with a minimum-scope credential, and a real `sub → customer` mapping (R24). Review R13 if audit evidence matters.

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
| Measure | 144 tests: stdio, OAuth units, and 53 over real HTTP with attacks; 19 defences checked by mutation; schema conformance of outputs |
| Manage | Feature scoping (writes off), rate limits, audit, idempotency |

## Added with the HTTP/OAuth transport (0.2)

Same scale as above (L × S, 1–5). Scores are my judgement. "Residual" assumes the deployment advice in the launch conditions is followed, except where noted.

| # | Risk | L | S | Inherent | Control | Evidence | Residual |
|---|------|---|---|---------:|---------|----------|---------:|
| R15 | **Bearer token theft or replay** (a stolen token is a full identity until it expires) | 3 | 4 | 12 | Short life (5 min issued, 1 h refused by policy); header-only; never logged | `test_long_lived_token_is_refused_by_policy`, `test_audit_records_who_without_tokens_or_raw_emails` | 8 — **no revocation, no DPoP/mTLS, no `jti` cache** |
| R16 | **Shared HS256 secret**: whoever can verify can mint | 2 | 5 | 10 | ≥ 32 bytes enforced; from file/env, never argv; `Verifier` is pluggable | `test_short_secrets_are_refused`, `test_secret_loading` | 8 until an asymmetric/JWKS verifier exists (not written) |
| R17 | **Plain HTTP exposed beyond loopback** | 3 | 5 | 15 | Refuses to start with a non-loopback `http://` resource, issuer or redirect; loopback bind default | `test_https_unless_loopback`, `test_insecure_configuration_is_refused_at_startup` | 6 — TLS termination is the operator's |
| R18 | **DNS rebinding / hostile web page** reaching a local server | 3 | 4 | 12 | Origin and Host allow-lists before authentication | `TestTransportAttacks` | 2 |
| R19 | **Cross-user session reuse** (2025 era) | 3 | 5 | 15 | Sessions bound to the creator's subject; foreign id = unknown id; 2026-07-28 has no sessions | `TestSessionsAndLimits` | 3 |
| R20 | **Header/body desync** between a gateway and the server | 2 | 4 | 8 | Mirrored headers validated against the body | `test_header_body_mismatch_is_rejected` | 2 |
| R21 | **The local authorization server mistaken for an identity provider** (demo accounts in a JSON file, no MFA, no real consent, no refresh/registration, username lock-out is possible) | 4 | 4 | 16 | Labelled demo-only in every document and in its docstring; scrypt, throttle, PKCE, exact redirects | `TestAuthorizationServer*` | **12 — must be replaced by a real IdP before any real use** |
| R22 | **Over-broad tokens** (scope creep) | 3 | 3 | 9 | Three scopes; grant = request ∩ client ∩ account; `tools/list` filtered; 403 names the needed scope | `TestTokenAttacks.test_*scope*` | 3 |
| R23 | **Availability**: one lock serialises every call; slow clients | 3 | 3 | 9 | Body cap before reading, 10 s socket timeout, per-user limits; HTTP mode never makes outbound calls (offline indicators) | `test_body_hygiene`, `test_rate_limit_is_per_user` | 6 |
| R24 | **Identity directory drift**: the `sub → customer` file is wrong or stale | 2 | 5 | 10 | A subject without a profile gets nothing ("no customer profile") | `test_account_without_a_customer_profile_gets_nothing` | 6 — a real system needs a lifecycle for this mapping |
| R25 | **Spec drift / unverified interoperability**: 2025-era HTTP behaviour taken from the 2026-07-28 backward-compatibility section; **no third-party MCP client or SDK was used against it** | 3 | 3 | 9 | Dual era; spec read on 2026-12-25 (see PROTOCOL.md) | own client only | 6 |

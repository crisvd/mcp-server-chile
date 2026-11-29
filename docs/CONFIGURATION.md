# Configuration Guide

Defaults are the safest useful setup: **read-only, offline, no files written, in-memory database**.

## 1. Command-line flags and environment variables

Precedence: flag > environment variable > default.

| Flag | Env var | Default | What it does | Safe to change? | Typical question |
|------|---------|---------|--------------|-----------------|------------------|
| `--allow-write` | `MCP_CHILE_ALLOW_WRITE=1` | off | Exposes `request_refund`. Without it the tool **does not exist** | Only after a security review; start without | "What can the agent change?" |
| `--online` | `MCP_CHILE_ONLINE=1` | off | Allows outbound HTTPS to `mindicador.cl` for indicators. Off = synthetic sample data | Yes, if outbound calls are allowed; verify the service terms | "Does it call the internet?" |
| `--audit FILE` | `MCP_CHILE_AUDIT` | none | JSONL audit (one line per tool call, PII masked) | Yes. Recommended on in any real use | "Is there an audit trail?" |
| `--db FILE` | `MCP_CHILE_DB` | `:memory:` | SQLite file for refund requests. In-memory = lost on exit | Use a file if requests must persist | "Where is the data stored?" |
| `--rate-limit N` | `MCP_CHILE_RATE_LIMIT` | 60 | Max tool calls per minute | Yes (≥ 1) | "Can an agent loop forever?" |
| `--write-rate-limit N` | `MCP_CHILE_WRITE_RATE_LIMIT` | 10 | Max write calls per minute | Keep low (≥ 1) | "How many changes per minute?" |
| — | `MCP_CHILE_MAX_OUTPUT` | 20000 | Max characters in one tool result (≥ 500) | Yes | "Can it flood the model?" |

Invalid values (rate < 1, output < 500) stop the server at start instead of silently running unsafe.

## 2. Hard-coded values you may want to change (and where)

| Value | Where | Why it matters |
|-------|-------|----------------|
| IVA rate 19 % | `tax.IVA_PERCENT` | Law change |
| Rounding tolerance ±1 peso | `tax.check_totals(tolerance=1)` | Issuers round differently |
| Max amount 10¹² | `tax.MAX_AMOUNT` | Input sanity |
| Indicator whitelist | `indicators.CODES` | Anything not listed can never reach the URL |
| Sample data range 2026 and formulas | `indicators.SampleProvider` | Synthetic on purpose |
| Order fixture | `data/orders.json` | Replace by the real order API |
| Tool schemas (patterns, lengths) | `tools.py` | Tighten for your data |
| Supported protocol versions | `protocol.py` (`MODERN`, `LEGACY`) | Update when the spec moves |
| `ttlMs` / `cacheScope` | `protocol.py` | Caching hints for clients |

## 3. Demo / test values (not production)

| Item | Value |
|------|-------|
| Customers / orders | `ana.rojas@example.cl` (10001, 10002), `bruno.diaz@example.cl` (20001), `carla.soto@example.cl` (30002): fictional |
| Indicators | `uf` ≈ 40,000 + 3.5/day from 2026-01-01; `dolar`, `euro` small cycles; `utm` 70,000; `ipc` 0.30. **Synthetic** |
| Idempotency keys in demos | `demo-refund-0001` |
| Company RUT in examples | `76.123.456-0` (fictional) |

## 4. Connecting to hosts

| Host | How |
|------|-----|
| Claude Code | `pip install -e .` then `claude mcp add chile -- python -m mcp_chile` (add flags after `mcp_chile`). Verify the syntax for your version |
| Claude Desktop | Add to the `mcpServers` object (`examples/claude_desktop_config.json`); use an absolute `cwd` or an editable install |
| Any MCP host | Command `python -m mcp_chile`, transport stdio |

Always pass `--audit` when you can, and review what the host shows you before approving write tools.

## 5. Recommended rollout

| Phase | Settings | Exit criterion |
|-------|----------|----------------|
| Evaluate | defaults (read-only, offline) | Tools return the expected results in your agent |
| Pilot reads | + `--audit`, `--online` if needed | Audit log reviewed; no unexpected tool use |
| Pilot writes | + `--allow-write`, `--db file`, `--write-rate-limit 5` | Humans approve/reject every request; zero unapproved side effects |
| Production | Real order API with minimum-scope credential; identity from the authenticated session; HTTP transport with auth | Security review passed |

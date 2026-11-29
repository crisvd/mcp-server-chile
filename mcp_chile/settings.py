"""Runtime settings. Secure defaults: read-only, offline, no audit file, modest rate limits.

Precedence: command-line flag > environment variable > default. Hosts such as Claude Desktop pass configuration
through `args` or `env` in their MCP server entry.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


def _env_bool(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    allow_write: bool = False           # exposes write tools (solicitar_reembolso)
    online: bool = False                # allows outbound HTTP to the indicators API
    audit_path: str | None = None       # JSONL file with one line per tool call (never stdout)
    db_path: str = ":memory:"           # SQLite for refund requests
    rate_limit_per_min: int = 60        # all tool calls
    write_rate_limit_per_min: int = 10  # write tool calls
    max_output_chars: int = 20_000      # cap on a single tool result

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            allow_write=_env_bool("MCP_CHILE_ALLOW_WRITE"),
            online=_env_bool("MCP_CHILE_ONLINE"),
            audit_path=os.getenv("MCP_CHILE_AUDIT") or None,
            db_path=os.getenv("MCP_CHILE_DB", ":memory:"),
            rate_limit_per_min=int(os.getenv("MCP_CHILE_RATE_LIMIT", "60")),
            write_rate_limit_per_min=int(os.getenv("MCP_CHILE_WRITE_RATE_LIMIT", "10")),
            max_output_chars=int(os.getenv("MCP_CHILE_MAX_OUTPUT", "20000")),
        )

    def validate(self) -> "Settings":
        if self.rate_limit_per_min < 1 or self.write_rate_limit_per_min < 1:
            raise ValueError("rate limits must be >= 1 call per minute")
        if self.max_output_chars < 500:
            raise ValueError("max_output_chars must be >= 500")
        return self

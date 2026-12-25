"""Append-only JSONL audit of every tool call. Personal data is masked; free text is reduced to its length.

Never writes to stdout: on a stdio MCP server stdout carries protocol messages only.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

_RUT = re.compile(r"\b\d{1,2}(?:\.?\d{3}){2}\s?-\s?[\dkK]\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
FREE_TEXT_KEYS = {"reason"}


def mask(value, key: str | None = None):
    if key in FREE_TEXT_KEYS and isinstance(value, str):
        return f"[free text, {len(value)} chars]"
    if isinstance(value, str):
        return _EMAIL.sub("[EMAIL]", _RUT.sub("[RUT]", value))[:200]
    if isinstance(value, dict):
        return {k: mask(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v) for v in value[:20]]
    return value


class AuditLog:
    def __init__(self, path: str | None):
        self.path = Path(path) if path else None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, tool: str, outcome: str, args, ms: float, scope: str | None = None, who: dict | None = None) -> dict:
        event = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "tool": tool, "scope": scope, "outcome": outcome,
                 "args": mask(args if isinstance(args, dict) else {}), "ms": round(ms, 2)}
        if who:  # HTTP mode: WHO called (subject and client from the validated token; never the raw token)
            event["who"] = who
        if self.path:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
        return event

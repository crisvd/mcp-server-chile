"""Entry point:
  python -m mcp_chile [--allow-write] [--online] [--audit FILE] [--db FILE]      stdio (default)
  python -m mcp_chile --http --issuer URL [--secret-file F] [--port N] ...        Streamable HTTP + OAuth 2.1
"""
from __future__ import annotations

import argparse
import sys

from .protocol import Server, serve
from .settings import Settings


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "--http":        # python -m mcp_chile --http --issuer ... (OAuth-protected Streamable HTTP)
        from .httpserver import main as http_main
        return http_main(argv[1:])
    base = Settings.from_env()
    p = argparse.ArgumentParser(prog="mcp_chile", description="MCP server (stdio) with Chilean business tools")
    p.add_argument("--allow-write", action="store_true", default=base.allow_write,
                   help="expose write tools (request_refund). Default: read-only")
    p.add_argument("--online", action="store_true", default=base.online,
                   help="allow outbound HTTP to mindicador.cl for indicators. Default: offline synthetic samples")
    p.add_argument("--audit", default=base.audit_path, help="JSONL audit file (one line per tool call)")
    p.add_argument("--db", default=base.db_path, help="SQLite path for refund requests (default: in memory)")
    p.add_argument("--rate-limit", type=int, default=base.rate_limit_per_min, help="tool calls per minute")
    p.add_argument("--write-rate-limit", type=int, default=base.write_rate_limit_per_min,
                   help="write tool calls per minute")
    args = p.parse_args(argv)

    settings = Settings(allow_write=args.allow_write, online=args.online, audit_path=args.audit, db_path=args.db,
                        rate_limit_per_min=args.rate_limit, write_rate_limit_per_min=args.write_rate_limit,
                        max_output_chars=base.max_output_chars)
    server = Server(settings)

    # Protocol hygiene: UTF-8, LF line endings, and stdout reserved for protocol messages only.
    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    print(f"mcp-server-chile ready: write={settings.allow_write} online={settings.online} "
          f"tools={[t.name for t in server.tools]}", file=sys.stderr)
    serve(server, sys.stdin, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())

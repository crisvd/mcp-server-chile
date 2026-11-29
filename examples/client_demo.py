"""A tiny MCP client that talks to the server over stdio, the way an AI host does.

It follows the 2026-07-28 backward-compatibility rule: try `server/discover` first; if the server answers with a
modern result (or a recognised modern error) use the stateless protocol, otherwise fall back to `initialize`.

Run from the repo root:   python examples/client_demo.py [--allow-write] [--legacy]
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODERN = "2026-07-28"
META = {"io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": {"name": "client-demo", "version": "0.1"}}


class Client:
    def __init__(self, *server_args: str):
        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        self.p = subprocess.Popen([sys.executable, "-m", "mcp_chile", *server_args], cwd=ROOT, env=env,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.next_id = 0
        self.modern = False

    def _send(self, msg: dict) -> None:
        self.p.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        self.p.stdin.flush()

    def request(self, method: str, params: dict | None = None) -> dict:
        self.next_id += 1
        params = dict(params or {})
        if self.modern:
            params["_meta"] = META
        self._send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        return json.loads(self.p.stdout.readline().decode("utf-8"))

    def connect(self, force_legacy: bool = False) -> str:
        if not force_legacy:
            self.modern = True
            reply = self.request("server/discover")
            if "result" in reply:
                return f"modern ({MODERN}), server={reply['result']['_meta']['io.modelcontextprotocol/serverInfo']['name']}"
            if reply.get("error", {}).get("code") == -32022:  # recognised modern error: pick a supported version
                raise SystemExit(f"server supports {reply['error']['data']['supported']} but not {MODERN}")
            self.modern = False  # any other failure: legacy server
        reply = self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                            "clientInfo": {"name": "client-demo", "version": "0.1"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return f"legacy ({reply['result']['protocolVersion']})"

    def call(self, name: str, **arguments) -> dict:
        reply = self.request("tools/call", {"name": name, "arguments": arguments})
        return reply.get("result") or reply["error"]

    def close(self) -> None:
        self.p.stdin.close()
        self.p.wait(timeout=10)


def main() -> None:
    allow_write, legacy = "--allow-write" in sys.argv, "--legacy" in sys.argv
    c = Client(*(["--allow-write"] if allow_write else []))
    print("connected:", c.connect(force_legacy=legacy))
    tools = c.request("tools/list")["result"]["tools"]
    print("tools:", [t["name"] for t in tools])

    def show(title, result):
        body = result.get("structuredContent") or result.get("content", [{}])[0].get("text") or result
        print(f"\n{title}\n  -> {'ERROR ' if result.get('isError') else ''}{json.dumps(body, ensure_ascii=False)}")

    show("validate_rut('76.123.456-0')", c.call("validate_rut", rut="76.123.456-0"))
    show("validate_rut('12.345.678-9')   (bad check digit is a normal answer)", c.call("validate_rut", rut="12.345.678-9"))
    show("calculate_iva(119000, base='total')", c.call("calculate_iva", amount=119000, base="total"))
    show("check_invoice_totals(100000, 19000, 120000)", c.call("check_invoice_totals", neto=100000, iva=19000, total=120000))
    show("convert_uf_to_clp(2.5 UF, 2026-06-01)   (offline = synthetic sample)", c.call("convert_uf_to_clp", amount_uf=2.5, date="2026-06-01"))
    show("get_order_status(10001, own e-mail)", c.call("get_order_status", order_number="10001", customer_email="ana.rojas@example.cl"))
    show("get_order_status(20001, someone else's order)", c.call("get_order_status", order_number="20001", customer_email="ana.rojas@example.cl"))
    show("calculate_iva(amount='abc')   (bad input: the error text lets the model self-correct)", c.call("calculate_iva", amount="abc"))
    if allow_write:
        args = dict(order_number="10002", customer_email="ana.rojas@example.cl", reason="El producto llegó dañado",
                    idempotency_key="demo-refund-0001", confirm=True)
        show("request_refund(...)  (creates a REQUEST; a person must approve)", c.call("request_refund", **args))
        show("same call again      (idempotent: replayed=true)", c.call("request_refund", **args))
    else:
        show("request_refund(...)  (read-only mode: the tool does not exist)", c.call("request_refund", order_number="10002"))
    c.close()


if __name__ == "__main__":
    main()

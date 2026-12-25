"""Order lookups (read) and refund *requests* (write).

The write tool never moves money. It records a request in state `pending_human_approval`: the agent PROPOSES,
a person DECIDES (same principle as agente-soporte-hitl). Requests are idempotent by key, so a retrying agent
cannot create duplicates.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "orders.json"


class OrderError(Exception):
    """Expected, user-facing problem."""


class OrderService:
    def __init__(self, db_path: str = ":memory:", data_path: Path | str = DATA):
        self._orders = {o["number"]: o for o in json.loads(Path(data_path).read_text(encoding="utf-8"))["orders"]}
        # check_same_thread=False: the HTTP transport serves requests from worker threads. Every use of this object
        # happens under the server's single lock (httpserver.McpHttpServer.lock), so there is never concurrent access.
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS refund_requests ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT, idempotency_key TEXT UNIQUE NOT NULL,"
            " order_number TEXT NOT NULL, customer_email TEXT NOT NULL, reason TEXT NOT NULL,"
            " status TEXT NOT NULL, created_at TEXT NOT NULL);")

    def _owned(self, order_number: str, email: str) -> dict:
        o = self._orders.get(order_number)
        # Same message whether the order is missing or belongs to someone else: no existence oracle.
        if o is None or o["customer_email"].lower() != email.strip().lower():
            raise OrderError("order not found for that customer")
        return o

    def get_order(self, order_number: str, email: str) -> dict:
        o = self._owned(order_number, email)
        return {"number": o["number"], "status": o["status"], "eta": o["eta"], "total_clp": o["total_clp"]}

    def request_refund(self, order_number: str, email: str, reason: str, idempotency_key: str) -> dict:
        o = self._owned(order_number, email)
        row = self.db.execute(
            "SELECT id, order_number, customer_email, reason, status FROM refund_requests WHERE idempotency_key=?",
            (idempotency_key,)).fetchone()
        if row:
            if (row[1], row[2].lower(), row[3]) != (order_number, email.lower(), reason):
                raise OrderError("idempotency_key was already used with different parameters")
            return {"request_id": row[0], "status": row[4], "replayed": True, "order_number": order_number}
        cur = self.db.execute(
            "INSERT INTO refund_requests (idempotency_key, order_number, customer_email, reason, status, created_at)"
            " VALUES (?,?,?,?,?,?)",
            (idempotency_key, order_number, email.lower(), reason, "pending_human_approval", time.strftime("%Y-%m-%dT%H:%M:%S")))
        self.db.commit()
        return {"request_id": cur.lastrowid, "status": "pending_human_approval", "replayed": False,
                "order_number": o["number"], "note": "A person must approve this request; no refund has been made."}

    def orders_of(self, email: str) -> list[dict]:
        """The orders that belong to one customer. Used by the `chile://me/orders` resource."""
        mine = [o for o in self._orders.values() if o["customer_email"].lower() == email.strip().lower()]
        return [{"number": o["number"], "status": o["status"], "eta": o["eta"], "total_clp": o["total_clp"]}
                for o in sorted(mine, key=lambda o: o["number"])]

    def pending(self) -> list[dict]:
        rows = self.db.execute("SELECT id, order_number, status FROM refund_requests ORDER BY id").fetchall()
        return [{"id": r[0], "order_number": r[1], "status": r[2]} for r in rows]

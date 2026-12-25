"""MCP resources and prompts.

Resources are read-only context the host can attach; prompts are reusable instructions. Both are optional MCP
primitives (spec 2026-07-28: server/resources, server/prompts) and both are where an identity bug would hide, so:

  * `chile://reference/*` are public reference documents (scope chile:read).
  * `chile://me/orders` and `chile://orders/{number}` are PERSONAL. They have no user parameter at all: whose orders
    they show is the authenticated subject, resolved server-side from the access token. Asking for somebody else's
    order number returns the same "Resource not found" as a number that does not exist (no existence oracle).
  * Prompt arguments are validated and interpolated only after they match a strict pattern, so a prompt argument can
    never smuggle instructions into the text the model will read.
"""
from __future__ import annotations

import json
import re

from .auth import SCOPE_ORDERS, AuthError, Principal
from .errors import RpcError
from .indicators import CODES
from .orders import OrderError, OrderService

INVALID_PARAMS = -32602

IVA_NOTE = """# IVA in Chile

* The general IVA rate is **19%** of the net amount (neto).
* total = neto + exento + IVA, where IVA = round-half-up(0.19 x neto) in whole pesos.
* Use the `calculate_iva` and `check_invoice_totals` tools; do not do the arithmetic yourself.
* Educational reference, not tax advice.
"""

_ORDER_URI = re.compile(r"^chile://orders/(\d{4,8})$")
_DIGITS = r"^\d{1,12}$"
_ORDER_NO = r"^\d{4,8}$"


def _not_found(uri) -> RpcError:
    return RpcError(INVALID_PARAMS, "Resource not found", {"uri": uri if isinstance(uri, str) else None})


class Primitives:
    def __init__(self, orders: OrderService, customers: dict[str, str] | None = None):
        self.orders = orders
        self.customers = customers or {}      # token `sub` -> customer e-mail (server-side directory)

    def email_of(self, principal: Principal | None) -> str | None:
        return self.customers.get(principal.sub) if principal else None

    # ------------------------------------------------------------------------------------------ resources
    def _personal_ok(self, principal: Principal | None) -> bool:
        return principal is not None and principal.has(SCOPE_ORDERS)

    def list_resources(self, principal: Principal | None) -> list[dict]:
        out = [
            {"uri": "chile://reference/iva", "name": "iva-reference", "title": "IVA reference",
             "description": "How IVA (19%) is computed, and which tool to use", "mimeType": "text/markdown"},
            {"uri": "chile://reference/indicators", "name": "indicator-codes", "title": "Economic indicator codes",
             "description": "The codes get_economic_indicator accepts", "mimeType": "application/json"},
        ]
        if self._personal_ok(principal):
            out.append({"uri": "chile://me/orders", "name": "my-orders", "title": "My orders",
                        "description": "The signed-in customer's own orders", "mimeType": "application/json"})
        return out

    def list_templates(self, principal: Principal | None) -> list[dict]:
        if not self._personal_ok(principal):
            return []
        return [{"uriTemplate": "chile://orders/{number}", "name": "my-order", "title": "One of my orders",
                 "description": "An order of the signed-in customer (4 to 8 digits)", "mimeType": "application/json"}]

    def read(self, uri, principal: Principal | None) -> list[dict]:
        if not isinstance(uri, str) or len(uri) > 100:
            raise _not_found(uri)
        if uri == "chile://reference/iva":
            return [{"uri": uri, "mimeType": "text/markdown", "text": IVA_NOTE}]
        if uri == "chile://reference/indicators":
            body = {code: {"nombre": name, "unidad": unit} for code, (name, unit) in sorted(CODES.items())}
            return [{"uri": uri, "mimeType": "application/json", "text": json.dumps(body, ensure_ascii=False)}]
        m = _ORDER_URI.match(uri)
        if uri == "chile://me/orders" or m:
            if principal is None:
                raise _not_found(uri)                      # stdio has no authenticated customer
            if not principal.has(SCOPE_ORDERS):
                raise AuthError(403, "insufficient_scope", f"scope '{SCOPE_ORDERS}' is required", scope=SCOPE_ORDERS)
            email = self.email_of(principal)
            if email is None:
                raise _not_found(uri)
            if uri == "chile://me/orders":
                text = json.dumps({"orders": self.orders.orders_of(email)}, ensure_ascii=False)
            else:
                try:
                    text = json.dumps(self.orders.get_order(m.group(1), email), ensure_ascii=False)
                except OrderError:
                    raise _not_found(uri) from None        # missing and foreign look identical
            return [{"uri": uri, "mimeType": "application/json", "text": text}]
        raise _not_found(uri)

    # ------------------------------------------------------------------------------------------ prompts
    PROMPTS = {
        "review_invoice": {
            "title": "Review an invoice's totals",
            "description": "Ask the model to verify an invoice with the deterministic tool instead of doing arithmetic",
            "arguments": [("neto", "Net amount in CLP (digits)", _DIGITS), ("iva", "IVA amount in CLP (digits)", _DIGITS),
                          ("total", "Total in CLP (digits)", _DIGITS)]},
        "order_status_reply": {
            "title": "Reply about an order's status",
            "description": "Draft a short customer reply from get_order_status, without guessing",
            "arguments": [("order_number", "Order number (4 to 8 digits)", _ORDER_NO)]},
    }

    def list_prompts(self) -> list[dict]:
        return [{"name": n, "title": d["title"], "description": d["description"],
                 "arguments": [{"name": a, "description": desc, "required": True} for a, desc, _ in d["arguments"]]}
                for n, d in sorted(self.PROMPTS.items())]

    def get_prompt(self, name, arguments) -> dict:
        d = self.PROMPTS.get(name) if isinstance(name, str) else None
        if d is None:
            raise RpcError(INVALID_PARAMS, f"Unknown prompt: {name}" if isinstance(name, str) else "name is required")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise RpcError(INVALID_PARAMS, "arguments must be an object")
        values = {}
        for arg, _desc, pattern in d["arguments"]:
            v = arguments.get(arg)
            if not isinstance(v, str) or not re.match(pattern, v):
                raise RpcError(INVALID_PARAMS, f"argument '{arg}' is required and must match {pattern}")
            values[arg] = v
        extra = set(arguments) - set(values)
        if extra:
            raise RpcError(INVALID_PARAMS, f"unknown argument(s): {', '.join(sorted(extra))}")
        if name == "review_invoice":
            text = (f"Check this invoice with the check_invoice_totals tool: neto={values['neto']}, iva={values['iva']}, "
                    f"total={values['total']} (CLP). Report every problem it returns and the expected values. "
                    "Do not recompute the figures yourself.")
        else:
            text = (f"Use the get_order_status tool for order {values['order_number']} and write a short, polite reply "
                    "to the customer with the status and ETA. If the tool says the order is not found, say so and ask "
                    "them to double-check the number. Never guess, and never mention other customers or orders.")
        return {"description": d["description"], "messages": [{"role": "user", "content": {"type": "text", "text": text}}]}

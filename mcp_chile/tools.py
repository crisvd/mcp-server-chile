"""Tool registry. Each tool declares: schema, scope (read|write), annotations and a handler.

Design rules (see docs/SECURITY.md):
  * Least privilege: read tools by default; write tools exist only when the operator starts the server with --allow-write.
  * Propose, don't execute: the only write tool creates a request for a human to approve.
  * Money maths and validation are deterministic code, never model output.
  * Every input is validated against its schema before the handler runs; handlers raise ToolError for expected problems.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import rut as rutlib
from . import tax
from .auth import SCOPE_ORDERS, SCOPE_READ, SCOPE_REFUND
from .indicators import CODES, IndicatorError, parse_date, uf_to_clp
from .orders import OrderError, OrderService
from .settings import Settings


class ToolError(Exception):
    """An expected failure whose message is safe and useful to show to the model."""


@dataclass
class Tool:
    name: str
    title: str
    description: str
    input_schema: dict
    output_schema: dict
    annotations: dict
    scope: str  # "read" | "write"
    handler: Callable[[dict], dict]
    # --- HTTP / OAuth mode (see docs/SECURITY.md, risk R3) ---------------------------------------------------------
    oauth_scope: str = SCOPE_READ           # the access-token scope a caller needs for this tool
    identity_bound: bool = False            # True: the customer is the authenticated subject, NOT an argument
    session_schema: dict | None = None      # inputSchema shown/enforced in HTTP mode (no identity argument in it)

    def listing(self, session: bool = False) -> dict:
        schema = self.session_schema if (session and self.session_schema is not None) else self.input_schema
        desc = self.description
        if session and self.identity_bound:
            desc += " The customer is the signed-in user (taken from the access token): do not pass an e-mail."
        return {"name": self.name, "title": self.title, "description": desc,
                "inputSchema": schema, "outputSchema": self.output_schema, "annotations": self.annotations}


_EMAIL_PATTERN = r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$"
_ORDER_PATTERN = r"^\d{4,8}$"
_DATE_PATTERN = r"^\d{4}-\d{2}-\d{2}$"
_MONEY = {"type": "integer", "minimum": 0, "maximum": tax.MAX_AMOUNT}


def _obj(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


def _without(schema: dict, prop: str) -> dict:
    """The same object schema minus one property (and minus it from `required`)."""
    out = {**schema, "properties": {k: v for k, v in schema["properties"].items() if k != prop}}
    out["required"] = [r for r in schema["required"] if r != prop]
    return out


def build_registry(settings: Settings, provider, orders: OrderService) -> list[Tool]:
    ro = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}

    def validate_rut(a):
        return rutlib.analyse(a["rut"])

    def calculate_iva(a):
        return tax.breakdown(a["amount"], a["base"])

    def check_invoice_totals(a):
        return tax.check_totals(a["neto"], a["iva"], a["total"], a.get("exento", 0))

    def get_economic_indicator(a):
        try:
            when = parse_date(a["date"]) if "date" in a else None
            return provider.get(a["code"], when)
        except IndicatorError as e:
            raise ToolError(str(e)) from e

    def convert_uf_to_clp(a):
        try:
            row = provider.get("uf", parse_date(a["date"]))
        except IndicatorError as e:
            raise ToolError(str(e)) from e
        return {"amount_uf": a["amount_uf"], "uf_value": row["valor"], "date": row["fecha"],
                "clp": uf_to_clp(a["amount_uf"], row["valor"]), "fuente": row["fuente"], "is_sample": row["is_sample"]}

    def get_order_status(a):
        try:
            return orders.get_order(a["order_number"], a["customer_email"])
        except OrderError as e:
            raise ToolError(str(e)) from e

    def request_refund(a):
        try:
            return orders.request_refund(a["order_number"], a["customer_email"], a["reason"], a["idempotency_key"])
        except OrderError as e:
            raise ToolError(str(e)) from e

    tools = [
        Tool("validate_rut", "Validate a Chilean RUT",
             "Checks a Chilean RUT (RUN/RUT) with the modulo-11 check digit. Accepts '12.345.678-5' or '12345678-5'. "
             "An invalid RUT is a normal result (valid=false), not an error.",
             _obj({"rut": {"type": "string", "minLength": 3, "maxLength": 20}}, ["rut"]),
             _obj({"valid": {"type": "boolean"}, "normalized": {"type": ["string", "null"]},
                   "formatted": {"type": ["string", "null"]}, "expected_check_digit": {"type": ["string", "null"]},
                   "reason": {"type": ["string", "null"]}}, ["valid"]),
             {**ro, "openWorldHint": False}, "read", validate_rut),
        Tool("calculate_iva", "Calculate Chilean IVA (19%)",
             "Computes net, IVA and total in whole pesos. base='neto' means the amount is the net price; "
             "base='total' means the amount already includes IVA. Exact integer arithmetic (round half up).",
             _obj({"amount": {**_MONEY, "description": "Amount in CLP, whole pesos"},
                   "base": {"type": "string", "enum": ["neto", "total"]}}, ["amount", "base"]),
             _obj({"neto": {"type": "integer"}, "iva": {"type": "integer"}, "total": {"type": "integer"}},
                  ["neto", "iva", "total"]),
             {**ro, "openWorldHint": False}, "read", calculate_iva),
        Tool("check_invoice_totals", "Check invoice totals",
             "Verifies that IVA is 19% of the net amount (±1 peso rounding) and that net + exempt + IVA equals the "
             "total. Returns the list of problems; consistent=false is a normal result.",
             _obj({"neto": _MONEY, "iva": _MONEY, "total": _MONEY, "exento": _MONEY}, ["neto", "iva", "total"]),
             _obj({"consistent": {"type": "boolean"}, "expected_iva": {"type": "integer"},
                   "expected_total": {"type": "integer"}, "problems": {"type": "array", "items": {"type": "string"}}},
                  ["consistent", "problems"]),
             {**ro, "openWorldHint": False}, "read", check_invoice_totals),
        Tool("get_economic_indicator", "Get an economic indicator",
             "Returns UF, dólar, euro, UTM or IPC for a date (YYYY-MM-DD) or the latest available. "
             + ("Uses the public mindicador.cl service." if settings.online
                else "OFFLINE MODE: returns synthetic sample values (is_sample=true); do not use for real decisions."),
             _obj({"code": {"type": "string", "enum": sorted(CODES)},
                   "date": {"type": "string", "pattern": _DATE_PATTERN, "description": "YYYY-MM-DD"}}, ["code"]),
             _obj({"codigo": {"type": "string"}, "nombre": {"type": "string"}, "unidad": {"type": "string"},
                   "fecha": {"type": "string"}, "valor": {"type": "number"}, "fuente": {"type": "string"},
                   "is_sample": {"type": "boolean"}}, ["codigo", "fecha", "valor", "is_sample"]),
             {**ro, "openWorldHint": settings.online}, "read", get_economic_indicator),
        Tool("convert_uf_to_clp", "Convert UF to pesos",
             "Converts an amount in UF to CLP using the UF value of the given date (YYYY-MM-DD). Whole pesos, round half up.",
             _obj({"amount_uf": {"type": "number", "minimum": 0, "maximum": 10_000_000},
                   "date": {"type": "string", "pattern": _DATE_PATTERN, "description": "YYYY-MM-DD"}},
                  ["amount_uf", "date"]),
             _obj({"amount_uf": {"type": "number"}, "uf_value": {"type": "number"}, "date": {"type": "string"},
                   "clp": {"type": "integer"}, "fuente": {"type": "string"}, "is_sample": {"type": "boolean"}},
                  ["clp", "is_sample"]),
             {**ro, "openWorldHint": settings.online}, "read", convert_uf_to_clp),
        Tool("get_order_status", "Get the status of a customer's order",
             "Returns status, ETA and total of an order, only if it belongs to the given customer e-mail. "
             "Missing and foreign orders return the same error.",
             _obj({"order_number": {"type": "string", "pattern": _ORDER_PATTERN, "description": "4 to 8 digits"},
                   "customer_email": {"type": "string", "pattern": _EMAIL_PATTERN, "maxLength": 254}},
                  ["order_number", "customer_email"]),
             _obj({"number": {"type": "string"}, "status": {"type": "string"}, "eta": {"type": "string"},
                   "total_clp": {"type": "integer"}}, ["number", "status"]),
             {**ro, "openWorldHint": False}, "read", get_order_status),
    ]
    if settings.allow_write:
        tools.append(Tool(
            "request_refund", "Request a refund (needs human approval)",
            "Creates a refund REQUEST for a customer's own order. It does NOT refund anything: a person must approve it. "
            "Requires confirm=true and an idempotency_key; repeating the same call returns the same request.",
            _obj({"order_number": {"type": "string", "pattern": _ORDER_PATTERN},
                  "customer_email": {"type": "string", "pattern": _EMAIL_PATTERN, "maxLength": 254},
                  "reason": {"type": "string", "minLength": 10, "maxLength": 500},
                  "idempotency_key": {"type": "string", "pattern": r"^[A-Za-z0-9_-]{8,64}$",
                                      "description": "8-64 chars: letters, digits, _ or -"},
                  "confirm": {"type": "boolean", "enum": [True], "description": "Must be true"}},
                 ["order_number", "customer_email", "reason", "idempotency_key", "confirm"]),
            _obj({"request_id": {"type": "integer"}, "status": {"type": "string"}, "replayed": {"type": "boolean"},
                  "order_number": {"type": "string"}}, ["request_id", "status", "replayed"]),
            {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
            "write", request_refund))
    for t in tools:
        if t.name == "get_order_status":
            t.oauth_scope, t.identity_bound = SCOPE_ORDERS, True
            t.session_schema = _without(t.input_schema, "customer_email")
        elif t.name == "request_refund":
            t.oauth_scope, t.identity_bound = SCOPE_REFUND, True
            t.session_schema = _without(t.input_schema, "customer_email")
    return sorted(tools, key=lambda t: t.name)  # deterministic order, as the spec recommends

"""Economic indicators (UF, dólar, euro, UTM, IPC).

- SampleProvider (default): deterministic SYNTHETIC values so the server runs offline, free and testable.
  Every answer carries `is_sample: true`. Never use these numbers for real financial work.
- MindicadorProvider (opt-in with --online): public free API https://mindicador.cl (no key). Only whitelisted
  indicator codes and a strictly formatted date are interpolated into the URL, so a model cannot steer the request
  to another host or path. Verify the API's current terms and response format before relying on it.
"""
from __future__ import annotations

import json
import re
import urllib.request
from datetime import date, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Callable

CODES = {
    "uf": ("Unidad de Fomento", "Pesos"),
    "dolar": ("Dólar observado", "Pesos"),
    "euro": ("Euro", "Pesos"),
    "utm": ("Unidad Tributaria Mensual", "Pesos"),
    "ipc": ("Índice de Precios al Consumidor (variación mensual)", "Porcentaje"),
}
SAMPLE_START, SAMPLE_END = date(2026, 1, 1), date(2026, 12, 31)
SAMPLE_LATEST = date(2026, 6, 30)


class IndicatorError(Exception):
    """Expected, user-facing problem (bad code/date, unavailable data)."""


def parse_date(raw: str) -> date:
    try:
        return datetime.strptime(raw, "%Y-%m-%d").date()
    except (ValueError, TypeError) as e:
        raise IndicatorError("fecha must be a real date formatted YYYY-MM-DD") from e


class SampleProvider:
    name = "sample"
    is_sample = True

    def get(self, code: str, when: date | None) -> dict:
        if code not in CODES:
            raise IndicatorError(f"unknown indicator '{code}'; valid: {sorted(CODES)}")
        d = when or SAMPLE_LATEST
        if not SAMPLE_START <= d <= SAMPLE_END:
            raise IndicatorError(f"sample data only covers {SAMPLE_START} to {SAMPLE_END}")
        n = (d - SAMPLE_START).days
        value = {
            "uf": Decimal("40000.00") + Decimal("3.50") * n,   # grows daily, like the real UF does by design
            "dolar": Decimal("940.00") + Decimal(n % 7) * 3,
            "euro": Decimal("1010.00") + Decimal(n % 5) * 4,
            "utm": Decimal("70000"),
            "ipc": Decimal("0.30"),
        }[code]
        return self._pack(code, d, value)

    def _pack(self, code, d, value):
        name, unit = CODES[code]
        return {"codigo": code, "nombre": name, "unidad": unit, "fecha": d.isoformat(),
                "valor": float(value.quantize(Decimal("0.01"), ROUND_HALF_UP)),
                "fuente": "synthetic sample data (NOT real)", "is_sample": True}


def _http_get(url: str, timeout: int = 10):
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed host, validated components)
        return json.loads(resp.read(1_000_000).decode())


class MindicadorProvider:
    name = "mindicador.cl"
    is_sample = False
    BASE = "https://mindicador.cl/api"

    def __init__(self, get: Callable = _http_get):
        self._get = get
        self._cache: dict[tuple, dict] = {}

    def get(self, code: str, when: date | None) -> dict:
        if code not in CODES:
            raise IndicatorError(f"unknown indicator '{code}'; valid: {sorted(CODES)}")
        key = (code, when)
        if key in self._cache:
            return self._cache[key]
        url = f"{self.BASE}/{code}" + (f"/{when.strftime('%d-%m-%Y')}" if when else "")
        try:
            data = self._get(url)
            row = data["serie"][0]
            value = float(row["valor"])
            fecha = re.match(r"\d{4}-\d{2}-\d{2}", str(row["fecha"])).group(0)
        except (OSError, KeyError, IndexError, TypeError, ValueError, AttributeError) as e:
            raise IndicatorError("the indicators service is unavailable or returned an unexpected response") from e
        name, unit = CODES[code]
        out = {"codigo": code, "nombre": name, "unidad": unit, "fecha": fecha, "valor": value,
               "fuente": "mindicador.cl", "is_sample": False}
        self._cache[key] = out
        return out


def uf_to_clp(amount_uf: float, uf_value: float) -> int:
    """Whole pesos, round half up, computed with Decimal (no float drift)."""
    return int((Decimal(str(amount_uf)) * Decimal(str(uf_value))).quantize(Decimal("1"), ROUND_HALF_UP))

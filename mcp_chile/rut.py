"""Chilean RUT: modulo-11 check digit, normalisation and formatting."""
from __future__ import annotations

import re

_RUT = re.compile(r"^\s*(\d{1,2}(?:\.?\d{3}){2})\s?-\s?([\dkK])\s*$")


def check_digit(number: int | str) -> str:
    total, mult = 0, 2
    for d in reversed(str(number)):
        total += int(d) * mult
        mult = mult + 1 if mult < 7 else 2
    r = 11 - total % 11
    return "K" if r == 10 else "0" if r == 11 else str(r)


def analyse(raw: str) -> dict:
    """Never raises: returns {valid, normalized, formatted, expected_check_digit, reason}."""
    m = _RUT.match(raw or "")
    if not m:
        return {"valid": False, "normalized": None, "formatted": None, "expected_check_digit": None,
                "reason": "not RUT-shaped (expected e.g. 12.345.678-5 or 12345678-5)"}
    body, dv = m.group(1).replace(".", ""), m.group(2).upper()
    expected = check_digit(body)
    in_range = 1_000_000 <= int(body) <= 99_999_999
    valid = in_range and expected == dv
    reason = None if valid else ("body out of the plausible range" if not in_range else "check digit does not match")
    return {"valid": valid, "normalized": f"{body}-{dv}", "formatted": f"{int(body):,}".replace(",", ".") + f"-{dv}",
            "expected_check_digit": expected, "reason": reason}

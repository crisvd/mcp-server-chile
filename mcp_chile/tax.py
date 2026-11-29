"""IVA (19%) arithmetic in integer pesos. No floats: CLP has no decimals and float drift is unacceptable for money."""
from __future__ import annotations

IVA_PERCENT = 19
MAX_AMOUNT = 10**12


def iva_from_neto(neto: int) -> int:
    """19% of the net amount, rounded half up."""
    return (neto * IVA_PERCENT * 2 + 100) // 200


def neto_from_total(total: int) -> int:
    """net = total / 1.19, rounded half up."""
    return (total * 100 * 2 + 119) // (119 * 2)


def breakdown(amount: int, base: str) -> dict:
    if base == "neto":
        neto = amount
        iva = iva_from_neto(neto)
        return {"neto": neto, "iva": iva, "total": neto + iva}
    neto = neto_from_total(amount)
    return {"neto": neto, "iva": amount - neto, "total": amount}


def check_totals(neto: int, iva: int, total: int, exento: int = 0, tolerance: int = 1) -> dict:
    expected_iva = iva_from_neto(neto)
    problems = []
    if abs(iva - expected_iva) > tolerance:
        problems.append(f"IVA {iva} is not 19% of net {neto} (expected {expected_iva}, tolerance ±{tolerance})")
    if neto + exento + iva != total:
        problems.append(f"net + exempt + IVA = {neto + exento + iva}, but total says {total}")
    return {"consistent": not problems, "expected_iva": expected_iva, "expected_total": neto + exento + iva,
            "problems": problems}

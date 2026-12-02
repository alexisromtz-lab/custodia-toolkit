#!/usr/bin/env python3
"""Auditor relacional portable — Módulo V (F8.M5.3).

Sobre un catálogo discreto de claves numéricas y una tolerancia eps:

    E_eps  = {(a,b) : |a-b| <= eps}        relación declarada por la tolerancia
    E_eps+ = cierre transitivo de E_eps
    Delta  = |E_eps+ \\ E_eps|              déficit transitivo exacto

Un banco de pares declarados satura el catálogo si y sólo si pares(B) >= Delta:
si pares(B) < Delta el instrumento es incompleto por exactamente Delta - pares(B); los pares
sobrantes son redundancia declarada, nunca un déficit.

Códigos: 0 saturado · 2 déficit exacto (banco incompleto o defecto transitivo) · 20 uso.
Stdlib pura, cero red, cero reloj. Reproduce a M4 (F8.M5.3.a) sobre los 6 dominios.
"""
from __future__ import annotations

import json
import sys

# Los 6 dominios de BANCO_REL del Módulo IV — la referencia que el auditor debe reproducir.
BANCO: tuple[tuple[str, tuple[int, ...], int, int], ...] = (
    ("R1_testigo_gemini", (0, 5, 10), 5, 2),
    ("R2_salto_final", (0, 5, 10, 11), 5, 6),
    ("R3_tres_pasos", (0, 5, 10, 15), 5, 6),
    ("R4_dos_componentes", (0, 5, 10, 20), 5, 2),
    ("R5_rejilla", (0, 3, 6, 9, 12), 3, 12),
    ("R6_eps_cero", (1, 2), 0, 0),
)

RC_OK, RC_DEFICIT, RC_USO = 0, 2, 20


def relacion(R: tuple[int, ...], eps: int) -> set[tuple[int, int]]:
    return {(a, b) for a in R for b in R if abs(a - b) <= eps}


def cierre(R: tuple[int, ...], E: set[tuple[int, int]]) -> set[tuple[int, int]]:
    """Cierre transitivo por punto fijo — independiente del orden de recorrido."""
    p = set(E)
    while True:
        nuevos = {(i, j) for (i, k) in p for (h, j) in p if h == k and (i, j) not in p}
        if not nuevos:
            return p
        p |= nuevos


def defecto(R: tuple[int, ...], eps: int) -> set[tuple[int, int]]:
    e = relacion(R, eps)
    return cierre(R, e) - e


def delta(R: tuple[int, ...], eps: int) -> int:
    return len(defecto(R, eps))


def deficit_cobertura(R: tuple[int, ...], eps: int, pares: int) -> int:
    """Cuántos pares del cierre el banco no declara. 0 = banco saturado."""
    return max(0, delta(R, eps) - pares)


def comprobar(R: tuple[int, ...], eps: int, pares: int) -> dict:
    d = delta(R, eps)
    falta = d - pares
    return {"claves": len(R), "eps": eps, "delta": d, "pares": pares,
            "deficit": max(0, falta), "exceso": max(0, -falta), "saturado": falta <= 0}


def self_test() -> list[tuple[str, bool, str]]:
    filas = []
    malas = [n for n, R, eps, d in BANCO if delta(R, eps) != d]
    filas.append(("banco_m4", not malas,
                  f"6 dominios de BANCO_REL reproducidos exactos · fallos={malas}"))
    fallos = [n for n in range(2, 41) if delta(tuple(range(n)), 1) != (n - 1) * (n - 2)]
    filas.append(("forma_cerrada", not fallos,
                  f"delta({{0..n-1}},1)=(n-1)(n-2) para n=2..40 · fallos={fallos}"))
    saturado = all(comprobar(R, eps, delta(R, eps))["saturado"] for _, R, eps, _ in BANCO)
    incompleto = not comprobar((0, 5, 10, 11), 5, 4)["saturado"]
    filas.append(("saturacion", saturado and incompleto,
                  "pares==Delta => saturado · R2 con pares=4 de 6 => incompleto"))
    filas.append(("diametro", delta(tuple(range(50)), 49) == 0,
                  "eps = diámetro => E_eps = R×R => Delta=0 (conformidad sin defecto)"))
    filas.append(("exceso", comprobar((0, 5), 9, 1) == {"claves": 2, "eps": 9, "delta": 0,
                  "pares": 1, "deficit": 0, "exceso": 1, "saturado": True},
                  "pares > Delta => saturado con exceso=1 · nunca déficit negativo"))
    return filas


def _catalogo(texto: str) -> tuple[int, ...]:
    return tuple(sorted({int(x) for x in texto.replace(",", " ").split()}))


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        filas = self_test()
        ancho = max(len(n) for n, _, _ in filas)
        for nombre, ok, detalle in filas:
            print(f"{'OK ' if ok else 'ROJO'} {nombre:<{ancho}} {detalle}")
        return RC_OK if all(ok for _, ok, _ in filas) else 1
    if "--catalogo" not in argv or "--eps" not in argv:
        print("uso: auditor_relacional_frontera.py --catalogo \"0 5 10\" --eps 5 "
              "[--pares N] [--json] | --self-test", file=sys.stderr)
        return RC_USO
    R = _catalogo(argv[argv.index("--catalogo") + 1])
    eps = int(argv[argv.index("--eps") + 1])
    pares = int(argv[argv.index("--pares") + 1]) if "--pares" in argv else delta(R, eps)
    r = comprobar(R, eps, pares)
    if "--json" in argv:
        print(json.dumps(r, sort_keys=True, ensure_ascii=False))
    else:
        print(f"claves={r['claves']} eps={eps} delta={r['delta']} pares={pares} "
              f"deficit={r['deficit']} {'SATURADO' if r['saturado'] else 'INCOMPLETO'}")
    return RC_OK if r["saturado"] else RC_DEFICIT


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

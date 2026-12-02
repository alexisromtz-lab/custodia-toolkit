#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""censo_de_censos.py — presupuesto consolidado de N árboles con sub-aditividad.

Para cada censo mide el split `interior / frontera`; para el portafolio mide

    Σ = suma de fronteras          |∪| = frontera de la unión de loci
    ahorro = Σ − |∪| ≥ 0           (2·|∪| ≤ 2·Σ: la unión nunca crece)

La igualdad |∪| = Σ se da si y sólo si las fronteras son disjuntas por pares.
Si un censo no declara sus loci, la unión se publica `NO_MEDIDO`: un cero de
índice no es un cero del objeto, y el hueco no se rellena con un número.

Formato por --censo: certificado de M3/M4 (se lee `cuerpo.sujeto.censo`) o
diccionario plano con `interior`, `frontera`, `punteros` y, opcionalmente,
`loci` (rutas de frontera). Uso: `--censo` (repetible), `--json`, `--self-test`.
Sólo lectura de archivos. Cero red, cero dependencias, cero float.
"""

import argparse
import json
import sys
import tempfile
from pathlib import Path

RC_CONSISTENTE = 0
RC_INCONSISTENTE = 1
RC_ARGUMENTOS = 20


def leer_censo(ruta):
    """(nombre, interior, frontera, punteros, loci|None) de un censo en disco."""
    with open(ruta, encoding="utf-8") as fh:
        documento = json.load(fh)
    crudo = documento.get("censo")
    if crudo is None:
        crudo = (documento.get("cuerpo") or {}).get("sujeto", {}).get("censo", documento)
    return {"archivo": Path(ruta).name,
            "interior": crudo.get("interior"),
            "frontera": crudo.get("frontera"),
            "punteros": crudo.get("punteros"),
            "loci": crudo.get("loci")}


def consolidar(censos):
    """Suma, unión y ahorro del portafolio; `NO_MEDIDO` si falta un denominador."""
    suma = 0
    for censo in censos:
        if not isinstance(censo["frontera"], int):
            return {"estado": "NO_MEDIDO", "suma": None, "union": None, "ahorro": None,
                    "motivo": f"{censo['archivo']}: frontera no medible"}
        suma += censo["frontera"]
    if any(censo["loci"] is None for censo in censos):
        faltan = [c["archivo"] for c in censos if c["loci"] is None]
        return {"estado": "NO_MEDIDO", "suma": suma, "union": None, "ahorro": None,
                "motivo": "sin loci declarados en " + ", ".join(faltan)}
    union = len({locus for censo in censos for locus in censo["loci"]})
    return {"estado": "MEDIDO", "suma": suma, "union": union, "ahorro": suma - union,
            "motivo": "sub-aditividad estricta" if suma > union else
                      "igualdad: fronteras disjuntas por pares"}


def split_valido(censo):
    """El split cierra si interior + frontera = punteros y ninguno es negativo."""
    numeros = (censo["interior"], censo["frontera"], censo["punteros"])
    if not all(isinstance(n, int) and n >= 0 for n in numeros):
        return False
    return censo["interior"] + censo["frontera"] == censo["punteros"]


def cmd_censo(argumentos):
    censos = [leer_censo(ruta) for ruta in argumentos.censo]
    if not censos:
        print("argumentos: falta --censo")
        return RC_ARGUMENTOS
    rotos = [c["archivo"] for c in censos if not split_valido(c)]
    total = consolidar(censos)
    if argumentos.json:
        print(json.dumps({"arboles": censos, "portafolio": total}, ensure_ascii=False,
                         indent=2, sort_keys=True))
    else:
        for censo in censos:
            print(f"{censo['archivo']:<28} interior {censo['interior']} · "
                  f"frontera {censo['frontera']} · punteros {censo['punteros']}")
        print(f"PORTAFOLIO {total['estado']} · N = {len(censos)} · Σ = {total['suma']} · "
              f"|∪| = {total['union']} · ahorro = {total['ahorro']} · {total['motivo']}")
        if rotos:
            print(f"ROJO el split no cierra en {rotos}")
    return RC_CONSISTENTE if not rotos else RC_INCONSISTENTE


def self_test():
    """Tres censos sintéticos: dos con loci compartidos y uno sin loci."""
    with tempfile.TemporaryDirectory(prefix="censos-") as temporal:
        base = Path(temporal)
        (base / "a.json").write_text(json.dumps(
            {"interior": 10, "frontera": 3, "punteros": 13,
             "loci": ["x", "y", "z"]}), encoding="utf-8")
        (base / "b.json").write_text(json.dumps(
            {"cuerpo": {"sujeto": {"censo": {"interior": 4, "frontera": 2,
                                             "punteros": 6, "loci": ["z", "w"]}}}}),
            encoding="utf-8")
        (base / "sin_loci.json").write_text(json.dumps(
            {"interior": 1, "frontera": 1, "punteros": 2}), encoding="utf-8")
        dos = [leer_censo(base / "a.json"), leer_censo(base / "b.json")]
        medido = consolidar(dos)
        ciego = consolidar(dos + [leer_censo(base / "sin_loci.json")])
        disjuntos = consolidar([leer_censo(base / "a.json"),
                                {"archivo": "c.json", "interior": 0, "frontera": 2,
                                 "punteros": 2, "loci": ["p", "q"]}])
        pruebas = (
            ("split_cierra", all(split_valido(c) for c in dos), "10+3=13, 4+2=6"),
            ("sub_aditividad", medido["suma"] == 5 and medido["union"] == 4
             and medido["ahorro"] == 1, f"{medido['suma']} − {medido['union']} = "
                                        f"{medido['ahorro']}"),
            ("igualdad_si_disjuntas", disjuntos["ahorro"] == 0, disjuntos["motivo"]),
            ("sin_loci_es_no_medido", ciego["estado"] == "NO_MEDIDO"
             and ciego["union"] is None, ciego["motivo"]),
            ("split_roto_se_detecta", not split_valido(
                {"interior": 1, "frontera": 1, "punteros": 3}), "1+1 ≠ 3"),
        )
        for nombre, ok, detalle in pruebas:
            print(f"{'VERDE' if ok else 'ROJO '} {nombre:<22} {detalle}")
        return 0 if all(ok for _, ok, _ in pruebas) else 1


def main(argv=None):
    analizador = argparse.ArgumentParser(description="Censo consolidado de N árboles")
    analizador.add_argument("--censo", action="append")
    analizador.add_argument("--json", action="store_true")
    analizador.add_argument("--self-test", action="store_true")
    argumentos = analizador.parse_args(argv)
    if argumentos.self_test:
        return self_test()
    return cmd_censo(argumentos)


if __name__ == "__main__":
    sys.exit(main())

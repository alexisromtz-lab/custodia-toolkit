#!/usr/bin/env python3
"""Compuerta de regresión del motor R1CS sobre BN254.

Verifica que la auditoría de ambigüedad de salida de ``auditoria-circuitos-fp``
siga produciendo los dictámenes esperados sobre cinco circuitos reales
(``.r1cs`` v1 / ``.wtns`` v2 sobre BN254):

* ``num2bits3_vulnerable_bn254``  -> ``vulnerable_forjable`` (RC 2)
* ``num2bits3_blindado_bn254``    -> ``seguro_unico`` (RC 0)
* ``less_than3_vulnerable_bn254`` -> ``vulnerable_forjable`` (RC 2)
* ``less_than3_blindado_bn254``   -> ``seguro_unico`` (RC 0)
* ``cadena_afin600_bn254``        -> ``vulnerable_forjable`` (RC 2), 599
  restricciones, para medir el escalado de la vía afín.

Para cada forja no se confía en el dictamen: la compuerta vuelve a parsear el
``.wtns`` forjado, evalúa las restricciones del mismo ``.r1cs`` y exige que
mantenga las variables públicas del testigo original y que cambie la salida.

Además recorre el lote completo con ``--auditar-lote-r1cs`` y comprueba el
enrutado: ``num2bits3`` (sin ``main.out``) debe degradar a ``no_decidido`` con
RC 3 y motivo ``circuito_sin_salida_convencional``, no adivinar ``main.in``.

Los fixtures viven en ``fixtures/`` y están sellados por ``FIXTURES_SHA256``:
si un byte cambia, la compuerta falla antes de auditar nada. El motor se pasa
con ``--motor`` (o ``AUDITORIA_FP_RAIZ``); esto no lo fija el toolkit porque el
motor es un frente externo.

Uso:

    python3 -B compuerta_r1cs_bn254.py --motor ~/auditoria-circuitos-fp
    python3 -B compuerta_r1cs_bn254.py --motor RUTA --json

RC 0 si los cinco casos coinciden; RC 1 si algún fixture o dictamen discrepa.
Cero red, cero ``float``, cero reloj: la compuerta solo lee, ejecuta el motor y
compara enteros y cadenas.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
FIXTURES = RAIZ / "fixtures"

#: Sellos de los quince fixtures. Se comprueban antes de invocar al motor.
FIXTURES_SHA256 = {
    "cadena_afin600_bn254.r1cs":
        "b3152d11b583a3645db75330e82c25f2e3b6650cd9fd502e59e333e2120a8b00",
    "cadena_afin600_bn254.sym":
        "7b27b5f3ba75e3dd971b66c8fb2bda199598431737f2a616e43bebfabf10910c",
    "cadena_afin600_bn254.wtns":
        "74326dc6cd4eaff36fd2738faae7168d78e93647ec79f291f433c56c1b646e9d",
    "less_than3_blindado_bn254.r1cs":
        "2f65597eb144867ba9b1608f6fa7cb760a1879619c8332a01ae03b83f1d134c9",
    "less_than3_blindado_bn254.sym":
        "2381e84cbd6d52950c45fa4d9e1260ebe714eb002fc906b59cb689d8a8c7ae9c",
    "less_than3_blindado_bn254.wtns":
        "621f259f201b1817f60f339c88a321a4b8616921ae58e2d78a21197a97f450d3",
    "less_than3_vulnerable_bn254.r1cs":
        "1865490acd855566b2f16e4452420d9f6db56df29d5056a7121690db77c3cab1",
    "less_than3_vulnerable_bn254.sym":
        "2381e84cbd6d52950c45fa4d9e1260ebe714eb002fc906b59cb689d8a8c7ae9c",
    "less_than3_vulnerable_bn254.wtns":
        "621f259f201b1817f60f339c88a321a4b8616921ae58e2d78a21197a97f450d3",
    "num2bits3_blindado_bn254.r1cs":
        "26b217229769b11be075551e383b241045368d98bf7d1f2297faf279ae316f84",
    "num2bits3_blindado_bn254.sym":
        "7b9343baeede7d9890f60a1b2f5c47a1c8f1f7f623fcc0795aff031fb865d5f2",
    "num2bits3_blindado_bn254.wtns":
        "aca61d8a02e97d6964fba9f2d3c05baf4dcea04c232f147617c8bfdc668afaa9",
    "num2bits3_vulnerable_bn254.r1cs":
        "75ab2d389fd3c5cc2b1f9d025d4231056b8f6404bf9c2123e0e113557d24445f",
    "num2bits3_vulnerable_bn254.sym":
        "7b9343baeede7d9890f60a1b2f5c47a1c8f1f7f623fcc0795aff031fb865d5f2",
    "num2bits3_vulnerable_bn254.wtns":
        "aca61d8a02e97d6964fba9f2d3c05baf4dcea04c232f147617c8bfdc668afaa9",
}

#: ``salida`` es el cable cuya ambigüedad se audita. Para ``num2bits3`` el
#: único cable público es ``main.in`` (entrada); la salida observable es un
#: bit privado, de ahí ``2``. Para ``less_than3`` la salida es ``main.out``.
CASOS = (
    {
        "nombre": "num2bits3_vulnerable_bn254",
        "salida": "2",
        "rc": 2,
        "clasificaciones": ("vulnerable_forjable",),
        "forja": True,
        "publicas": (1,),
    },
    {
        "nombre": "num2bits3_blindado_bn254",
        "salida": "2",
        "rc": 0,
        "clasificaciones": ("seguro_unico",),
        "forja": False,
        "publicas": (1,),
    },
    {
        "nombre": "less_than3_vulnerable_bn254",
        "salida": "1",
        "rc": 2,
        "clasificaciones": ("vulnerable_forjable",),
        "forja": True,
        "publicas": (2, 3),
    },
    {
        "nombre": "less_than3_blindado_bn254",
        "salida": "1",
        "rc": 0,
        "clasificaciones": ("seguro_unico",),
        "forja": False,
        "publicas": (2, 3),
    },
    {
        "nombre": "cadena_afin600_bn254",
        "salida": "1",
        "rc": 2,
        "clasificaciones": ("vulnerable_forjable",),
        "forja": True,
        "publicas": (),
        "n_constraints": 599,
    },
)


class Fallo(Exception):
    """Una aserción de la compuerta no se cumple."""


def _sha256(ruta: Path) -> str:
    return hashlib.sha256(ruta.read_bytes()).hexdigest()


def _motor(raiz: Path) -> Path:
    raiz = raiz.resolve()
    if not (raiz / "auditoria_fp.py").is_file():
        raise Fallo("no se encontro %s" % (raiz / "auditoria_fp.py"))
    if not (raiz / "src" / "auditoria_fp").is_dir():
        raise Fallo("no se encontro el paquete en %s" % (raiz / "src"))
    return raiz


def _verificar_fixtures(fixtures: Path) -> None:
    faltan = sorted(set(FIXTURES_SHA256) - {ruta.name for ruta in
                                            fixtures.glob("*")})
    if faltan:
        raise Fallo("faltan fixtures: %s" % ", ".join(faltan))
    for nombre in sorted(FIXTURES_SHA256):
        obtenido = _sha256(fixtures / nombre)
        if obtenido != FIXTURES_SHA256[nombre]:
            raise Fallo("fixture alterado: %s (%s != %s)"
                        % (nombre, obtenido, FIXTURES_SHA256[nombre]))


def _importar_verificador(motor: Path):
    sys.path.insert(0, str(motor / "src"))
    from auditoria_fp.r1cs_binario import (  # noqa: PLC0415
        _ecuacion_constante,
        _evaluar_polinomio,
        _restriccion_a_polinomio,
        parsear_r1cs,
        parsear_wtns,
    )
    return {
        "parsear_r1cs": parsear_r1cs,
        "parsear_wtns": parsear_wtns,
        "restriccion_a_polinomio": _restriccion_a_polinomio,
        "evaluar_polinomio": _evaluar_polinomio,
        "ecuacion_constante": _ecuacion_constante,
    }


def _ejecutar(motor: Path, fixtures: Path, nombre: str, salida: str,
              forjado: Path | None):
    comando = [
        sys.executable, "-B", str(motor / "auditoria_fp.py"),
        "--auditar-r1cs", str(fixtures / ("%s.r1cs" % nombre)),
        "--sym", str(fixtures / ("%s.sym" % nombre)),
        "--wtns", str(fixtures / ("%s.wtns" % nombre)),
        "--salida", salida,
        "--json",
    ]
    if forjado is not None:
        comando.extend(["--forjar-wtns", str(forjado)])
    proceso = subprocess.run(
        comando, capture_output=True, text=True, check=False)
    if proceso.returncode not in (0, 2, 3):
        raise Fallo("%s: RC %d inesperado\nstderr: %s"
                    % (nombre, proceso.returncode, proceso.stderr.strip()))
    try:
        dictamen = json.loads(proceso.stdout)
    except json.JSONDecodeError as error:
        raise Fallo("%s: salida JSON invalida (%s)\nstdout: %r"
                    % (nombre, error, proceso.stdout[:400])) from error
    return proceso.returncode, dictamen


def _verificar_forja(verificador, nombre: str, publicas: tuple,
                     salida: str, r1cs: Path, original: Path,
                     forjado: Path, dictamen: dict) -> dict:
    """Recalcula la forja fuera del dictamen: satisfacción y frontera."""
    binario = verificador["parsear_r1cs"](r1cs.read_bytes())
    p = binario["p"]
    n_wires = binario["n_wires"]
    w_original = verificador["parsear_wtns"](original.read_bytes())["witness"]
    w_forjado = verificador["parsear_wtns"](forjado.read_bytes())["witness"]
    if len(w_forjado) != n_wires:
        raise Fallo("%s: el .wtns forjado tiene %d cables, se esperaban %d"
                    % (nombre, len(w_forjado), n_wires))
    constante = verificador["ecuacion_constante"](n_wires, p)
    generadores = [
        verificador["restriccion_a_polinomio"](restriccion, n_wires, p)
        for restriccion in binario["restricciones"]
    ]
    satisfecho = (
        verificador["evaluar_polinomio"](constante, w_forjado, p) == 0
        and all(verificador["evaluar_polinomio"](g, w_forjado, p) == 0
                for g in generadores)
    )
    if not satisfecho:
        raise Fallo("%s: el testigo forjado no satisface el .r1cs" % nombre)
    if dictamen.get("forjado_satisface_r1cs") is False:
        raise Fallo("%s: el motor declara la forja insatisfecha y la escribio"
                    % nombre)
    if w_forjado == w_original:
        raise Fallo("%s: el testigo forjado es identico al original" % nombre)
    for cable in publicas:
        if w_forjado[cable] != w_original[cable]:
            raise Fallo("%s: la variable publica %d cambio (%d -> %d)"
                        % (nombre, cable, w_original[cable],
                           w_forjado[cable]))
    cable_salida = int(salida)
    if w_forjado[cable_salida] == w_original[cable_salida]:
        raise Fallo("%s: el testigo forjado no cambia la salida %d"
                    % (nombre, cable_salida))
    return {
        "wtns_forjado_sha256": _sha256(forjado),
        "salida_original": w_original[cable_salida],
        "salida_forjada": w_forjado[cable_salida],
    }


def _comprobar_caso(verificador, motor: Path, fixtures: Path, caso: dict,
                    tmp: Path) -> dict:
    nombre = caso["nombre"]
    forjado = tmp / ("%s.forjado.wtns" % nombre) if caso["forja"] else None
    rc, dictamen = _ejecutar(motor, fixtures, nombre, caso["salida"], forjado)
    clasificacion = dictamen.get("clasificacion")
    esperados = caso["clasificaciones"]
    if clasificacion not in esperados:
        raise Fallo("%s: clasificacion %r; se esperaba %r (motivo: %r)"
                    % (nombre, clasificacion, esperados,
                       dictamen.get("motivo")))
    if rc != caso["rc"]:
        raise Fallo("%s: RC %d; se esperaba %d"
                    % (nombre, rc, caso["rc"]))
    if clasificacion == "no_decidido":
        if not dictamen.get("motivo"):
            raise Fallo("%s: no_decidido sin motivo" % nombre)
    elif dictamen.get("estado") != "decidido":
        raise Fallo("%s: clasificacion decidida con estado %r"
                    % (nombre, dictamen.get("estado")))
    if "n_constraints" in caso:
        if dictamen.get("n_constraints") != caso["n_constraints"]:
            raise Fallo("%s: n_constraints %r; se esperaba %d"
                        % (nombre, dictamen.get("n_constraints"),
                           caso["n_constraints"]))
    detalle = {
        "nombre": nombre,
        "salida": caso["salida"],
        "rc": rc,
        "clasificacion": clasificacion,
        "via": dictamen.get("via"),
        "motivo": dictamen.get("motivo"),
        "r1cs_sha256": dictamen.get("r1cs_sha256"),
    }
    if caso["forja"]:
        if forjado is None or not forjado.is_file():
            raise Fallo("%s: no se genero el .wtns forjado" % nombre)
        detalle["forja"] = _verificar_forja(
            verificador, nombre, caso["publicas"], caso["salida"],
            fixtures / ("%s.r1cs" % nombre),
            fixtures / ("%s.wtns" % nombre),
            forjado, dictamen)
    elif forjado is not None and forjado.exists():
        raise Fallo("%s: un dictamen no forjable escribio .wtns" % nombre)
    return detalle


def _comprobar_lote(motor: Path, fixtures: Path, tmp: Path) -> dict:
    """Enruta el lote completo: sin salida convencional, no se adivina.

    Los dos ``num2bits3`` solo publican ``main.in``; el lote **no** debe leer
    la entrada como salida. Degrada a ``no_decidido`` con RC 3 y un motivo
    explicito. ``less_than3`` y ``cadena_afin600`` publican ``main.out`` y se
    auditan de verdad.
    """
    entrada = tmp / "lote-in"
    salida = tmp / "lote-out"
    entrada.mkdir(parents=True, exist_ok=True)
    salida.mkdir(parents=True, exist_ok=True)
    for nombre in sorted(FIXTURES_SHA256):
        ruta = fixtures / nombre
        destino = entrada / nombre
        if not destino.exists():
            destino.write_bytes(ruta.read_bytes())
    proceso = subprocess.run(
        [sys.executable, "-B", str(motor / "auditoria_fp.py"),
         "--auditar-lote-r1cs", str(entrada),
         "--salida-dir", str(salida)],
        capture_output=True, text=True, check=False)
    if proceso.returncode not in (0, 1, 2, 3):
        raise Fallo("lote: RC %d inesperado\nstderr: %s"
                    % (proceso.returncode, proceso.stderr.strip()))
    ruta_lote = salida / "lote.json"
    if not ruta_lote.is_file():
        raise Fallo("lote: no se escribio lote.json")
    lote = json.loads(ruta_lote.read_text(encoding="utf-8"))
    if lote.get("rc") != 2:
        raise Fallo("lote: RC %r; se esperaba 2" % lote.get("rc"))
    totales = lote.get("totales") or {}
    esperados = {"total": 5, "certificados": 1, "vulnerables": 2,
                 "invalidos": 0}
    if totales != esperados:
        raise Fallo("lote: totales %r; se esperaba %r" % (totales, esperados))
    por_nombre = {ficha["nombre"]: ficha for ficha in lote["fixtures"]}
    for nombre in ("num2bits3_vulnerable_bn254",
                   "num2bits3_blindado_bn254"):
        ficha = por_nombre.get(nombre)
        if ficha is None:
            raise Fallo("lote: falta %s" % nombre)
        if (ficha["clasificacion"] != "no_decidido" or ficha["rc"] != 3):
            raise Fallo("lote: %s -> %s/RC %s; se esperaba no_decidido/RC 3"
                        % (nombre, ficha["clasificacion"], ficha["rc"]))
        if ficha.get("motivo") != "circuito_sin_salida_convencional":
            raise Fallo("lote: %s motivo %r" % (nombre, ficha.get("motivo")))
        if ficha.get("familia") != "general":
            raise Fallo("lote: %s familia %r; se esperaba general"
                        % (nombre, ficha.get("familia")))
    for nombre in ("cadena_afin600_bn254",
                   "less_than3_vulnerable_bn254"):
        ficha = por_nombre.get(nombre)
        if ficha is None or ficha["clasificacion"] != "vulnerable_forjable":
            raise Fallo("lote: %s no se audito como vulnerable" % nombre)
    blindado = por_nombre.get("less_than3_blindado_bn254")
    if blindado is None or blindado["clasificacion"] != "seguro_unico":
        raise Fallo("lote: less_than3_blindado no se audito como seguro")
    return {"rc": lote["rc"], "totales": totales,
            "no_decidido": ["num2bits3_vulnerable_bn254",
                            "num2bits3_blindado_bn254"],
            "esquema": lote.get("esquema")}


def compuerta(motor: Path, fixtures: Path = FIXTURES,
              como_json: bool = False) -> int:
    try:
        motor = _motor(motor)
        _verificar_fixtures(fixtures)
        verificador = _importar_verificador(motor)
    except Exception as error:  # noqa: BLE001 - un motor roto no da traceback
        if como_json:
            sys.stdout.write(json.dumps(
                {"compuerta": "r1cs_bn254", "fallos": [str(error)], "rc": 1},
                indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        else:
            sys.stdout.write("FALLO %s\n" % error)
        return 1
    resultados = []
    fallos = []
    lote = None
    with tempfile.TemporaryDirectory(prefix="compuerta_r1cs_") as tmp:
        for caso in CASOS:
            try:
                resultados.append(
                    _comprobar_caso(verificador, motor, fixtures, caso,
                                    Path(tmp)))
            except Fallo as error:
                fallos.append(str(error))
        try:
            lote = _comprobar_lote(motor, fixtures, Path(tmp))
        except Fallo as error:
            fallos.append(str(error))
    informe = {
        "compuerta": "r1cs_bn254",
        "motor": str(motor),
        "casos": resultados,
        "lote": lote,
        "fallos": fallos,
        "rc": 1 if fallos else 0,
    }
    if como_json:
        sys.stdout.write(json.dumps(informe, indent=2, sort_keys=True,
                                    ensure_ascii=False) + "\n")
    else:
        for detalle in resultados:
            sys.stdout.write(
                "OK  %-32s %-20s RC %d\n"
                % (detalle["nombre"], detalle["clasificacion"],
                   detalle["rc"]))
            if "forja" in detalle:
                sys.stdout.write(
                    "      forja %s -> %s (%s)\n"
                    % (detalle["forja"]["salida_original"],
                       detalle["forja"]["salida_forjada"],
                       detalle["forja"]["wtns_forjado_sha256"][:16]))
        for fallo in fallos:
            sys.stdout.write("FALLO %s\n" % fallo)
        if lote is not None:
            sys.stdout.write(
                "OK  %-32s %-20s RC %d  %d/%d certificados, %d vulnerables\n"
                % ("lote enrutado", "no_decidido en num2bits3", lote["rc"],
                   lote["totales"]["certificados"], lote["totales"]["total"],
                   lote["totales"]["vulnerables"]))
        sys.stdout.write("compuerta r1cs bn254: %d/%d casos; RC %d\n"
                         % (len(resultados), len(CASOS),
                            1 if fallos else 0))
    return 1 if fallos else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--motor", default=os.environ.get("AUDITORIA_FP_RAIZ"),
        help="directorio que contiene auditoria_fp.py (o AUDITORIA_FP_RAIZ)")
    parser.add_argument(
        "--fixtures", default=str(FIXTURES),
        help="directorio de fixtures sellados (por defecto ./fixtures)")
    parser.add_argument("--json", action="store_true",
                        help="emite el informe como JSON canonico")
    args = parser.parse_args(argv)
    if not args.motor:
        sys.stderr.write("RC 1: falta --motor (o AUDITORIA_FP_RAIZ)\n")
        return 1
    try:
        return compuerta(Path(args.motor), Path(args.fixtures), args.json)
    except Fallo as error:
        sys.stderr.write("RC 1: %s\n" % error)
        return 1


if __name__ == "__main__":
    sys.exit(main())

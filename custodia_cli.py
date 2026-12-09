#!/usr/bin/env python3
"""Despachador CLI unificado para custodia-toolkit (stdlib pura, cero float, cero reloj)."""

import importlib
import os
import sys

try:
    from . import __version__
except ImportError:
    __version__ = "0.1.0"

# (subcomando, comando_cli, nombre_modulo, pasa_prog, descripcion)
HERRAMIENTAS = (
    (
        "procedencia",
        "custodia-procedencia",
        "motor_nivel_procedencia_portable",
        False,
        "Motor portable (nu, P), raiz Merkle de 15 hojas y mutaciones M1-M3",
    ),
    (
        "citas",
        "custodia-citas",
        "auditor_citas_merkle",
        False,
        "Auditor portable de citas criptograficas en Markdown",
    ),
    (
        "deficit",
        "custodia-deficit",
        "auditor_deficit_grafo",
        True,
        "Auditor de deficit topologico en grafos (JSON)",
    ),
    (
        "capacidad",
        "custodia-capacidad",
        "auditor_capacidad_2d_m5",
        True,
        "Auditor de capacidad 2D con diccionario exacto de Apery (M5)",
    ),
    (
        "oraculo",
        "custodia-oraculo",
        "oraculo_capacidad_2d",
        True,
        "Oraculo portable de capacidad 2D (dominancia y exacta)",
    ),
    (
        "fantasma",
        "custodia-fantasma",
        "medir_fantasma",
        False,
        "Clasificador de punteros en estratos sobre arboles",
    ),
    (
        "censos",
        "custodia-censos",
        "censo_de_censos",
        False,
        "Censo consolidado determinista de N arboles",
    ),
    (
        "relacional",
        "custodia-relacional",
        "auditor_relacional_frontera",
        False,
        "Auditor relacional de frontera y saturacion por pares",
    ),
)

POR_SUBCOMANDO = {fila[0]: fila for fila in HERRAMIENTAS}


def _cargar_modulo(nombre_modulo):
    if __package__:
        return importlib.import_module("." + nombre_modulo, package=__package__)
    return importlib.import_module(nombre_modulo)


def despachar(subcomando, argv=None, prog=None):
    """Invoca el modulo original correspondiente sin alterar sus bytes."""
    _, comando_cli, nombre_modulo, pasa_prog, _ = POR_SUBCOMANDO[subcomando]
    args = list(sys.argv[1:] if argv is None else argv)
    modulo = _cargar_modulo(nombre_modulo)
    if pasa_prog:
        rc = modulo.main([prog or comando_cli] + args)
    else:
        rc = modulo.main(args)
    return 0 if rc is None else int(rc)


def main_procedencia(argv=None):
    return despachar("procedencia", argv=argv)


def main_citas(argv=None):
    return despachar("citas", argv=argv)


def main_deficit(argv=None):
    return despachar("deficit", argv=argv)


def main_capacidad(argv=None):
    return despachar("capacidad", argv=argv)


def main_oraculo(argv=None):
    return despachar("oraculo", argv=argv)


def main_fantasma(argv=None):
    return despachar("fantasma", argv=argv)


def main_censos(argv=None):
    return despachar("censos", argv=argv)


def main_relacional(argv=None):
    return despachar("relacional", argv=argv)


def _imprimir_uso(salida):
    salida.write("uso: custodia-audit [--version | --self-test | --list | <subcomando> [args...]]\n\n")
    salida.write("subcomandos:\n")
    for subcomando, comando_cli, _, _, descripcion in HERRAMIENTAS:
        salida.write("  %-12s (%-20s) %s\n" % (subcomando, comando_cli, descripcion))


def _self_test(salida=sys.stdout):
    verify_all = _cargar_modulo("verify_all")
    fallos = 0

    raiz_pkg = os.path.dirname(os.path.abspath(__file__))
    for archivo_wrapper in ("__init__.py", "custodia_cli.py"):
        ruta = os.path.join(raiz_pkg, archivo_wrapper)
        flotantes, relojes = verify_all.guarda_ast(ruta)
        if (flotantes, relojes) != (0, 0):
            fallos += 1
            salida.write(
                "WRAPPER_AST FALLA %s float=%d reloj=%d\n"
                % (archivo_wrapper, flotantes, relojes)
            )

    manifiesto = verify_all.cargar_manifiesto()
    esperados = sorted(
        nombre[:-3]
        for nombre in (manifiesto.get("herramientas") or {})
        if nombre.endswith(".py")
    )
    registrados = sorted(fila[2] for fila in HERRAMIENTAS)
    if registrados != esperados:
        fallos += 1
        salida.write(
            "COBERTURA FALLA registrados=%d esperados=%d\n"
            % (len(registrados), len(esperados))
        )

    for subcomando, _, nombre_modulo, _, _ in HERRAMIENTAS:
        try:
            modulo = _cargar_modulo(nombre_modulo)
            if not callable(getattr(modulo, "main", None)):
                fallos += 1
                salida.write("MODULO SIN MAIN %s (%s)\n" % (subcomando, nombre_modulo))
        except Exception as exc:
            fallos += 1
            salida.write("IMPORT FALLA %s: %s\n" % (nombre_modulo, exc))

    rc_verify = verify_all.self_test(salida=salida)
    if rc_verify != 0:
        fallos += 1

    if fallos:
        salida.write("CUSTODIA-AUDIT SELF-TEST FALLA fallos=%d\n" % fallos)
        return 1

    salida.write(
        "CUSTODIA-AUDIT SELF-TEST OK · version %s · wrapper_ast 0/0 · subcomandos %d/%d\n"
        % (__version__, len(HERRAMIENTAS), len(HERRAMIENTAS))
    )
    return 0


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        _imprimir_uso(sys.stderr)
        return 20
    primero = args[0]
    if primero in ("-h", "--help"):
        _imprimir_uso(sys.stdout)
        return 0
    if primero in ("-V", "--version"):
        sys.stdout.write("custodia-toolkit %s\n" % __version__)
        return 0
    if primero == "--list":
        for subcomando, comando_cli, nombre_modulo, _, _ in HERRAMIENTAS:
            sys.stdout.write("%s\t%s\t%s\n" % (subcomando, comando_cli, nombre_modulo))
        return 0
    if primero == "--self-test":
        if len(args) != 1:
            sys.stderr.write("uso: custodia-audit --self-test\n")
            return 20
        return _self_test()
    if primero == "estado":
        # H56_3 · indice de avance por actos. Vive fuera de HERRAMIENTAS a
        # proposito: no es una herramienta sellada por MANIFEST_TOOLKIT.json
        # sino un verificador del propio repositorio (git + bitacoras).
        modulo = _cargar_modulo("estado_progresivo")
        return modulo.main(args[1:])
    if primero in POR_SUBCOMANDO:
        return despachar(primero, argv=args[1:], prog="custodia-audit " + primero)
    sys.stderr.write("custodia-audit: subcomando desconocido %r\n" % (primero,))
    _imprimir_uso(sys.stderr)
    return 20


if __name__ == "__main__":
    sys.exit(main())

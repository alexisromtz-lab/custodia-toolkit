#!/usr/bin/env python3
"""verify_all.py — verificador del toolkit autonomo de custodia.

Modos:
  --self-test      digestos 9/9 vs MANIFEST_TOOLKIT.json + autonomia 8/8 (--self-test propio)
  --handoff-check  contrasta cada fila de HANDOFF_ANTIGRAVITY.md contra el frente vivo

Solo lectura sobre todo lo ajeno. Cero red, cero float, cero reloj.
"""
import ast
import hashlib
import json
import os
import re
import subprocess
import sys

RAIZ = os.path.dirname(os.path.abspath(__file__))
MANIFIESTO = os.path.join(RAIZ, "MANIFEST_TOOLKIT.json")
HANDOFF = os.path.expanduser("~/investigacion-indice-global/HANDOFF_ANTIGRAVITY.md")

# Orden estable: el del manifiesto, pero las CLIs se agrupan aparte del atlas declarativo.
NO_CLI = ("ATLAS_NIVEL_PROCEDENCIA_PORTABLE.json",)

# Guarda AST: ni medicion de reloj ni literales flotantes.
IMPORT_PROHIBIDO = ("datetime", "time")
NOMBRE_PROHIBIDO = (
    "now", "utcnow", "today", "perf_counter", "monotonic",
    "process_time", "time_ns", "strftime", "fromtimestamp",
)

FILA_HANDOFF = re.compile(r"^\|\s*`(~/[^`]+)`\s*\|\s*`([0-9a-f]{12})`\s*\|\s*(\d+)\s*\|")


def sha256(ruta):
    with open(ruta, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def cargar_manifiesto():
    with open(MANIFIESTO, encoding="utf-8") as f:
        return json.load(f)


def ejecutar(argumentos, cwd=RAIZ):
    entorno = dict(os.environ)
    entorno["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        argumentos, cwd=cwd, env=entorno, timeout=600,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def _secciones(manifiesto):
    """(seccion, nombre) de todo lo declarado: herramientas y hojas del atlas."""
    for seccion in ("herramientas", "hojas"):
        for nombre in sorted(manifiesto.get(seccion) or {}):
            yield seccion, nombre


def verificar_digestos(manifiesto):
    filas = []
    for seccion, nombre in _secciones(manifiesto):
        esperado = manifiesto[seccion][nombre]["sha256"]
        ruta = os.path.join(RAIZ, nombre)
        if not os.path.isfile(ruta):
            filas.append((seccion + "/" + nombre, "AUSENTE", esperado))
        else:
            obtenido = sha256(ruta)
            filas.append((seccion + "/" + nombre,
                          "OK" if obtenido == esperado else "MUTADO", esperado))
    return filas


def verificar_autonomia(manifiesto):
    filas = []
    for nombre in sorted(manifiesto.get("herramientas") or {}):
        if nombre in NO_CLI or not nombre.endswith(".py"):
            continue
        ruta = os.path.join(RAIZ, nombre)
        if not os.path.isfile(ruta):
            filas.append((nombre, "AUSENTE"))
            continue
        hecho = ejecutar([sys.executable, "-B", ruta, "--self-test"])
        filas.append((nombre, "RC %d" % hecho.returncode))
    return filas


def guarda_ast(ruta):
    with open(ruta, encoding="utf-8") as f:
        arbol = ast.parse(f.read(), filename=ruta)
    flotantes = 0
    relojes = 0
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Constant) and isinstance(nodo.value, float):
            flotantes += 1
        elif isinstance(nodo, ast.Import):
            relojes += sum(1 for a in nodo.names if a.name.split(".")[0] in IMPORT_PROHIBIDO)
        elif isinstance(nodo, ast.ImportFrom):
            relojes += 1 if (nodo.module or "").split(".")[0] in IMPORT_PROHIBIDO else 0
        elif isinstance(nodo, ast.Attribute) and nodo.attr in NOMBRE_PROHIBIDO:
            relojes += 1
        elif isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name):
            relojes += 1 if nodo.func.id in NOMBRE_PROHIBIDO else 0
    return flotantes, relojes


def leer_filas_handoff(texto):
    filas = []
    for linea in texto.splitlines():
        encontrado = FILA_HANDOFF.match(linea.strip())
        if encontrado:
            filas.append((encontrado.group(1), encontrado.group(2), int(encontrado.group(3))))
    return filas


def medir_frente(ruta):
    destino = os.path.expanduser(ruta)
    if not os.path.isdir(os.path.join(destino, ".git")):
        return None
    cabeza = ejecutar(["git", "rev-parse", "--short=12", "HEAD"], cwd=destino)
    sucias = ejecutar(["git", "status", "--porcelain"], cwd=destino)
    if cabeza.returncode != 0:
        return None
    return cabeza.stdout.strip(), len([l for l in sucias.stdout.splitlines() if l.strip()])


def clasificar(declarado, real):
    if real is None:
        return False
    return declarado[1] == real[0] and declarado[2] == real[1]


def handoff_check(salida=sys.stdout, handoff=None, medidor=None):
    handoff = handoff or HANDOFF
    medidor = medidor or medir_frente
    if not os.path.isfile(handoff):
        salida.write("HANDOFF_AUSENTE %s\n" % handoff)
        return 1
    with open(handoff, encoding="utf-8") as f:
        filas = leer_filas_handoff(f.read())
    if not filas:
        salida.write("HANDOFF_SIN_FILAS: el formato cambio; no se lee como cero\n")
        return 1
    desfasadas = 0
    for declarado in filas:
        real = medidor(declarado[0])
        if clasificar(declarado, real):
            salida.write("ALINEADO  %-46s %s/%d\n" % (declarado[0], declarado[1], declarado[2]))
        else:
            desfasadas += 1
            if real is None:
                vivo = "NO_GIT"
            else:
                vivo = "%s/%d" % real
            salida.write(
                "DESFASADO %-46s declarado=%s/%d actual=%s\n"
                % (declarado[0], declarado[1], declarado[2], vivo)
            )
    if desfasadas:
        salida.write("VEREDICTO: DESFASADO filas=%d/%d · re-mide antes de confiar\n"
                     % (desfasadas, len(filas)))
        return 1
    salida.write("VEREDICTO: ALINEADO filas=%d/%d\n" % (len(filas), len(filas)))
    return 0


def self_test(salida=sys.stdout):
    fallos = 0
    flotantes, relojes = guarda_ast(os.path.abspath(__file__))
    if (flotantes, relojes) != (0, 0):
        fallos += 1
        salida.write("GUARDA_AST FALLA float=%d reloj=%d\n" % (flotantes, relojes))
    manifiesto = cargar_manifiesto()
    digestos = verificar_digestos(manifiesto)
    malos = [f for f in digestos if f[1] != "OK"]
    for nombre, estado, _ in malos:
        fallos += 1
        salida.write("DIGESTO %s %s\n" % (estado, nombre))
    autonomia = verificar_autonomia(manifiesto)
    caidos = [f for f in autonomia if f[1] != "RC 0"]
    for nombre, estado in caidos:
        fallos += 1
        salida.write("AUTONOMIA %s %s\n" % (estado, nombre))
    sintetico = "\n".join([
        "| ruta | HEAD | sucias | estado |",
        "|---|---|---|---|",
        "| `~/frente-uno` | `aaaaaaaaaaaa` | 0 | QUIETO |",
        "| `~/frente-dos` | `bbbbbbbbbbbb` | 3 | PENDIENTE |",
        "| `~/frente-tres` | `cccccccccccc` | 1 | PENDIENTE |",
    ])
    casos = leer_filas_handoff(sintetico)
    if casos != [("~/frente-uno", "aaaaaaaaaaaa", 0),
                 ("~/frente-dos", "bbbbbbbbbbbb", 3),
                 ("~/frente-tres", "cccccccccccc", 1)]:
        fallos += 1
        salida.write("PARSER FALLA filas=%d\n" % len(casos))
    pruebas = [
        (clasificar(("~/x", "aaaaaaaaaaaa", 0), ("aaaaaaaaaaaa", 0)), True, "alineado"),
        (clasificar(("~/x", "aaaaaaaaaaaa", 0), ("dddddddddddd", 0)), False, "head_movido"),
        (clasificar(("~/x", "aaaaaaaaaaaa", 0), ("aaaaaaaaaaaa", 2)), False, "sucias_nuevas"),
        (clasificar(("~/x", "aaaaaaaaaaaa", 0), None), False, "no_git"),
    ]
    for obtenido, esperado, etiqueta in pruebas:
        if obtenido != esperado:
            fallos += 1
            salida.write("CLASIFICADOR FALLA %s\n" % etiqueta)
    if fallos:
        salida.write("SELF-TEST FALLA fallos=%d\n" % fallos)
        return 1
    salida.write(
        "SELF-TEST OK · guarda_ast 0/0 · digestos %d/%d · autonomia %d/%d · hojas %d · raiz %s"
        " · handoff 3 filas · 4 casos\n"
        % (len(digestos), len(digestos), len(autonomia), len(autonomia),
           len(manifiesto.get("hojas") or {}),
           (manifiesto.get("raiz_merkle_esperada") or "NO_MEDIDA")[:16])
    )
    return 0


def main(argumentos):
    if argumentos == ["--self-test"]:
        return self_test()
    if argumentos == ["--handoff-check"]:
        return handoff_check()
    sys.stderr.write("uso: verify_all.py --self-test | --handoff-check\n")
    return 20


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

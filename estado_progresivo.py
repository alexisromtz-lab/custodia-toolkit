#!/usr/bin/env python3
"""Indice determinista del avance por actos (H56_3).

Construye `ESTADO_PROGRESIVO_ACTOS.json` a partir de dos fuentes
verificables: el historial de git (un commit por acto con asunto
`Acto N: ...`) y los sellos `h16` que las bitacoras declaran en su
seccion `## Sello`. Nada se escribe a mano: si una fuente cambia, el
indice deja de verificar.

Stdlib pura, cero red, cero `float`, cero reloj: la fecha de cada acto
se toma del propio commit (`%cs`), nunca del sistema.
"""

import hashlib
import json
import os
import re
import subprocess
import sys

ESQUEMA = "estado-progresivo-v1"
ARCHIVO = "ESTADO_PROGRESIVO_ACTOS.json"

RE_ASUNTO = re.compile(r"^Acto (\d+): (.+)$")
RE_CABECERA = re.compile(
    r"^#{1,3} (?:[0-9]{4}-[0-9]{2}-[0-9]{2} · )?Acto (\d+)\b")
RE_DESPUES = re.compile(r"despu[eé]s `([0-9a-f]{16})`")
RE_ANTES = re.compile(r"antes `([0-9a-f]{16})`")
RE_H16 = re.compile(r"^[0-9a-f]{16}$")
RE_COMMIT = re.compile(r"^[0-9a-f]{12}$")


def _ejecutar(raiz, *argumentos):
    proceso = subprocess.run(
        ["git"] + list(argumentos),
        cwd=raiz,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return proceso.returncode, proceso.stdout.decode("utf-8", "replace")


def leer_commits(raiz):
    """Un registro por commit con asunto `Acto N: ...`, del mas viejo al mas nuevo."""
    rc, salida = _ejecutar(
        raiz, "log", "--reverse", "--format=%H%x1f%cs%x1f%s"
    )
    if rc != 0:
        raise RuntimeError("git log falla rc=%d" % rc)
    filas = []
    for linea in salida.splitlines():
        partes = linea.split("\x1f")
        if len(partes) != 3:
            continue
        completo, fecha, asunto = partes
        encontrado = RE_ASUNTO.match(asunto)
        if not encontrado:
            continue
        filas.append({
            "acto": int(encontrado.group(1)),
            "commit": completo[:12],
            "asunto": asunto,
            "fecha": fecha,
        })
    return filas


def leer_sellos(raiz):
    """{acto: {"antes": h16|None, "despues": h16|None, "bitacora": ruta}}."""
    sellos = {}
    carpeta = os.path.join(raiz, "journal")
    if not os.path.isdir(carpeta):
        return sellos
    for nombre in sorted(os.listdir(carpeta)):
        if not nombre.endswith(".md"):
            continue
        ruta = os.path.join("journal", nombre)
        with open(os.path.join(carpeta, nombre), encoding="utf-8") as f:
            actual = None
            for linea in f:
                cabecera = RE_CABECERA.match(linea)
                if cabecera:
                    actual = int(cabecera.group(1))
                    registro = sellos.setdefault(
                        actual, {"antes": None, "despues": None,
                                 "bitacora": ruta})
                    registro["bitacora"] = ruta
                    continue
                if actual is None:
                    continue
                registro = sellos[actual]
                antes = RE_ANTES.search(linea)
                if antes and registro["antes"] is None:
                    registro["antes"] = antes.group(1)
                despues = RE_DESPUES.search(linea)
                if despues and registro["despues"] is None:
                    registro["despues"] = despues.group(1)
    return sellos


def construir(raiz):
    """Documento del indice, sin `huella`."""
    sellos = leer_sellos(raiz)
    actos = []
    for fila in leer_commits(raiz):
        sello = sellos.get(fila["acto"]) or {}
        actos.append({
            "acto": fila["acto"],
            "commit": fila["commit"],
            "asunto": fila["asunto"],
            "fecha": fila["fecha"],
            "bitacora": sello.get("bitacora"),
            "h16": sello.get("despues"),
            "h16_antes": sello.get("antes"),
        })
    documento = {
        "esquema": ESQUEMA,
        "commits": len(actos),
        "primer_acto": actos[0]["acto"] if actos else None,
        "ultimo_acto": actos[-1]["acto"] if actos else None,
        "actos": actos,
    }
    documento["huella"] = calcular_huella(documento)
    return documento


def json_canonico(documento):
    return json.dumps(documento, sort_keys=True, indent=1,
                      ensure_ascii=True) + "\n"


def calcular_huella(documento):
    copia = {clave: valor for clave, valor in documento.items()
             if clave != "huella"}
    texto = json.dumps(copia, sort_keys=True, indent=1, ensure_ascii=True)
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _hay_flotante(valor):
    if isinstance(valor, float):
        return True
    if isinstance(valor, dict):
        return any(_hay_flotante(clave) or _hay_flotante(dato)
                   for clave, dato in valor.items())
    if isinstance(valor, (list, tuple)):
        return any(_hay_flotante(dato) for dato in valor)
    return False


def _hay_ruta_absoluta(valor):
    if isinstance(valor, str):
        return valor.startswith("/Users/") or valor.startswith("/home/")
    if isinstance(valor, dict):
        return any(_hay_ruta_absoluta(dato) for dato in valor.values())
    if isinstance(valor, (list, tuple)):
        return any(_hay_ruta_absoluta(dato) for dato in valor)
    return False


def verificar(documento, raiz="."):
    """Lista de problemas; vacia si el indice es fiel a git y a la bitacora."""
    problemas = []
    if documento.get("esquema") != ESQUEMA:
        problemas.append("esquema %r != %s" % (documento.get("esquema"),
                                               ESQUEMA))
    declarada = documento.get("huella")
    if declarada != calcular_huella(documento):
        problemas.append("huella divergente")
    texto = json_canonico(documento)
    if texto != json_canonico(json.loads(texto)):
        problemas.append("json no canonico")
    if _hay_flotante(documento):
        problemas.append("flotante en el indice")
    if _hay_ruta_absoluta(documento):
        problemas.append("ruta absoluta en el indice")
    actos = documento.get("actos")
    if not isinstance(actos, list) or not actos:
        return problemas + ["sin actos"]

    numeros = [fila.get("acto") for fila in actos]
    if numeros != sorted(numeros):
        problemas.append("actos fuera de orden")
    if numeros and set(numeros) != set(range(numeros[0], numeros[-1] + 1)):
        problemas.append("actos no contiguos")
    if documento.get("commits") != len(actos):
        problemas.append("commits %r != %d" % (documento.get("commits"),
                                               len(actos)))
    if documento.get("primer_acto") != numeros[0]:
        problemas.append("primer_acto divergente")
    if documento.get("ultimo_acto") != numeros[-1]:
        problemas.append("ultimo_acto divergente")

    reales = {fila["commit"]: fila["asunto"] for fila in leer_commits(raiz)}
    sellos = leer_sellos(raiz)
    previo = None
    for fila in actos:
        commit = fila.get("commit")
        asunto = fila.get("asunto")
        if not isinstance(commit, str) or not RE_COMMIT.match(commit):
            problemas.append("acto %r: commit invalido %r"
                             % (fila.get("acto"), commit))
        elif commit not in reales:
            problemas.append("acto %r: commit %s inexistente"
                             % (fila.get("acto"), commit))
        elif reales[commit] != asunto:
            problemas.append("acto %r: asunto divergente" % (fila.get("acto"),))
        sello = sellos.get(fila.get("acto")) or {}
        if fila.get("h16") != sello.get("despues"):
            problemas.append("acto %r: h16 divergente de la bitacora"
                             % (fila.get("acto"),))
        if fila.get("h16_antes") != sello.get("antes"):
            problemas.append("acto %r: h16_antes divergente"
                             % (fila.get("acto"),))
        if fila.get("bitacora") != sello.get("bitacora"):
            problemas.append("acto %r: bitacora divergente"
                             % (fila.get("acto"),))
        for clave in ("h16", "h16_antes"):
            valor = fila.get(clave)
            if valor is not None and not RE_H16.match(valor):
                problemas.append("acto %r: %s invalido"
                                 % (fila.get("acto"), clave))
        if previo is not None and fila.get("h16_antes") is not None \
                and previo.get("h16") is not None \
                and fila["h16_antes"] != previo["h16"]:
            problemas.append("cadena rota entre actos %r y %r"
                             % (previo.get("acto"), fila.get("acto")))
        previo = fila
    return problemas


def escribir(documento, raiz=".", destino=None):
    ruta = destino or os.path.join(raiz, ARCHIVO)
    with open(ruta, "w", encoding="utf-8", newline="\n") as f:
        f.write(json_canonico(documento))
    return ruta


def cargar(raiz=".", destino=None):
    ruta = destino or os.path.join(raiz, ARCHIVO)
    with open(ruta, encoding="utf-8") as f:
        return json.load(f)


def main(argv=None, raiz=None):
    argumentos = list(sys.argv[1:] if argv is None else argv)
    raiz = raiz or os.path.dirname(os.path.abspath(__file__))
    if argumentos in ([], ["--verificar"]):
        try:
            documento = cargar(raiz)
        except OSError as exc:
            sys.stderr.write("ESTADO FALLA no se puede leer %s: %s\n"
                             % (ARCHIVO, exc))
            return 1
        problemas = verificar(documento, raiz)
        if problemas:
            for problema in problemas:
                sys.stderr.write("ESTADO FALLA %s\n" % problema)
            return 1
        sys.stdout.write(
            "ESTADO OK · actos %d-%d · commits %d · h16 declarados %d · huella %s\n"
            % (documento["primer_acto"], documento["ultimo_acto"],
               documento["commits"],
               sum(1 for fila in documento["actos"] if fila["h16"]),
               documento["huella"][:16]))
        return 0
    if argumentos == ["--escribir"]:
        documento = construir(raiz)
        ruta = escribir(documento, raiz)
        problemas = verificar(documento, raiz)
        if problemas:
            for problema in problemas:
                sys.stderr.write("ESTADO FALLA %s\n" % problema)
            return 1
        sys.stdout.write(
            "ESTADO ESCRITO %s · actos %d-%d · commits %d · huella %s\n"
            % (os.path.basename(ruta), documento["primer_acto"],
               documento["ultimo_acto"], documento["commits"],
               documento["huella"][:16]))
        return 0
    if argumentos and argumentos[0] == "--json":
        documento = cargar(raiz)
        sys.stdout.write(json_canonico(documento))
        return 0
    if len(argumentos) == 2 and argumentos[0] == "--ultimos":
        try:
            cuantos = int(argumentos[1])
        except ValueError:
            cuantos = 0
        if cuantos <= 0:
            sys.stderr.write("uso: estado --ultimos N (N entero positivo)\n")
            return 20
        documento = cargar(raiz)
        for fila in documento["actos"][-cuantos:]:
            sys.stdout.write("%3d  %s  %s\n"
                             % (fila["acto"], fila["commit"],
                                fila["asunto"]))
        return 0
    sys.stderr.write("uso: estado [--verificar | --escribir | --json |"
                     " --ultimos N]\n")
    return 20


if __name__ == "__main__":
    sys.exit(main())

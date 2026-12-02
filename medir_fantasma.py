#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""medir_fantasma.py — clasifica punteros en cuatro estratos medibles.

    INTERIOR     existe en el árbol de trabajo del sujeto                    RC 0
    RESUCITABLE  no existe, pero el objeto sigue en el commit padre del
                 borrado que la historia registra                           RC 0
    AJENO        no vive en el sujeto: existe en otro ODB declarado          RC 2
    SIN_OBJETO   ni en el árbol, ni en la historia, ni en un ODB ajeno       RC 2

Uso: `--raiz DIR` con `--puntero` (repetible) o `--punteros-file`, `--json`,
`--self-test`. Sólo lectura (git log --diff-filter=D, git cat-file -e); cero
red. Un `git gc --prune` sobre un RESUCITABLE lo degrada a SIN_OBJETO.
"""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

RC_CONFORME = 0
RC_PERDIDO = 2
RC_ARGUMENTOS = 20


def git(raiz, argumentos):
    """Ejecuta git sin paginador y sin escribir: (rc, salida)."""
    try:
        proceso = subprocess.run(["git", "--no-pager"] + argumentos, cwd=str(raiz),
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return 128, ""
    return proceso.returncode, proceso.stdout.decode("utf-8", "replace").strip()


def resucitable_en(raiz, ruta):
    """Commit que borró la ruta, si el objeto sigue vivo en su padre."""
    rc, commit = git(raiz, ["log", "--all", "--format=%H", "--diff-filter=D",
                            "-1", "--", ruta])
    if rc != 0 or len(commit) != 40:
        return ""
    rc_padre, _ = git(raiz, ["cat-file", "-e", commit + "^:" + ruta])
    return commit if rc_padre == 0 else ""


def clasificar(raiz, ruta, ajenos=()):
    """Estrato de una ruta; el detalle es el commit padre o el ODB ajeno."""
    if (Path(raiz) / ruta).exists():
        return "INTERIOR", ""
    for ajeno in ajenos:
        if (Path(ajeno) / ruta).exists() or resucitable_en(ajeno, ruta):
            return "AJENO", str(ajeno)
    commit = resucitable_en(raiz, ruta)
    return ("RESUCITABLE", commit) if commit else ("SIN_OBJETO", "")


def censo(raiz, punteros, ajenos=()):
    filas = []
    for ruta in punteros:
        estrato, detalle = clasificar(raiz, ruta, ajenos)
        filas.append({"puntero": ruta, "estrato": estrato, "detalle": detalle})
    return filas


def perdidos(filas):
    return [f for f in filas if f["estrato"] in ("SIN_OBJETO", "AJENO")]


def leer_punteros(argumentos):
    punteros = list(argumentos.puntero or [])
    if argumentos.punteros_file:
        texto = Path(argumentos.punteros_file).read_text(encoding="utf-8")
        punteros += [linea.strip() for linea in texto.splitlines()
                     if linea.strip() and not linea.startswith("#")]
    return punteros


def cmd_medir(argumentos):
    punteros = leer_punteros(argumentos)
    if not punteros:
        print("argumentos: falta --puntero o --punteros-file")
        return RC_ARGUMENTOS
    if not (Path(argumentos.raiz) / ".git").exists():
        print(f"NO_MEDIDO: {argumentos.raiz} no es un árbol git con .git")
        return RC_PERDIDO
    filas = censo(argumentos.raiz, punteros, argumentos.ajeno or [])
    resumen = {estrato: sum(1 for f in filas if f["estrato"] == estrato)
               for estrato in ("INTERIOR", "RESUCITABLE", "AJENO", "SIN_OBJETO")}
    if argumentos.json:
        print(json.dumps({"raiz": str(Path(argumentos.raiz).resolve()),
                          "filas": filas, "resumen": resumen},
                         ensure_ascii=False, indent=2, sort_keys=True))
    else:
        for fila in filas:
            print(f"{fila['estrato']:<11} {fila['puntero']}"
                  + (f"  ·  {fila['detalle']}" if fila["detalle"] else ""))
        print("RESUMEN " + " · ".join(f"{k} {v}" for k, v in resumen.items()))
    return RC_CONFORME if not perdidos(filas) else RC_PERDIDO


def self_test():
    """Un repo de usar y tirar: alta, borrado y ausencia; más un ODB ajeno."""
    with tempfile.TemporaryDirectory(prefix="fantasma-") as temporal:
        sujeto, ajeno = Path(temporal) / "sujeto", Path(temporal) / "ajeno"
        identidad = ["-c", "user.name=gate", "-c", "user.email=gate@platino.test"]
        for raiz in (sujeto, ajeno):
            raiz.mkdir()
            git(raiz, ["init", "-q"])
        (sujeto / "vivo.txt").write_text("vivo\n", encoding="utf-8")
        (sujeto / "borrado.txt").write_text("borrado\n", encoding="utf-8")
        (ajeno / "extrano.txt").write_text("ajeno\n", encoding="utf-8")
        for raiz in (sujeto, ajeno):
            git(raiz, identidad + ["add", "-A"])
            git(raiz, identidad + ["commit", "-q", "-m", "alta"])
        git(sujeto, ["rm", "-q", "borrado.txt"])
        git(sujeto, identidad + ["commit", "-q", "-m", "baja"])
        filas = censo(sujeto, ["vivo.txt", "borrado.txt", "ausente.txt", "extrano.txt"],
                      [ajeno])
        medido = {f["puntero"]: f["estrato"] for f in filas}
        commit = [f["detalle"] for f in filas if f["puntero"] == "borrado.txt"][0]
        pruebas = (
            ("interior", medido["vivo.txt"] == "INTERIOR", medido["vivo.txt"]),
            ("resucitable", medido["borrado.txt"] == "RESUCITABLE"
             and len(commit) == 40, f"{medido['borrado.txt']} {commit[:12]}"),
            ("sin_objeto", medido["ausente.txt"] == "SIN_OBJETO", medido["ausente.txt"]),
            ("ajeno", medido["extrano.txt"] == "AJENO", medido["extrano.txt"]),
            ("rc_2_con_perdidos", len(perdidos(filas)) == 2, str(len(perdidos(filas)))),
        )
        for nombre, ok, detalle in pruebas:
            print(f"{'VERDE' if ok else 'ROJO '} {nombre:<16} {detalle}")
        return 0 if all(ok for _, ok, _ in pruebas) else 1


def main(argv=None):
    analizador = argparse.ArgumentParser(description="Clasifica punteros en estratos")
    analizador.add_argument("--raiz", default=".")
    analizador.add_argument("--puntero", action="append")
    analizador.add_argument("--punteros-file")
    analizador.add_argument("--ajeno", action="append")
    analizador.add_argument("--json", action="store_true")
    analizador.add_argument("--self-test", action="store_true")
    argumentos = analizador.parse_args(argv)
    if argumentos.self_test:
        return self_test()
    return cmd_medir(argumentos)


if __name__ == "__main__":
    sys.exit(main())

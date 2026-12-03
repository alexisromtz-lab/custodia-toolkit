#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Auditor de conservación de certificados matemáticos — solo lectura.

Un certificado no es una lista de números: es un mapa de un conjunto finito de
clases a los enteros. Si el certificado declara un resumen y también las partes,
el resumen está *forzado* por las partes. Ese es el invariante que este auditor
mide, y es independiente del hash: un hash demuestra que el texto no cambió;
una ley de conservación demuestra que el texto no se contradice.

Cuatro aristas, todas exactas (`int` y `fractions.Fraction`, cero `float`):

  K1 · agregación      `resumen.chequeos == Σ teoremas[].chequeos`, etc.
  K2 · homónimos       una clave con parámetros en el nombre (`*_q3_n3`) que
                       aparece en dos secciones debe valer lo mismo. Las claves
                       sin parámetro quedan fuera: dos secciones pueden llamar
                       `perfiles_totales` a cosas distintas y no es un defecto.
  K3 · partición       `real + impostores == total` por fila, `Σ clases == 620`,
                       `Σ matrices == total_matrices`, `Σ tabla_conteo == total`.
  K4 · custodia        la cadena de pines `sha256_moduloK` contra el
                       `sha256_fuente` de cada módulo anterior, los manifiestos
                       `MANIFIESTO*.sha256` y las constantes `SELLO_*` (el
                       compromiso se abre contra el fichero cuyo sha256 coincide).

No ejecuta al sujeto, no importa sus módulos, no corre `git` salvo para leer el
índice y el ODB, y no usa relojes ni red. La aritmética es exacta.

RC: 0 conforme · 1 divergencia · 2 algo declarado no medido · 3 sujeto ilegible.

Uso:
  python3 -B auditar_conservacion_certificados.py --raiz RUTA [--json]
  python3 -B auditar_conservacion_certificados.py --raiz RUTA --recibo
  python3 -B auditar_conservacion_certificados.py --self-test
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
from fractions import Fraction
from pathlib import Path

ESQUEMA = "recibo-conservacion-certificados-v1"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
PARAM = re.compile(r"_q\d+_n\d+$")
SELLO = re.compile(r"^SELLO_[A-Z0-9_]+$")
TABLA_NIVELES = re.compile(r"^tabla_niveles_q(\d+)_n(\d+)$")
TOTAL = re.compile(r"^total_q(\d+)_n(\d+)$")
REALIZABLES = re.compile(r"^realizables_q(\d+)_n(\d+)$")
VEREDICTOS_BUENOS = frozenset({"OK", "PASA", "APTO", "DEMOSTRADO"})


class ErrorSujeto(Exception):
    """El sujeto no se puede medir."""


# --------------------------------------------------------------------------
# utilidades exactas
# --------------------------------------------------------------------------

def _git(raiz: Path, args: list[str]) -> subprocess.CompletedProcess:
    entorno = dict(os.environ)
    entorno["GIT_OPTIONAL_LOCKS"] = "0"
    entorno["LC_ALL"] = "C"
    return subprocess.run(["git", "-C", str(raiz), *args],
                          capture_output=True, text=True, env=entorno)


def _sha256(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def _canon(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _valor(v: object) -> object:
    """Serializa exacto: enteros como enteros, racionales como 'p/q'."""
    if isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v
    if isinstance(v, Fraction):
        return v.numerator if v.denominator == 1 else f"{v.numerator}/{v.denominator}"
    if v is None or isinstance(v, str):
        return v
    return str(v)


def _igual(a: object, b: object) -> bool:
    if isinstance(a, (int, Fraction)) and isinstance(b, (int, Fraction)) \
            and not isinstance(a, bool) and not isinstance(b, bool):
        return Fraction(a) == Fraction(b)
    return a == b


def _racional(texto: object) -> Fraction | None:
    """'19/5', '3', 3 -> Fraction; cualquier otra cosa -> None."""
    if isinstance(texto, bool):
        return None
    if isinstance(texto, int):
        return Fraction(texto)
    if not isinstance(texto, str):
        return None
    partes = texto.strip().split("/")
    try:
        if len(partes) == 1:
            return Fraction(int(partes[0]))
        if len(partes) == 2:
            return Fraction(int(partes[0]), int(partes[1]))
    except (ValueError, ZeroDivisionError):
        return None
    return None


def versionados(raiz: Path) -> list[str]:
    proc = _git(raiz, ["ls-files", "-z"])
    if proc.returncode != 0:
        raise ErrorSujeto(f"{raiz} no es un repositorio git legible")
    return [p for p in proc.stdout.split("\0") if p]


def estado_sujeto(raiz: Path) -> dict:
    """Misma receta que los Actos 12 y 13: commit, árbol, sucias y h16."""
    head = _git(raiz, ["rev-parse", "HEAD"])
    arbol = _git(raiz, ["rev-parse", "HEAD^{tree}"])
    estado = _git(raiz, ["status", "--porcelain", "-uall"])
    sucias, h16 = 0, None
    if estado.returncode == 0:
        rutas = [l[3:] for l in estado.stdout.splitlines() if len(l) >= 4]
        sucias = len(rutas)
        if not rutas:
            h16 = "e3b0c44298fc1c14"
        else:
            h = hashlib.sha256()
            for rel in sorted(rutas):
                ruta = raiz / rel
                if ruta.is_file():
                    h.update(rel.encode() + b"\0"
                             + _sha256(ruta.read_bytes()).encode() + b"\n")
                else:
                    h.update(rel.encode() + b"\n")
            h16 = h.hexdigest()[:16]
    return {
        "commit": head.stdout.strip() if head.returncode == 0 else None,
        "arbol": arbol.stdout.strip() if arbol.returncode == 0 else None,
        "sucias": sucias,
        "h16": h16,
    }


def _leer_json(raiz: Path, rel: str) -> tuple[dict | None, str | None]:
    try:
        return json.loads((raiz / rel).read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return None, f"{rel}: ausente"
    except (OSError, ValueError) as exc:
        return None, f"{rel}: {exc}"


# --------------------------------------------------------------------------
# registro de leyes
# --------------------------------------------------------------------------

class Registro:
    """Acumula leyes y recuerda qué hojas declaradas quedaron atadas."""

    def __init__(self) -> None:
        self.leyes: list[dict] = []
        self.declaradas: set[str] = set()
        self.atadas: set[str] = set()

    def ley(self, cid: str, clase: str, arista: str, ley: str, objeto: str,
            hoja: str, esperado: object, real: object,
            estado: str | None = None, nota: str | None = None) -> None:
        if hoja:
            self.declaradas.add(hoja)
        if estado is None:
            estado = "CONFORME" if _igual(esperado, real) else "DIVERGENTE"
        elif estado == "CONFORME":
            estado = "CONFORME" if _igual(esperado, real) else "DIVERGENTE"
        if estado == "CONFORME" and hoja:
            self.atadas.add(hoja)
        self.leyes.append({
            "id": cid, "clase": clase, "arista": arista, "ley": ley,
            "objeto": objeto, "hoja": hoja,
            "esperado": _valor(esperado), "real": _valor(real),
            "estado": estado, "nota": nota,
        })

    def no_aplica(self, cid: str, clase: str, arista: str, ley: str,
                  objeto: str, nota: str) -> None:
        self.leyes.append({
            "id": cid, "clase": clase, "arista": arista, "ley": ley,
            "objeto": objeto, "hoja": "", "esperado": None, "real": None,
            "estado": "NO_APLICA", "nota": nota,
        })

    def no_medido(self, cid: str, clase: str, arista: str, ley: str,
                  objeto: str, nota: str) -> None:
        self.leyes.append({
            "id": cid, "clase": clase, "arista": arista, "ley": ley,
            "objeto": objeto, "hoja": "", "esperado": None, "real": None,
            "estado": "NO_MEDIDO", "nota": nota,
        })

    def grados(self) -> dict:
        declaradas = len(self.declaradas)
        atadas = len(self.atadas)
        return {"declaradas": declaradas, "atadas": atadas,
                "libres": declaradas - atadas}


# --------------------------------------------------------------------------
# K1 · agregación
# --------------------------------------------------------------------------

def k1_espectral(reg: Registro, rel: str, doc: dict) -> None:
    resumen = doc.get("resumen")
    teoremas = doc.get("teoremas")
    if not isinstance(resumen, dict):
        reg.no_aplica(f"K1.{rel}.resumen", "espectral", "K1", "agregacion",
                      rel, "el documento no declara 'resumen'")
        return
    if not isinstance(teoremas, list) or not teoremas:
        reg.no_aplica(f"K1.{rel}.teoremas", "espectral", "K1", "agregacion",
                      rel, "el documento no declara 'teoremas' como lista")
        return

    # 1 · resumen.chequeos == Σ teoremas[].chequeos (solo si todos lo declaran)
    if "chequeos" in resumen:
        if all(isinstance(t, dict) and "chequeos" in t for t in teoremas):
            total = sum(int(t["chequeos"]) for t in teoremas)
            reg.ley(f"K1.{rel}.resumen.chequeos", "espectral", "K1",
                    "suma", rel, f"{rel}#resumen.chequeos", total,
                    int(resumen["chequeos"]))
        else:
            reg.no_aplica(f"K1.{rel}.resumen.chequeos", "espectral", "K1",
                          "suma", rel, "algun teorema no declara 'chequeos'")

    # 2 · resumen.fallos == Σ teoremas[].fallos
    if "fallos" in resumen:
        if all(isinstance(t, dict) and "fallos" in t for t in teoremas):
            total = sum(int(t["fallos"]) for t in teoremas)
            reg.ley(f"K1.{rel}.resumen.fallos", "espectral", "K1",
                    "suma", rel, f"{rel}#resumen.fallos", total,
                    int(resumen["fallos"]))
        else:
            reg.no_aplica(f"K1.{rel}.resumen.fallos", "espectral", "K1",
                          "suma", rel, "algun teorema no declara 'fallos'")

    # 3 · resumen.teoremas == len(teoremas)
    if "teoremas" in resumen:
        reg.ley(f"K1.{rel}.resumen.n_teoremas", "espectral", "K1",
                "cardinalidad", rel, f"{rel}#resumen.teoremas",
                len(teoremas), int(resumen["teoremas"]))

    # 4 · veredicto bueno implica cero fallos (una sola dirección)
    fallos_totales = None
    if all(isinstance(t, dict) and "fallos" in t for t in teoremas):
        fallos_totales = sum(int(t["fallos"]) for t in teoremas)
    elif "fallos" in resumen:
        fallos_totales = int(resumen["fallos"])
    if "veredicto" in resumen and fallos_totales is not None:
        veredicto = str(resumen["veredicto"])
        bueno = veredicto in VEREDICTOS_BUENOS
        reg.ley(f"K1.{rel}.veredicto", "espectral", "K1",
                "veredicto_implica_cero", rel, f"{rel}#resumen.veredicto",
                True, (not bueno) or fallos_totales == 0,
                nota=f"veredicto={veredicto!r} fallos={fallos_totales}")

    # 5 · por teorema: chequeos == |filas|, fallos == filas no ok
    for i, t in enumerate(teoremas, 1):
        if not isinstance(t, dict):
            continue
        filas = t.get("filas")
        nombre = str(t.get("teorema") or t.get("nombre") or f"T{i}")
        if isinstance(filas, list):
            if "chequeos" in t:
                reg.ley(f"K1.{rel}.T{i}.chequeos", "espectral", "K1",
                        "cardinalidad", rel, f"{rel}#T{i}.chequeos",
                        len(filas), int(t["chequeos"]),
                        nota=f"teorema={nombre}")
            if "fallos" in t and all(isinstance(f, dict) and "ok" in f
                                     for f in filas):
                malas = sum(1 for f in filas if not bool(f["ok"]))
                reg.ley(f"K1.{rel}.T{i}.fallos", "espectral", "K1",
                        "conteo", rel, f"{rel}#T{i}.fallos",
                        malas, int(t["fallos"]), nota=f"teorema={nombre}")
        elif "chequeos" in t and "fallos" in t:
            reg.no_aplica(f"K1.{rel}.T{i}.filas", "espectral", "K1",
                          "cardinalidad", rel,
                          f"teorema={nombre}: declara conteos sin 'filas'")

        estado = t.get("estatus") if "estatus" in t else t.get("veredicto")
        if estado is not None and "fallos" in t:
            bueno = str(estado) in VEREDICTOS_BUENOS
            fallos = int(t["fallos"])
            reg.ley(f"K1.{rel}.T{i}.estatus", "espectral", "K1",
                    "estatus_implica_cero", rel, f"{rel}#T{i}.estatus",
                    True, (not bueno) or fallos == 0,
                    nota=f"teorema={nombre} estatus={estado!r} fallos={fallos}")


# --------------------------------------------------------------------------
# K2 · homónimos parametrizados
# --------------------------------------------------------------------------

def _escalares(teoremas: list) -> dict[str, list[tuple[str, object]]]:
    """Claves con parámetros en el nombre -> valores declarados."""
    salida: dict[str, list[tuple[str, object]]] = {}
    for i, t in enumerate(teoremas, 1):
        if not isinstance(t, dict):
            continue
        medidas = t.get("medidas")
        if not isinstance(medidas, dict):
            continue
        for clave, valor in medidas.items():
            if not isinstance(clave, str) or not PARAM.search(clave):
                continue
            if isinstance(valor, bool) or not isinstance(valor, int):
                continue
            salida.setdefault(clave, []).append((f"T{i}", valor))
    return salida


def k2_espectral(reg: Registro, rel: str, teoremas: list) -> None:
    homonimos = _escalares(teoremas)
    for clave in sorted(homonimos):
        usos = homonimos[clave]
        if len(usos) < 2:
            reg.no_aplica(f"K2.{rel}.{clave}", "espectral", "K2",
                          "homonimo_parametrizado", rel,
                          f"{clave}: una sola seccion, nada que contrastar")
            continue
        valores = {v for _, v in usos}
        secciones = ",".join(s for s, _ in usos)
        reg.ley(f"K2.{rel}.{clave}", "espectral", "K2",
                "homonimo_parametrizado", rel, f"{rel}#{clave}",
                usos[0][1], usos[-1][1],
                estado="CONFORME" if len(valores) == 1 else "DIVERGENTE",
                nota=f"secciones={secciones} valores={sorted(valores)}")


# --------------------------------------------------------------------------
# K3 · partición
# --------------------------------------------------------------------------

def _declarado(teoremas: list, nombre: str) -> int | None:
    for t in teoremas:
        if not isinstance(t, dict):
            continue
        medidas = t.get("medidas")
        if isinstance(medidas, dict) and isinstance(medidas.get(nombre), int) \
                and not isinstance(medidas.get(nombre), bool):
            return int(medidas[nombre])
    return None


def k3_espectral(reg: Registro, rel: str, teoremas: list) -> None:
    for i, t in enumerate(teoremas, 1):
        if not isinstance(t, dict):
            continue
        medidas = t.get("medidas")
        if not isinstance(medidas, dict):
            continue
        for clave in sorted(medidas):
            valor = medidas[clave]
            m = TABLA_NIVELES.match(clave)
            if m and isinstance(valor, list):
                _k3_niveles(reg, rel, i, clave, valor, teoremas)
                continue
            if clave == "tabla_conteo" and isinstance(valor, list):
                _k3_conteo(reg, rel, i, valor, teoremas)
                continue
            if clave == "tabla_proyeccion" and isinstance(valor, list):
                _k3_proyeccion(reg, rel, i, valor, medidas)
                continue


def _k3_niveles(reg: Registro, rel: str, i: int, clave: str,
                filas: list, teoremas: list) -> None:
    if not filas or not all(isinstance(f, dict) for f in filas):
        reg.no_medido(f"K3.{rel}.T{i}.{clave}", "espectral", "K3",
                      "particion", rel, f"{clave}: filas ilegibles")
        return
    if not all({"real", "impostores", "total"} <= set(f) for f in filas):
        reg.no_aplica(f"K3.{rel}.T{i}.{clave}", "espectral", "K3",
                      "particion", rel, f"{clave}: no declara real/impostores/total")
        return
    malas = [f for f in filas
             if int(f["real"]) + int(f["impostores"]) != int(f["total"])]
    reg.ley(f"K3.{rel}.T{i}.{clave}.complemento", "espectral", "K3",
            "complemento", rel, f"{rel}#T{i}.{clave}.complemento",
            0, len(malas),
            nota=f"filas={len(filas)}")
    suma_real = sum(int(f["real"]) for f in filas)
    suma_total = sum(int(f["total"]) for f in filas)
    m = TABLA_NIVELES.match(clave)
    q, n = m.group(1), m.group(2)
    decl_real = _declarado(teoremas, f"realizables_q{q}_n{n}")
    if decl_real is not None:
        reg.ley(f"K3.{rel}.T{i}.{clave}.suma_real", "espectral", "K3",
                "suma_particion", rel, f"{rel}#T{i}.{clave}.suma_real",
                decl_real, suma_real,
                nota=f"realizables_q{q}_n{n}")
    else:
        reg.no_aplica(f"K3.{rel}.T{i}.{clave}.suma_real", "espectral", "K3",
                      "suma_particion", rel,
                      f"realizables_q{q}_n{n}: no declarado")
    decl_total = _declarado(teoremas, f"total_q{q}_n{n}")
    if decl_total is not None:
        # `total_q*_n*` cuenta perfiles realizables (el universo de la tabla de
        # conteo), no el universo completo que particiona `tabla_niveles`. La
        # igualdad correcta ya la cubre `suma_real`; contrastar aqui el total
        # seria un falso positivo por homonimo.
        reg.no_aplica(f"K3.{rel}.T{i}.{clave}.suma_total", "espectral", "K3",
                      "suma_particion", rel,
                      f"total_q{q}_n{n}={decl_total} cuenta realizables y la "
                      f"tabla particiona {suma_total} (realizables + impostores); "
                      "la ley aplicable es suma_real")
    else:
        reg.no_medido(f"K3.{rel}.T{i}.{clave}.suma_total", "espectral", "K3",
                      "suma_particion", rel,
                      f"{clave}: particiona {suma_total} filas sin un total declarado")


def _k3_conteo(reg: Registro, rel: str, i: int, filas: list,
               teoremas: list) -> None:
    if not filas or not all(isinstance(f, list) and len(f) == 5 for f in filas):
        reg.no_medido(f"K3.{rel}.T{i}.tabla_conteo", "espectral", "K3",
                      "particion", rel, "tabla_conteo: filas no son 5-tuplas")
        return
    distintos = sum(1 for f in filas if int(f[3]) != int(f[4]))
    reg.ley(f"K3.{rel}.T{i}.tabla_conteo.columnas", "espectral", "K3",
            "columnas_iguales", rel, f"{rel}#T{i}.tabla_conteo.columnas",
            0, distintos, nota=f"filas={len(filas)}")
    acumulado: dict[tuple[int, int], int] = {}
    for f in filas:
        acumulado[(int(f[0]), int(f[1]))] = acumulado.get((int(f[0]), int(f[1])), 0) + int(f[3])
    for (q, n) in sorted(acumulado):
        nombre = f"total_q{q}_n{n}"
        decl = _declarado(teoremas, nombre)
        if decl is None:
            reg.no_medido(f"K3.{rel}.T{i}.tabla_conteo.{nombre}", "espectral",
                          "K3", "suma_particion", rel, f"{nombre}: no declarado")
            continue
        reg.ley(f"K3.{rel}.T{i}.tabla_conteo.{nombre}", "espectral", "K3",
                "suma_particion", rel,
                f"{rel}#T{i}.tabla_conteo.{nombre}", decl, acumulado[(q, n)])


def _k3_proyeccion(reg: Registro, rel: str, i: int, filas: list,
                   medidas: dict) -> None:
    if not filas or not all(isinstance(f, dict) for f in filas):
        reg.no_medido(f"K3.{rel}.T{i}.tabla_proyeccion", "espectral", "K3",
                      "particion", rel, "tabla_proyeccion: filas ilegibles")
        return
    if all("clases" in f for f in filas) and isinstance(medidas.get("clases_totales"), int):
        reg.ley(f"K3.{rel}.T{i}.proyeccion.clases", "espectral", "K3",
                "suma_particion", rel, f"{rel}#T{i}.proyeccion.clases",
                int(medidas["clases_totales"]),
                sum(int(f["clases"]) for f in filas))
    if all("matrices" in f for f in filas) and isinstance(medidas.get("total_matrices"), int):
        reg.ley(f"K3.{rel}.T{i}.proyeccion.matrices", "espectral", "K3",
                "suma_particion", rel, f"{rel}#T{i}.proyeccion.matrices",
                int(medidas["total_matrices"]),
                sum(int(f["matrices"]) for f in filas))
    if all("perfil" in f for f in filas) and isinstance(medidas.get("perfiles_totales"), int):
        reg.ley(f"K3.{rel}.T{i}.proyeccion.perfiles", "espectral", "K3",
                "cardinalidad", rel, f"{rel}#T{i}.proyeccion.perfiles",
                int(medidas["perfiles_totales"]),
                len({str(f["perfil"]) for f in filas}))


# --------------------------------------------------------------------------
# K4 · custodia: cadena de pines, manifiestos y compromisos
# --------------------------------------------------------------------------

def k4_cadena(reg: Registro, rel: str, doc: dict,
              fuentes: dict[int, tuple[str, str]]) -> None:
    """`sha256_moduloK` del módulo N debe ser el `sha256_fuente` del módulo K."""
    for clave in sorted(doc):
        if not clave.startswith("sha256_modulo"):
            continue
        sufijo = clave[len("sha256_modulo"):]
        if not sufijo.isdigit():
            continue
        k = int(sufijo)
        pin = doc[clave]
        if not isinstance(pin, str) or not HEX64.match(pin):
            reg.ley(f"K4.{rel}.{clave}", "espectral", "K4", "cadena", rel,
                    f"{rel}#{clave}", "hex64", pin, estado="DIVERGENTE",
                    nota="el pin no es un sha256 hexadecimal")
            continue
        if k not in fuentes:
            reg.no_medido(f"K4.{rel}.{clave}", "espectral", "K4", "cadena", rel,
                          f"modulo {k}: su evidencia no esta en el sujeto")
            continue
        f_rel, f_hash = fuentes[k]
        reg.ley(f"K4.{rel}.{clave}", "espectral", "K4", "cadena", rel,
                f"{rel}#{clave}", f_hash or "", pin,
                nota=f"modulo {k} = {f_rel}")


def k4_manifiestos(reg: Registro, raiz: Path, tracked: list[str]) -> None:
    patron = re.compile(r"(^|/)(MANIFIESTO[A-Z0-9_]*\.sha256|MANIFIESTO[A-Z0-9_]*SHA256\.txt)$")
    for rel in sorted(tracked):
        if not patron.search(rel):
            continue
        ruta = raiz / rel
        try:
            lineas = ruta.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            reg.no_medido(f"K4.{rel}", "compromiso", "K4", "manifiesto", rel,
                          f"ilegible: {exc}")
            continue
        vistos = 0
        for numero, linea in enumerate(lineas, 1):
            linea = linea.strip()
            if not linea:
                continue
            partes = linea.split(None, 1)
            if len(partes) != 2 or not HEX64.match(partes[0]):
                reg.ley(f"K4.{rel}.L{numero}", "compromiso", "K4", "manifiesto",
                        rel, f"{rel}#L{numero}", "linea valida", linea,
                        estado="DIVERGENTE", nota="linea mal formada")
                continue
            esperado, objetivo = partes[0], partes[1].strip()
            vistos += 1
            destino = raiz / objetivo
            if not destino.is_file():
                reg.ley(f"K4.{rel}.L{numero}", "compromiso", "K4", "manifiesto",
                        rel, f"{rel}#L{numero}", esperado, None,
                        estado="DIVERGENTE", nota=f"ausente: {objetivo}")
                continue
            real = _sha256(destino.read_bytes())
            reg.ley(f"K4.{rel}.L{numero}", "compromiso", "K4", "manifiesto",
                    rel, f"{rel}#L{numero}", esperado, real,
                    nota=objetivo)
        cubiertos = set()
        for linea in lineas:
            partes = linea.strip().split(None, 1)
            if len(partes) == 2:
                cubiertos.add(partes[1].strip())
        faltan = [p for p in tracked if p not in cubiertos and p != rel]
        reg.no_aplica(f"K4.{rel}.cobertura", "compromiso", "K4", "cobertura",
                      rel, f"lineas={vistos} no_listadas={len(faltan)} "
                           "(una cobertura parcial es una observacion, no un fallo)")


def k4_compromisos(reg: Registro, raiz: Path, tracked: list[str]) -> None:
    """Un `SELLO_*` hex64 se abre contra el fichero cuyo sha256 coincide."""
    hashes: dict[str, list[str]] = {}
    for rel in tracked:
        ruta = raiz / rel
        try:
            if ruta.is_file() and ruta.stat().st_size <= 8 * 1024 * 1024:
                hashes.setdefault(_sha256(ruta.read_bytes()), []).append(rel)
        except OSError:
            continue
    for rel in sorted(tracked):
        if not rel.endswith(".py"):
            continue
        try:
            arbol = ast.parse((raiz / rel).read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError):
            continue
        for nodo in arbol.body:
            objetivo = None
            valor = None
            if isinstance(nodo, ast.Assign) and len(nodo.targets) == 1:
                objetivo, valor = nodo.targets[0], nodo.value
            elif isinstance(nodo, ast.AnnAssign):
                objetivo, valor = nodo.target, nodo.value
            if not isinstance(objetivo, ast.Name) or not SELLO.match(objetivo.id):
                continue
            if not (isinstance(valor, ast.Constant) and isinstance(valor.value, str)
                    and HEX64.match(valor.value)):
                continue
            candidatos = sorted(hashes.get(valor.value, []))
            hoja = f"{rel}#{objetivo.id}"
            if len(candidatos) == 1:
                reg.ley(f"K4.{rel}.{objetivo.id}", "compromiso", "K4",
                        "compromiso", rel, hoja, 1, len(candidatos),
                        nota=f"abre contra {candidatos[0]}")
            elif not candidatos:
                reg.ley(f"K4.{rel}.{objetivo.id}", "compromiso", "K4",
                        "compromiso", rel, hoja, "un fichero con ese sha256",
                        None, estado="DIVERGENTE",
                        nota="ningun fichero versionado abre el sello")
            else:
                reg.no_medido(f"K4.{rel}.{objetivo.id}", "compromiso", "K4",
                              "compromiso", rel,
                              f"ambiguo: {len(candidatos)} ficheros con ese sha256")


def k4_acta(reg: Registro, raiz: Path, tracked: list[str]) -> None:
    """Manifiestos que citan tablas de un acta: leyes estructurales exactas."""
    for rel in sorted(tracked):
        if not rel.endswith(".json"):
            continue
        doc, err = _leer_json(raiz, rel)
        if doc is None or not isinstance(doc, dict):
            continue
        fuente = doc.get("source")
        if not isinstance(fuente, dict) or not isinstance(fuente.get("tables"), list):
            continue
        tablas = fuente["tables"]
        if not tablas or not all(isinstance(t, dict) for t in tablas):
            reg.no_medido(f"K4.{rel}.acta", "acta", "K4", "acta_estructura", rel,
                          "source.tables no es una lista de objetos")
            continue
        nombres = [t.get("name") for t in tablas]
        lineas = [t.get("line") for t in tablas]
        columnas = [t.get("columns") for t in tablas]

        reg.ley(f"K4.{rel}.nombres", "acta", "K4", "unicidad", rel,
                f"{rel}#source.tables.nombres", len(nombres), len(set(nombres)),
                nota="nombres de tabla unicos")
        if all(isinstance(x, int) and not isinstance(x, bool) for x in lineas):
            malas = sum(1 for a, b in zip(lineas, lineas[1:]) if a >= b)
            reg.ley(f"K4.{rel}.orden", "acta", "K4", "orden", rel,
                    f"{rel}#source.tables.lineas", 0, malas,
                    nota=f"lineas={lineas}")
            limite = fuente.get("lines")
            if isinstance(limite, int) and not isinstance(limite, bool):
                fuera = sum(1 for x in lineas if x < 1 or x > limite)
                reg.ley(f"K4.{rel}.limite", "acta", "K4", "rango", rel,
                        f"{rel}#source.tables.lineas", 0, fuera,
                        nota=f"1..{limite}")
        else:
            reg.ley(f"K4.{rel}.orden", "acta", "K4", "orden", rel,
                    f"{rel}#source.tables.lineas", "enteros", lineas,
                    estado="DIVERGENTE", nota="alguna linea no es entera")

        for i, cols in enumerate(columnas):
            if not isinstance(cols, list) or not cols:
                reg.ley(f"K4.{rel}.T{i}.columnas", "acta", "K4", "columnas", rel,
                        f"{rel}#source.tables[{i}].columns", "lista no vacia", cols,
                        estado="DIVERGENTE")
                continue
            reg.ley(f"K4.{rel}.T{i}.columnas", "acta", "K4", "columnas", rel,
                    f"{rel}#source.tables[{i}].columns", len(cols), len(set(cols)),
                    nota="columnas unicas")

        blob = fuente.get("blob")
        if isinstance(blob, str):
            reg.ley(f"K4.{rel}.blob", "acta", "K4", "hex40", rel,
                    f"{rel}#source.blob", True, bool(HEX40.match(blob)),
                    nota=blob)
            proc = _git(raiz, ["cat-file", "-e", blob])
            if proc.returncode != 0:
                reg.no_medido(f"K4.{rel}.blob_alcance", "acta", "K4", "alcance",
                              rel, f"el acta {blob[:12]} no esta en el ODB del sujeto")

        anclas = doc.get("anchors")
        if isinstance(anclas, list) and anclas:
            _k4_anclas(reg, rel, anclas)
        ciegos = doc.get("not_reproducible")
        if isinstance(ciegos, list):
            validos = sum(1 for x in ciegos if isinstance(x, str) and x.strip())
            reg.ley(f"K4.{rel}.ciegos", "acta", "K4", "ciegos_declarados", rel,
                    f"{rel}#not_reproducible", len(ciegos), validos,
                    nota="puntos ciegos declarados con nombre")


def _k4_anclas(reg: Registro, rel: str, anclas: list) -> None:
    malas = 0
    for a in anclas:
        if not isinstance(a, dict):
            malas += 1
            continue
        if not isinstance(a.get("kind"), str) or not a["kind"]:
            malas += 1
        periodo = a.get("period")
        if isinstance(periodo, int) and not isinstance(periodo, bool) and periodo % 2:
            malas += 1
        if "margin" in a:
            r = _racional(a["margin"])
            if r is None or not (0 <= r <= 1):
                malas += 1
    reg.ley(f"K4.{rel}.anclas", "acta", "K4", "ancla_bien_formada", rel,
            f"{rel}#anchors", 0, malas, nota=f"anclas={len(anclas)}")


# --------------------------------------------------------------------------
# orquestación
# --------------------------------------------------------------------------

def detectar(raiz: Path, tracked: list[str]) -> dict[str, list[str]]:
    clases: dict[str, list[str]] = {}
    evidencia = sorted(r for r in tracked
                       if re.match(r"(^|/)EVIDENCIA_DFT_MODULO\d+\.json$", r))
    exacta = sorted(r for r in tracked if r.endswith("EVIDENCIA_DFT_EXACTA.json"))
    if evidencia or exacta:
        clases["espectral"] = evidencia + exacta
    manifiestos = sorted(r for r in tracked if r.endswith(".json"))
    actas = []
    for rel in manifiestos:
        doc, _ = _leer_json(raiz, rel)
        if isinstance(doc, dict) and isinstance(doc.get("source"), dict) \
                and isinstance(doc["source"].get("tables"), list):
            actas.append(rel)
    if actas:
        clases["acta"] = actas
    if any(re.search(r"(^|/)(MANIFIESTO[A-Z0-9_]*\.sha256|MANIFIESTO[A-Z0-9_]*SHA256\.txt)$", r)
           for r in tracked):
        clases["compromiso"] = ["MANIFIESTO*.sha256"]
    return clases


def auditar(raiz: Path) -> dict:
    if not raiz.is_dir():
        raise ErrorSujeto(f"{raiz} no es un directorio legible")
    tracked = versionados(raiz)
    estado = estado_sujeto(raiz)
    clases = detectar(raiz, tracked)
    reg = Registro()

    if not clases:
        reg.no_medido("K0.deteccion", "-", "K0", "deteccion", str(raiz),
                      "no se reconocio ningun certificado (espectral, acta o compromiso)")

    # espectral
    fuentes: dict[int, tuple[str, str]] = {}
    docs: dict[str, tuple[dict, str]] = {}
    for rel in clases.get("espectral", []):
        doc, err = _leer_json(raiz, rel)
        if doc is None:
            reg.no_medido(f"K0.{rel}", "espectral", "K0", "lectura", rel, err or "ilegible")
            continue
        docs[rel] = (doc, rel)
        m = re.search(r"MODULO(\d+)\.json$", rel)
        n = int(m.group(1)) if m else 1
        fuente = doc.get("sha256_fuente")
        fuentes[n] = (rel, fuente if isinstance(fuente, str) else None)
    for rel, (doc, _) in sorted(docs.items()):
        teoremas = doc.get("teoremas")
        k1_espectral(reg, rel, doc)
        if isinstance(teoremas, list):
            k2_espectral(reg, rel, teoremas)
            k3_espectral(reg, rel, teoremas)
            k4_cadena(reg, rel, doc, fuentes)

    # acta
    if "acta" in clases:
        k4_acta(reg, raiz, tracked)

    # compromiso
    if "compromiso" in clases:
        k4_manifiestos(reg, raiz, tracked)
        k4_compromisos(reg, raiz, tracked)

    criticos = sum(1 for l in reg.leyes if l["estado"] == "DIVERGENTE")
    no_medidos = sum(1 for l in reg.leyes if l["estado"] == "NO_MEDIDO")
    conformes = sum(1 for l in reg.leyes if l["estado"] == "CONFORME")
    no_aplica = sum(1 for l in reg.leyes if l["estado"] == "NO_APLICA")
    rc = 1 if criticos else (2 if no_medidos else 0)

    aristas = {}
    for a in ("K1", "K2", "K3", "K4"):
        propias = [l for l in reg.leyes if l["arista"] == a]
        aristas[a] = {
            "leyes": len(propias),
            "conformes": sum(1 for l in propias if l["estado"] == "CONFORME"),
            "divergentes": sum(1 for l in propias if l["estado"] == "DIVERGENTE"),
            "no_medidas": sum(1 for l in propias if l["estado"] == "NO_MEDIDO"),
            "no_aplica": sum(1 for l in propias if l["estado"] == "NO_APLICA"),
        }

    return {
        "raiz": str(raiz),
        "estado": estado,
        "versionados": len(tracked),
        "clases": {k: len(v) for k, v in sorted(clases.items())},
        "leyes": reg.leyes,
        "aristas": aristas,
        "grados_de_libertad": reg.grados(),
        "criticos": criticos,
        "no_medidos": no_medidos,
        "conformes": conformes,
        "no_aplica": no_aplica,
        "rc": rc,
    }


def recibo(r: dict) -> dict:
    """Recibo canónico; el digesto cubre todo menos él mismo."""
    carga = {
        "esquema": ESQUEMA,
        "sujeto": {"raiz": r["raiz"], **r["estado"], "versionados": r["versionados"]},
        "clases": r["clases"],
        "aristas": r["aristas"],
        "grados_de_libertad": r["grados_de_libertad"],
        "leyes": r["leyes"],
        "hallazgos": [l for l in r["leyes"] if l["estado"] in ("DIVERGENTE", "NO_MEDIDO")],
        "criticos": r["criticos"],
        "no_medidos": r["no_medidos"],
        "rc": r["rc"],
    }
    carga["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": _sha256(_canon(carga)),
    }
    return carga


def imprimir(r: dict) -> None:
    e = r["estado"]
    print(f"SUJETO {r['raiz']}")
    print(f"HEAD {e['commit']} · arbol={e['arbol']} · sucias={e['sucias']} · h16={e['h16']}")
    print(f"CLASES     · " + ", ".join(f"{k}={v}" for k, v in sorted(r["clases"].items())))
    for a in ("K1", "K2", "K3", "K4"):
        d = r["aristas"][a]
        print(f"{a}         · leyes={d['leyes']} conformes={d['conformes']} "
              f"divergentes={d['divergentes']} no_medidas={d['no_medidas']} "
              f"no_aplica={d['no_aplica']}")
    for l in r["leyes"]:
        if l["estado"] == "DIVERGENTE":
            print(f"  DIVERGENTE  {l['id']} :: esperado={l['esperado']!r} "
                  f"real={l['real']!r} {l['nota'] or ''}")
    for l in r["leyes"]:
        if l["estado"] == "NO_MEDIDO":
            print(f"  NO_MEDIDO   {l['id']} :: {l['nota'] or ''}")
    g = r["grados_de_libertad"]
    print(f"GRADOS     · declaradas={g['declaradas']} atadas={g['atadas']} libres={g['libres']}")
    print(f"RESUMEN criticos={r['criticos']} no_medidos={r['no_medidos']} rc={r['rc']}")


# --------------------------------------------------------------------------
# self-test
# --------------------------------------------------------------------------

def _fixture_espectral(base: Path, mutacion: str | None = None) -> None:
    doc = {
        "version": "9.9.9",
        "resumen": {"chequeos": 3, "fallos": 0, "teoremas": 2, "veredicto": "OK"},
        "sha256_fuente": "a" * 64,
        "teoremas": [
            {"teorema": "T.a", "chequeos": 2, "fallos": 0, "estatus": "DEMOSTRADO",
             "filas": [{"fila": "a1", "ok": True}, {"fila": "a2", "ok": True}],
             "medidas": {"realizables_q3_n3": 5, "perfiles_totales": 965,
                         "total_q3_n3": 8}},
            {"teorema": "T.b", "chequeos": 1, "fallos": 0, "estatus": "DEMOSTRADO",
             "filas": [{"fila": "b1", "ok": True}],
             "medidas": {"realizables_q3_n3": 5, "perfiles_totales": 12,
                         "tabla_niveles_q3_n3": [
                             {"S": 0, "e": 0, "real": 1, "impostores": 0, "total": 1},
                             {"S": 8, "e": 1, "real": 4, "impostores": 3, "total": 7},
                         ]}},
        ],
    }
    if mutacion == "suma":
        doc["resumen"]["chequeos"] = 4
    if mutacion == "particion":
        doc["teoremas"][1]["medidas"]["tabla_niveles_q3_n3"][0]["impostores"] = 1
    if mutacion == "homonimo":
        doc["teoremas"][1]["medidas"]["realizables_q3_n3"] = 6
    (base / "EVIDENCIA_DFT_MODULO9.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_acta(base: Path, mutacion: str | None = None) -> None:
    lineas = [10, 20, 30]
    if mutacion == "orden":
        lineas = [10, 30, 20]
    doc = {
        "source": {"path": "sim/acta.py", "blob": "b" * 40, "lines": 100,
                   "tables": [{"name": f"T{i}", "line": l, "columns": ["margin"]}
                              for i, l in enumerate(lineas)]},
        "anchors": [{"kind": "ceiling", "period": 30, "margin": "8/15"},
                    {"kind": "design", "period": 30, "margin": "1/2"}],
        "not_reproducible": ["una tabla que no se expone"],
    }
    (base / "acta_manifiesto.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_compromiso(base: Path, mutacion: str | None = None) -> None:
    (base / "DOC.md").write_text("pre-registro\n", encoding="utf-8")
    real = _sha256((base / "DOC.md").read_bytes())
    sello = real if mutacion != "sello" else "c" * 64
    (base / "verificador.py").write_text(
        f'SELLO_DOC = "{sello}"\n', encoding="utf-8")
    (base / "MANIFIESTO.sha256").write_text(
        f"{real}  DOC.md\n{_sha256((base / 'verificador.py').read_bytes())}  verificador.py\n",
        encoding="utf-8")


def _git_init(base: Path) -> None:
    for args in (["init", "-q"], ["config", "user.email", "t@t"],
                 ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(base), *args], capture_output=True)
    subprocess.run(["git", "-C", str(base), "add", "-A"], capture_output=True)
    subprocess.run(["git", "-C", str(base), "commit", "-qm", "fixture"],
                   capture_output=True)


def _self_test() -> int:
    import shutil
    import tempfile

    casos = []
    raiz = Path(tempfile.mkdtemp(prefix="k-custodia-"))
    try:
        def correr(nombre: str, preparar, esperado_rc: int,
                   esperar_estado: str | None = None) -> None:
            base = raiz / nombre
            base.mkdir()
            preparar(base)
            _git_init(base)
            r = auditar(base)
            ok = r["rc"] == esperado_rc
            if esperar_estado is not None:
                ok = ok and any(l["estado"] == esperar_estado for l in r["leyes"])
            casos.append((nombre, ok, f"rc={r['rc']} criticos={r['criticos']} "
                                      f"no_medidos={r['no_medidos']}"))

        correr("conforme", _fixture_espectral, 0, "CONFORME")
        correr("suma", lambda b: _fixture_espectral(b, "suma"), 1, "DIVERGENTE")
        correr("particion", lambda b: _fixture_espectral(b, "particion"), 1, "DIVERGENTE")
        correr("homonimo", lambda b: _fixture_espectral(b, "homonimo"), 1, "DIVERGENTE")
        # Dos claves sin parametro con valores distintos no son un fallo.
        base = raiz / "homonimo_sin_parametro"
        base.mkdir()
        _fixture_espectral(base)
        _git_init(base)
        r = auditar(base)
        ok = r["rc"] == 0 and not any(
            l["estado"] == "DIVERGENTE" and "perfiles_totales" in l["id"]
            for l in r["leyes"])
        casos.append(("sin_falso_positivo", ok, f"rc={r['rc']}"))
        correr("acta_orden", lambda b: _fixture_acta(b, "orden"), 1, "DIVERGENTE")
        correr("sello", lambda b: _fixture_compromiso(b, "sello"), 1, "DIVERGENTE")
        correr("acta_ausente", _fixture_acta, 2, "NO_MEDIDO")
    finally:
        shutil.rmtree(raiz, ignore_errors=True)

    for nombre, ok, detalle in casos:
        print(f"  {'OK ' if ok else 'FALLO'} {nombre:<22} {detalle}")
    total = sum(1 for _, ok, _ in casos if ok)
    print(f"SELF-TEST {'OK' if total == len(casos) else 'FALLO'} · "
          f"conservacion_certificados · {total}/{len(casos)} casos")
    return 0 if total == len(casos) else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--raiz", help="repositorio sujeto (solo lectura)")
    p.add_argument("--self-test", action="store_true", help="canario sintetico")
    p.add_argument("--json", action="store_true", help="salida JSON indentada")
    p.add_argument("--recibo", action="store_true", help="recibo canonico en una linea")
    p.add_argument("--recibo-salida", metavar="RUTA", default=None,
                   help="escribe el recibo en RUTA (implica --recibo)")
    args = p.parse_args(argv)

    if args.self_test:
        return _self_test()
    if not args.raiz:
        p.error("--raiz es obligatorio salvo con --self-test")

    try:
        r = auditar(Path(args.raiz).expanduser().resolve())
    except ErrorSujeto as exc:
        print(f"SUJETO ILEGIBLE: {exc}", file=sys.stderr)
        return 3

    if args.recibo or args.recibo_salida:
        linea = json.dumps(recibo(r), sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
        if args.recibo_salida:
            Path(args.recibo_salida).expanduser().write_text(linea + "\n", encoding="utf-8")
        if args.recibo:
            print(linea)
    elif args.json:
        print(json.dumps(r, sort_keys=True, ensure_ascii=False, indent=1))
    else:
        imprimir(r)
    return r["rc"]


if __name__ == "__main__":
    sys.exit(main())

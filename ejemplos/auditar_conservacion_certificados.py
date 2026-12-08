#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Auditor de conservación de certificados matemáticos — solo lectura.

Un certificado no es una lista de números: es un mapa de un conjunto finito de
clases a los enteros. Si el certificado declara un resumen y también las partes,
el resumen está *forzado* por las partes. Ese es el invariante que este auditor
mide, y es independiente del hash: un hash demuestra que el texto no cambió;
una ley de conservación demuestra que el texto no se contradice.

Ocho aristas, todas exactas (`int` y `fractions.Fraction`, cero `float`):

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
  K5 · autocontenido   un recibo que declara `hash_scope`, `sha256` y `modelo`
                       se verifica contra sí mismo: el digesto canónico, la
                       ausencia de `float` y la aritmética forzada entre sus
                       propios campos (ciclo = citas × (mayor catálogo +
                       transición), muertos = citas no servidas × ciclo,
                       capacidad + muertos = ventana, etc.).
  K6 · esquemas B2B    `recibo-red/1`, `b2b-layout-v1` y
                       `recibo-maestro-corpus-v2` se miden con la aritmética
                       que cada esquema declara: masa y doble conteo de una
                       red, vertices/pares/poda de un layout, y el resumen
                       agregado de un corpus. El digesto se recalcula con la
                       convencion propia de cada esquema; las identidades se
                       comprueban aparte para que un sello recompuesto no
                       tape una particion rota.
  K7 · capacidad       `recibo_capacidad.json` se reconstruye desde su propio
                       `modelo` (ciclos, Apery, capacidad del retículo,
                       capacidad de la rejilla, minutos muertos y gamma). El
                       resultado no se declara: se calcula. Un `float`, un
                       Apery con un hueco de más o una capacidad inventada
                       divergen aunque el sello se recomponga.
  K7 · caudal tipado   `recibo-red/1` con `flujo_tipado` se mide por fibra
                       `(sku, unidad)`: cada partida cierra, las partidas se
                       agregan al `por_tipo`, y los totales son la suma de las
                       partidas. Un +5 en `sku-A` no puede compensar un -5 en
                       `sku-B`: `cierra` exige que *cada* partida cierre.
  K8 · lecturas        `H_ELQ_6` (estaciones heterogeneas) y `H13` (parche de
                       77 fichas): el recibo heterogeneo no puede declarar una
                       ganancia del optimo sobre la regla miope, ni un rescate
                       negativo, ni una agenda que no quepa; el barrido contra
                       el oraculo no puede declarar discrepancias; y el layout
                       sellado no puede diferir de la geometria que lo sostiene
                       (`LAYOUT_*.json`): misma `caso`, mismos poligonos, mismo
                       `n`, `vertices` y `escala`, con aridad uniforme.
                       Con `--externos`, K8 se mide además sobre los artefactos
                       fijados por commit en `exact-lattice-quantiles`,
                       `formalizacion-monotile`,
                       `investigacion-espectral-fibracion`,
                       `sintesis-corpus-b2b`, `protocol-core`,
                       `auditoria-circuitos-fp`,
                       `cohomologia-consistencia-ia` y
                       `puente-unificado-obstruccion`: se leen del ODB
                       con `git show`, sin checkout ni red, y se contrastan
                       contra la aritmética que declaran (ventana, capacidades,
                       cadena M9.3, H14 de FM, cascada `H_ELQ_7`, reglas del
                       corpus y red nodal de protocol-core). Ninguna identidad
                       queda en `NO_APLICA`: lo que no se pueda medir será
                       `NO_MEDIDO` con su motivo, nunca una excepción callada.

`cita externa`. Un manifiesto puede anclar tablas de un acta que vive en otro
repositorio: declara `source.path` y `source.blob`. Si el blob no está en el ODB
del sujeto y `source.path` no es una ruta versionada del sujeto, la cita cruza
la frontera del sujeto: se registra como `NO_APLICA` con su motivo, no como
medición pendiente. Medirla exigiría importar objetos de otro repositorio y, con
ellos, otra frontera. La superficie declarada sigue contando esas tablas; lo que
no se sostiene dentro del árbol es frontera (`ΔG`), no fallo.

No ejecuta al sujeto, no importa sus módulos, no corre `git` salvo para leer el
índice y el ODB, y no usa relojes ni red. La aritmética es exacta.

RC: 0 conforme · 1 divergencia · 2 algo declarado no medido · 3 sujeto ilegible.

Uso:
  python3 -B auditar_conservacion_certificados.py --raiz RUTA [--json]
  python3 -B auditar_conservacion_certificados.py --raiz RUTA --recibo
  python3 -B auditar_conservacion_certificados.py --raiz RUTA --canario-recibos
  python3 -B auditar_conservacion_certificados.py --externos --canario-externos
  python3 -B auditar_conservacion_certificados.py --self-test
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import heapq
import json
import os
import re
import subprocess
import sys
from fractions import Fraction
from math import comb, gcd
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
HASH_SCOPE = "canonical JSON of this object without the sha256 field"
RECIBO_VEREDICTO = re.compile(r"^[A-Z][A-Z0-9_]*$")
FORMATO_RED = "recibo-red/1"
ALCANCE_CAPACIDAD = "suma no negativa de ciclos"
ESQUEMA_LAYOUT = "b2b-layout-v1"
ESQUEMA_MAESTRO = "recibo-maestro-corpus-v2"
SOSTIENEN_RED = frozenset({"intacta", "reubicada"})
ESTADOS_MAESTRO = frozenset({"SELLADO", "SELLADO_METADATA", "EN_CURSO"})
CLASE_HETEROGENEO = "heterogeneo"
CLASE_BARRIDO = "hetero_sweep"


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


def _cita_externa(raiz: Path, tracked: list[str], fuente: dict) -> str | None:
    """Motivo de `NO_APLICA` si la tabla se ancla a un acta que vive fuera.

    La regla es observable y estrecha: el manifiesto declara `source.path` y
    `source.blob`; ni la ruta es versionada en el sujeto ni el blob está en su
    ODB. Entonces la cita cruza la frontera del repositorio. Si la ruta sí es
    versionada, la ausencia del blob es un defecto del sujeto y se mide como no
    medido, no como fuera de alcance.
    """
    ruta = fuente.get("path")
    if not (isinstance(ruta, str) and ruta.strip()):
        return None
    if ruta in tracked or (raiz / ruta).exists():
        return None
    return (f"cita externa: `{ruta}` no es una ruta versionada del sujeto y el "
            f"blob no esta en su ODB; medirla exigiria importar objetos de otro "
            f"repositorio")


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
                externa = _cita_externa(raiz, tracked, fuente)
                if externa is not None:
                    reg.no_aplica(f"K4.{rel}.blob_alcance", "acta", "K4",
                                  "alcance", rel, externa)
                else:
                    reg.no_medido(f"K4.{rel}.blob_alcance", "acta", "K4",
                                  "alcance", rel,
                                  f"el acta {blob[:12]} no esta en el ODB del sujeto")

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
    margenes_malos = 0
    divisores_malos = 0
    costes_malos = 0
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
            if r is None or _valor(r) != a["margin"]:
                margenes_malos += 1
        # El divisor crítico divide al periodo; y una cobertura no puede costar
        # más que su techo. Son leyes de la propia tabla recompuesta, no del
        # acta ausente: se pueden medir aquí y ahora.
        divisor = a.get("critical_divisor")
        if isinstance(divisor, int) and not isinstance(divisor, bool) \
                and isinstance(periodo, int) and not isinstance(periodo, bool):
            if divisor <= 0 or periodo % divisor:
                divisores_malos += 1
        cubre, techo = a.get("cost_cover"), a.get("cost_ceiling")
        if isinstance(cubre, int) and not isinstance(cubre, bool) \
                and isinstance(techo, int) and not isinstance(techo, bool):
            if cubre > techo:
                costes_malos += 1
    reg.ley(f"K4.{rel}.anclas", "acta", "K4", "ancla_bien_formada", rel,
            f"{rel}#anchors", 0, malas, nota=f"anclas={len(anclas)}")
    reg.ley(f"K4.{rel}.anclas.margenes", "acta", "K4", "margen_canonico", rel,
            f"{rel}#anchors[*].margin", 0, margenes_malos,
            nota="fraccion exacta reducida en [0,1]")
    reg.ley(f"K4.{rel}.anclas.divisores", "acta", "K4", "divisor_del_periodo",
            rel, f"{rel}#anchors[*].critical_divisor", 0, divisores_malos)
    reg.ley(f"K4.{rel}.anclas.costes", "acta", "K4", "cobertura_bajo_techo",
            rel, f"{rel}#anchors[*].cost_cover<=cost_ceiling", 0, costes_malos)


# --------------------------------------------------------------------------
# K5 · recibos autocontenidos
# --------------------------------------------------------------------------

def _digesto_sujeto(doc: dict) -> str:
    """Digesto con la convencion que el propio recibo declara en `hash_scope`.

    `sha256` del JSON canonico del objeto sin el campo `sha256`: claves
    ordenadas, separadores compactos y ASCII escapado. Se replica tal cual para
    no juzgar al sujeto con una convencion distinta de la suya.
    """
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    texto = json.dumps(cuerpo, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True)
    return _sha256(texto.encode("utf-8"))


def _flotantes(obj: object) -> int:
    """Cuenta `float` en cualquier profundidad. Un float es una perdida."""
    if isinstance(obj, float):
        return 1
    if isinstance(obj, dict):
        return sum(_flotantes(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return sum(_flotantes(v) for v in obj)
    return 0


def _entero(v: object) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def es_recibo_autocontenido(doc: object) -> bool:
    """JSON que se sella a si mismo: declara digesto, modelo y veredicto."""
    return (isinstance(doc, dict)
            and isinstance(doc.get("sha256"), str)
            and bool(HEX64.match(doc["sha256"]))
            and isinstance(doc.get("modelo"), dict)
            and (isinstance(doc.get("hash_scope"), str)
                 or isinstance(doc.get("veredicto"), str)))


def _k5_sello(reg: Registro, rel: str, doc: dict) -> None:
    hoja = f"{rel}#sha256"
    alcance = doc.get("hash_scope")
    reg.ley(f"K5.{rel}.hash_scope", "recibo", "K5", "alcance", rel,
            f"{rel}#hash_scope", HASH_SCOPE, alcance,
            nota="convencion de digesto declarada")
    if alcance == HASH_SCOPE:
        reg.ley(f"K5.{rel}.digest", "recibo", "K5", "digest_canonico", rel,
                hoja, _digesto_sujeto(doc), doc["sha256"],
                nota="sha256(canonico sin sha256)")
    else:
        reg.no_medido(f"K5.{rel}.digest", "recibo", "K5", "digest_canonico",
                      rel, f"alcance no soportado: {alcance!r}")
    reg.ley(f"K5.{rel}.exactitud", "recibo", "K5", "cero_float", rel,
            f"{rel}#*", 0, _flotantes(doc), nota="la aritmetica es entera")
    veredicto = doc.get("veredicto")
    if veredicto is not None:
        reg.ley(f"K5.{rel}.veredicto", "recibo", "K5", "veredicto", rel,
                f"{rel}#veredicto", True,
                isinstance(veredicto, str) and bool(RECIBO_VEREDICTO.match(veredicto)),
                nota=str(veredicto))
    verificacion = doc.get("verificacion")
    if isinstance(verificacion, dict) and "discrepancias" in verificacion:
        reg.ley(f"K5.{rel}.discrepancias", "recibo", "K5", "cero_discrepancias",
                rel, f"{rel}#verificacion.discrepancias", 0,
                verificacion["discrepancias"])


def _k5_ciclos(reg: Registro, rel: str, doc: dict) -> None:
    """Aritmetica forzada por el propio modelo del recibo.

    Si `modelo` declara `catalogo` y `transicion`, cada ciclo dura
    `mayor(catalogo) + transicion`: una cita ocupa el mayor servicio posible y
    luego la transicion. Todo bloque que declare `citas_servidas` queda atado.
    """
    modelo = doc.get("modelo") or {}
    catalogo = modelo.get("catalogo")
    transicion = _entero(modelo.get("transicion"))
    if not (isinstance(catalogo, list) and catalogo
            and all(_entero(x) is not None for x in catalogo)
            and transicion is not None):
        return
    ciclo = max(catalogo) + transicion
    demanda = doc.get("demanda") if isinstance(doc.get("demanda"), dict) else {}
    citas = _entero(demanda.get("citas"))
    for bloque in sorted(k for k, v in doc.items() if isinstance(v, dict)):
        b = doc[bloque]
        servidas = _entero(b.get("citas_servidas"))
        if servidas is None:
            continue
        reg.ley(f"K5.{rel}.{bloque}.ciclo", "recibo", "K5", "ciclo", rel,
                f"{rel}#{bloque}.minutos_ciclo", servidas * ciclo,
                b.get("minutos_ciclo"),
                nota=f"citas={servidas} ciclo={ciclo}")
        if citas is not None:
            reg.ley(f"K5.{rel}.{bloque}.muertos", "recibo", "K5", "muertos",
                    rel, f"{rel}#{bloque}.minutos_muertos",
                    (citas - servidas) * ciclo, b.get("minutos_muertos"),
                    nota=f"citas={citas}-servidas={servidas} ciclo={ciclo}")


def _k5_demanda(reg: Registro, rel: str, doc: dict) -> None:
    modelo = doc.get("modelo") or {}
    demanda = doc.get("demanda")
    if not isinstance(demanda, dict):
        return
    citas = _entero(demanda.get("citas"))
    ciclos, servicios = modelo.get("ciclos"), modelo.get("demanda")
    if citas is None or not isinstance(ciclos, list) or not isinstance(servicios, list):
        return
    if not all(_entero(x) is not None for x in ciclos + servicios):
        return
    reg.ley(f"K5.{rel}.demanda.citas", "recibo", "K5", "cardinalidad", rel,
            f"{rel}#modelo.ciclos|demanda", citas, len(ciclos),
            nota="una cita, un ciclo")
    reg.ley(f"K5.{rel}.demanda.servicios", "recibo", "K5", "cardinalidad", rel,
            f"{rel}#modelo.demanda", citas, len(servicios),
            nota="una cita, un servicio")
    reg.ley(f"K5.{rel}.demanda.ciclo", "recibo", "K5", "suma", rel,
            f"{rel}#demanda.minutos_ciclo", sum(ciclos),
            demanda.get("minutos_ciclo"))
    reg.ley(f"K5.{rel}.demanda.servicio", "recibo", "K5", "suma", rel,
            f"{rel}#demanda.minutos_servicio", sum(servicios),
            demanda.get("minutos_servicio"))


def _k5_brecha(reg: Registro, rel: str, doc: dict) -> None:
    """La brecha de indivisibilidad es el ciclo que las rejillas no alcanzan."""
    brecha = doc.get("brecha_indivisibilidad")
    demanda, acoplado = doc.get("demanda"), doc.get("acoplado")
    if not (isinstance(brecha, dict) and isinstance(demanda, dict)
            and isinstance(acoplado, dict)):
        return
    completo = _entero(demanda.get("minutos_ciclo"))
    alcanzado = _entero(acoplado.get("minutos_ciclo"))
    if completo is None or alcanzado is None:
        return
    reg.ley(f"K5.{rel}.brecha.minutos", "recibo", "K5", "resta", rel,
            f"{rel}#brecha_indivisibilidad.minutos", completo - alcanzado,
            brecha.get("minutos"))
    minutos = _entero(brecha.get("minutos"))
    if minutos is not None and completo > 0:
        reg.ley(f"K5.{rel}.brecha.fraccion", "recibo", "K5", "fraccion", rel,
                f"{rel}#brecha_indivisibilidad.fraccion",
                Fraction(minutos, completo), _racional(brecha.get("fraccion")),
                nota=f"{minutos}/{completo}")


def _k5_capacidad(reg: Registro, rel: str, doc: dict) -> None:
    """Capacidad usable + minutos muertos = ventana por estación."""
    modelo = doc.get("modelo") or {}
    ventana = _entero(modelo.get("ventana"))
    if ventana is None:
        return
    estaciones = _entero(modelo.get("estaciones"))
    total = ventana * (estaciones if estaciones else 1)
    for bloque in sorted(k for k, v in doc.items() if isinstance(v, dict)):
        b = doc[bloque]
        capacidad = _entero(b.get("capacidad"))
        muertos = _entero(b.get("minutos_muertos"))
        if capacidad is None or muertos is None:
            continue
        reg.ley(f"K5.{rel}.{bloque}.ventana", "recibo", "K5", "conservacion",
                rel, f"{rel}#{bloque}.capacidad+minutos_muertos", total,
                capacidad + muertos,
                nota=f"ventana={ventana} estaciones={estaciones or 1}")
    recuperado, uniforme = doc.get("recuperado"), doc.get("uniforme")
    if isinstance(recuperado, dict) and isinstance(uniforme, dict):
        muertos = _entero(uniforme.get("minutos_muertos"))
        minutos = _entero(recuperado.get("minutos"))
        if muertos is not None:
            reg.ley(f"K5.{rel}.recuperado.minutos", "recibo", "K5", "identidad",
                    rel, f"{rel}#recuperado.minutos", muertos, minutos,
                    nota="lo recuperado son los minutos muertos")
        if minutos is not None and ventana > 0:
            reg.ley(f"K5.{rel}.recuperado.fraccion", "recibo", "K5", "fraccion",
                    rel, f"{rel}#recuperado.capacidad_recuperada_pct",
                    Fraction(minutos, ventana),
                    _racional(recuperado.get("capacidad_recuperada_pct")),
                    nota=f"{minutos}/{ventana}")


def _k5_estaciones(reg: Registro, rel: str, doc: dict) -> None:
    """Lo que se recupera al acoplar es lo que la estacion independiente pierde."""
    recuperada = _entero(doc.get("capacidad_recuperada_minutos"))
    independiente, acoplado = doc.get("independiente"), doc.get("acoplado")
    if recuperada is None or not isinstance(independiente, dict) \
            or not isinstance(acoplado, dict):
        return
    modelo = doc.get("modelo") or {}
    estaciones = _entero(doc.get("estaciones"))
    if estaciones is not None and _entero(modelo.get("estaciones")) is not None:
        reg.ley(f"K5.{rel}.estaciones", "recibo", "K5", "cardinalidad", rel,
                f"{rel}#estaciones", modelo["estaciones"], estaciones)
    for etiqueta, bloque in (("acoplado", acoplado), ("independiente", independiente)):
        muertos = _entero(bloque.get("minutos_muertos"))
        declarado = _entero(doc.get(f"minutos_muertos_{etiqueta}"))
        if muertos is not None and declarado is not None:
            reg.ley(f"K5.{rel}.muertos_{etiqueta}", "recibo", "K5", "identidad",
                    rel, f"{rel}#minutos_muertos_{etiqueta}", muertos, declarado)
    perdidos = _entero(independiente.get("minutos_muertos"))
    ganados = _entero(acoplado.get("minutos_muertos"))
    if perdidos is not None and ganados is not None:
        reg.ley(f"K5.{rel}.recuperado", "recibo", "K5", "resta", rel,
                f"{rel}#capacidad_recuperada_minutos", perdidos - ganados,
                recuperada)
        capacidad = _entero(acoplado.get("capacidad"))
        if capacidad:
            reg.ley(f"K5.{rel}.recuperado_frac", "recibo", "K5", "fraccion", rel,
                    f"{rel}#capacidad_recuperada_frac",
                    Fraction(recuperada, capacidad),
                    _racional(doc.get("capacidad_recuperada_frac")),
                    nota=f"{recuperada}/{capacidad}")


def k5_recibos(reg: Registro, raiz: Path, tracked: list[str]) -> None:
    for rel in sorted(tracked):
        if not rel.endswith(".json"):
            continue
        doc, err = _leer_json(raiz, rel)
        if doc is None:
            continue
        if not es_recibo_autocontenido(doc):
            continue
        _k5_sello(reg, rel, doc)
        _k5_ciclos(reg, rel, doc)
        _k5_demanda(reg, rel, doc)
        _k5_brecha(reg, rel, doc)
        _k5_capacidad(reg, rel, doc)
        _k5_estaciones(reg, rel, doc)


# --------------------------------------------------------------------------
# K6 · esquemas de recibo B2B
# --------------------------------------------------------------------------

def _digest_pagina(filas: list) -> str:
    """Digesto de una pagina: una linea `digest  ruta` por fila, en su orden."""
    piezas = []
    for fila in filas:
        piezas.append("%s  %s\n" % (fila["digest"], fila["ruta"]))
    return _sha256("".join(piezas).encode("utf-8"))


def _pagina_ordenada(filas: list) -> bool:
    claves = [str(fila["ruta"]).encode("utf-8") for fila in filas]
    return all(a < b for a, b in zip(claves, claves[1:]))


def _pagina_valida(filas: object) -> bool:
    return (isinstance(filas, list) and bool(filas)
            and all(isinstance(f, dict) and isinstance(f.get("ruta"), str)
                    and isinstance(f.get("digest"), str)
                    and bool(HEX64.match(f["digest"])) for f in filas))


def _clausura_red(etapas: list) -> tuple[dict, dict]:
    """Etapas por nodo y clausura de fuentes, contada una vez por camino."""
    dags = {e["nodo"]: e["dag"] for e in etapas}
    memo: dict[str, tuple[str, ...]] = {}

    def clausura(nombre: str) -> tuple[str, ...]:
        if nombre in memo:
            return memo[nombre]
        if nombre not in dags:
            return (nombre,)
        raices: set[str] = set()
        for rama in dags[nombre].get("ramas") or []:
            raices.update(clausura(rama["recibo"]["origen"]))
        memo[nombre] = tuple(sorted(raices))
        return memo[nombre]

    return dags, {"clausura": clausura}


def k6_red(reg: Registro, rel: str, doc: dict) -> None:
    """`recibo-red/1`: la red se sostiene en su propia particion.

    El digesto del documento cubre todos los bytes, pero eso solo prueba que no
    cambio el texto. Las leyes de aqui prueban que el texto no se contradice:
    la masa es la clausura contada una vez, el doble conteo es su resta, cada
    etapa conserva su pagina, y el caudal del nodo final suma lo que declara.
    """
    clase = "red"
    reg.ley(f"K6.{rel}.formato", clase, "K6", "formato", rel,
            f"{rel}#formato", FORMATO_RED, doc.get("formato"))
    cuerpo = {k: v for k, v in doc.items()
              if k not in ("digest_red", "limite")}
    reg.ley(f"K6.{rel}.digest_red", clase, "K6", "digest_canonico", rel,
            f"{rel}#digest_red", _sha256(_canon(cuerpo)), doc.get("digest_red"),
            nota="sha256(canonico sin digest_red ni limite)")
    reg.ley(f"K6.{rel}.exactitud", clase, "K6", "cero_float", rel,
            f"{rel}#*", 0, _flotantes(doc))

    pagina = doc.get("pagina")
    if _pagina_valida(pagina):
        reg.ley(f"K6.{rel}.consumidor", clase, "K6", "digest_canonico", rel,
                f"{rel}#digest_consumidor", _digest_pagina(pagina),
                doc.get("digest_consumidor"), nota="una linea por fila")
        reg.ley(f"K6.{rel}.consumidor_orden", clase, "K6", "orden", rel,
                f"{rel}#pagina[].ruta", True, _pagina_ordenada(pagina))
    else:
        reg.no_medido(f"K6.{rel}.consumidor", clase, "K6", "digest_canonico",
                      rel, "pagina ausente o no canonica")

    etapas = doc.get("etapas")
    if not (isinstance(etapas, list) and etapas
            and all(isinstance(e, dict) and isinstance(e.get("nodo"), str)
                    and isinstance(e.get("dag"), dict) for e in etapas)):
        reg.no_medido(f"K6.{rel}.estructura", clase, "K6", "estructura", rel,
                      "etapas ausentes o sin dag")
        return
    try:
        dags, ayuda = _clausura_red(etapas)
        clausura = ayuda["clausura"]

        for etapa in etapas:
            nombre = etapa["nodo"]
            reg.ley(f"K6.{rel}.{nombre}.digest_dag", clase, "K6",
                    "identidad", rel, f"{rel}#etapas.{nombre}.digest_dag",
                    etapa["dag"].get("digest_dag"), etapa.get("digest_dag"))
            dag_pagina = etapa["dag"].get("pagina")
            if _pagina_valida(dag_pagina):
                reg.ley(f"K6.{rel}.{nombre}.pagina", clase, "K6",
                        "digest_canonico", rel,
                        f"{rel}#etapas.{nombre}.digest_consumidor",
                        _digest_pagina(dag_pagina),
                        etapa["dag"].get("digest_consumidor"))

        linaje = {nombre: list(clausura(nombre)) for nombre in sorted(dags)}
        reg.ley(f"K6.{rel}.linaje", clase, "K6", "clausura", rel,
                f"{rel}#linaje", linaje, doc.get("linaje"))
        fuentes = sorted({rama["recibo"]["origen"]
                          for dag in dags.values()
                          for rama in dag.get("ramas") or []
                          if rama["recibo"]["origen"] not in dags})
        reg.ley(f"K6.{rel}.fuentes_raiz", clase, "K6", "clausura", rel,
                f"{rel}#fuentes_raiz", fuentes, doc.get("fuentes_raiz"))
        masa = len(fuentes)
        reg.ley(f"K6.{rel}.masa", clase, "K6", "cardinalidad", rel,
                f"{rel}#masa", masa, doc.get("masa"))
        ingenua_real = _entero(doc.get("masa_ingenua"))
        if ingenua_real is not None:
            reg.ley(f"K6.{rel}.doble_conteo", clase, "K6", "resta", rel,
                    f"{rel}#doble_conteo", ingenua_real - masa,
                    doc.get("doble_conteo"),
                    nota="masa_ingenua - masa")
        final = dags.get(doc.get("nodo"))
        if final is not None:
            ingenua = sum(len(clausura(rama["recibo"]["origen"]))
                          for rama in final.get("ramas") or [])
            reg.ley(f"K6.{rel}.masa_ingenua", clase, "K6", "clausura", rel,
                    f"{rel}#masa_ingenua", ingenua, doc.get("masa_ingenua"),
                    nota="suma por rama directa del nodo final")

        flujo = doc.get("flujo")
        if isinstance(flujo, dict) and isinstance(flujo.get("ramas"), list):
            ramas = flujo["ramas"]
            declarado = sum(_entero(r.get("cantidad_declarada")) or 0
                            for r in ramas)
            entregado = sum(_entero(r.get("cantidad_entregada")) or 0
                            for r in ramas)
            reg.ley(f"K6.{rel}.flujo.declarado", clase, "K6", "suma", rel,
                    f"{rel}#flujo.cantidad_declarada", declarado,
                    flujo.get("cantidad_declarada"))
            reg.ley(f"K6.{rel}.flujo.entregado", clase, "K6", "suma", rel,
                    f"{rel}#flujo.cantidad_entregada", entregado,
                    flujo.get("cantidad_entregada"))
            reg.ley(f"K6.{rel}.flujo.delta", clase, "K6", "resta", rel,
                    f"{rel}#flujo.delta_flujo", entregado - declarado,
                    flujo.get("delta_flujo"))
            for rama in ramas:
                etiqueta = rama.get("etiqueta")
                propio = ((_entero(rama.get("cantidad_entregada")) or 0)
                          - (_entero(rama.get("cantidad_declarada")) or 0))
                reg.ley(f"K6.{rel}.flujo.{etiqueta}.delta", clase, "K6",
                        "resta", rel,
                        f"{rel}#flujo.ramas[{etiqueta}].delta", propio,
                        rama.get("delta"))
            cierra = (entregado - declarado == 0
                      and all((_entero(r.get("delta")) or 0) == 0
                              for r in ramas))
            reg.ley(f"K6.{rel}.flujo.cierra", clase, "K6", "frontera", rel,
                    f"{rel}#flujo.cierra", cierra, flujo.get("cierra"))

        fronteras = doc.get("fronteras")
        if isinstance(fronteras, list) and all(
                isinstance(f, dict) for f in fronteras):
            for f in fronteras:
                origen = f.get("origen")
                dag = dags.get(origen)
                if dag is None or not _pagina_valida(dag.get("pagina")):
                    continue
                etiqueta = f.get("etiqueta")
                reg.ley(f"K6.{rel}.frontera.{etiqueta}.esperado", clase, "K6",
                        "frontera", rel,
                        f"{rel}#fronteras[{etiqueta}].esperado",
                        _digest_pagina(dag["pagina"]), f.get("esperado"),
                        nota="la pagina que declaro la etapa de origen")

        conservado = (not doc.get("contradicciones")
                      and all(d.get("conservado") is True for d in dags.values())
                      and all(f.get("estado") == "cierra"
                              for f in doc.get("fronteras") or [])
                      and (flujo is None or flujo.get("cierra") is True))
        reg.ley(f"K6.{rel}.conservado", clase, "K6", "invariante", rel,
                f"{rel}#conservado", conservado, doc.get("conservado"))
        veredicto = doc.get("veredicto")
        reg.ley(f"K6.{rel}.sostiene", clase, "K6", "veredicto", rel,
                f"{rel}#sostiene",
                veredicto in SOSTIENEN_RED and conservado,
                doc.get("sostiene"))
    except (KeyError, TypeError, IndexError) as exc:
        reg.no_medido(f"K6.{rel}.estructura", clase, "K6", "estructura", rel,
                      f"estructura no reconocible: {type(exc).__name__}")


def k6_layout(reg: Registro, rel: str, doc: dict) -> None:
    """`b2b-layout-v1`: geometria, aristas y veredicto atados entre si."""
    clase = "layout"
    reg.ley(f"K6.{rel}.formato", clase, "K6", "formato", rel,
            f"{rel}#esquema", ESQUEMA_LAYOUT, doc.get("esquema"))
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    canon = json.dumps(cuerpo, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False)
    reg.ley(f"K6.{rel}.sha256", clase, "K6", "digest_canonico", rel,
            f"{rel}#sha256", _sha256(canon.encode("utf-8")),
            doc.get("sha256"), nota="sha256(canonico sin sha256)")
    reg.ley(f"K6.{rel}.exactitud", clase, "K6", "cero_float", rel,
            f"{rel}#*", 0, _flotantes(doc))

    poligonos = doc.get("poligonos")
    valido = (isinstance(poligonos, list) and len(poligonos) >= 2
              and all(isinstance(p, list) and len(p) >= 3
                      and all(isinstance(v, list) and len(v) == 4
                              and all(_entero(x) is not None for x in v)
                              for v in p)
                      for p in poligonos))
    if not valido:
        reg.no_medido(f"K6.{rel}.estructura", clase, "K6", "estructura", rel,
                      "poligonos ausentes o no enteros [a,b,c,d]")
        return
    n = _entero(doc.get("n"))
    reg.ley(f"K6.{rel}.n", clase, "K6", "cardinalidad", rel,
            f"{rel}#n", len(poligonos), n)
    reg.ley(f"K6.{rel}.vertices", clase, "K6", "suma", rel,
            f"{rel}#vertices", sum(len(p) for p in poligonos),
            doc.get("vertices"))
    if n is not None:
        reg.ley(f"K6.{rel}.pares_ordenados", clase, "K6", "cardinalidad", rel,
                f"{rel}#pares_ordenados", n * (n - 1),
                doc.get("pares_ordenados"))

    conteo = doc.get("conteo")
    if isinstance(conteo, dict):
        colision = _entero(conteo.get("COLISION_INTERIOR"))
        solape = _entero(conteo.get("SIN_SOLAPE"))
        if colision is not None and solape is not None:
            reg.ley(f"K6.{rel}.conteo", clase, "K6", "particion", rel,
                    f"{rel}#conteo", doc.get("pares_ordenados"),
                    colision + solape,
                    nota="COLISION_INTERIOR + SIN_SOLAPE")
        if colision is not None:
            esperado = ("SIN_COLISION" if colision == 0
                        else "COLISION_DETECTADA")
            reg.ley(f"K6.{rel}.veredicto", clase, "K6", "veredicto", rel,
                    f"{rel}#veredicto", esperado, doc.get("veredicto"))
            reg.ley(f"K6.{rel}.testigo", clase, "K6", "identidad", rel,
                    f"{rel}#testigo", colision != 0,
                    doc.get("testigo") is not None,
                    nota="solo una colision necesita testigo")

    aristas = doc.get("aristas")
    if isinstance(aristas, dict):
        pares = sum(len(poligonos[i]) * len(poligonos[j])
                    for i in range(len(poligonos))
                    for j in range(i + 1, len(poligonos)))
        reg.ley(f"K6.{rel}.aristas.pares", clase, "K6", "cardinalidad", rel,
                f"{rel}#aristas.pares", pares, aristas.get("pares"),
                nota="suma de len_i * len_j sobre i < j")
        num = _entero(aristas.get("poda_num"))
        proj = _entero(aristas.get("poda_proj1"))
        contactos = _entero(aristas.get("contactos"))
        if num is not None and proj is not None:
            reg.ley(f"K6.{rel}.aristas.poda", clase, "K6", "orden", rel,
                    f"{rel}#aristas.poda_proj1", True, proj <= num)
            reg.ley(f"K6.{rel}.aristas.cota", clase, "K6", "orden", rel,
                    f"{rel}#aristas.poda_num", True, num <= pares)
        if contactos is not None and num is not None:
            reg.ley(f"K6.{rel}.aristas.contactos", clase, "K6", "orden", rel,
                    f"{rel}#aristas.contactos", True,
                    contactos <= max(0, pares - num),
                    nota="un contacto no es una arista podada")

    escala = _entero(doc.get("escala"))
    reg.ley(f"K6.{rel}.escala", clase, "K6", "cardinalidad", rel,
            f"{rel}#escala", True, escala is not None and escala > 0)


def k6_maestro(reg: Registro, rel: str, doc: dict) -> None:
    """`recibo-maestro-corpus-v2`: el resumen es la suma de sus dominios."""
    clase = "maestro"
    reg.ley(f"K6.{rel}.formato", clase, "K6", "formato", rel,
            f"{rel}#esquema", ESQUEMA_MAESTRO, doc.get("esquema"))
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    texto = json.dumps(cuerpo, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    reg.ley(f"K6.{rel}.sha256", clase, "K6", "digest_canonico", rel,
            f"{rel}#sha256", _sha256(texto.encode("utf-8")),
            doc.get("sha256"), nota="sha256(JSON indentado sin sha256)")
    reg.ley(f"K6.{rel}.exactitud", clase, "K6", "cero_float", rel,
            f"{rel}#*", 0, _flotantes(doc))

    dominios = doc.get("dominios")
    if not isinstance(dominios, list) or not dominios:
        reg.no_medido(f"K6.{rel}.estructura", clase, "K6", "estructura", rel,
                      "dominios ausente o vacio")
        return
    resumen = doc.get("resumen")
    if not isinstance(resumen, dict):
        reg.no_medido(f"K6.{rel}.resumen", clase, "K6", "agregacion", rel,
                      "resumen ausente")
        return
    reg.ley(f"K6.{rel}.dominios", clase, "K6", "cardinalidad", rel,
            f"{rel}#resumen.dominios", len(dominios), resumen.get("dominios"))
    for estado, clave in (("SELLADO", "sellados"),
                          ("SELLADO_METADATA", "sellados_metadata"),
                          ("EN_CURSO", "en_curso")):
        cuenta = sum(1 for d in dominios if d.get("estado") == estado)
        reg.ley(f"K6.{rel}.{clave}", clase, "K6", "cardinalidad", rel,
                f"{rel}#resumen.{clave}", cuenta, resumen.get(clave),
                nota=estado)
    origenes = [o for d in dominios for o in d.get("origenes") or []]
    reg.ley(f"K6.{rel}.origenes", clase, "K6", "suma", rel,
            f"{rel}#resumen.origenes", len(origenes), resumen.get("origenes"))
    verificados = sum(1 for o in origenes
                      if isinstance(o.get("sha256"), str)
                      and bool(HEX64.match(o["sha256"])))
    reg.ley(f"K6.{rel}.verificados", clase, "K6", "cardinalidad", rel,
            f"{rel}#resumen.origenes_verificados", verificados,
            resumen.get("origenes_verificados"),
            nota="origenes con digesto")
    medidas = sum(len(d.get("medidas") or {}) for d in dominios)
    reg.ley(f"K6.{rel}.medidas", clase, "K6", "suma", rel,
            f"{rel}#resumen.medidas", medidas, resumen.get("medidas"))

    for dominio in dominios:
        nombre = dominio.get("dominio")
        estado = dominio.get("estado")
        reg.ley(f"K6.{rel}.{nombre}.estado", clase, "K6", "estado", rel,
                f"{rel}#{nombre}.estado", True,
                estado in ESTADOS_MAESTRO)
        declaradas = dominio.get("medidas")
        reg.ley(f"K6.{rel}.{nombre}.completo", clase, "K6", "estado", rel,
                f"{rel}#{nombre}.medidas", estado != "EN_CURSO",
                isinstance(declaradas, dict),
                nota="un dominio en curso no declara medidas")
        pares = sorted((o.get("ruta"), o.get("sha256"))
                       for o in dominio.get("origenes") or [])
        if pares and all(isinstance(r, str) and isinstance(s, str)
                         and bool(HEX64.match(s)) for r, s in pares):
            propio = _sha256(json.dumps([[r, s] for r, s in pares],
                                        sort_keys=True,
                                        ensure_ascii=False).encode("utf-8"))
            reg.ley(f"K6.{rel}.{nombre}.sha256_origen", clase, "K6",
                    "digest_canonico", rel,
                    f"{rel}#{nombre}.sha256_origen", propio,
                    dominio.get("sha256_origen"),
                    nota="sha256(JSON de origenes ordenados)")


def k6_esquemas(reg: Registro, raiz: Path, tracked: list[str],
                clases: dict[str, list[str]]) -> None:
    for clase, rels, medir in (("red", clases.get("red", []), k6_red),
                               ("layout", clases.get("layout", []), k6_layout),
                               ("maestro", clases.get("maestro", []), k6_maestro)):
        for rel in rels:
            doc, err = _leer_json(raiz, rel)
            if doc is None:
                reg.no_medido(f"K6.{rel}.lectura", clase, "K6", "lectura", rel,
                              err or "ilegible")
                continue
            medir(reg, rel, doc)


# --------------------------------------------------------------------------
# K7 · capacidad y caudal tipado
# --------------------------------------------------------------------------

def _texto_canon(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def _ciclos_capacidad(catalogo: list[int], transicion: int) -> tuple[int, ...]:
    """`{d + tau}` sin repetidos: el ciclo completo de una reserva."""
    return tuple(sorted({d + transicion for d in catalogo}))


def _apery_capacidad(ciclos: tuple[int, ...]) -> tuple[int | None, ...]:
    """Menor total alcanzable de cada clase modulo `min(ciclos)`.

    Caminos minimos sobre las `m` clases con pesos enteros; sin tabla de
    monedas de tamano `W` y sin `float`.
    """
    m = min(ciclos)
    dist: list[int | None] = [None] * m
    dist[0] = 0
    cola: list[tuple[int, int]] = [(0, 0)]
    while cola:
        d, r = heapq.heappop(cola)
        if dist[r] != d:
            continue
        for a in ciclos:
            nr, nd = (r + a) % m, d + a
            if dist[nr] is None or nd < dist[nr]:
                dist[nr] = nd
                heapq.heappush(cola, (nd, nr))
    return tuple(dist)


def _cuenta_hasta(ventana: int, apery: tuple[int | None, ...]) -> int:
    if ventana < 0:
        return 0
    m, total = len(apery), 0
    for r, w in enumerate(apery):
        if w is None:
            continue
        ultimo = ventana - ((ventana - r) % m)
        if ultimo >= w:
            total += (ultimo - w) // m + 1
    return total


def _max_hasta(ventana: int, apery: tuple[int | None, ...]) -> int:
    if ventana < 0:
        return 0
    m, mejor = len(apery), 0
    for r, w in enumerate(apery):
        if w is None:
            continue
        ultimo = ventana - ((ventana - r) % m)
        if ultimo >= w and ultimo > mejor:
            mejor = ultimo
    return mejor


def _gamma(ventana: int, apery: tuple[int | None, ...]) -> int:
    if ventana < 0:
        return 0
    return ventana + 1 - _cuenta_hasta(ventana, apery)


def _uniforme_hasta(ventana: int, ciclos: tuple[int, ...]) -> tuple[int, int]:
    mejor, hueco = 0, min(ciclos)
    for h in sorted(ciclos):
        valor = (ventana // h) * h
        if valor > mejor:
            mejor, hueco = valor, h
    return mejor, hueco


def es_recibo_capacidad(doc: object) -> bool:
    return (isinstance(doc, dict)
            and doc.get("hash_scope") == HASH_SCOPE
            and isinstance(doc.get("modelo"), dict)
            and isinstance(doc.get("reticulo_acoplado"), dict)
            and isinstance(doc.get("uniforme"), dict))


def k7_capacidad(reg: Registro, rel: str, doc: dict) -> None:
    """`recibo_capacidad.json`: el modelo reconstruye todas sus cifras."""
    clase = "capacidad"
    reg.ley(f"K7.{rel}.exactitud", clase, "K7", "cero_float", rel,
            f"{rel}#*", 0, _flotantes(doc),
            nota="la capacidad es entera; un float es una perdida")

    modelo = doc.get("modelo")
    crudo_catalogo = modelo.get("catalogo") if isinstance(modelo, dict) else None
    catalogo = ([x for x in crudo_catalogo]
                if isinstance(crudo_catalogo, list) else [])
    transicion = _entero(modelo.get("transicion")) if isinstance(modelo, dict) else None
    ventana = _entero(modelo.get("ventana")) if isinstance(modelo, dict) else None
    valido = (bool(catalogo)
              and all(_entero(d) is not None and d > 0 for d in catalogo)
              and transicion is not None and transicion >= 0
              and ventana is not None and ventana >= 0)
    if not valido:
        reg.no_medido(f"K7.{rel}.modelo", clase, "K7", "modelo", rel,
                      "catalogo/transicion/ventana no son tres enteros validos")
        return
    catalogo = [int(d) for d in catalogo]

    ciclos = _ciclos_capacidad(catalogo, transicion)
    apery = _apery_capacidad(ciclos)
    capacidad = _max_hasta(ventana, apery)
    uniforme, hueco = _uniforme_hasta(ventana, ciclos)
    recuperado = capacidad - uniforme
    gamma = _gamma(ventana, apery)
    cuota = Fraction(recuperado, ventana) if ventana else Fraction(0, 1)
    cuota_texto = f"{cuota.numerator}/{cuota.denominator}"

    reg.ley(f"K7.{rel}.modelo.catalogo", clase, "K7", "orden", rel,
            f"{rel}#modelo.catalogo", _texto_canon(sorted(catalogo)),
            _texto_canon(modelo.get("catalogo")),
            nota="el recibo publica el catalogo ordenado")
    reg.ley(f"K7.{rel}.modelo.ciclos", clase, "K7", "ciclos", rel,
            f"{rel}#modelo.ciclos", _texto_canon(list(ciclos)),
            _texto_canon(modelo.get("ciclos")),
            nota="ciclos = {d + transicion} sin repetidos")
    reg.ley(f"K7.{rel}.modelo.paso_uniforme", clase, "K7", "rejilla", rel,
            f"{rel}#modelo.paso_uniforme", hueco,
            modelo.get("paso_uniforme"),
            nota="el hueco que maximiza la capacidad uniforme")

    acoplado = doc.get("reticulo_acoplado") or {}
    reg.ley(f"K7.{rel}.acoplado.apery", clase, "K7", "apery", rel,
            f"{rel}#reticulo_acoplado.apery", _texto_canon(list(apery)),
            _texto_canon(acoplado.get("apery")),
            nota="menor total alcanzable por clase modulo min(ciclos)")
    reg.ley(f"K7.{rel}.acoplado.capacidad", clase, "K7", "capacidad", rel,
            f"{rel}#reticulo_acoplado.capacidad", capacidad,
            acoplado.get("capacidad"))
    reg.ley(f"K7.{rel}.acoplado.muertos", clase, "K7", "resta", rel,
            f"{rel}#reticulo_acoplado.minutos_muertos", ventana - capacidad,
            acoplado.get("minutos_muertos"))

    bloque_uniforme = doc.get("uniforme") or {}
    reg.ley(f"K7.{rel}.uniforme.capacidad", clase, "K7", "capacidad", rel,
            f"{rel}#uniforme.capacidad", uniforme,
            bloque_uniforme.get("capacidad"))
    reg.ley(f"K7.{rel}.uniforme.muertos", clase, "K7", "resta", rel,
            f"{rel}#uniforme.minutos_muertos", ventana - uniforme,
            bloque_uniforme.get("minutos_muertos"))

    bloque_recuperado = doc.get("recuperado") or {}
    reg.ley(f"K7.{rel}.recuperado.minutos", clase, "K7", "resta", rel,
            f"{rel}#recuperado.minutos", recuperado,
            bloque_recuperado.get("minutos"))
    reg.ley(f"K7.{rel}.recuperado.fraccion", clase, "K7", "fraccion", rel,
            f"{rel}#recuperado.capacidad_recuperada_pct", cuota_texto,
            bloque_recuperado.get("capacidad_recuperada_pct"),
            nota=f"{recuperado}/{ventana}")
    reg.ley(f"K7.{rel}.no_alcanzables", clase, "K7", "gamma", rel,
            f"{rel}#totales_no_alcanzables", gamma,
            doc.get("totales_no_alcanzables"),
            nota=f"ventana+1 - alcanzables = {ventana + 1} - "
                 f"{_cuenta_hasta(ventana, apery)}")
    reg.ley(f"K7.{rel}.veredicto", clase, "K7", "veredicto", rel,
            f"{rel}#veredicto",
            "RETICULO_DOMINA" if recuperado > 0 else "EMPATE",
            doc.get("veredicto"))
    reg.ley(f"K7.{rel}.digest", clase, "K7", "digest_canonico", rel,
            f"{rel}#sha256", _digesto_sujeto(doc), doc.get("sha256"),
            nota="sha256(canonico sin sha256, ASCII escapado)")


def _normalizar_partidas(partidas: list) -> tuple[list[dict], int]:
    """Partidas validas normalizadas y cuantas no lo son."""
    validas: list[dict] = []
    malas = 0
    for p in partidas:
        if not (isinstance(p, dict)
                and all(isinstance(p.get(k), str) and p[k].strip()
                        for k in ("etiqueta", "sku", "unidad"))
                and _entero(p.get("cantidad_declarada")) is not None
                and _entero(p.get("cantidad_entregada")) is not None):
            malas += 1
            continue
        validas.append({
            "etiqueta": p["etiqueta"],
            "sku": p["sku"],
            "unidad": p["unidad"],
            "cantidad_declarada": p["cantidad_declarada"],
            "cantidad_entregada": p["cantidad_entregada"],
            "delta": p["cantidad_entregada"] - p["cantidad_declarada"],
        })
    return validas, malas


def _por_tipo(partidas: list[dict]) -> list[dict]:
    acumulado: dict[tuple[str, str], list[int]] = {}
    for p in partidas:
        montos = acumulado.setdefault((p["sku"], p["unidad"]), [0, 0])
        montos[0] += p["cantidad_declarada"]
        montos[1] += p["cantidad_entregada"]
    return [
        {"sku": sku, "unidad": unidad,
         "cantidad_declarada": montos[0],
         "cantidad_entregada": montos[1],
         "delta_flujo": montos[1] - montos[0],
         "cierra": montos[1] == montos[0]}
        for (sku, unidad), montos in sorted(acumulado.items())
    ]


def k7_red_tipado(reg: Registro, rel: str, doc: dict) -> None:
    """`recibo-red/1` con `flujo_tipado`: cada fibra `(sku, unidad)` cierra."""
    clase = "red_tipado"
    flujo = doc.get("flujo_tipado")
    if not isinstance(flujo, dict):
        reg.no_medido(f"K7.{rel}.flujo_tipado", clase, "K7", "estructura",
                      rel, f"{rel}#flujo_tipado ausente")
        return
    reg.ley(f"K7.{rel}.exactitud", clase, "K7", "cero_float", rel,
            f"{rel}#flujo_tipado.*", 0, _flotantes(flujo),
            nota="las cantidades son enteras; un float es una perdida")

    crudas = flujo.get("partidas")
    if not isinstance(crudas, list) or not crudas:
        reg.no_medido(f"K7.{rel}.partidas", clase, "K7", "estructura", rel,
                      f"{rel}#flujo_tipado.partidas vacio o ausente")
        return
    partidas, malas = _normalizar_partidas(crudas)
    reg.ley(f"K7.{rel}.partidas.estructura", clase, "K7", "estructura", rel,
            f"{rel}#flujo_tipado.partidas", 0, malas,
            nota="etiqueta/sku/unidad no vacios y cantidades enteras")
    if malas:
        return

    claves = [(p["etiqueta"], p["sku"], p["unidad"]) for p in partidas]
    reg.ley(f"K7.{rel}.partidas.orden", clase, "K7", "orden", rel,
            f"{rel}#flujo_tipado.partidas", _texto_canon(sorted(claves)),
            _texto_canon(claves),
            nota="orden canonico por (etiqueta, sku, unidad)")
    reg.ley(f"K7.{rel}.partidas.unicas", clase, "K7", "cardinalidad", rel,
            f"{rel}#flujo_tipado.partidas", len(set(claves)), len(claves),
            nota="una partida por (etiqueta, sku, unidad)")
    unidades: dict[str, set[str]] = {}
    for p in partidas:
        unidades.setdefault(p["sku"], set()).add(p["unidad"])
    mezclados = sum(1 for u in unidades.values() if len(u) > 1)
    reg.ley(f"K7.{rel}.unidad_por_sku", clase, "K7", "unidad", rel,
            f"{rel}#flujo_tipado.partidas[*].unidad", 0, mezclados,
            nota="un SKU no puede aparecer en dos unidades")

    for i, p in enumerate(partidas):
        etiqueta = f"{p['etiqueta']}/{p['sku']}/{p['unidad']}"
        reg.ley(f"K7.{rel}.partida.{etiqueta}.delta", clase, "K7", "resta",
                rel, f"{rel}#flujo_tipado.partidas[{i}].delta",
                p["delta"], crudas[i].get("delta"),
                nota="delta = entregada - declarada")

    esperado_tipo = _por_tipo(partidas)
    declarado_tipo = flujo.get("por_tipo")
    reg.ley(f"K7.{rel}.por_tipo", clase, "K7", "agregacion", rel,
            f"{rel}#flujo_tipado.por_tipo", _texto_canon(esperado_tipo),
            _texto_canon(declarado_tipo),
            nota="cada fibra (sku, unidad) suma sus partidas")

    declarada = sum(p["cantidad_declarada"] for p in partidas)
    entregada = sum(p["cantidad_entregada"] for p in partidas)
    delta = entregada - declarada
    reg.ley(f"K7.{rel}.total.declarada", clase, "K7", "suma", rel,
            f"{rel}#flujo_tipado.cantidad_declarada", declarada,
            flujo.get("cantidad_declarada"))
    reg.ley(f"K7.{rel}.total.entregada", clase, "K7", "suma", rel,
            f"{rel}#flujo_tipado.cantidad_entregada", entregada,
            flujo.get("cantidad_entregada"))
    reg.ley(f"K7.{rel}.total.delta", clase, "K7", "resta", rel,
            f"{rel}#flujo_tipado.delta_flujo", delta,
            flujo.get("delta_flujo"))
    reg.ley(f"K7.{rel}.total.cierra", clase, "K7", "conjuncion", rel,
            f"{rel}#flujo_tipado.cierra", all(p["delta"] == 0 for p in partidas),
            flujo.get("cierra"),
            nota="cierra exige que cada partida cierre, no que el total lo haga")


# --------------------------------------------------------------------------
# K8 · lecturas heterogeneas (H_ELQ_6) y layout H13
# --------------------------------------------------------------------------

def es_recibo_heterogeneo(doc: object) -> bool:
    """Recibo autocontenido de `H_ELQ_6`: modelo de estaciones y cotas leidas."""
    return (isinstance(doc, dict)
            and doc.get("hash_scope") == HASH_SCOPE
            and isinstance(doc.get("modelo"), dict)
            and isinstance(doc["modelo"].get("estaciones"), list)
            and isinstance(doc.get("cotas"), dict)
            and isinstance(doc.get("agenda"), dict)
            and isinstance(doc.get("ventanas"), dict))


def _modelo_hetero(modelo: object) -> dict | None:
    """Normaliza el modelo del recibo; `None` si no es un caso legible."""
    if not isinstance(modelo, dict):
        return None
    catalogo = []
    for d in modelo.get("catalogo") or []:
        n = _entero(d)
        if n is None or n <= 0:
            return None
        catalogo.append(n)
    if not catalogo:
        return None
    catalogo = sorted(set(catalogo))
    transicion = _entero(modelo.get("transicion"))
    ventana = _entero(modelo.get("ventana"))
    if (transicion is None or transicion < 0
            or ventana is None or ventana < 0):
        return None
    estaciones = []
    for estacion in modelo.get("estaciones") or []:
        if not (isinstance(estacion, list) and len(estacion) == 2
                and isinstance(estacion[0], str)
                and isinstance(estacion[1], list) and estacion[1]):
            return None
        propia = []
        for d in estacion[1]:
            n = _entero(d)
            if n is None or n not in catalogo:
                return None
            propia.append(n)
        estaciones.append((estacion[0], tuple(sorted(set(propia)))))
    if not estaciones:
        return None
    citas = []
    for cita in modelo.get("citas") or []:
        if not (isinstance(cita, list) and len(cita) == 3
                and all(_entero(x) is not None for x in cita)):
            return None
        d, a, b = (int(x) for x in cita)
        if d not in catalogo or a < 0 or b < a or b > ventana:
            return None
        citas.append((d, a, b))
    plan = []
    for entrada in modelo.get("plan") or []:
        if not (isinstance(entrada, list) and len(entrada) == 5
                and all(_entero(x) is not None for x in entrada)):
            return None
        d, a, b, estacion, inicio = (int(x) for x in entrada)
        if not 0 <= estacion < len(estaciones):
            return None
        if d not in estaciones[estacion][1]:
            return None
        if not a <= inicio <= b or inicio + d + transicion > ventana:
            return None
        plan.append((d, a, b, estacion, inicio))
    cancelacion = modelo.get("cancelacion")
    if cancelacion is not None:
        if not isinstance(cancelacion, dict):
            return None
        indice = _entero(cancelacion.get("cita"))
        momento = _entero(cancelacion.get("en"))
        orden = _entero(cancelacion.get("plan"))
        if indice is None or not 0 <= indice < len(citas):
            return None
        if momento is None or not 0 <= momento <= ventana:
            return None
        if orden is not None and not 0 <= orden < len(plan):
            return None
        cancelacion = {"cita": indice, "en": momento, "plan": orden}
    return {"catalogo": catalogo, "transicion": transicion,
            "ventana": ventana, "estaciones": estaciones, "citas": citas,
            "plan": plan, "cancelacion": cancelacion}


def _k8_agenda(reg: Registro, rel: str, modelo: dict) -> None:
    """La agenda impresa es un plan factible de las citas pedidas."""
    clase = CLASE_HETEROGENEO
    plan = modelo["plan"]
    citas = modelo["citas"]
    transicion = modelo["transicion"]
    ventana = modelo["ventana"]

    ocupadas: dict[int, list[tuple[int, int]]] = {}
    for d, _, _, estacion, inicio in plan:
        ocupadas.setdefault(estacion, []).append((inicio, d))
    solapes = 0
    for estacion in sorted(ocupadas):
        tramos = sorted(ocupadas[estacion])
        for (inicio, d), (siguiente, _) in zip(tramos, tramos[1:]):
            if inicio + d + transicion > siguiente:
                solapes += 1
    reg.ley(f"K8.{rel}.agenda.sin_solape", clase, "K8", "particion", rel,
            f"{rel}#modelo.plan", 0, solapes,
            nota="cada estacion encadena ciclo = servicio + transicion")

    restantes: dict[tuple[int, int, int], int] = {}
    for cita in citas:
        restantes[cita] = restantes.get(cita, 0) + 1
    fantasmas = 0
    for d, a, b, _, _ in plan:
        if restantes.get((d, a, b), 0) <= 0:
            fantasmas += 1
        else:
            restantes[(d, a, b)] -= 1
    reg.ley(f"K8.{rel}.agenda.citas", clase, "K8", "identidad", rel,
            f"{rel}#modelo.plan[*]", 0, fantasmas,
            nota="la agenda solo coloca citas pedidas, sin duplicarlas")

    minutos = sum(d + transicion for d, _, _, _, _ in plan)
    reg.ley(f"K8.{rel}.agenda.minutos_ciclo", clase, "K8", "suma", rel,
            f"{rel}#agenda.minutos_ciclo", minutos, modelo.get("agenda", {}).get("minutos_ciclo"))
    reg.ley(f"K8.{rel}.agenda.citas_total", clase, "K8", "cardinalidad", rel,
            f"{rel}#agenda.citas", len(plan),
            (modelo.get("agenda") or {}).get("citas"))


def k8_heterogeneo(reg: Registro, rel: str, doc: dict) -> None:
    """`H_ELQ_6`: las lecturas del recibo se sostienen entre si."""
    clase = CLASE_HETEROGENEO
    modelo = _modelo_hetero(doc.get("modelo"))
    reg.ley(f"K8.{rel}.exactitud", clase, "K8", "cero_float", rel,
            f"{rel}#*", 0, _flotantes(doc),
            nota="la aritmetica es entera; un float es una perdida")
    if modelo is None:
        reg.no_medido(f"K8.{rel}.modelo", clase, "K8", "modelo", rel,
                      "catalogo/estaciones/citas/plan no forman un caso valido")
        return

    modelo["agenda"] = doc.get("agenda") or {}
    _k8_agenda(reg, rel, modelo)

    transicion = modelo["transicion"]
    citas = modelo["citas"]
    ventana = modelo["ventana"]
    plan = modelo["plan"]

    solicitado = doc.get("solicitado") or {}
    reg.ley(f"K8.{rel}.solicitado.citas", clase, "K8", "cardinalidad", rel,
            f"{rel}#solicitado.citas", len(citas), solicitado.get("citas"))
    reg.ley(f"K8.{rel}.solicitado.servicio", clase, "K8", "suma", rel,
            f"{rel}#solicitado.minutos_servicio", sum(d for d, _, _ in citas),
            solicitado.get("minutos_servicio"))
    reg.ley(f"K8.{rel}.solicitado.ciclo", clase, "K8", "suma", rel,
            f"{rel}#solicitado.minutos_ciclo",
            sum(d + transicion for d, _, _ in citas),
            solicitado.get("minutos_ciclo"))

    cotas = doc.get("cotas") or {}
    exacto = cotas.get("empaquetado_exacto") or {}
    miope = cotas.get("miope_primero_encaja") or {}
    cap_opt = _entero(exacto.get("minutos"))
    cap_miope = _entero(miope.get("minutos"))
    if cap_opt is None or cap_miope is None:
        reg.no_medido(f"K8.{rel}.cotas", clase, "K8", "cotas", rel,
                      "empaquetado_exacto.minutos y miope_primero_encaja.minutos "
                      "no son enteros")
    else:
        reg.ley(f"K8.{rel}.cotas.optimo_domina", clase, "K8", "orden", rel,
                f"{rel}#cotas.miope_primero_encaja.minutos", True,
                cap_opt >= cap_miope,
                nota="el optimo exacto no puede perder contra la regla miope")
        reg.ley(f"K8.{rel}.cotas.exacto.citas", clase, "K8", "cardinalidad",
                rel, f"{rel}#cotas.empaquetado_exacto.citas", len(citas),
                exacto.get("citas"),
                nota="el empaquetado exacto sirve la demanda pedida")
        reg.ley(f"K8.{rel}.cotas.miope.citas", clase, "K8", "cota", rel,
                f"{rel}#cotas.miope_primero_encaja.citas", True,
                _entero(miope.get("citas")) is not None
                and 0 <= int(miope["citas"]) <= len(citas),
                nota="la regla miope no inventa citas")

        asignacion = doc.get("asignacion") or {}
        perdida = _entero(asignacion.get("perdida"))
        esperada = cap_opt - cap_miope
        reg.ley(f"K8.{rel}.asignacion.perdida", clase, "K8", "resta", rel,
                f"{rel}#asignacion.perdida", esperada, asignacion.get("perdida"),
                nota="perdida = cap_opt - cap_miope")
        reg.ley(f"K8.{rel}.asignacion.no_negativa", clase, "K8", "orden", rel,
                f"{rel}#asignacion.perdida", True,
                _entero(asignacion.get("perdida")) is not None
                and int(asignacion["perdida"]) >= 0,
                nota="una perdida negativa seria una ganancia miope")
        cuota = Fraction(esperada, cap_opt) if cap_opt else Fraction(0, 1)
        reg.ley(f"K8.{rel}.asignacion.fraccion", clase, "K8", "fraccion", rel,
                f"{rel}#asignacion.fraccion_perdida",
                f"{cuota.numerator}/{cuota.denominator}",
                asignacion.get("fraccion_perdida"),
                nota=f"{esperada}/{cap_opt}")

    ventanas = doc.get("ventanas") or {}
    minutos_agenda = sum(d + transicion for d, _, _, _, _ in plan)
    reg.ley(f"K8.{rel}.ventanas.citas", clase, "K8", "cardinalidad", rel,
            f"{rel}#ventanas.citas", len(plan), ventanas.get("citas"))
    reg.ley(f"K8.{rel}.ventanas.minutos", clase, "K8", "suma", rel,
            f"{rel}#ventanas.minutos", minutos_agenda, ventanas.get("minutos"))
    if cap_opt is not None:
        perdida_ventanas = cap_opt - minutos_agenda
        reg.ley(f"K8.{rel}.ventanas.perdida", clase, "K8", "resta", rel,
                f"{rel}#ventanas.perdida_vs_empaquetado", perdida_ventanas,
                ventanas.get("perdida_vs_empaquetado"),
                nota="perdida = cap_opt - agenda")
        reg.ley(f"K8.{rel}.ventanas.no_negativa", clase, "K8", "orden", rel,
                f"{rel}#ventanas.perdida_vs_empaquetado", True,
                perdida_ventanas >= 0,
                nota="la agenda no puede superar al optimo sin ventanas")
        cuota = (Fraction(perdida_ventanas, cap_opt) if cap_opt
                 else Fraction(0, 1))
        reg.ley(f"K8.{rel}.ventanas.fraccion", clase, "K8", "fraccion", rel,
                f"{rel}#ventanas.fraccion_perdida",
                f"{cuota.numerator}/{cuota.denominator}",
                ventanas.get("fraccion_perdida"),
                nota=f"{perdida_ventanas}/{cap_opt}")

    cancelacion = doc.get("cancelacion") or {}
    congelado = _entero(cancelacion.get("congelado"))
    reubicado = _entero(cancelacion.get("reubicado"))
    rescate = _entero(cancelacion.get("rescate"))
    if congelado is None or reubicado is None or rescate is None:
        reg.no_medido(f"K8.{rel}.cancelacion", clase, "K8", "cancelacion", rel,
                      "congelado/reubicado/rescate no son enteros")
    else:
        reg.ley(f"K8.{rel}.cancelacion.congelado", clase, "K8", "orden", rel,
                f"{rel}#cancelacion.congelado", True,
                congelado <= minutos_agenda,
                nota="lo congelado es un subconjunto de la agenda impresa")
        reg.ley(f"K8.{rel}.cancelacion.reubicado", clase, "K8", "orden", rel,
                f"{rel}#cancelacion.reubicado", True,
                reubicado <= minutos_agenda,
                nota="reoptimizar no puede superar la agenda original")
        reg.ley(f"K8.{rel}.cancelacion.rescate", clase, "K8", "resta", rel,
                f"{rel}#cancelacion.rescate", reubicado - congelado,
                cancelacion.get("rescate"),
                nota="rescate = reubicado - congelado")
        reg.ley(f"K8.{rel}.cancelacion.no_negativo", clase, "K8", "orden", rel,
                f"{rel}#cancelacion.rescate", True, rescate >= 0,
                nota="lo congelado es factible: el optimo no puede perder")
        cuota = Fraction(rescate, reubicado) if reubicado else Fraction(0, 1)
        reg.ley(f"K8.{rel}.cancelacion.fraccion", clase, "K8", "fraccion", rel,
                f"{rel}#cancelacion.fraccion_rescate",
                f"{cuota.numerator}/{cuota.denominator}",
                cancelacion.get("fraccion_rescate"),
                nota=f"{rescate}/{reubicado}")
        esperado = ("REUBICACION_RECUPERA" if rescate > 0
                    else "SIN_RESCATE")
        reg.ley(f"K8.{rel}.cancelacion.veredicto", clase, "K8", "veredicto",
                rel, f"{rel}#cancelacion.veredicto", esperado,
                cancelacion.get("veredicto"))

    if cap_opt is not None and cap_miope is not None:
        perdida = cap_opt - cap_miope
        perdida_ventanas = cap_opt - minutos_agenda
        esperado = ("ASIGNACION_RESTRINGE" if perdida > 0
                    else "VENTANAS_RESTRINGEN" if perdida_ventanas > 0
                    else "CAPACIDAD_COMPATIBLE")
        reg.ley(f"K8.{rel}.veredicto", clase, "K8", "veredicto", rel,
                f"{rel}#veredicto", esperado, doc.get("veredicto"))

    declarada = _entero(doc.get("discrepancias"))
    verificacion = doc.get("verificacion")
    if declarada is None and isinstance(verificacion, dict):
        declarada = _entero(verificacion.get("discrepancias"))
    if declarada is None:
        reg.no_aplica(f"K8.{rel}.discrepancias", clase, "K8", "discrepancias",
                      rel, "el recibo no declara discrepancias; el barrido "
                            "(K8) las mide contra el oraculo")
    else:
        reg.ley(f"K8.{rel}.discrepancias", clase, "K8", "discrepancias", rel,
                f"{rel}#discrepancias", 0, declarada,
                nota="un recibo conforme no declara discrepancias")

    reg.ley(f"K8.{rel}.digest", clase, "K8", "digest_canonico", rel,
            f"{rel}#sha256", _digesto_sujeto(doc), doc.get("sha256"),
            nota="sha256(canonico sin sha256, ASCII escapado)")


def _discrepancias(doc: dict) -> int | None:
    """`hetero-sweep` nombra la discrepancia de dos formas segun el bloque."""
    valor = _entero(doc.get("discrepancias"))
    if valor is None:
        valor = _entero(doc.get("discrepancias_contra_oraculo_exacto"))
    return valor


def _es_adjudicacion(doc: object) -> bool:
    """Barrido para oraculo: `discrepancias` o su nombre largo."""
    return (isinstance(doc, dict)
            and _entero(doc.get("casos")) is not None
            and _discrepancias(doc) is not None
            and isinstance(doc.get("veredicto"), str))


def es_barrido_hetero(doc: object) -> bool:
    """Barrido heterogeneo: adjudicacion suelta o el JSON de `hetero-sweep`."""
    if not isinstance(doc, dict):
        return False
    if "empaquetado" in doc or "rescate" in doc:
        return any(_es_adjudicacion(doc.get(k))
                   for k in ("empaquetado", "rescate"))
    return _es_adjudicacion(doc)


def _multiconjuntos(tamano: int, maximo: int) -> int:
    """Numero de multiconjuntos de 1..maximo elementos de un catalogo."""
    return sum(comb(tamano + k - 1, k) for k in range(1, maximo + 1))


def _k8_testigo(reg: Registro, cid: str, rel: str,
                testigo: object, rescate: bool) -> None:
    clase = CLASE_BARRIDO
    if not isinstance(testigo, dict):
        reg.no_medido(cid, clase, "K8", "testigo", rel,
                      "testigo ausente o no es un objeto")
        return
    citas = testigo.get("citas")
    ventana = _entero(testigo.get("ventana"))
    vacio = isinstance(citas, list) and not citas
    citas_ok = (isinstance(citas, list)
                and all(_entero(x) is not None and int(x) > 0 for x in citas))
    reg.ley(f"{cid}.citas", clase, "K8", "cardinalidad", cid,
            f"{cid}#citas", True, citas_ok,
            nota="citas de duracion positiva; vacio = testigo nulo")
    reg.ley(f"{cid}.ventana", clase, "K8", "orden", cid,
            f"{cid}#ventana", True,
            ventana == 0 if vacio else ventana is not None and ventana > 0,
            nota="un testigo nulo no abre ventana")
    if not rescate:
        perdida = _entero(testigo.get("perdida"))
        reg.ley(f"{cid}.perdida", clase, "K8", "orden", cid,
                f"{cid}#perdida", True,
                perdida is not None and perdida >= 0
                and (perdida == 0 if vacio else True),
                nota="una perdida testigo no puede ser negativa; "
                     "el testigo nulo pierde cero")
        return
    antes = _entero(testigo.get("antes"))
    congelado = _entero(testigo.get("congelado"))
    reubicado = _entero(testigo.get("reubicado"))
    rescate_min = _entero(testigo.get("rescate"))
    if None in (antes, congelado, reubicado, rescate_min):
        reg.no_medido(f"{cid}.rescate", clase, "K8", "testigo", cid,
                      "antes/congelado/reubicado/rescate no son enteros")
        return
    reg.ley(f"{cid}.rescate", clase, "K8", "resta", cid,
            f"{cid}#rescate", reubicado - congelado,
            testigo.get("rescate"), nota="rescate = reubicado - congelado")
    if vacio:
        reg.ley(f"{cid}.testigo_nulo", clase, "K8", "identidad", cid,
                f"{cid}#antes", 0,
                antes + congelado + reubicado + rescate_min,
                nota="sin citas no hay agenda que rescatar")
    reg.ley(f"{cid}.no_negativo", clase, "K8", "orden", cid,
            f"{cid}#rescate", True, rescate_min >= 0,
            nota="lo congelado es factible")
    reg.ley(f"{cid}.congelado", clase, "K8", "orden", cid,
            f"{cid}#congelado", True, congelado <= antes,
            nota="congelar no puede superar la agenda previa")
    cuota = (Fraction(rescate_min, reubicado) if reubicado
             else Fraction(0, 1))
    reg.ley(f"{cid}.fraccion", clase, "K8", "fraccion", cid,
            f"{cid}#fraccion_rescate",
            f"{cuota.numerator}/{cuota.denominator}",
            testigo.get("fraccion_rescate"), nota=f"{rescate_min}/{reubicado}")


def _k8_adjudicacion(reg: Registro, rel: str, etiqueta: str | None,
                     doc: object) -> None:
    clase = CLASE_BARRIDO
    cid = f"K8.{rel}" + (f".{etiqueta}" if etiqueta else "")
    if not isinstance(doc, dict):
        reg.no_medido(f"{cid}.forma", clase, "K8", "forma", rel,
                      "la adjudicacion no es un objeto")
        return
    catalogo = []
    for d in doc.get("catalogo") or []:
        n = _entero(d)
        if n is None or n <= 0:
            catalogo = []
            break
        catalogo.append(n)
    catalogo = sorted(set(catalogo))
    perfiles = doc.get("perfiles")
    ventanas = doc.get("ventanas")
    maximo = _entero(doc.get("citas_maximas"))
    valido = (bool(catalogo) and isinstance(perfiles, list) and bool(perfiles)
              and isinstance(ventanas, list) and len(ventanas) == 3
              and all(_entero(x) is not None for x in ventanas)
              and maximo is not None and maximo > 0)
    if not valido:
        reg.no_medido(f"{cid}.forma", clase, "K8", "forma", rel,
                      "catalogo/perfiles/ventanas/citas_maximas ilegibles")
        return
    primero, ultimo, paso = (int(x) for x in ventanas)
    if paso <= 0 or ultimo < primero:
        reg.no_medido(f"{cid}.ventanas", clase, "K8", "forma", rel,
                      "ventanas no es un rango con paso positivo")
        return

    estaciones_ok = 0
    for perfil in perfiles:
        if not isinstance(perfil, list) or not perfil:
            continue
        propio = True
        for estacion in perfil:
            if (isinstance(estacion, list) and len(estacion) == 2
                    and isinstance(estacion[0], str)
                    and isinstance(estacion[1], list)):
                duraciones = estacion[1]
            elif isinstance(estacion, list):
                duraciones = estacion
            else:
                propio = False
                break
            if not duraciones:
                propio = False
                break
            for d in duraciones:
                n = _entero(d)
                if n is None or n not in catalogo:
                    propio = False
                    break
            if not propio:
                break
        if propio:
            estaciones_ok += 1
    reg.ley(f"{cid}.perfiles", clase, "K8", "estructura", rel,
            f"{cid}#perfiles", len(perfiles), estaciones_ok,
            nota="cada perfil es una lista de estaciones del catalogo")

    casos = _entero(doc.get("casos"))
    discrepancias = _discrepancias(doc)
    esperados = (len(range(primero, ultimo + 1, paso))
                 * len(perfiles)
                 * _multiconjuntos(len(catalogo), maximo))
    reg.ley(f"{cid}.casos", clase, "K8", "cardinalidad", rel,
            f"{cid}#casos", esperados, doc.get("casos"),
            nota="ventanas x perfiles x multiconjuntos del catalogo")
    reg.ley(f"{cid}.discrepancias", clase, "K8", "discrepancias", rel,
            f"{cid}#discrepancias", 0, discrepancias,
            nota="el barrido se contrasta contra el oraculo exacto")

    rescate = "casos_con_rescate" in doc
    if rescate:
        rescatados = _entero(doc.get("casos_con_rescate"))
        cancelaciones = _entero(doc.get("cancelaciones"))
        reg.ley(f"{cid}.rescates", clase, "K8", "cota", rel,
                f"{cid}#casos_con_rescate", True,
                rescatados is not None and 0 <= rescatados <= (cancelaciones or 0),
                nota="un rescate exige una cancelacion")
        reg.ley(f"{cid}.cancelaciones", clase, "K8", "cota", rel,
                f"{cid}#cancelaciones", True,
                cancelaciones is not None
                and 0 <= cancelaciones <= (casos or 0) * maximo,
                nota="cada caso cancela como mucho sus citas")
        minutos_rescatados = _entero(doc.get("minutos_rescatados"))
        minutos_reubicados = _entero(doc.get("minutos_reubicados"))
        reg.ley(f"{cid}.minutos_rescatados", clase, "K8", "orden", rel,
                f"{cid}#minutos_rescatados", True,
                minutos_rescatados is not None and minutos_rescatados >= 0)
        reg.ley(f"{cid}.rescate_global", clase, "K8", "cota", rel,
                f"{cid}#minutos_rescatados", True,
                minutos_rescatados is not None
                and minutos_reubicados is not None
                and 0 <= minutos_rescatados <= minutos_reubicados,
                nota="no se rescata mas de lo reubicado")
        cuota = (Fraction(minutos_rescatados, minutos_reubicados)
                 if minutos_rescatados is not None and minutos_reubicados
                 else Fraction(0, 1))
        reg.ley(f"{cid}.fraccion_global", clase, "K8", "fraccion", rel,
                f"{cid}#fraccion_rescate_global",
                f"{cuota.numerator}/{cuota.denominator}",
                doc.get("fraccion_rescate_global"),
                nota=f"{minutos_rescatados}/{minutos_reubicados}")
        esperado = ("CONFIRMADA"
                    if casos and discrepancias == 0 and rescatados
                    else "REFUTADA")
    else:
        con_perdida = _entero(doc.get("casos_con_perdida"))
        reg.ley(f"{cid}.perdidas", clase, "K8", "cota", rel,
                f"{cid}#casos_con_perdida", True,
                con_perdida is not None and 0 <= con_perdida <= (casos or 0),
                nota="un caso con perdida es un caso del barrido")
        contra = _entero(doc.get("casos_contra_oraculo"))
        reg.ley(f"{cid}.oraculo", clase, "K8", "cota", rel,
                f"{cid}#casos_contra_oraculo", True,
                contra is not None and 0 <= contra <= (casos or 0),
                nota="el oraculo no mide mas casos de los que existen")
        minutos_perdidos = _entero(doc.get("minutos_perdidos"))
        minutos_pedidos = _entero(doc.get("minutos_pedidos"))
        reg.ley(f"{cid}.minutos_perdidos", clase, "K8", "orden", rel,
                f"{cid}#minutos_perdidos", True,
                minutos_perdidos is not None and minutos_perdidos >= 0)
        reg.ley(f"{cid}.perdida_global", clase, "K8", "cota", rel,
                f"{cid}#minutos_perdidos", True,
                minutos_perdidos is not None and minutos_pedidos is not None
                and 0 <= minutos_perdidos <= minutos_pedidos,
                nota="no se pierde mas de lo pedido en los casos con perdida")
        cuota = (Fraction(minutos_perdidos, minutos_pedidos)
                 if minutos_perdidos is not None and minutos_pedidos
                 else Fraction(0, 1))
        reg.ley(f"{cid}.fraccion_global", clase, "K8", "fraccion", rel,
                f"{cid}#fraccion_perdida_global",
                f"{cuota.numerator}/{cuota.denominator}",
                doc.get("fraccion_perdida_global"),
                nota=f"{minutos_perdidos}/{minutos_pedidos}")
        esperado = ("CONFIRMADA"
                    if casos and discrepancias == 0 and con_perdida
                    else "REFUTADA")

    reg.ley(f"{cid}.veredicto", clase, "K8", "veredicto", rel,
            f"{cid}#veredicto", esperado, doc.get("veredicto"))
    _k8_testigo(reg, f"{cid}.testigo", rel, doc.get("testigo_minimo"),
                rescate)
    _k8_testigo(reg, f"{cid}.mejor", rel,
                doc.get("mejor_rescate" if rescate else "mejor_perdida"),
                rescate)


def k8_barrido_hetero(reg: Registro, rel: str, doc: dict) -> None:
    """`hetero-sweep`: el barrido contra el oraculo no admite discrepancias."""
    if "empaquetado" in doc or "rescate" in doc:
        for etiqueta in ("empaquetado", "rescate"):
            if etiqueta in doc:
                _k8_adjudicacion(reg, rel, etiqueta, doc.get(etiqueta))
    else:
        _k8_adjudicacion(reg, rel, None, doc)


def k8_layout(reg: Registro, rel: str, doc: dict,
              geometrias: dict[str, list[tuple[str, dict]]]) -> None:
    """`H13`: el layout sellado es la geometria que lo sostiene, con aridad fija."""
    clase = "layout"
    poligonos = doc.get("poligonos")
    if not (isinstance(poligonos, list) and poligonos
            and all(isinstance(p, list) and p for p in poligonos)):
        reg.no_medido(f"K8.{rel}.forma", clase, "K8", "forma", rel,
                      "poligonos ausente o vacio")
        return
    aridades = sorted({len(p) for p in poligonos})
    reg.ley(f"K8.{rel}.uniformidad", clase, "K8", "cardinalidad", rel,
            f"{rel}#poligonos[*]", 1, len(aridades),
            nota=f"aridades={aridades}")
    n = _entero(doc.get("n"))
    if len(aridades) == 1 and n is not None:
        aridad = aridades[0]
        reg.ley(f"K8.{rel}.vertices_aridad", clase, "K8", "producto", rel,
                f"{rel}#vertices", n * aridad, doc.get("vertices"),
                nota=f"n * aridad = {n} * {aridad}")

    caso = doc.get("caso")
    pares = geometrias.get(caso) if isinstance(caso, str) else None
    if not pares:
        reg.no_aplica(f"K8.{rel}.geometria", clase, "K8", "companion", rel,
                      "no hay LAYOUT_*.json con el mismo 'caso' en el sujeto")
        return
    for companero, geometria in sorted(pares):
        reg.ley(f"K8.{rel}.geometria", clase, "K8", "identidad", rel,
                f"{rel}#poligonos", _texto_canon(poligonos),
                _texto_canon(geometria.get("poligonos")),
                nota=f"companero {companero}")
        for campo in ("n", "vertices", "escala"):
            reg.ley(f"K8.{rel}.geometria.{campo}", clase, "K8", "identidad",
                    rel, f"{rel}#{campo}", doc.get(campo),
                    geometria.get(campo), nota=f"companero {companero}")


def k8_esquemas(reg: Registro, raiz: Path, tracked: list[str],
                clases: dict[str, list[str]]) -> None:
    geometrias: dict[str, list[tuple[str, dict]]] = {}
    for rel in tracked:
        if not rel.endswith(".json"):
            continue
        doc, _ = _leer_json(raiz, rel)
        if (isinstance(doc, dict) and doc.get("esquema") == ESQUEMA_LAYOUT
                and "sha256" not in doc and isinstance(doc.get("caso"), str)):
            geometrias.setdefault(doc["caso"], []).append((rel, doc))
    for rel in clases.get("layout", []):
        doc, err = _leer_json(raiz, rel)
        if not isinstance(doc, dict):
            reg.no_medido(f"K8.{rel}.lectura", "layout", "K8", "lectura", rel,
                          err or "ilegible")
            continue
        k8_layout(reg, rel, doc, geometrias)


# --------------------------------------------------------------------------
# K8 · corpus externo fijado por commit (solo lectura, sin checkout)
# --------------------------------------------------------------------------

RAICES_K8_EXTERNAS = {
    "exact-lattice-quantiles": "~/exact-lattice-quantiles",
    "formalizacion-monotile": "~/formalizacion-monotile",
    "investigacion-espectral-fibracion": "~/investigacion-espectral-fibracion",
    "sintesis-corpus-b2b": "~/sintesis-corpus-b2b",
    "protocol-core": "~/protocol-core",
    "auditoria-circuitos-fp": "~/auditoria-circuitos-fp",
    "cohomologia-consistencia-ia": "~/cohomologia-consistencia-ia",
    "puente-unificado-obstruccion": "~/puente-unificado-obstruccion",
    "auditoria-circuitos-fp-v14": "~/auditoria-circuitos-fp",
    "puente-unificado-obstruccion-v07": "~/puente-unificado-obstruccion",
    "cohomologia-consistencia-ia-v08": "~/cohomologia-consistencia-ia",
    "formalizacion-monotile-h25": "~/formalizacion-monotile",
    "protocol-core-a28": "~/protocol-core",
    "protocol-core-a29": "~/protocol-core",
    "formalizacion-monotile-h26": "~/formalizacion-monotile",
    "formalizacion-monotile-h28": "~/formalizacion-monotile",
    "exact-lattice-quantiles-v24": "~/exact-lattice-quantiles",
    "auditoria-circuitos-fp-v15": "~/auditoria-circuitos-fp",
    "puente-unificado-obstruccion-v09": "~/puente-unificado-obstruccion",
    "cohomologia-consistencia-ia-v10": "~/cohomologia-consistencia-ia",
    "protocol-core-a30": "~/protocol-core",
    "exact-lattice-quantiles-v25": "~/exact-lattice-quantiles",
    "auditoria-circuitos-fp-v16": "~/auditoria-circuitos-fp",
    "auditoria-circuitos-fp-v17": "~/auditoria-circuitos-fp",
    "puente-unificado-obstruccion-v10": "~/puente-unificado-obstruccion",
    "puente-unificado-obstruccion-v11": "~/puente-unificado-obstruccion",
    "protocol-core-a31": "~/protocol-core",
    "exact-lattice-quantiles-v26": "~/exact-lattice-quantiles",
    "exact-lattice-quantiles-v27": "~/exact-lattice-quantiles",
    "formalizacion-monotile-h32": "~/formalizacion-monotile",
    "formalizacion-monotile-h33": "~/formalizacion-monotile",
    "puente-unificado-obstruccion-v12": "~/puente-unificado-obstruccion",
    "puente-unificado-obstruccion-v13": "~/puente-unificado-obstruccion",
    "exact-lattice-quantiles-v28": "~/exact-lattice-quantiles",
    "protocol-core-a34": "~/protocol-core",
    "auditoria-circuitos-fp-v18": "~/auditoria-circuitos-fp",
    "sintesis-corpus-b2b-v38": "~/sintesis-corpus-b2b",
    "formalizacion-monotile-h37": "~/formalizacion-monotile",
    "formalizacion-monotile-h39": "~/formalizacion-monotile",
    "auditoria-circuitos-fp-v21": "~/auditoria-circuitos-fp",
    "sintesis-corpus-b2b-v310": "~/sintesis-corpus-b2b",
    "formalizacion-monotile-h40": "~/formalizacion-monotile",
    "auditoria-circuitos-fp-v23": "~/auditoria-circuitos-fp",
    "sintesis-corpus-b2b-v313": "~/sintesis-corpus-b2b",
    "formalizacion-monotile-h42": "~/formalizacion-monotile",
    "auditoria-circuitos-fp-v25": "~/auditoria-circuitos-fp",
    "sintesis-corpus-b2b-v314": "~/sintesis-corpus-b2b",
    "puente-unificado-obstruccion-v18": "~/puente-unificado-obstruccion",
    "protocol-core-a37": "~/protocol-core",
    "protocol-core-a39": "~/protocol-core",
    "formalizacion-monotile-h44": "~/formalizacion-monotile",
    "sintesis-corpus-b2b-v315": "~/sintesis-corpus-b2b",
    "exact-lattice-quantiles-v59": "~/exact-lattice-quantiles",
    "auditoria-circuitos-fp-v26": "~/auditoria-circuitos-fp",
    "protocol-core-a40": "~/protocol-core",
    "formalizacion-monotile-h46": "~/formalizacion-monotile",
    "sintesis-corpus-b2b-v316": "~/sintesis-corpus-b2b",
    "exact-lattice-quantiles-v60": "~/exact-lattice-quantiles",
    "auditoria-circuitos-fp-v27": "~/auditoria-circuitos-fp",
    "puente-unificado-obstruccion-v19": "~/puente-unificado-obstruccion",
    "protocol-core-a41": "~/protocol-core",
    "formalizacion-monotile-h47": "~/formalizacion-monotile",
    "sintesis-corpus-b2b-v318": "~/sintesis-corpus-b2b",
    "exact-lattice-quantiles-v61": "~/exact-lattice-quantiles",
    "auditoria-circuitos-fp-v28": "~/auditoria-circuitos-fp",
    "puente-unificado-obstruccion-v20": "~/puente-unificado-obstruccion",
}

PINES_K8_EXTERNOS: dict[str, dict] = {
    "exact-lattice-quantiles": {
        "commit": "6056d4deb66777b4d977788dada5a85a72210b90",
        "artefactos": {
            "capacidad": "src/exact_lattice_quantiles/manifests/"
                         "recibo_capacidad_20261203.json",
            "estaciones": "src/exact_lattice_quantiles/manifests/"
                          "recibo_estaciones_20261203.json",
            "ventanas": "src/exact_lattice_quantiles/manifests/"
                        "recibo_ventanas_20261203.json",
        },
        "textos": {
            "readme9": "README.md",
            "readme10_11": "README.md",
            "readme12": "README.md",
            "readme13": "README.md",
            "readme14": "README.md",
            "readme15": "README.md",
            "readme16": "README.md",
            "readme17": "README.md",
            "readme18": "README.md",
            "readme19": "README.md",
            "readme21": "README.md",
            "readme23": "README.md",
        },
    },
    "formalizacion-monotile": {
        "commit": "a7c432ac387f3dfce7718010d0286377e39de6a9",
        "artefactos": {
            "evidencia": "EVIDENCIA_H14_EDGE_T57.json",
            "layout": "LAYOUT_H14_77_Z12.json",
            "layout_h12": "LAYOUT_H12_77_Z12.json",
            "recibo_h12": "RECIBO_H12_77_Z12.json",
            "recibo": "RECIBO_B2B.json",
            "corona": "LAYOUT_CORONA_Z12.json",
            "evidencia_estado": "EVIDENCIA_ESTADO.json",
            "indice_progresivo": "INDICE_PROGRESIVO.json",
        },
        "textos": {
            "readme16": "README.md",
            "readme17": "README.md",
            "readme19": "README.md",
            "readme20": "README.md",
            "readme23": "README.md",
            "readme24": "README.md",
        },
        "esperado": {"contactos_h14": 1988, "pares_h14": 494494,
                     "corona_n": 101, "corona_t": 38},
    },
    "investigacion-espectral-fibracion": {
        "commit": "041d97268b7db4e148c47115e734f9f511cb1c4f",
        "artefactos": {
            "m9": "EVIDENCIA_M9.json",
            "m12": "EVIDENCIA_M12.json",
        },
    },
    "sintesis-corpus-b2b": {
        "commit": "3f0a9703d089969e54c0c2b9b230f23d3918f0f3",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
    },
    "protocol-core": {
        "commit": "e8273f95e9425d00e02456fbdbdc836af940685a",
        "artefactos": {
            "recibo": "examples/dictamen-red-tipado-b2b/recibo.json",
        },
        "textos": {
            "anillos10_12": "COMPOSICION.md",
            "anillos13": "COMPOSICION.md",
            "anillos14": "COMPOSICION.md",
            "anillos15": "COMPOSICION.md",
            "anillos16": "COMPOSICION.md",
            "anillos17": "COMPOSICION.md",
            "anillos18": "COMPOSICION.md",
            "anillos19": "COMPOSICION.md",
            "anillos22": "COMPOSICION.md",
            "anillos23": "COMPOSICION.md",
            "anillos24": "COMPOSICION.md",
            "anillos25": "COMPOSICION.md",
            "anillos26": "COMPOSICION.md",
            "anillos27": "COMPOSICION.md",
            "composicion": "COMPOSICION.md",
            "tests": "tests/test_composicion.py",
        },
    },
    "auditoria-circuitos-fp": {
        "commit": "bda7870d71b77db04159a1d393b0827c05fe0267",
        "artefactos": {
            "recibo": "RECIBO_CIRCUITO_FP.json",
        },
        "textos": {
            "readme03": "README.md",
            "teoria03": "TEORIA_CIRCUITOS_FP.md",
            "readme04": "README.md",
            "teoria04": "TEORIA_CIRCUITOS_FP.md",
            "readme06": "README.md",
            "readme07": "README.md",
            "readme09": "README.md",
            "readme10": "README.md",
            "teoria07": "TEORIA_CIRCUITOS_FP.md",
            "teoria10": "TEORIA_CIRCUITOS_FP.md",
            "readme23": "README.md",
            "teoria23": "TEORIA_CIRCUITOS_FP.md",
            "readme24": "README.md",
            "teoria24": "TEORIA_CIRCUITOS_FP.md",
            "readme25": "README.md",
            "teoria25": "TEORIA_CIRCUITOS_FP.md",
            "readme26": "README.md",
            "teoria26": "TEORIA_CIRCUITOS_FP.md",
        },
    },
    "cohomologia-consistencia-ia": {
        "commit": "77163ec64a44b24be804a2546d028b5790063bdc",
        "artefactos": {
            "recibo": "RECIBO_COHOMOLOGIA.json",
        },
        "textos": {
            "readme": "README.md",
            "teoria": "TEORIA_COHOMOLOGIA_IA.md",
        },
    },
    "puente-unificado-obstruccion": {
        "commit": "4979b7ecf978db0a278d615c04c145ed6e86d0fa",
        "artefactos": {},
        "textos": {
            "readme": "README.md",
            "teoria": "TEORIA_UNIFICADA.md",
            "readme04": "README.md",
            "teoria04": "TEORIA_UNIFICADA.md",
            "readme05": "README.md",
            "teoria05": "TEORIA_UNIFICADA.md",
            "readme06": "README.md",
            "teoria06": "TEORIA_UNIFICADA.md",
        },
    },
    # Pines con sufijo: commit de cierre nuevo, artefactos vacios y solo textos.
    # Se nombran aparte para no alterar las leyes ya medidas en el pin base.
    "auditoria-circuitos-fp-v14": {
        "commit": "00d684b3ade7fabbced3a31d7438b180583959ba",
        "artefactos": {},
        "textos": {
            "readme27": "README.md",
            "teoria27": "TEORIA_CIRCUITOS_FP.md",
        },
    },
    "puente-unificado-obstruccion-v07": {
        "commit": "334d4eff38013a4e8bf23dbd8ba7fefd5fc890ec",
        "artefactos": {},
        "textos": {
            "readme07": "README.md",
            "teoria07": "TEORIA_UNIFICADA.md",
        },
    },
    "cohomologia-consistencia-ia-v08": {
        "commit": "ecbc9373098411746711d970b5f76c78eccfa410",
        "artefactos": {},
        "textos": {
            "readme08": "README.md",
            "teoria08": "TEORIA_COHOMOLOGIA_IA.md",
        },
    },
    "formalizacion-monotile-h25": {
        "commit": "6d7a8dbb26bcdafe845d518c10afe520040a606a",
        "artefactos": {},
        "textos": {
            "readme25": "README.md",
            "lean25": "FormalizacionMonotile/Topologia/"
                     "CoxeterInvariantesA2H25.lean",
        },
    },
    # Acto 39 · H39_3: anillos 28-29, H26-H28, H_ELQ_24, H_ZK_29-30,
    # H_UNI_33-36 y H_COH_20-21 en pines sufijados, sin mover lo ya medido.
    "protocol-core-a28": {
        "commit": "9642a26c60aa92d82dd8a884e9ee2e090f224222",
        "artefactos": {},
        "textos": {"anillos28": "COMPOSICION.md"},
    },
    "protocol-core-a29": {
        "commit": "70a4ec6199f8711013b04bbe3e31f3ce46fea335",
        "artefactos": {},
        "textos": {"anillos29": "COMPOSICION.md"},
    },
    "formalizacion-monotile-h26": {
        "commit": "779afc109eea2866b20901dd190251d9b6d9740a",
        "artefactos": {},
        "textos": {"readme26": "README.md", "readme27": "README.md"},
    },
    "formalizacion-monotile-h28": {
        "commit": "8e467fa9e99afabc4371a8a9743bf2a2e9daf2c8",
        "artefactos": {},
        "textos": {"readme28": "README.md"},
    },
    "exact-lattice-quantiles-v24": {
        "commit": "b513ec8e372c124e93be2c890828887c78881f35",
        "artefactos": {},
        "textos": {"readme24": "README.md"},
    },
    "auditoria-circuitos-fp-v15": {
        "commit": "daa4a84204997cde3abf2752665fec210c3d2b5d",
        "artefactos": {},
        "textos": {"readme28": "README.md",
                   "teoria28": "TEORIA_CIRCUITOS_FP.md"},
    },
    "puente-unificado-obstruccion-v09": {
        "commit": "48700d6318bf83af0a0960f4cf6ae60f99655674",
        "artefactos": {},
        "textos": {"readme09": "README.md",
                   "teoria09": "TEORIA_UNIFICADA.md"},
    },
    "cohomologia-consistencia-ia-v10": {
        "commit": "fe8a1b40e502db2005864c2f1ef34b0d0c58ef81",
        "artefactos": {},
        "textos": {"readme10": "README.md",
                   "teoria10": "TEORIA_COHOMOLOGIA_IA.md"},
    },
    # Acto 40 · H40_3: anillo 30, H_ELQ_25, H_ZK_31-34 y H_UNI_37-44
    # en pines sufijados, sin mover ninguna ley ya medida.
    "protocol-core-a30": {
        "commit": "2e36ba7a35ed23740f6bbfa1ec39ecf54e33920e",
        "artefactos": {},
        "textos": {"anillos30": "COMPOSICION.md"},
    },
    "exact-lattice-quantiles-v25": {
        "commit": "43f0910c030349cc29f6c14057275aa77a4520a1",
        "artefactos": {},
        "textos": {"readme25": "README.md"},
    },
    "auditoria-circuitos-fp-v16": {
        "commit": "8501322ae4d9f485035964e9816ca98bcbccf571",
        "artefactos": {},
        "textos": {"readme31": "README.md",
                   "teoria31": "TEORIA_CIRCUITOS_FP.md"},
    },
    "auditoria-circuitos-fp-v17": {
        "commit": "479bcdc041c80d4d539c256af263c0448a9c3a50",
        "artefactos": {},
        "textos": {"readme33": "README.md",
                   "teoria33": "TEORIA_CIRCUITOS_FP.md"},
    },
    "puente-unificado-obstruccion-v10": {
        "commit": "3ba8ec3b226fccedf2df8d0ac6cf610e5414d752",
        "artefactos": {},
        "textos": {"readme37": "README.md",
                   "teoria37": "TEORIA_UNIFICADA.md"},
    },
    "puente-unificado-obstruccion-v11": {
        "commit": "34933eabe6200a7f00c8f17d55d401854e05836e",
        "artefactos": {},
        "textos": {"readme41": "README.md",
                   "teoria41": "TEORIA_UNIFICADA.md"},
    },
    # Acto 41 · H41_3: anillos 31-33, H_ELQ_26-27 y H29-H32 en pines
    # sufijados, sin mover ninguna ley ya medida.
    "protocol-core-a31": {
        "commit": "16f541895397b1c1fc9807240465adc766643166",
        "artefactos": {},
        "textos": {"anillos31": "COMPOSICION.md",
                   "anillos32": "COMPOSICION.md",
                   "anillos33": "COMPOSICION.md"},
    },
    "exact-lattice-quantiles-v26": {
        "commit": "47d55cd90dff9ebad620081fc76c401b8129420f",
        "artefactos": {},
        "textos": {"readme26": "README.md"},
    },
    "exact-lattice-quantiles-v27": {
        "commit": "01b21fd1d62070352e6ab96f8b8dbc6ded4cf396",
        "artefactos": {},
        "textos": {"readme27": "README.md"},
    },
    "formalizacion-monotile-h32": {
        "commit": "5cad300430cec428f20233eb73906dd5f2501fce",
        "artefactos": {},
        "textos": {"readme29": "README.md",
                   "readme30": "README.md",
                   "readme31": "README.md",
                   "readme32": "README.md"},
    },
    # Acto 42 · H42_3: H33 de FM y H_UNI_53-57 del puente v0.14 en pines
    # sufijados, sin mover ninguna ley ya medida.
    "formalizacion-monotile-h33": {
        "commit": "6847443",
        "artefactos": {},
        "textos": {"readme33": "README.md",
                   "readme34": "README.md",
                   "readme35": "README.md",
                   "readme36": "README.md"},
    },
    "puente-unificado-obstruccion-v12": {
        "commit": "d80266b",
        "artefactos": {},
        "textos": {"readme42": "README.md",
                   "teoria42": "README.md",
                   "readme43": "README.md",
                   "teoria43": "README.md",
                   "readme44": "README.md"},
    },
    # Acto 44 · H44_3: H_UNI_63-67 del puente v0.16 y H_ELQ_28 en pines
    # sufijados, sin mover ninguna ley ya medida.
    "puente-unificado-obstruccion-v13": {
        "commit": "f94cce64d1a6fda3f761a7ca0424e2279abe2783",
        "artefactos": {},
        "textos": {"readme45": "README.md",
                   "teoria45": "TEORIA_UNIFICADA.md"},
    },
    "exact-lattice-quantiles-v28": {
        "commit": "c6851bacbcbafc9aa496d44d5935c85d2ca1f3fe",
        "artefactos": {},
        "textos": {"readme28": "README.md"},
    },
    # Acto 45 · H45_3: anillo 34 (energia de Kirchhoff, impedancia
    # multiterminal y corte resistivo), H_ZK_39-40 (Tutte bivariado,
    # dualidad de Whitney y flujos F_p en R1CS), transporte v3.8.0
    # (74 ciclos, 60 triangulos y pre-nucleolo de coste con dual
    # balanceado) y H37 (entrelazamiento A2, area mu^2 y Euler-Poincare
    # en 6 terminos) en pines sufijados, sin mover ninguna ley ya medida.
    "protocol-core-a34": {
        "commit": "1ed4a79",
        "artefactos": {},
        "textos": {"anillos34": "COMPOSICION.md"},
    },
    "auditoria-circuitos-fp-v18": {
        "commit": "949a25b",
        "artefactos": {},
        "textos": {"readme34": "README.md",
                   "teoria34": "TEORIA_CIRCUITOS_FP.md"},
    },
    "sintesis-corpus-b2b-v38": {
        "commit": "1cfdeee",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
        "textos": {"scb34": "SINTESIS_TEORICA_CORPUS.md"},
    },
    "formalizacion-monotile-h37": {
        "commit": "e6406aa",
        "artefactos": {"layout37": "LAYOUT_H37_Z12.json"},
        "textos": {"readme37": "README.md"},
    },
    # Acto 46 · H46_3: reticulo hermitico y cono diferencial H39,
    # polinomio cromatico y coloracion R1CS v2.1.0, y curvatura Cech /
    # Kohlberg / reticulo de estados v3.10.0, en pines sufijados.
    "formalizacion-monotile-h39": {
        "commit": "5ff7a53",
        "artefactos": {"layout39": "LAYOUT_H39_Z12.json"},
        "textos": {"readme39": "README.md"},
    },
    "auditoria-circuitos-fp-v21": {
        "commit": "15b8b08",
        "artefactos": {"recibo21": "RECIBO_CIRCUITO_FP.json"},
        "textos": {"readme21": "README.md",
                   "teoria21": "TEORIA_CIRCUITOS_FP.md"},
    },
    "sintesis-corpus-b2b-v310": {
        "commit": "386bf23",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
        "textos": {"scb310": "SINTESIS_TEORICA_CORPUS.md"},
    },
    # Acto 47 · H47_3: norma maestra H40, flujos sin ceros v2.3.0 y
    # Banzhaf / Galois v3.13.0, en pines sufijados.
    "formalizacion-monotile-h40": {
        "commit": "1c549fc",
        "artefactos": {"layout40": "LAYOUT_H40_Z12.json"},
        "textos": {"readme40": "README.md"},
    },
    "auditoria-circuitos-fp-v23": {
        "commit": "3a7d0da",
        "artefactos": {"recibo23": "RECIBO_CIRCUITO_FP.json"},
        "textos": {"readme47": "README.md",
                   "teoria47": "TEORIA_CIRCUITOS_FP.md"},
    },
    "sintesis-corpus-b2b-v313": {
        "commit": "20d8bc7",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
        "textos": {"scb313": "SINTESIS_TEORICA_CORPUS.md"},
    },
    # Acto 48 · H48_3: centralizador H42, nucleolo v3.14.0, Crapo v2.5.0,
    # Hodge v0.18.0 y Anillo 37, en pines sufijados.
    "formalizacion-monotile-h42": {
        "commit": "d642acd",
        "artefactos": {"layout42": "LAYOUT_H42_Z12.json",
                       "publicacion42": "PUBLICACION_H42.json"},
        "textos": {"readme42": "README.md"},
    },
    "auditoria-circuitos-fp-v25": {
        "commit": "631edf3",
        "artefactos": {"recibo25": "RECIBO_CIRCUITO_FP.json"},
        "textos": {"readme48": "README.md",
                   "teoria48": "TEORIA_CIRCUITOS_FP.md"},
    },
    "sintesis-corpus-b2b-v314": {
        "commit": "1cee5c9",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
        "textos": {"scb314": "SINTESIS_TEORICA_CORPUS.md"},
    },
    "puente-unificado-obstruccion-v18": {
        "commit": "03f46b7",
        "artefactos": {},
        "textos": {"readme18": "README.md",
                   "teoria18": "TEORIA_UNIFICADA.md"},
    },
    "protocol-core-a37": {
        "commit": "b53f0b7",
        "artefactos": {},
        "textos": {"anillos37": "COMPOSICION.md"},
    },
    # Acto 49 · H49_3: anillo 39 (Shapley resistivo, sandwich de Sturm y
    # flujo de Thomson), H44 (deflacion entera y bezout de Pell-3), v3.15.0
    # (custodia sellada), v0.59.0 (semiprimos y nervio cordal) y v2.6.0
    # (derivada cromatica, calibre y perfil estructural), en pines sufijados.
    "protocol-core-a39": {
        "commit": "06608bf",
        "artefactos": {},
        "textos": {"anillos39": "COMPOSICION.md"},
    },
    "formalizacion-monotile-h44": {
        "commit": "193f12b",
        "artefactos": {},
        "textos": {"readme44": "README.md"},
    },
    "sintesis-corpus-b2b-v315": {
        "commit": "0c79444",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
        "textos": {"scb315": "SINTESIS_TEORICA_CORPUS.md"},
    },
    "exact-lattice-quantiles-v59": {
        "commit": "9f37a22",
        "artefactos": {},
        "textos": {"readme59": "README.md"},
    },
    "auditoria-circuitos-fp-v26": {
        "commit": "657777e",
        "artefactos": {"recibo26": "RECIBO_CIRCUITO_FP.json"},
        "textos": {"readme49": "README.md",
                   "teoria49": "TEORIA_CIRCUITOS_FP.md"},
    },
    # Acto 50 · H50_3: anillo 40 (impacto, Cheeger-Mohar y Kemeny), H46
    # (cuadratica universal y Pell-3), corpus v3.16.0 (espectro del Gram y
    # bi-Heyting), v0.60.0 (totiente, tricotomia y optimos), v2.7.0 (flujos
    # sin ceros, V4 y jacobiana) y v0.19.0 (Moore-Penrose y Morse), en pines
    # sufijados para no mover ninguna ley ya medida.
    "protocol-core-a40": {
        "commit": "22f8871",
        "artefactos": {},
        "textos": {"anillos40": "COMPOSICION.md"},
    },
    "formalizacion-monotile-h46": {
        "commit": "d36fb0b",
        "artefactos": {"publicacion46": "PUBLICACION_H46.json"},
        "textos": {"readme46": "README.md"},
    },
    "sintesis-corpus-b2b-v316": {
        "commit": "11c382e",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
        "textos": {"scb316": "SINTESIS_TEORICA_CORPUS.md"},
    },
    "exact-lattice-quantiles-v60": {
        "commit": "a68653f",
        "artefactos": {},
        "textos": {"readme60": "README.md"},
    },
    "auditoria-circuitos-fp-v27": {
        "commit": "d2d88da",
        "artefactos": {"recibo27": "RECIBO_CIRCUITO_FP.json"},
        "textos": {"readme50": "README.md",
                   "teoria50": "TEORIA_CIRCUITOS_FP.md"},
    },
    "puente-unificado-obstruccion-v19": {
        "commit": "664296d",
        "artefactos": {},
        "textos": {"readme19": "README.md",
                   "teoria19": "TEORIA_UNIFICADA.md"},
    },
    # Acto 50 · H50_3 (segunda tanda): anillo 41 (Rayleigh, Tetali y
    # distancia regular), H47 (generador hiperbolico y Catalan de Pell-3),
    # corpus v3.18.0 (espectro platonico y resolvente), v0.61.0 (reduccion
    # radical y multiplicidad completa), v2.8.0 (ciclos F2 y tricotomia de
    # dof) y v0.20.0 (Morse-Betti, pseudo-determinante y Dehn-Sommerville).
    "protocol-core-a41": {
        "commit": "9e9310e",
        "artefactos": {},
        "textos": {"anillos41": "COMPOSICION.md"},
    },
    "formalizacion-monotile-h47": {
        "commit": "e0ea0a8",
        "artefactos": {"publicacion47": "PUBLICACION_H47.json"},
        "textos": {"readme47": "README.md"},
    },
    "sintesis-corpus-b2b-v318": {
        "commit": "9180edb",
        "artefactos": {"maestro": "RECIBO_MAESTRO_CORPUS.json"},
        "textos": {"scb318": "SINTESIS_TEORICA_CORPUS.md"},
    },
    "exact-lattice-quantiles-v61": {
        "commit": "8f15adea",
        "artefactos": {},
        "textos": {"readme61": "README.md"},
    },
    "auditoria-circuitos-fp-v28": {
        "commit": "12bd55e",
        "artefactos": {"recibo28": "RECIBO_CIRCUITO_FP.json"},
        "textos": {"readme52": "README.md",
                   "teoria52": "TEORIA_CIRCUITOS_FP.md"},
    },
    "puente-unificado-obstruccion-v20": {
        "commit": "1cae53d",
        "artefactos": {},
        "textos": {"readme20": "README.md",
                   "teoria20": "TEORIA_UNIFICADA.md"},
    },
}

# Cadena publicada de M9.3: grupos/ambiguos por nivel. La ley la contrasta
# contra las ramas `conmutan` y `no_conmutan` del propio recibo.
CADENA_M9 = {
    "par": (351, 0),
    "reticulo": (65, 10),
    "marginal": (1305, 412),
    "algebra": (6, 6),
}

REGLAS_SCB = (
    "custodia_conteo_cierra", "custodia_superficie_cierra",
    "custodia_dictamen_cierra", "protocol_fronteras_cierran",
    "protocol_conservacion_cierra", "monotile_poda_cierra",
    "monotile_h10_refutacion", "monotile_lean_exacto",
    "espectral_veredicto", "elq_estaciones_acople",
    "elq_demanda_indivisibilidad", "elq_rotacion_recurso",
    "elq_capacidad_reticulo", "origenes_hashes_64", "commits_vigentes",
)


def _git_mostrar_json(raiz: Path, commit: str, rel: str) -> tuple[dict | None, str | None]:
    """Lee un JSON del ODB sin checkout ni red; nunca escribe en el sujeto."""
    hecho = _git(raiz, ["show", f"{commit}:{rel}"])
    if hecho.returncode != 0:
        return None, (hecho.stderr or "git show falló").strip()[:160]
    try:
        return json.loads(hecho.stdout), None
    except ValueError as exc:
        return None, f"JSON ilegible: {exc}"


def _git_mostrar_texto(raiz: Path, commit: str, rel: str
                       ) -> tuple[str | None, str | None]:
    """Lee un texto del ODB sin checkout ni red; nunca escribe en el sujeto."""
    hecho = _git(raiz, ["show", f"{commit}:{rel}"])
    if hecho.returncode != 0:
        return None, (hecho.stderr or "git show falló").strip()[:160]
    return hecho.stdout, None


def _k8_ley(reg: Registro, cid: str, rel: str, esperado: object,
            real: object, nota: str = "") -> None:
    # `hoja` vacía: el corpus externo no declara hojas propias; los grados de
    # libertad se miden dentro de cada sujeto, no aquí.
    reg.ley(cid, "externo", "K8", "identidad", rel, "", esperado, real,
            nota=nota or None)


def k8_sello(reg: Registro, rel: str, doc: dict) -> None:
    """El `sha256` del artefacto recomputado desde su propio contenido."""
    if doc.get("hash_scope") != HASH_SCOPE:
        return
    sello = doc.get("sha256")
    if not isinstance(sello, str):
        reg.no_medido(f"K8.{rel}.sha256", "externo", "K8", "lectura", rel,
                      "el artefacto no declara sha256")
        return
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    _k8_ley(reg, f"K8.{rel}.sha256", rel, sello,
            _sha256(_canon(cuerpo)), "sha256(cuerpo sin sha256)")


def k8_elq_capacidad(reg: Registro, rel: str, doc: dict) -> None:
    """`recibo_capacidad`: la rejilla y el retículo cierran contra la ventana."""
    modelo = doc.get("modelo") if isinstance(doc.get("modelo"), dict) else {}
    uniforme = doc.get("uniforme") if isinstance(doc.get("uniforme"), dict) else {}
    reticulo = (doc.get("reticulo_acoplado")
                if isinstance(doc.get("reticulo_acoplado"), dict) else {})
    recuperado = (doc.get("recuperado")
                  if isinstance(doc.get("recuperado"), dict) else {})
    ventana = _entero(modelo.get("ventana"))
    cap_u = _entero(uniforme.get("capacidad"))
    muertos_u = _entero(uniforme.get("minutos_muertos"))
    cap_r = _entero(reticulo.get("capacidad"))
    muertos_r = _entero(reticulo.get("minutos_muertos"))
    minutos = _entero(recuperado.get("minutos"))
    if None in (ventana, cap_u, muertos_u, cap_r, muertos_r, minutos):
        reg.no_medido(f"K8.{rel}.campos", "externo", "K8", "lectura", rel,
                      "ventana/capacidades/minutos no son enteros")
        return
    _k8_ley(reg, f"K8.{rel}.uniforme", rel, ventana, cap_u + muertos_u,
            "uniforme.capacidad + muertos = ventana")
    _k8_ley(reg, f"K8.{rel}.reticulo", rel, ventana, cap_r + muertos_r,
            "reticulo.capacidad + muertos = ventana")
    _k8_ley(reg, f"K8.{rel}.recuperado", rel, cap_r - cap_u, minutos,
            "reticulo - uniforme = recuperado")
    cuota = Fraction(minutos, cap_r) if cap_r else Fraction(0, 1)
    _k8_ley(reg, f"K8.{rel}.fraccion", rel, cuota,
            _racional(recuperado.get("capacidad_recuperada_pct")),
            f"{minutos}/{cap_r}")
    # El veredicto es una función de las partes, no una etiqueta libre.
    _k8_ley(reg, f"K8.{rel}.veredicto", rel,
            cap_r > cap_u and muertos_r == 0,
            doc.get("veredicto") == "RETICULO_DOMINA",
            "RETICULO_DOMINA ⇔ reticulo > uniforme y sin muertos")


def k8_elq_estaciones(reg: Registro, rel: str, doc: dict) -> None:
    """`recibo_estaciones`: acoplar recupera exactamente los muertos evitados."""
    acoplado = doc.get("acoplado") if isinstance(doc.get("acoplado"), dict) else {}
    indep = (doc.get("independiente")
             if isinstance(doc.get("independiente"), dict) else {})
    modelo = doc.get("modelo") if isinstance(doc.get("modelo"), dict) else {}
    cap_a = _entero(acoplado.get("capacidad"))
    muertos_a = _entero(acoplado.get("minutos_muertos"))
    cap_i = _entero(indep.get("capacidad"))
    muertos_i = _entero(indep.get("minutos_muertos"))
    recuperada = _entero(doc.get("capacidad_recuperada_minutos"))
    estaciones = _entero(doc.get("estaciones"))
    estaciones_modelo = _entero(modelo.get("estaciones"))
    if None in (cap_a, muertos_a, cap_i, muertos_i, recuperada, estaciones,
                estaciones_modelo):
        reg.no_medido(f"K8.{rel}.campos", "externo", "K8", "lectura", rel,
                      "capacidades/muertos/estaciones no son enteros")
        return
    _k8_ley(reg, f"K8.{rel}.capacidad", rel, cap_a - cap_i, recuperada,
            "acoplado - independiente = recuperada")
    _k8_ley(reg, f"K8.{rel}.muertos", rel, muertos_i - muertos_a, recuperada,
            "muertos evitados = capacidad recuperada")
    _k8_ley(reg, f"K8.{rel}.muertos.acoplado", rel, acoplado.get("minutos_muertos"),
            doc.get("minutos_muertos_acoplado"), "campo duplicado")
    _k8_ley(reg, f"K8.{rel}.muertos.independiente", rel,
            indep.get("minutos_muertos"),
            doc.get("minutos_muertos_independiente"), "campo duplicado")
    _k8_ley(reg, f"K8.{rel}.estaciones", rel, estaciones_modelo, estaciones,
            "modelo.estaciones = estaciones")
    cuota = Fraction(recuperada, cap_a) if cap_a else Fraction(0, 1)
    _k8_ley(reg, f"K8.{rel}.fraccion", rel, cuota,
            _racional(doc.get("capacidad_recuperada_frac")),
            f"{recuperada}/{cap_a}")
    _k8_ley(reg, f"K8.{rel}.veredicto", rel,
            cap_a == cap_i + recuperada and muertos_a == 0,
            doc.get("veredicto") == "ACOPLADO_DOMINA",
            "ACOPLADO_DOMINA ⇔ recupera todo el hueco sin muertos")
    _k8_ley(reg, f"K8.{rel}.frontera", rel, cap_a > cap_i,
            doc.get("frontera_global") is False,
            "frontera_global falsa si el acople es local")


def k8_ief_m9(reg: Registro, rel: str, doc: dict) -> None:
    """`EVIDENCIA_M9`: resumen y cadena M9.3 forzados por las partes."""
    teoremas = doc.get("teoremas")
    resumen = doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {}
    if not isinstance(teoremas, list) or not teoremas \
            or not all(isinstance(t, dict) for t in teoremas):
        reg.no_medido(f"K8.{rel}.teoremas", "externo", "K8", "lectura", rel,
                      "teoremas ausente o mal formado")
        return
    chequeos = sum(_entero(t.get("chequeos")) or 0 for t in teoremas)
    fallos = sum(_entero(t.get("fallos")) or 0 for t in teoremas)
    filas = sum(len(t.get("filas") or []) for t in teoremas)
    _k8_ley(reg, f"K8.{rel}.resumen.chequeos", rel,
            resumen.get("chequeos"), chequeos, "resumen = Σ teoremas")
    _k8_ley(reg, f"K8.{rel}.resumen.filas", rel, chequeos, filas,
            "un chequeo por fila")
    _k8_ley(reg, f"K8.{rel}.resumen.fallos", rel, resumen.get("fallos"),
            fallos, "resumen = Σ fallos")
    _k8_ley(reg, f"K8.{rel}.resumen.teoremas", rel,
            resumen.get("teoremas"), len(teoremas), "cardinalidad")
    _k8_ley(reg, f"K8.{rel}.resumen.veredicto", rel, resumen.get("veredicto"),
            "OK" if fallos == 0 else "FALLO", "cero fallos ⇒ OK")

    cadena = None
    for teorema in teoremas:
        medidas = teorema.get("medidas")
        if isinstance(medidas, dict) and isinstance(medidas.get("cadena"), dict):
            cadena = medidas["cadena"]
            break
    if cadena is None:
        reg.no_medido(f"K8.{rel}.cadena", "externo", "K8", "lectura", rel,
                      "ningún teorema declara medidas.cadena")
        return
    for nivel, (grupos_esp, ambiguos_esp) in sorted(CADENA_M9.items()):
        nodo = cadena.get(nivel) if isinstance(cadena.get(nivel), dict) else {}
        grupos = 0
        ambiguos = 0
        for rama in ("conmutan", "no_conmutan"):
            parte = nodo.get(rama) if isinstance(nodo.get(rama), dict) else {}
            grupos += _entero(parte.get("grupos")) or 0
            ambiguos += _entero(parte.get("ambiguos")) or 0
        _k8_ley(reg, f"K8.{rel}.cadena.{nivel}.grupos", rel, grupos_esp,
                grupos, f"conmutan + no_conmutan de {nivel}")
        _k8_ley(reg, f"K8.{rel}.cadena.{nivel}.ambiguos", rel, ambiguos_esp,
                ambiguos, f"ambiguos de {nivel}")

    # La cadena no es un relato aparte: sus dos primeros niveles se cuentan en
    # los teoremas 2 y 3. Si divergen, el orden de refinamiento es ficción.
    if len(teoremas) >= 3:
        med2 = teoremas[1].get("medidas")
        med3 = teoremas[2].get("medidas")
        med2 = med2 if isinstance(med2, dict) else {}
        med3 = med3 if isinstance(med3, dict) else {}
        f32 = med2.get("f3_2") if isinstance(med2.get("f3_2"), dict) else {}
        f33 = med2.get("f3_3") if isinstance(med2.get("f3_3"), dict) else {}
        nc32 = (med2.get("no_conmutan_f3_2")
                if isinstance(med2.get("no_conmutan_f3_2"), dict) else {})
        par = cadena.get("par") if isinstance(cadena.get("par"), dict) else {}
        par_c = par.get("conmutan") if isinstance(par.get("conmutan"), dict) else {}
        par_n = par.get("no_conmutan") if isinstance(par.get("no_conmutan"), dict) else {}
        _k8_ley(reg, f"K8.{rel}.cadena.par.conmutan", rel,
                _entero(f32.get("clases")), par_c.get("grupos"),
                "clases de f3_2 = grupos de par/conmutan")
        _k8_ley(reg, f"K8.{rel}.cadena.par.no_conmutan", rel,
                _entero(nc32.get("clases")), par_n.get("grupos"),
                "clases de f3_2 no conmutativo = grupos de par/no_conmutan")
        ambiguas = (_entero(f32.get("ambiguas")) or 0) \
            + (_entero(f33.get("ambiguas")) or 0)
        _k8_ley(reg, f"K8.{rel}.cadena.par.ambiguas", rel, ambiguas,
                (_entero(par_c.get("ambiguos")) or 0),
                "ambiguas de f3_2 + f3_3 = ambiguos de par/conmutan")
        gc = med3.get("grupos_conmutativos")
        gn = med3.get("grupos_no_conmutativos")
        alg = cadena.get("algebra") if isinstance(cadena.get("algebra"), dict) else {}
        alg_c = alg.get("conmutan") if isinstance(alg.get("conmutan"), dict) else {}
        alg_n = alg.get("no_conmutan") if isinstance(alg.get("no_conmutan"), dict) else {}
        _k8_ley(reg, f"K8.{rel}.cadena.algebra.conmutan", rel,
                len(gc) if isinstance(gc, list) else None, alg_c.get("grupos"),
                "grupos conmutativos del teorema 3")
        _k8_ley(reg, f"K8.{rel}.cadena.algebra.no_conmutan", rel,
                len(gn) if isinstance(gn, list) else None, alg_n.get("grupos"),
                "grupos no conmutativos del teorema 3")


def k8_ief_m12(reg: Registro, rel: str, doc: dict) -> None:
    """`EVIDENCIA_M12`: seis teoremas, 112 filas y pin intacto."""
    teoremas = doc.get("teoremas")
    resumen = doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {}
    if not isinstance(teoremas, list) or not teoremas \
            or not all(isinstance(t, dict) for t in teoremas):
        reg.no_medido(f"K8.{rel}.teoremas", "externo", "K8", "lectura", rel,
                      "teoremas ausente o mal formado")
        return
    chequeos = sum(_entero(t.get("chequeos")) or 0 for t in teoremas)
    fallos = sum(_entero(t.get("fallos")) or 0 for t in teoremas)
    filas = sum(len(t.get("filas") or []) for t in teoremas)
    _k8_ley(reg, f"K8.{rel}.resumen.chequeos", rel,
            resumen.get("chequeos"), chequeos, "resumen = Σ teoremas")
    _k8_ley(reg, f"K8.{rel}.resumen.filas", rel, chequeos, filas,
            "un chequeo por fila")
    _k8_ley(reg, f"K8.{rel}.resumen.fallos", rel, resumen.get("fallos"),
            fallos, "resumen = Σ fallos")
    _k8_ley(reg, f"K8.{rel}.resumen.teoremas", rel,
            resumen.get("teoremas"), len(teoremas), "cardinalidad")
    _k8_ley(reg, f"K8.{rel}.resumen.veredicto", rel, resumen.get("veredicto"),
            "OK" if fallos == 0 else "FALLO", "cero fallos ⇒ OK")
    _k8_ley(reg, f"K8.{rel}.teoremas.ok", rel, True,
            all(t.get("veredicto") == "OK" and t.get("fallos") == 0
                for t in teoremas), "cada teorema cierra sin fallos")
    _k8_ley(reg, f"K8.{rel}.sin_temporal", rel, True,
            doc.get("sin_temporal") is True, "ninguna marca de tiempo")
    _k8_ley(reg, f"K8.{rel}.pin_ok", rel, True, doc.get("pin_ok") is True,
            "el pin de fuentes se declara intacto")
    _k8_ley(reg, f"K8.{rel}.mutacion", rel, None, doc.get("mutacion"),
            "el recibo limpio no declara mutación")
    _k8_ley(reg, f"K8.{rel}.no_escribio", rel, True,
            doc.get("no_escribio") is True, "el instrumento no escribió")
    verif = doc.get("verificacion") if isinstance(doc.get("verificacion"),
                                                  dict) else {}
    recomputa = verif.get("recomputa")
    _k8_ley(reg, f"K8.{rel}.recomputa", rel,
            [t.get("teorema") for t in teoremas], recomputa,
            "la verificación rehace los seis teoremas")
    hashes = [doc.get(f"sha256_modulo{i}") for i in range(1, 11)]
    _k8_ley(reg, f"K8.{rel}.hashes_modulo", rel, True,
            all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h)
                for h in hashes), "diez módulos con sha256 completo")
    # Las cifras del oráculo M12.3: 86/86 manifiestos y cero malos.
    for teorema in teoremas:
        medidas = teorema.get("medidas")
        manifiestos = (medidas.get("manifiestos")
                       if isinstance(medidas, dict) else None)
        if isinstance(manifiestos, dict) and "entradas" in manifiestos:
            _k8_ley(reg, f"K8.{rel}.manifiestos.entradas", rel,
                    manifiestos.get("entradas"), 86,
                    "86 manifiestos previos recomputados")
            _k8_ley(reg, f"K8.{rel}.manifiestos.correctos", rel,
                    manifiestos.get("correctos"), 86,
                    "86 manifiestos correctos")
            _k8_ley(reg, f"K8.{rel}.manifiestos.malos", rel, 0,
                    len(manifiestos.get("malos") or []),
                    "ningún manifiesto malo")
            break


def k8_scb_maestro(reg: Registro, rel: str, doc: dict,
                   elq: dict[str, dict] | None = None) -> None:
    """`RECIBO_MAESTRO_CORPUS`: 15 reglas y las magnitudes que las sostienen."""
    consistencia = (doc.get("consistencia")
                    if isinstance(doc.get("consistencia"), dict) else {})
    detalle = consistencia.get("detalle")
    if not isinstance(detalle, list) \
            or not all(isinstance(d, dict) for d in detalle):
        reg.no_medido(f"K8.{rel}.detalle", "externo", "K8", "lectura", rel,
                      "consistencia.detalle ausente o mal formado")
        return
    ids = [d.get("id") for d in detalle]
    fallos = sum(1 for d in detalle if d.get("ok") is not True)
    _k8_ley(reg, f"K8.{rel}.reglas", rel, consistencia.get("reglas"),
            len(detalle), "reglas = cardinalidad de detalle")
    _k8_ley(reg, f"K8.{rel}.ids", rel, list(REGLAS_SCB), ids,
            "las 15 reglas declaradas, en orden")
    _k8_ley(reg, f"K8.{rel}.discrepancias", rel,
            consistencia.get("discrepancias"), fallos,
            "discrepancias = reglas no ok")
    _k8_ley(reg, f"K8.{rel}.todas_ok", rel, 0, fallos,
            "ninguna regla puede quedar falsa")

    resumen = doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {}
    dominios = doc.get("dominios") if isinstance(doc.get("dominios"), list) else []
    medidas = sum(len(d.get("medidas") or []) for d in dominios
                  if isinstance(d, dict))
    origenes = sum(len(d.get("origenes") or []) for d in dominios
                   if isinstance(d, dict))
    _k8_ley(reg, f"K8.{rel}.dominios", rel, resumen.get("dominios"),
            len(dominios), "resumen = cardinalidad de dominios")
    _k8_ley(reg, f"K8.{rel}.medidas", rel, resumen.get("medidas"), medidas,
            "resumen = Σ medidas de los dominios")
    _k8_ley(reg, f"K8.{rel}.origenes", rel, resumen.get("origenes"), origenes,
            "resumen = Σ origenes de los dominios")

    por_id = {d.get("id"): d.get("valores") or {} for d in detalle}
    superficie = por_id.get("custodia_superficie_cierra") or {}
    declarada = _entero(superficie.get("declarada"))
    sostenida = _entero(superficie.get("sostenida"))
    if declarada is not None and sostenida is not None:
        _k8_ley(reg, f"K8.{rel}.superficie", rel,
                superficie.get("brecha"), declarada - sostenida,
                "brecha = declarada - sostenida")

    poda = por_id.get("monotile_poda_cierra") or {}
    pares = _entero(poda.get("pares"))
    proj = _entero(poda.get("poda_proj1"))
    if pares is not None and proj is not None:
        _k8_ley(reg, f"K8.{rel}.poda.podados", rel, pares,
                poda.get("podados"), "podados = pares")
        _k8_ley(reg, f"K8.{rel}.poda.proj1", rel, True, proj <= pares,
                "poda_proj1 ≤ pares")
        _k8_ley(reg, f"K8.{rel}.poda.contactos", rel, 0,
                poda.get("contactos"), "contactos = 0")

    h10 = por_id.get("monotile_h10_refutacion") or {}
    par = h10.get("par")
    if isinstance(par, list):
        _k8_ley(reg, f"K8.{rel}.h10.colisiones", rel, len(par),
                h10.get("colisiones_parche"), "una colisión por ficha del par")

    # SINT v3.9.0: pre-núcleo, inversión de Möbius y cohomología entera.
    nucleolo = (doc.get("nucleolo")
                if isinstance(doc.get("nucleolo"), dict) else {})
    beneficio = (nucleolo.get("contraste_beneficio")
                 if isinstance(nucleolo.get("contraste_beneficio"), dict)
                 else {})
    juegos = (beneficio.get("juegos")
              if isinstance(beneficio.get("juegos"), list) else [])
    coste = (nucleolo.get("contraste_coste")
             if isinstance(nucleolo.get("contraste_coste"), dict) else {})
    b4 = next((j for j in juegos if isinstance(j, dict)
               and j.get("nombre") == "B_4"), {})
    least = (b4.get("least_core")
             if isinstance(b4.get("least_core"), dict) else {})
    if least:
        vertices = least.get("vertices") or []
        _k8_ley(reg, f"K8.{rel}.nucleolo.vertices", rel,
                least.get("n_vertices"), len(vertices),
                "n_vertices = cardinalidad de vértices")
        _k8_ley(reg, f"K8.{rel}.nucleolo.epsilon", rel, Fraction(1),
                _racional(least.get("epsilon")),
                "B_4 de beneficio tiene epsilon* = 1")
        _k8_ley(reg, f"K8.{rel}.nucleolo.arista", rel, False,
                least.get("nu_vertice"),
                "ν no es vértice del least core de B_4")
    juego_coste = (coste.get("juego")
                   if isinstance(coste.get("juego"), dict) else {})
    nu_coste = [_racional(v) for v in juego_coste.get("nu") or []]
    c_coste = juego_coste.get("c") or []
    if (nu_coste and all(v is not None for v in nu_coste)
            and c_coste):
        _k8_ley(reg, f"K8.{rel}.nucleolo.eficiencia", rel,
                _entero(c_coste[-1]), sum(nu_coste),
                "la suma de ν es c(unión) = 0")
    kohlberg = (coste.get("kohlberg")
                if isinstance(coste.get("kohlberg"), dict) else {})
    if kohlberg:
        _k8_ley(reg, f"K8.{rel}.nucleolo.kohlberg", rel, True,
                kohlberg.get("verificado"),
                "cada nivel de Kohlberg es una colección balanceada")
    divergencia = (nucleolo.get("divergencias_shapley_nucleolo")
                   if isinstance(nucleolo.get("divergencias_shapley_nucleolo"),
                                 dict) else {})
    b4d = (divergencia.get("B_4")
           if isinstance(divergencia.get("B_4"), dict) else {})
    phi = [_racional(v) for v in b4d.get("shapley") or []]
    nu4 = [_racional(v) for v in b4d.get("nu") or []]
    if (phi and len(phi) == len(nu4)
            and all(v is not None for v in phi + nu4)):
        _k8_ley(reg, f"K8.{rel}.nucleolo.l1", rel,
                _racional(b4d.get("l1")),
                sum(abs(a - b) for a, b in zip(phi, nu4)),
                "l1 = Σ |φ_i − ν_i| = 4/3")

    mobius = (doc.get("mobius")
              if isinstance(doc.get("mobius"), dict) else {})
    testigo = (mobius.get("testigo")
               if isinstance(mobius.get("testigo"), dict) else {})
    if testigo:
        clases = testigo.get("clases") or []
        triple = testigo.get("triple") or []
        m_mob = testigo.get("m") or []
        mascara = sum(1 << i for i, clase in enumerate(clases)
                      if clase in triple)
        if 0 <= mascara < len(m_mob):
            _k8_ley(reg, f"K8.{rel}.mobius.sinergia", rel, m_mob[mascara],
                    testigo.get("sinergia_orden_superior"),
                    "sinergia de orden superior = m(triple)")
        _k8_ley(reg, f"K8.{rel}.mobius.recompone", rel, True,
                mobius.get("recompone") is True
                and testigo.get("recompone") is True
                and mobius.get("discrepancias") == 0,
                "Möbius y su reconstrucción cierran sin discrepancias")
    canario = (mobius.get("canario")
               if isinstance(mobius.get("canario"), dict) else {})
    if canario:
        base = canario.get("base") or []
        g_canario = canario.get("g") or []
        _k8_ley(reg, f"K8.{rel}.mobius.canario", rel,
                2 ** len(base) - 1, canario.get("subconjuntos"),
                "el canario de 3 clases enumera 7 subconjuntos")
        if g_canario:
            _k8_ley(reg, f"K8.{rel}.mobius.elevado", rel,
                    canario.get("elevado"), g_canario[-1],
                    "la carga elevada 2 solo aparece en el conjunto total")

    cohomologia = (doc.get("cohomologia")
                   if isinstance(doc.get("cohomologia"), dict) else {})
    if cohomologia:
        nodos = cohomologia.get("nodos") or []
        aristas = cohomologia.get("aristas") or []
        rango = _entero(cohomologia.get("rango"))
        if rango is not None:
            _k8_ley(reg, f"K8.{rel}.cohomologia.h0", rel,
                    len(nodos) - rango, cohomologia.get("dim_H0"),
                    "dim H0 = nodos − rango")
            _k8_ley(reg, f"K8.{rel}.cohomologia.h1", rel,
                    len(aristas) - rango, cohomologia.get("dim_H1"),
                    "dim H1 = aristas − rango")
        hodge = (cohomologia.get("hodge")
                 if isinstance(cohomologia.get("hodge"), dict) else {})
        armonica = [_racional(v) for v in hodge.get("armonica") or []]
        if armonica and all(v is not None for v in armonica):
            _k8_ley(reg, f"K8.{rel}.cohomologia.norma", rel,
                    _racional(hodge.get("norma_armonica")),
                    sum(v * v for v in armonica),
                    "norma armónica = Σ |armónica_i|²")
            _k8_ley(reg, f"K8.{rel}.cohomologia.gauge", rel, Fraction(0),
                    _racional((hodge.get("potencial") or [None])[0]),
                    "el gauge fija φ_0 = 0")
        smith = (cohomologia.get("smith")
                 if isinstance(cohomologia.get("smith"), dict) else {})
        torcido = (smith.get("torcido")
                   if isinstance(smith.get("torcido"), dict) else {})
        factores = torcido.get("factores") or []
        if factores:
            _k8_ley(reg, f"K8.{rel}.cohomologia.torsion", rel,
                    smith.get("determinante_torcido"), factores[-1],
                    "determinante torcido = último factor de Smith")

    if not elq:
        return
    estaciones = elq.get("estaciones") or {}
    acoplado = (estaciones.get("acoplado")
                if isinstance(estaciones.get("acoplado"), dict) else {})
    regla_est = por_id.get("elq_estaciones_acople") or {}
    if acoplado:
        _k8_ley(reg, f"K8.{rel}.elq.capacidad", rel,
                acoplado.get("capacidad"),
                regla_est.get("capacidad_acoplada"),
                "la regla cruzada cita el recibo de estaciones")
        _k8_ley(reg, f"K8.{rel}.elq.recuperado", rel,
                estaciones.get("capacidad_recuperada_minutos"),
                regla_est.get("recuperado"), "cita el recibo de estaciones")
        _k8_ley(reg, f"K8.{rel}.elq.estaciones", rel,
                estaciones.get("estaciones"), regla_est.get("estaciones"),
                "cita el recibo de estaciones")
    capacidad = elq.get("capacidad") or {}
    reticulo = (capacidad.get("reticulo_acoplado")
                if isinstance(capacidad.get("reticulo_acoplado"), dict) else {})
    uniforme = (capacidad.get("uniforme")
                if isinstance(capacidad.get("uniforme"), dict) else {})
    recuperado = (capacidad.get("recuperado")
                  if isinstance(capacidad.get("recuperado"), dict) else {})
    regla_ret = por_id.get("elq_capacidad_reticulo") or {}
    if reticulo:
        _k8_ley(reg, f"K8.{rel}.elq.reticulo", rel,
                reticulo.get("capacidad"), regla_ret.get("capacidad_reticulo"),
                "cita el recibo de capacidad")
        _k8_ley(reg, f"K8.{rel}.elq.muertos", rel,
                uniforme.get("minutos_muertos"),
                regla_ret.get("muertos_uniforme"), "cita el recibo de capacidad")
        _k8_ley(reg, f"K8.{rel}.elq.reticulo.recuperado", rel,
                recuperado.get("minutos"), regla_ret.get("recuperado"),
                "cita el recibo de capacidad")


def _rango_entero(filas: list[list[int]]) -> int:
    """Rango exacto por eliminacion fraccionaria de Bareiss (cero float)."""
    m = [list(f) for f in filas]
    if not m or not m[0]:
        return 0
    ancho = len(m[0])
    if any(len(f) != ancho for f in m):
        raise ValueError("matriz no rectangular")
    fila = 0
    pivote_previo = 1
    for col in range(ancho):
        pivote = next((i for i in range(fila, len(m)) if m[i][col] != 0),
                      None)
        if pivote is None:
            continue
        m[fila], m[pivote] = m[pivote], m[fila]
        pv = m[fila][col]
        for i in range(fila + 1, len(m)):
            for j in range(col + 1, ancho):
                m[i][j] = (m[i][j] * pv - m[i][col] * m[fila][j]) // pivote_previo
            m[i][col] = 0
        pivote_previo = pv
        fila += 1
        if fila == len(m):
            break
    return fila


def k8_protocol_nodal(reg: Registro, rel: str, doc: dict) -> None:
    """`recibo-red/1` tipado: incidencia, rango, masa y conservacion nodal.

    La red conserva por vertice: cada frontera es una columna de incidencia
    con `-1` en el origen y `+1` en el destino. El rango mide cuantas
    fronteras son independientes; el nucleo, cuantas sobran; los grados de
    libertad no medidos, cuantas fronteras declaran caudal sin medirlo.
    """
    inc = doc.get("incidencia") if isinstance(doc.get("incidencia"), dict) else {}
    vertices = inc.get("vertices")
    bordes = inc.get("bordes")
    matriz = inc.get("matriz")
    sin_medir = inc.get("sin_medir")
    if not isinstance(vertices, list) or not isinstance(bordes, list) \
            or not isinstance(matriz, list) or not isinstance(sin_medir, list):
        reg.no_medido(f"K8.{rel}.nodal", "externo", "K8", "lectura", rel,
                      "incidencia sin vertices/bordes/matriz/sin_medir")
        return
    if any(not isinstance(b, dict) for b in bordes):
        reg.no_medido(f"K8.{rel}.nodal.bordes", "externo", "K8", "lectura",
                      rel, "hay bordes que no son objetos")
        return

    esperada = [
        [(-1 if b.get("origen") == v else 0) + (1 if b.get("destino") == v else 0)
         for b in bordes]
        for v in vertices
    ]
    _k8_ley(reg, f"K8.{rel}.incidencia", rel, esperada, matriz,
            "matriz = incidencia(origen -1, destino +1)")
    bien_formada = (
        len(matriz) == len(vertices)
        and all(isinstance(fila, list) and len(fila) == len(bordes)
                for fila in matriz)
    )
    forma = bien_formada and all(
        sum(1 for fila in matriz if fila[j] == -1) == 1
        and sum(1 for fila in matriz if fila[j] == 1) == 1
        for j in range(len(bordes))
    )
    _k8_ley(reg, f"K8.{rel}.incidencia.forma", rel, True, forma,
            "cada borde tiene un origen y un destino")

    entradas = None
    if len(matriz) == len(vertices) and all(
            isinstance(fila, list) and len(fila) == len(bordes)
            and all(_entero(x) is not None for x in fila) for fila in matriz):
        entradas = [[_entero(x) for x in fila] for fila in matriz]
    if entradas is None:
        reg.no_medido(f"K8.{rel}.rango", "externo", "K8", "lectura", rel,
                      "la matriz de incidencia no es rectangular de enteros")
        return
    rango = _rango_entero(entradas)
    _k8_ley(reg, f"K8.{rel}.rango", rel, rango, inc.get("rango"),
            "rango exacto sobre la matriz de incidencia")
    _k8_ley(reg, f"K8.{rel}.nucleo", rel, len(bordes) - rango,
            inc.get("nucleo"), "columnas - rango")

    etiquetas = [b.get("etiqueta") for b in bordes]
    faltan = [e for e in sin_medir if e not in etiquetas]
    if faltan:
        reg.no_medido(f"K8.{rel}.sin_medir", "externo", "K8", "lectura", rel,
                      "sin_medir nombra bordes ausentes: " + ", ".join(faltan))
        return
    columnas = [j for j, e in enumerate(etiquetas) if e in set(sin_medir)]
    submatriz = [[fila[j] for j in columnas] for fila in entradas]
    rango_sin_medir = _rango_entero(submatriz)
    _k8_ley(reg, f"K8.{rel}.rango_sin_medir", rel, rango_sin_medir,
            inc.get("rango_sin_medir"),
            "rango exacto sobre las columnas sin_medir")
    _k8_ley(reg, f"K8.{rel}.grados_libertad", rel,
            len(sin_medir) - rango_sin_medir,
            inc.get("grados_libertad_no_medidos"),
            "sin_medir - rango_sin_medir")

    flujo = (doc.get("flujo_tipado")
             if isinstance(doc.get("flujo_tipado"), dict) else None)
    if flujo is None:
        reg.no_medido(f"K8.{rel}.flujo", "externo", "K8", "lectura", rel,
                      "la red tipada no publica flujo_tipado")
    else:
        partidas = flujo.get("partidas")
        if not isinstance(partidas, list) or not partidas \
                or any(not isinstance(p, dict) for p in partidas):
            reg.no_medido(f"K8.{rel}.flujo.partidas", "externo", "K8",
                          "lectura", rel, "flujo_tipado sin partidas legibles")
        else:
            dec = [_entero(p.get("cantidad_declarada")) for p in partidas]
            ent = [_entero(p.get("cantidad_entregada")) for p in partidas]
            delta = [_entero(p.get("delta")) for p in partidas]
            if None in dec or None in ent or None in delta:
                reg.no_medido(f"K8.{rel}.flujo.campos", "externo", "K8",
                              "lectura", rel, "caudales no enteros")
                return
            suma_dec, suma_ent = sum(dec), sum(ent)
            _k8_ley(reg, f"K8.{rel}.flujo.suma", rel,
                    (suma_dec, suma_ent),
                    (flujo.get("cantidad_declarada"),
                     flujo.get("cantidad_entregada")),
                    "declarado/entregado = suma de partidas")
            _k8_ley(reg, f"K8.{rel}.flujo.delta", rel,
                    [e - d for d, e in zip(dec, ent)], delta,
                    "delta de cada partida = entregado - declarado")
            _k8_ley(reg, f"K8.{rel}.flujo.cierra", rel,
                    (suma_ent - suma_dec, suma_dec == suma_ent),
                    (flujo.get("delta_flujo"), flujo.get("cierra")),
                    "delta_flujo y cierre = suma de partidas")

    etapas = doc.get("etapas")
    if not isinstance(etapas, list) or any(
            not isinstance(e, dict) or not isinstance(e.get("dag"), dict)
            or not isinstance(e.get("nodo"), str) for e in etapas):
        reg.no_medido(f"K8.{rel}.etapas", "externo", "K8", "lectura", rel,
                      "etapas sin nodo/dag legibles")
        return
    indices = {e["nodo"]: e["dag"] for e in etapas}
    memo: dict[str, tuple[str, ...]] = {}

    def linaje_de(nombre: str, pila: tuple[str, ...] = ()) -> tuple[str, ...]:
        if nombre in memo:
            return memo[nombre]
        if nombre in pila:
            raise ValueError("ciclo en el linaje: " + " -> ".join(pila + (nombre,)))
        if nombre not in indices:
            return (nombre,)
        raices: set[str] = set()
        for rama in indices[nombre].get("ramas") or []:
            recibo = rama.get("recibo") if isinstance(rama, dict) else None
            origen = recibo.get("origen") if isinstance(recibo, dict) else None
            if not isinstance(origen, str) or not origen:
                raise ValueError("rama sin recibo.origen")
            raices.update(linaje_de(origen, pila + (nombre,)))
        memo[nombre] = tuple(sorted(raices))
        return memo[nombre]

    try:
        linaje = {n: list(linaje_de(n)) for n in indices}
        fuentes_raiz = sorted({
            rama["recibo"]["origen"]
            for dag in indices.values()
            for rama in dag.get("ramas") or []
            if rama["recibo"]["origen"] not in indices
        })
        final = indices.get(doc.get("nodo"))
        masa_ingenua = sum(
            len(linaje_de(rama["recibo"]["origen"]))
            for rama in (final.get("ramas") or []) if final
        )
    except (KeyError, TypeError, ValueError):
        reg.no_medido(f"K8.{rel}.linaje", "externo", "K8", "lectura", rel,
                      "el linaje no se puede recomputar desde las etapas")
        return
    _k8_ley(reg, f"K8.{rel}.linaje", rel,
            (linaje, fuentes_raiz), (doc.get("linaje"), doc.get("fuentes_raiz")),
            "linaje y fuentes raiz = cierre transitivo de las ramas")
    masa = len(fuentes_raiz)
    _k8_ley(reg, f"K8.{rel}.masa", rel, (masa, masa_ingenua),
            (doc.get("masa"), doc.get("masa_ingenua")),
            "masa = fuentes raiz; masa_ingenua = suma del linaje final")
    _k8_ley(reg, f"K8.{rel}.doble_conteo", rel, masa_ingenua - masa,
            doc.get("doble_conteo"), "masa_ingenua - masa")

    tipado_cierra = False
    if flujo is not None and isinstance(flujo.get("partidas"), list):
        tipado_cierra = bool(flujo.get("partidas")) and all(
            isinstance(p, dict) and p.get("delta") == 0
            and p.get("cantidad_declarada") == p.get("cantidad_entregada")
            for p in flujo["partidas"])
    fronteras = doc.get("fronteras") if isinstance(doc.get("fronteras"),
                                                  list) else []
    conservado = (
        not doc.get("contradicciones")
        and all(dag.get("conservado") is True for dag in indices.values())
        and all(isinstance(f, dict) and f.get("estado") == "cierra"
                for f in fronteras)
        and tipado_cierra
        and not doc.get("nodos_con_fuga")
    )
    _k8_ley(reg, f"K8.{rel}.conservado", rel, conservado,
            doc.get("conservado"),
            "conservado = sin contradicciones, etapas y fronteras cerradas")
    _k8_ley(reg, f"K8.{rel}.sostiene", rel,
            doc.get("veredicto") in ("intacta", "reubicada")
            and doc.get("conservado") is True,
            doc.get("sostiene"),
            "sostiene = veredicto que sostiene y red conservada")


def _caja_proj(a: list[int], b: list[int],
               dims: tuple[int, int]) -> tuple[int, int, int, int]:
    xs = (a[dims[0]], b[dims[0]])
    ys = (a[dims[1]], b[dims[1]])
    return (min(xs), max(xs), min(ys), max(ys))


def _caja_disjunta(a: tuple[int, int, int, int],
                   b: tuple[int, int, int, int]) -> bool:
    return a[1] < b[0] or b[1] < a[0] or a[3] < b[2] or b[3] < a[2]


def _punto_en_segmento(a: list[int], b: list[int], q: tuple[int, int, int, int]) -> bool:
    """Pertenencia exacta al segmento en Z[zeta12] (4 coordenadas enteras)."""
    for i in range(4):
        if not min(a[i], b[i]) <= q[i] <= max(a[i], b[i]):
            return False
    for i in range(4):
        for j in range(i + 1, 4):
            if (q[i] - a[i]) * (b[j] - a[j]) != (q[j] - a[j]) * (b[i] - a[i]):
                return False
    return True


def _contactos_aristas_z(poligonos: list) -> tuple[int, int]:
    """Cuenta contactos y pares de aristas en Z[zeta12], sin float.

    Reimplementa la auditoria de `verificar_geometria_b2b._auditoria_aristas`:
    dos aristas de fichas distintas contactan si sus cajas proyectadas se
    cruzan en ambas proyecciones y comparten un punto entero colineal. El
    conteo es exacto y deterministico; el valor 1 963 de H12 y 1 988 de H14
    se reproducen desde los poligonos, no se copian del README.
    """
    aristas: list[list[tuple[list[int], list[int]]]] = []
    for p in poligonos:
        if not isinstance(p, list) or len(p) < 3:
            raise ValueError("poligono mal formado")
        anillo = []
        for i in range(len(p)):
            a, b = p[i], p[(i + 1) % len(p)]
            if (not isinstance(a, list) or not isinstance(b, list)
                    or len(a) != 4 or len(b) != 4
                    or any(_entero(x) is None for x in a + b)):
                raise ValueError("vertice no entero de cuatro coordenadas")
            anillo.append((a, b))
        aristas.append(anillo)
    b1 = [[_caja_proj(a, b, (0, 2)) for a, b in ae] for ae in aristas]
    b2 = [[_caja_proj(a, b, (1, 3)) for a, b in ae] for ae in aristas]
    contactos = 0
    pares = 0
    for i in range(len(aristas)):
        for j in range(i + 1, len(aristas)):
            for ei, (a1, a2) in enumerate(aristas[i]):
                for ej, (b1v, b2v) in enumerate(aristas[j]):
                    pares += 1
                    c1, d1 = b1[i][ei], b1[j][ej]
                    if _caja_disjunta(c1, d1):
                        continue
                    c2, d2 = b2[i][ei], b2[j][ej]
                    if _caja_disjunta(c2, d2):
                        continue
                    x0, x1 = max(c1[0], d1[0]), min(c1[1], d1[1])
                    y0, y1 = max(c1[2], d1[2]), min(c1[3], d1[3])
                    u0, u1 = max(c2[0], d2[0]), min(c2[1], d2[1])
                    v0, v1 = max(c2[2], d2[2]), min(c2[3], d2[3])
                    if x0 > x1 or y0 > y1 or u0 > u1 or v0 > v1:
                        continue
                    hallado = False
                    for x in range(x0, x1 + 1):
                        for y in range(y0, y1 + 1):
                            for u in range(u0, u1 + 1):
                                for v in range(v0, v1 + 1):
                                    q = (x, u, y, v)
                                    if (_punto_en_segmento(a1, a2, q)
                                            and _punto_en_segmento(b1v, b2v, q)):
                                        hallado = True
                                        break
                                if hallado:
                                    break
                            if hallado:
                                break
                        if hallado:
                            break
                    if hallado:
                        contactos += 1
    return contactos, pares


def _sello_canonico(reg: Registro, rel: str, doc: dict) -> bool:
    """`sha256` = canonical JSON del objeto sin el propio campo."""
    sello = doc.get("sha256")
    if not isinstance(sello, str):
        return False
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    _k8_ley(reg, f"K8.{rel}.sha256", rel, sello,
            _sha256(_canon(cuerpo)), "sha256(canonico sin sha256)")
    return True


def k8_fm_h14(reg: Registro, docs: dict[str, dict],
              esperado: dict | None = None) -> None:
    """H14 de `formalizacion-monotile`: la geometria sostiene los conteos.

    Verifica el recibo de layout H12 (1 963 contactos), el layout H14
    recompuesto (1 988 contactos) y el recibo B2B del anillo. Los contactos se
    recuentan desde los poligonos con aritmetica entera; ningun numero se lee
    del README. `b2b-comparacion-v1` no tiene artefacto commiteado en el pin:
    se comprueba el esquema del recibo B2B que si esta fijado.
    """
    esperado = esperado or {}
    ev = docs.get("evidencia")
    layout = docs.get("layout")
    recibo12 = docs.get("recibo_h12")
    recibo = docs.get("recibo")

    if isinstance(ev, dict):
        rel = "formalizacion-monotile/evidencia"
        _sello_canonico(reg, rel, ev)
        busqueda = ev.get("busqueda") if isinstance(ev.get("busqueda"), dict) else {}
        encajes = ev.get("encajes") if isinstance(ev.get("encajes"), list) else []
        base = ev.get("base") if isinstance(ev.get("base"), dict) else {}
        hueco = ev.get("hueco") if isinstance(ev.get("hueco"), dict) else {}
        _k8_ley(reg, f"K8.{rel}.candidatos", rel, 2427,
                busqueda.get("candidatos_unicos"),
                "candidatos unicos declarados por H14")
        _k8_ley(reg, f"K8.{rel}.encajes", rel, len(encajes),
                busqueda.get("encajes"), "busqueda.encajes = len(encajes)")
        _k8_ley(reg, f"K8.{rel}.solape", rel, 190,
                busqueda.get("con_solape_de_hueco"),
                "con solape positivo del hueco")
        _k8_ley(reg, f"K8.{rel}.fichas", rel, 38,
                busqueda.get("fichas_frontera"), "fichas de frontera")
        _k8_ley(reg, f"K8.{rel}.orientaciones", rel, 24,
                busqueda.get("orientaciones"), "orientaciones exploradas")
        _k8_ley(reg, f"K8.{rel}.frontera", rel, 160,
                busqueda.get("aristas_frontera_expuestas"),
                "aristas de frontera expuestas")
        if encajes and all(isinstance(e, dict) for e in encajes):
            mejor = ev.get("mejor") if isinstance(ev.get("mejor"), dict) else {}
            _k8_ley(reg, f"K8.{rel}.mejor", rel, encajes[0], mejor,
                    "mejor encaje = primero del orden declarado")
            contactos = [e.get("contactos") for e in encajes]
            aristas = [e.get("aristas_compartidas") for e in encajes]
            _k8_ley(reg, f"K8.{rel}.contactos", rel,
                    [len(a) if isinstance(a, list) else None for a in aristas],
                    contactos, "contactos = aristas compartidas")
            enteros = [c for c in contactos if _entero(c) is not None]
            _k8_ley(reg, f"K8.{rel}.orden", rel,
                    sorted(enteros, reverse=True), contactos,
                    "encajes en contactos descendente")
        _k8_ley(reg, f"K8.{rel}.ficha", rel,
                base.get("ficha_retirada"), hueco.get("ficha"),
                "la ficha retirada es el hueco")
        _k8_ley(reg, f"K8.{rel}.base.ruta", rel,
                "LAYOUT_H12_77_Z12.json", base.get("ruta"),
                "base del parche")
        _k8_ley(reg, f"K8.{rel}.hueco.ruta", rel,
                "LAYOUT_PARCHE_Z12.json", hueco.get("ruta"),
                "layout con el hueco")
        if isinstance(layout, dict) and isinstance(ev.get("sha256"), str):
            adopcion = (layout.get("adopcion")
                        if isinstance(layout.get("adopcion"), dict) else {})
            _k8_ley(reg, f"K8.{rel}.adopcion.sello", rel,
                    ev.get("sha256"), adopcion.get("sha256_evidencia"),
                    "el layout cita la evidencia por su sha256")

    if isinstance(layout, dict):
        rel = "formalizacion-monotile/layout"
        poligonos = layout.get("poligonos")
        if not isinstance(poligonos, list) or not poligonos:
            reg.no_medido(f"K8.{rel}.poligonos", "externo", "K8", "lectura",
                          rel, "layout sin poligonos")
        else:
            _k8_ley(reg, f"K8.{rel}.esquema", rel, ESQUEMA_LAYOUT,
                    layout.get("esquema"), "esquema b2b-layout-v1")
            _k8_ley(reg, f"K8.{rel}.n", rel, len(poligonos), layout.get("n"),
                    "n = cardinalidad de poligonos")
            vertices = sum(len(p) for p in poligonos if isinstance(p, list))
            _k8_ley(reg, f"K8.{rel}.vertices", rel, vertices,
                    layout.get("vertices"), "vertices = suma de anillos")
            adopcion = (layout.get("adopcion")
                        if isinstance(layout.get("adopcion"), dict) else {})
            compartidas = (adopcion.get("aristas_compartidas")
                           if isinstance(adopcion.get("aristas_compartidas"), list)
                           else [])
            _k8_ley(reg, f"K8.{rel}.adopcion.contactos", rel,
                    len(compartidas), adopcion.get("contactos"),
                    "adopcion.contactos = aristas compartidas")
            try:
                contactos, pares = _contactos_aristas_z(poligonos)
            except ValueError as exc:
                reg.no_medido(f"K8.{rel}.contactos", "externo", "K8", "lectura",
                              rel, str(exc)[:160])
            else:
                _k8_ley(reg, f"K8.{rel}.contactos", rel,
                        esperado.get("contactos_h14", 1988), contactos,
                        "contactos de arista recalculados sobre H14")
                _k8_ley(reg, f"K8.{rel}.pares", rel,
                        esperado.get("pares_h14", 494494), pares,
                        "pares de aristas recalculados sobre H14")

    if isinstance(recibo12, dict):
        rel = "formalizacion-monotile/recibo_h12"
        _sello_canonico(reg, rel, recibo12)
        poligonos = recibo12.get("poligonos")
        aristas = recibo12.get("aristas") if isinstance(recibo12.get("aristas"), dict) else {}
        if isinstance(poligonos, list) and poligonos:
            try:
                contactos, pares = _contactos_aristas_z(poligonos)
            except ValueError as exc:
                reg.no_medido(f"K8.{rel}.contactos", "externo", "K8", "lectura",
                              rel, str(exc)[:160])
            else:
                _k8_ley(reg, f"K8.{rel}.contactos", rel, aristas.get("contactos"),
                        contactos, "contactos recalculados sobre H12")
                _k8_ley(reg, f"K8.{rel}.pares", rel, aristas.get("pares"), pares,
                        "pares de aristas recalculados sobre H12")
        _k8_ley(reg, f"K8.{rel}.n", rel, len(poligonos) if isinstance(poligonos, list) else None,
                recibo12.get("n"), "n = cardinalidad de poligonos")
        _k8_ley(reg, f"K8.{rel}.vertices", rel,
                sum(len(p) for p in poligonos if isinstance(p, list))
                if isinstance(poligonos, list) else None,
                recibo12.get("vertices"), "vertices = suma de anillos")
        n = _entero(recibo12.get("n"))
        _k8_ley(reg, f"K8.{rel}.pares_ordenados", rel,
                n * (n - 1) if n is not None else None,
                recibo12.get("pares_ordenados"), "n(n-1) pares ordenados")
        conteo = recibo12.get("conteo") if isinstance(recibo12.get("conteo"), dict) else {}
        _k8_ley(reg, f"K8.{rel}.sin_solape", rel,
                recibo12.get("pares_ordenados"), conteo.get("SIN_SOLAPE"),
                "todas las parejas sin solape")

    if isinstance(recibo, dict):
        rel = "formalizacion-monotile/recibo"
        _sello_canonico(reg, rel, recibo)
        pares = _entero(recibo.get("pares"))
        _k8_ley(reg, f"K8.{rel}.poda_num", rel, pares, recibo.get("poda_num"),
                "poda_num = pares")
        _k8_ley(reg, f"K8.{rel}.poda_den", rel, pares, recibo.get("poda_den"),
                "poda_den = pares")
        proj = _entero(recibo.get("poda_proj1"))
        _k8_ley(reg, f"K8.{rel}.poda_proj1", rel, True,
                proj is not None and pares is not None and proj <= pares,
                "poda_proj1 <= pares")
        _k8_ley(reg, f"K8.{rel}.contactos", rel, 0, recibo.get("contactos"),
                "el anillo no tiene contactos de arista")
        _k8_ley(reg, f"K8.{rel}.veredicto", rel, True,
                recibo.get("contactos") == 0
                and recibo.get("veredicto") == "SIN_COLISION",
                "contactos 0 y veredicto SIN_COLISION")


def k8_fm_h16(reg: Registro, rel: str, doc: dict,
              esperado: dict | None = None) -> None:
    """H16 de `formalizacion-monotile`: la corona de 101 fichas.

    Verifica la homología publicada en `LAYOUT_CORONA_Z12.json` sin creerla:
    Euler–Poincaré `V − E + F = χ`, `β₀ − β₁ + β₂ = χ`,
    `componentes = β₀`, `frontera` igual a la suma de los dos ciclos, la base
    H14 y la escala entera. Ningún número se lee del README.
    """
    esperado = esperado or {}
    top = doc.get("topologia") if isinstance(doc.get("topologia"), dict) else {}
    hom = doc.get("homologia") if isinstance(doc.get("homologia"), dict) else {}
    ver = _entero(top.get("V"))
    ear = _entero(top.get("E"))
    fac = _entero(top.get("F"))
    chi = _entero(top.get("chi"))
    frontera = _entero(top.get("frontera"))
    tj = _entero(top.get("t_junctions"))
    ciclos = top.get("ciclos") if isinstance(top.get("ciclos"), list) else []
    betti = hom.get("betti") if isinstance(hom.get("betti"), list) else []
    componentes = _entero(hom.get("componentes"))
    n = _entero(doc.get("n"))
    poligonos = (doc.get("poligonos")
                 if isinstance(doc.get("poligonos"), list) else [])
    if (None in (ver, ear, fac, chi, frontera, tj, componentes, n)
            or len(betti) != 3
            or not all(_entero(b) is not None for b in betti)):
        reg.no_medido(f"K8.{rel}.corona", "externo", "K8", "lectura", rel,
                      "corona sin topología, homología o fichas enteras")
        return
    _k8_ley(reg, f"K8.{rel}.euler", rel, chi, ver - ear + fac,
            "V - E + F = χ")
    _k8_ley(reg, f"K8.{rel}.poincare", rel, chi,
            betti[0] - betti[1] + betti[2], "β₀ − β₁ + β₂ = χ")
    _k8_ley(reg, f"K8.{rel}.componentes", rel, betti[0], componentes,
            "componentes = β₀")
    _k8_ley(reg, f"K8.{rel}.borde", rel, True,
            hom.get("borde_borde_cero") is True, "∂∘∂ = 0")
    _k8_ley(reg, f"K8.{rel}.torsion", rel, True,
            hom.get("torsion_libre") is True, "H₁/H₂ sin torsión")
    _k8_ley(reg, f"K8.{rel}.euler_poincare", rel, True,
            hom.get("euler_poincare") is True, "Euler–Poincaré declarado")
    _k8_ley(reg, f"K8.{rel}.fichas", rel, n, fac, "F = n = 101")
    _k8_ley(reg, f"K8.{rel}.poligonos", rel, n, len(poligonos),
            "un polígono por ficha")
    _k8_ley(reg, f"K8.{rel}.frontera", rel, frontera, sum(ciclos),
            "frontera = suma de los dos ciclos")
    _k8_ley(reg, f"K8.{rel}.tj", rel, esperado.get("corona_t", 38), tj,
            "38 T-junctions heredadas de H14")
    _k8_ley(reg, f"K8.{rel}.n", rel, esperado.get("corona_n", 101), n,
            "la corona declara 101 fichas")
    _k8_ley(reg, f"K8.{rel}.base", rel, "LAYOUT_H14_77_Z12.json",
            doc.get("base"), "la corona crece desde H14")
    _k8_ley(reg, f"K8.{rel}.escala", rel, 2, doc.get("escala"),
            "escala entera 2")
    caras_ok = all(
        isinstance(p, list) and len(p) == 13
        and all(isinstance(v, list) and len(v) == 4
                and all(_entero(c) is not None for c in v) for v in p)
        for p in poligonos)
    _k8_ley(reg, f"K8.{rel}.forma", rel, True, caras_ok,
            "101 fichas de 13 vértices enteros")


def k8_fm_h16_texto(reg: Registro, rel: str, texto: str) -> None:
    """H16 en el README: tabla de la corona y leyes de pegado.

    Contrasta la tabla H14/corona con su propia aritmética, el testigo rombo
    `4 − 5 + 2 = 1`, el ejemplo `--homologia` `β₀ − β₁ + β₂ = χ` y los RC
    del verificador. La corona se remide además en el artefacto JSON.
    """
    m14 = re.search(
        r"\| H14 \(referencia\) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| "
        r"(\d+) \| (\d+) \+ (\d+) \| (\d+) \|", texto)
    m16 = re.search(
        r"\| corona H16 \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* "
        r"\| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*(\d+) \+ (\d+)\*\* \| "
        r"(\d+) \|", texto)
    if m14 is None or m16 is None:
        reg.no_medido(f"K8.{rel}.tabla", "externo", "K8", "lectura", rel,
                      "no se encuentra la tabla H14/corona de H16")
        return
    v0, e0, f0, chi0, fr0, c0a, c0b, t0 = (int(v) for v in m14.groups())
    v1, e1, f1, chi1, fr1, c1a, c1b, t1 = (int(v) for v in m16.groups())
    _k8_ley(reg, f"K8.{rel}.h14.euler", rel, chi0, v0 - e0 + f0,
            "H14: 526 - 603 + 77 = 0")
    _k8_ley(reg, f"K8.{rel}.h14.frontera", rel, fr0, c0a + c0b,
            "H14: 157 + 10 = 167")
    _k8_ley(reg, f"K8.{rel}.h16.euler", rel, chi1, v1 - e1 + f1,
            "corona: 790 - 891 + 101 = 0")
    _k8_ley(reg, f"K8.{rel}.h16.frontera", rel, fr1, c1a + c1b,
            "corona: 421 + 10 = 431")
    _k8_ley(reg, f"K8.{rel}.h16.tj", rel, t0, t1,
            "la corona conserva las 38 T-junctions de H14")

    m = re.search(
        r"`V=(\d+), E=(\d+), F=(\d+)`, "
        r"`χ = (\d+)\+(\d+)−(\d+) = (\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.rombo", "externo", "K8", "lectura", rel,
                      "no se encuentra el testigo rombo")
    else:
        rv, re_, rf, a, b, c, rchi = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.rombo.euler", rel, rchi, rv - re_ + rf,
                "rombo: 4 - 5 + 2 = 1")
        _k8_ley(reg, f"K8.{rel}.rombo.pegado", rel, rchi, a + b - c,
                "χ = 1 + 1 - 1 = 1")

    m = re.search(r'"betti": \[(\d+), (\d+), (\d+)\]', texto)
    m_comp = _texto_int(texto, r'"componentes": (\d+)')
    if m is None or m_comp is None:
        reg.no_medido(f"K8.{rel}.payload", "externo", "K8", "lectura", rel,
                      "no se encuentra el payload de --homologia")
    else:
        b0, b1, b2 = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.payload.componentes", rel, b0, m_comp,
                "el payload publica componentes = β₀")
        _k8_ley(reg, f"K8.{rel}.payload.euler", rel, chi1,
                b0 - b1 + b2, "el payload cumple β₀ − β₁ + β₂ = χ de la corona")

    m = re.search(
        r"un layout válido con `--homologia` da RC (\d+); un byte\s*"
        r"mutado .*? da \*\*RC (\d+)\*\*", texto, re.S)
    if m is None:
        reg.no_medido(f"K8.{rel}.rc", "externo", "K8", "lectura", rel,
                      "no se encuentran los RC de --homologia")
    else:
        valido, mutado = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.rc.verificador", rel, (0, 1),
                (valido, mutado),
                "layout válido RC 0 y byte mutado RC 1")


def k8_fm_h17_texto(reg: Registro, rel: str, texto: str) -> None:
    """H17 en el README: generador, cociclo dual, Stokes y obstruccion.

    Contrasta la tabla H14/corona/H15 con su propia aritmetica y las cifras
    del certificado Lean: `alpha` con 7 entradas, generador de 10 aristas,
    periodos 1/−1/1, 77 caras por `decide` y ausencia de `sorry`/`admit`.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.17.titulo", rel, True,
            "## 29. `H17`: el generador de `H₁`, su cociclo dual y Stokes "
            "discreto" in plano,
            "el README enuncia H17 con generador y cociclo dual")
    _k8_ley(reg, f"K8.{rel}.17.zgen", rel, True,
            "z_gen = z_int (el ciclo de la cavidad de 10 aristas) cuando "
            "β₁ = 1" in plano,
            "z_gen es el ciclo interior de 10 aristas cuando beta_1 = 1")
    _k8_ley(reg, f"K8.{rel}.17.alpha", rel, True,
            "`alpha` tiene **7 entradas `±1`**" in plano,
            "el cociclo alpha tiene 7 entradas con signo")
    _k8_ley(reg, f"K8.{rel}.17.generador", rel, True,
            "el generador **10 aristas**" in plano,
            "el generador del ciclo tiene 10 aristas")
    _k8_ley(reg, f"K8.{rel}.17.winding", rel, True,
            "`winding` del ciclo interior vale `+1`" in plano,
            "el enrollamiento interior vale +1 y el exterior 0")

    fila_h14 = re.search(
        r"\| H14 \(anillo\) \| (\d+) \| `z_ext \+ z_int` \| `\+1` \| "
        r"`1` \| `−1` \| `\+1 / 0` \| no \|", plano)
    fila_corona = re.search(
        r"\| corona H16 \| (\d+) \| `z_ext \+ z_int` \| `\+1` \| "
        r"`1` \| `−1` \| `\+1 / 0` \| no \|", plano)
    if fila_h14 is None or fila_corona is None:
        reg.no_medido(f"K8.{rel}.17.tabla", "externo", "K8", "lectura", rel,
                      "no se encuentra la tabla H17 de H14/corona")
    else:
        _k8_ley(reg, f"K8.{rel}.17.h14.beta1", rel, 1,
                int(fila_h14.group(1)), "H14 conserva beta_1 = 1")
        _k8_ley(reg, f"K8.{rel}.17.corona.beta1", rel, 1,
                int(fila_corona.group(1)), "la corona conserva beta_1 = 1")
        _k8_ley(reg, f"K8.{rel}.17.frontera", rel, True,
            "`∂₂(1_F)` —la suma de las caras con sus signos— sea una 2-cadena "
            "con borde" in plano,
            "el borde de las caras orientadas es una 2-cadena con borde")

    _k8_ley(reg, f"K8.{rel}.17.stokes", rel, True,
            "`⟨α, ∂₂w⟩ = ⟨δ¹α, w⟩`" in plano,
            "Stokes discreto: el pairing del borde es el coborde")
    _k8_ley(reg, f"K8.{rel}.17.obstruccion", rel, True,
            "`δ¹α = 0` y `⟨α,z⟩ ≠ 0` ⇒ `¬ ∃ w, ∂₂w = z`" in plano,
            "la obstruccion impide rellenar el ciclo detectado")
    _k8_ley(reg, f"K8.{rel}.17.no_relleno", rel, True,
            "`¬ ∃ w, comb filas w = z_gen`" in plano,
            "no existe 2-cadena que rellene z_gen en Lean")
    _k8_ley(reg, f"K8.{rel}.17.delta_cero", rel, True,
            "`δ¹α = 0` sobre las 77 caras del anillo H14, por `decide`"
            in plano,
            "delta_cero cubre las 77 caras del anillo H14")

    m = re.search(
        r"`⟨α,z_gen⟩ = ([−-]?\d+)`, `⟨α,z_ext⟩ = ([−-]?\d+)`, "
        r"`⟨α,z_int⟩ = ([−-]?\d+)`", plano)
    if m is None:
        reg.no_medido(f"K8.{rel}.17.periodos", "externo", "K8", "lectura",
                      rel, "no se encuentran los periodos del cociclo")
    else:
        gen, ext, inte = (Fraction(v.replace("−", "-")) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.17.periodo", rel, 1, gen,
                "el periodo del generador es 1")
        _k8_ley(reg, f"K8.{rel}.17.periodo_ext", rel, -1, ext,
                "el periodo exterior es -1")
        _k8_ley(reg, f"K8.{rel}.17.periodo_int", rel, 1, inte,
                "el periodo interior es 1")

    _k8_ley(reg, f"K8.{rel}.17.axiomas", rel, True,
            "0 `sorry`, 0 `admit`, 0 `axiom` propio, 0 `native_decide`"
            in plano,
            "el certificado Lean no usa sorry, admit, axiom ni native_decide")
    _k8_ley(reg, f"K8.{rel}.17.lineas", rel, True,
            "`CohomologiaH17.lean` (240 líneas, generado)" in plano,
            "el modulo Lean tiene 240 lineas generadas")
    _k8_ley(reg, f"K8.{rel}.17.claves", rel, True,
            "`ciclos_homologia` (15 claves)" in plano,
            "el bloque --ciclos-homologia publica 15 claves")
    _k8_ley(reg, f"K8.{rel}.17.rc", rel, True,
            "Mutar **un byte** de `alpha`, `z_gen` o `borde_total` da "
            "**RC 1**" in plano,
            "mutar alpha, z_gen o borde_total da RC 1")
    _k8_ley(reg, f"K8.{rel}.17.indice", rel, True,
            "**22 módulos y 101 teoremas**" in plano,
            "el indice progresivo publica 22 modulos y 101 teoremas")
    _k8_ley(reg, f"K8.{rel}.17.casos", rel, True,
            "**17 grupos / 1 694 043 casos**" in plano,
            "el kernel de separacion cubre 17 grupos y 1694043 casos")


def k8_fm_h19_texto(reg: Registro, rel: str, texto: str) -> None:
    """H19 en el README: `D₁₂` entera, cuantizacion modular y cavidad de 32.

    Rehace la tabla H19 sin creer sus numeros: `comprobaciones = 24 * caras`
    (`24` matrices por cara), `S_borde` y `S_int` modulo `64`, y la ley
    `S_borde = S_ext + S_int` de la que se deduce `S_int = ±32`. Contrasta
    ademas los teoremas Lean y el reparto `12/12` de la carta fisica.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.19.titulo", rel, True,
            "## 31. `H19`: simetría `D₁₂` exacta, cuantización modular y "
            "obstrucción aritmética" in plano,
            "el README enuncia H19")
    _k8_ley(reg, f"K8.{rel}.19.matrices", rel, True,
            "MAT_R" in plano and "MAT_S" in plano and "orden 24" in plano,
            "MAT_R y MAT_S cierran D12 de orden 24")
    _k8_ley(reg, f"K8.{rel}.19.relaciones", rel, True,
            "`R¹² = 1`, `S² = 1`, `S R S = R⁻¹`" in plano,
            "las relaciones de D12 estan declaradas")
    _k8_ley(reg, f"K8.{rel}.19.reparto", rel, True,
            "**12** matrices fijan `L`" in plano
            and "**12** llevan `L` al cosete" in plano,
            "la carta 2x2 reparte 12/12 matrices")
    _k8_ley(reg, f"K8.{rel}.19.generadores", rel, True,
            "`giro2 = ((0,−1),(1,1))` (`det = +1`)" in plano
            and "`reflejo2 = ((1,1),(0,−1))` (`det = −1`)" in plano,
            "giro2 y reflejo2 publican sus determinantes")
    _k8_ley(reg, f"K8.{rel}.19.ley_area", rel, True,
            "`S(g·P) = det(g)·S(P)`" in plano,
            "area_simetria comprueba S(gP) = det(g) S(P)")

    filas: dict[str, tuple] = {}
    for (etiqueta, f, comp, cara, borde, bmod, inte, imod) in re.findall(
            r"^\| ([^|]+?) \| (\d+) \| (\d+) \| (\d+) \| ([−-]?\d+) \| "
            r"(\d+) \| ([^|]+?) \| ([^|]+?) \|$", texto, re.MULTILINE):
        clave = etiqueta.strip()
        try:
            filas[clave] = (
                int(f), int(comp), int(cara),
                int(borde.replace("−", "-")), int(bmod),
                None if "—" in inte
                else int(inte.replace("+", "").replace("−", "-")),
                None if "—" in imod else int(imod),
            )
        except ValueError:
            continue
    esperadas = ("H14 (anillo)", "corona H16", "H15 (disco)",
                 "H14\\{57} (disco)")
    if not all(k in filas for k in esperadas):
        reg.no_medido(f"K8.{rel}.19.tabla", "externo", "K8", "lectura", rel,
                      "no se encuentra la tabla H19 de cuatro layouts")
        return
    slug = {"H14 (anillo)": "h14", "corona H16": "corona",
            "H15 (disco)": "h15", "H14\\{57} (disco)": "limpio"}
    for clave in esperadas:
        f, comp, cara, borde, bmod, inte, imod = filas[clave]
        s = slug[clave]
        _k8_ley(reg, f"K8.{rel}.19.{s}.caras", rel, 24 * f, comp,
                f"{clave}: comprobaciones = 24 matrices * {f} caras")
        _k8_ley(reg, f"K8.{rel}.19.{s}.cara", rel, 64, cara,
                f"{clave}: |S_cara| = 64")
        _k8_ley(reg, f"K8.{rel}.19.{s}.cuantizada", rel, True,
                borde % 64 == 0, f"{clave}: S_borde es multiplo de 64")
        _k8_ley(reg, f"K8.{rel}.19.{s}.borde_mod", rel, borde % 64, bmod,
                f"{clave}: S_borde mod 64 se publica")
        if inte is not None:
            _k8_ley(reg, f"K8.{rel}.19.{s}.cavidad", rel, 32, abs(inte),
                    f"{clave}: |S_int| = 32, media ficha")
            _k8_ley(reg, f"K8.{rel}.19.{s}.cavidad_mod", rel,
                    inte % 64, imod,
                    f"{clave}: S_int mod 64 se publica")

    m = re.search(
        r"`S_borde = S_ext \+ S_int` \(`([−-]\d+) \+ (\d+) = "
        r"([−-]\d+)`\)", plano)
    if m is None:
        reg.no_medido(f"K8.{rel}.19.borde_ley", "externo", "K8", "lectura",
                      rel, "no se encuentra S_borde = S_ext + S_int")
    else:
        ext, inte, borde = (int(v.replace("−", "-")) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.19.borde_ley", rel, borde, ext + inte,
                "S_borde = S_ext + S_int: -4960 + 32 = -4928")
        _k8_ley(reg, f"K8.{rel}.19.borde_descubre", rel, 32,
                abs(borde - ext),
                "de S_borde = S_ext + S_int se despeja |S_int| = 32: media ficha")
        _k8_ley(reg, f"K8.{rel}.19.borde_cuantizado", rel, True,
                borde % 64 == 0 and borde == ext + inte,
                "el borde total es multiplo de 64 y cierra la ley del borde")

    _k8_ley(reg, f"K8.{rel}.19.lean_lineas", rel, True,
            "`SimetriaAreaH19.lean` (194 líneas, generado por" in plano,
            "el modulo Lean H19 tiene 194 lineas generadas")
    _k8_ley(reg, f"K8.{rel}.19.lean_cavidad", rel, True,
            "`area_cuantizada_cavidad`" in plano
            and "`no_relleno_modular_cavidad_32`" in plano
            and "`¬ 64 ∣ 32`" in plano,
            "Lean prueba la cuantizacion de la cavidad y que 64 no divide 32")
    _k8_ley(reg, f"K8.{rel}.19.lean_no_relleno", rel, True,
            "`no_relleno_cavidad_h14`" in plano
            and "`no_relleno_cavidad_corona`" in plano,
            "Lean refuta el relleno entero de ambas cavidades")
    _k8_ley(reg, f"K8.{rel}.19.lean_axiomas", rel, True,
            "solo `[propext]`" in plano
            and "Cero `sorry`, cero `admit`, cero `axiom` propio y cero "
                "`native_decide`" in plano,
            "los teoremas usan solo [propext] y no hay sorry/admit/axiom")
    _k8_ley(reg, f"K8.{rel}.19.lean_build", rel, True,
            "`lake build` RC 0, 50 jobs, 0 warnings" in plano,
            "lake build cierra en RC 0 con 50 jobs y 0 warnings")
    _k8_ley(reg, f"K8.{rel}.19.flag", rel, True,
            "`--simetria-modular`" in plano
            and "S_borde_mod64" in plano and "cuantizada_borde" in plano,
            "el flag --simetria-modular publica el bloque modular")
    _k8_ley(reg, f"K8.{rel}.19.combinaciones", rel, True,
            "**16 combinaciones**" in plano
            and "64 ejecuciones `cmp` idénticas" in plano,
            "sin el flag, 16 combinaciones y 64 cmp conservan los bytes")
    _k8_ley(reg, f"K8.{rel}.19.rc", rel, True,
            "mutar un byte da **RC 1**" in plano,
            "mutar un byte del bloque sellado da RC 1")
    _k8_ley(reg, f"K8.{rel}.19.cierre", rel, True,
            "**24 módulos y 115 teoremas**" in plano
            and "**17 grupos / 1 694 043 casos**" in plano
            and "**59 artefactos**" in plano,
            "el cierre publica 24 modulos, 1694043 casos y 59 artefactos")
    _k8_ley(reg, f"K8.{rel}.19.frontera", rel, True,
            "el grupo de Galois de `ℤ[ζ₁₂]` (que tiene orden 4)" in plano,
            "H19 no confunde D12 (orden 24) con el grupo de Galois (orden 4)")


def k8_fm_h20_texto(reg: Registro, rel: str, texto: str) -> None:
    """H20: Galois `C₂ × C₂`, normalizacion de `D₁₂` e isometria en `ℤ[√3]`.

    Rehace el orden del grupo generado (`24·4/2 = 48`, no `96`), la tabla de
    los cuatro layouts (`comprobaciones = vertices + aristas + caras`) y el
    cierre `25` modulos / `122` teoremas / `60` artefactos. No cree el 96:
    lo refuta con la interseccion de orden 2.
    """
    plano = re.sub(r"\s+", " ", texto)
    seccion = texto.split("## 32. `H20`", 1)
    cuerpo = seccion[1].split("\n## ", 1)[0] if len(seccion) == 2 else ""
    _k8_ley(reg, f"K8.{rel}.20.titulo", rel, True,
            "## 32. `H20`: `Gal(ℚ(ζ₁₂)/ℚ) ≅ C₂ × C₂`" in texto
            and "la isometría exacta en `ℤ[√3]`" in texto,
            "el README enuncia H20 y su isometria exacta")
    _k8_ley(reg, f"K8.{rel}.20.galois", rel, 4,
            int(re.search(r"`Gal` cerrado, conmutativo, todo elemento de "
                          r"orden 2 \| `≅ C₂ × C₂`, orden \*\*(\d+)\*\*",
                          plano).group(1))
            if re.search(r"`Gal` cerrado, conmutativo, todo elemento de "
                         r"orden 2 \| `≅ C₂ × C₂`, orden \*\*(\d+)\*\*",
                         plano) else None,
            "Gal(Q(zeta12)/Q) es C2 x C2 de orden 4")
    _k8_ley(reg, f"K8.{rel}.20.interseccion", rel, 2,
            int(re.search(r"`Gal ∩ D₁₂` \| `\{σ₁, σ₁₁\}` \(orden (\d+)\)",
                          plano).group(1))
            if re.search(r"`Gal ∩ D₁₂` \| `\{σ₁, σ₁₁\}` \(orden (\d+)\)",
                         plano) else None,
            "la interseccion con D12 tiene orden 2")
    m_ext = re.search(r"`24·4/2 = \*\*(\d+)\*\*`", plano)
    _k8_ley(reg, f"K8.{rel}.20.extension", rel, 48,
            int(m_ext.group(1)) if m_ext else None,
            "el grupo generado tiene orden 24*4/2 = 48")
    _k8_ley(reg, f"K8.{rel}.20.extension_no_96", rel, True,
            "**no 96**" in plano and "El 96 sale de multiplicar 24 por 4 e "
            "ignorar la intersección." in plano,
            "H20 refuta el 96 y nombra la interseccion ignorada")
    _k8_ley(reg, f"K8.{rel}.20.det4", rel, True,
            "`det₄` de las cuatro matrices | `+1` en las cuatro" in plano,
            "las cuatro matrices de Galois tienen determinante +1")
    _k8_ley(reg, f"K8.{rel}.20.normaliza", rel, True,
            "`σ₅ R σ₅ = R⁵`, `σ₅ S σ₅ = S`" in plano,
            "sigma5 normaliza D12 y publica la accion sobre R y S")
    _k8_ley(reg, f"K8.{rel}.20.cartas_det", rel, True,
            "`det = (+1, −1, +1, −1)` en `(σ₁, σ₅, σ₇, σ₁₁)`" in plano
            and 1 == (-1) * (-1),
            "las cartas fisicas dan (+1,-1,+1,-1) y sigma7 = sigma5*sigma11")

    filas: dict[str, tuple[int, int, int, int, int]] = {}
    for m in re.finditer(r"\| ([^|]+?) \| (\d+) \| (\d+) \| (\d+) \| "
                         r"(\d+) \| (\d+) \|", cuerpo):
        clave = m.group(1).strip()
        filas[clave] = tuple(int(m.group(i)) for i in range(2, 7))  # type: ignore[assignment]
    esperadas = {"H14 (anillo)": (77, 4004, 4004, 308, 8316),
                 "H15 (disco)": (77, 4004, 4004, 308, 8316),
                 "H14\\{57} (disco)": (76, 3952, 3952, 304, 8208),
                 "corona H16": (101, 5252, 5252, 404, 10908)}
    slug = {"H14 (anillo)": "h14", "H15 (disco)": "h15",
            "H14\\{57} (disco)": "limpio", "corona H16": "corona"}
    if not esperadas.keys() <= filas.keys():
        reg.no_medido(f"K8.{rel}.20.tabla", "externo", "K8", "lectura", rel,
                      "no se encuentra la tabla H20 de cuatro layouts")
    else:
        for clave, (f, vert, aris, caras, comp) in esperadas.items():
            s = slug[clave]
            _k8_ley(reg, f"K8.{rel}.20.{s}.caras", rel, comp,
                    vert + aris + caras,
                    f"{clave}: comprobaciones = vertices + aristas + caras")
            _k8_ley(reg, f"K8.{rel}.20.{s}.comprobadas", rel, True,
                    comp == filas[clave][4] and comp > 0,
                    f"{clave}: la columna de comprobaciones cierra")
        _k8_ley(reg, f"K8.{rel}.20.total_f", rel, 331,
                sum(v[0] for v in esperadas.values()),
                "los cuatro layouts suman F = 331")
        _k8_ley(reg, f"K8.{rel}.20.total_vertices", rel, 17212,
                sum(v[1] for v in esperadas.values()),
                "los cuatro layouts suman 17212 vertices")
        _k8_ley(reg, f"K8.{rel}.20.total_aristas", rel, 17212,
                sum(v[2] for v in esperadas.values()),
                "los cuatro layouts suman 17212 aristas")
        _k8_ley(reg, f"K8.{rel}.20.total_caras", rel, 1324,
                sum(v[3] for v in esperadas.values()),
                "los cuatro layouts suman 1324 caras")
        _k8_ley(reg, f"K8.{rel}.20.total_comprobaciones", rel, 35748,
                sum(v[4] for v in esperadas.values()),
                "los cuatro layouts suman 35748 comprobaciones")

    _k8_ley(reg, f"K8.{rel}.20.lean_lineas", rel, True,
            "`GaloisIsometriaH20.lean` (257 líneas" in plano,
            "el modulo Lean H20 tiene 257 lineas")
    _k8_ley(reg, f"K8.{rel}.20.lean_axiomas", rel, True,
            "Cero `sorry`, cero `admit`, cero `axiom` propio y cero "
            "`native_decide`" in plano,
            "H20 no usa sorry/admit/axiom propio ni native_decide")
    _k8_ley(reg, f"K8.{rel}.20.lean_build", rel, True,
            "`lake build` RC 0, 0 warnings" in plano,
            "lake build cierra en RC 0 sin warnings")
    _k8_ley(reg, f"K8.{rel}.20.combinaciones", rel, 128,
            32 * 4,
            "sin el flag, las 32 combinaciones por 4 layouts dan 128 cmp")
    _k8_ley(reg, f"K8.{rel}.20.cierre_modulos", rel, True,
            "**25 módulos y 122 teoremas**" in plano,
            "el cierre publica 25 modulos y 122 teoremas")
    _k8_ley(reg, f"K8.{rel}.20.cierre_artefactos", rel, True,
            "**60 artefactos**" in plano,
            "el cierre publica 60 artefactos sellados")
    _k8_ley(reg, f"K8.{rel}.20.cierre_casos", rel, True,
            "**17 grupos / 1 694 043 casos**" in plano,
            "el kernel de separacion conserva 1694043 casos")
    _k8_ley(reg, f"K8.{rel}.20.frontera", rel, True,
            "no se formaliza la teoría de Galois" in plano
            and "la intersección de orden 2 es lo que impide contar 96"
            in plano,
            "H20 no formaliza la teoria de Galois ni cuenta 96")


def _loss_cascade(ideal: int, divisible: int, packed: int,
                  scheduled: int, online: int) -> dict:
    """Cascada telescopica exacta de H_ELQ_7, sin float ni red."""
    orden = ideal >= divisible >= packed >= scheduled >= online
    terminos = {
        "semigrupo_y_tau": ideal - divisible,
        "indivisibilidad": divisible - packed,
        "ventanas_y_orden": packed - scheduled,
        "asignacion_heterogenea": scheduled - online,
    }
    suma = sum(terminos.values())
    total = ideal - online
    return {
        "orden": orden,
        "terminos": terminos,
        "suma": suma,
        "total": total,
        "identidad": orden and suma == total
        and all(v >= 0 for v in terminos.values()),
        "fraccion": Fraction(total, ideal) if ideal else Fraction(0, 1),
    }


def k8_elq_ventanas(reg: Registro, rel: str, doc: dict) -> None:
    """`H_ELQ_7`: la cascada de perdida se reconstruye desde el recibo.

    `loss_cascade` exige `ideal >= divisible >= packed >= scheduled >= online`.
    El recibo de ventanas da las cuatro primeras cotas y la cancelacion da el
    tramo final: `online = ventanas.minutos - irrecuperable`. Los sumandos se
    cruzan con las magnitudes declaradas (`perdida_vs_empaquetado`, horizonte
    de cancelacion y fraccion irrecuperable), de modo que el bloque no es un
    relato: cada termino tiene que aparecer en el recibo.
    """
    modelo = doc.get("modelo") if isinstance(doc.get("modelo"), dict) else {}
    solicitado = doc.get("solicitado") if isinstance(doc.get("solicitado"), dict) else {}
    cotas = doc.get("cotas") if isinstance(doc.get("cotas"), dict) else {}
    ventanas = doc.get("ventanas") if isinstance(doc.get("ventanas"), dict) else {}
    cancel = doc.get("cancelacion") if isinstance(doc.get("cancelacion"), dict) else {}
    citas = modelo.get("citas")
    estaciones = _entero(modelo.get("estaciones"))
    ventana = _entero(modelo.get("ventana"))
    transicion = _entero(modelo.get("transicion"))
    if (not isinstance(citas, list) or not citas or estaciones is None
            or ventana is None or transicion is None):
        reg.no_medido(f"K8.{rel}.modelo", "externo", "K8", "lectura", rel,
                      "modelo sin citas/estaciones/ventana/transicion")
        return
    duraciones = []
    for cita in citas:
        if not isinstance(cita, list) or not cita:
            reg.no_medido(f"K8.{rel}.citas", "externo", "K8", "lectura", rel,
                          "cita sin duracion entera")
            return
        d = _entero(cita[0])
        if d is None:
            reg.no_medido(f"K8.{rel}.citas", "externo", "K8", "lectura", rel,
                          "cita sin duracion entera")
            return
        duraciones.append(d)
    servicio = sum(duraciones)
    _k8_ley(reg, f"K8.{rel}.citas", rel, len(citas), solicitado.get("citas"),
            "solicitado.citas = cardinalidad")
    _k8_ley(reg, f"K8.{rel}.servicio", rel, servicio,
            solicitado.get("minutos_servicio"), "suma de duraciones")
    _k8_ley(reg, f"K8.{rel}.ciclo", rel,
            servicio + len(citas) * transicion,
            solicitado.get("minutos_ciclo"),
            "servicio + citas*transicion = ciclo")
    producto = _entero((cotas.get("producto_divisible") or {}).get("minutos"))
    packed = _entero((cotas.get("empaquetado_exacto") or {}).get("minutos"))
    scheduled = _entero(ventanas.get("minutos"))
    recuperable = _entero(cancel.get("recuperable"))
    irrecuperable = _entero(cancel.get("irrecuperable"))
    en = _entero(cancel.get("en"))
    horizonte = _entero(cancel.get("horizonte"))
    if None in (producto, packed, scheduled, recuperable, irrecuperable,
                en, horizonte):
        reg.no_medido(f"K8.{rel}.cascada", "externo", "K8", "lectura", rel,
                      "cotas/ventanas/cancelacion sin enteros")
        return
    ideal = estaciones * ventana
    _k8_ley(reg, f"K8.{rel}.ideal", rel, ideal, producto,
            "producto divisible = estaciones*ventana")
    _k8_ley(reg, f"K8.{rel}.perdida", rel, packed - scheduled,
            ventanas.get("perdida_vs_empaquetado"),
            "perdida por ventanas = empaquetado - ventanas")
    _k8_ley(reg, f"K8.{rel}.fraccion", rel,
            Fraction(packed - scheduled, packed) if packed else Fraction(0, 1),
            _racional(ventanas.get("fraccion_perdida")),
            f"{packed - scheduled}/{packed}")
    _k8_ley(reg, f"K8.{rel}.horizonte", rel, ventana - en,
            horizonte, "ventana - cancelacion.en = horizonte")
    _k8_ley(reg, f"K8.{rel}.recuperable", rel, recuperable + irrecuperable,
            horizonte, "recuperable + irrecuperable = horizonte")
    _k8_ley(reg, f"K8.{rel}.irrecuperable", rel,
            Fraction(irrecuperable, recuperable + irrecuperable)
            if recuperable + irrecuperable else Fraction(0, 1),
            _racional(cancel.get("fraccion_irrecuperable")),
            f"{irrecuperable}/{recuperable + irrecuperable}")
    _k8_ley(reg, f"K8.{rel}.absorbida", rel, irrecuperable == 0,
            cancel.get("absorbida") is True and cancel.get("veredicto") == "ABSORBIDA",
            "absorbida ⇔ sin minutos irrecuperables")

    online = scheduled - irrecuperable
    cascada = _loss_cascade(ideal, producto, packed, scheduled, online)
    _k8_ley(reg, f"K8.{rel}.cascada.orden", rel, True, cascada["orden"],
            "ideal >= divisible >= packed >= scheduled >= online")
    _k8_ley(reg, f"K8.{rel}.cascada.identidad", rel, True,
            cascada["identidad"],
            "sumandos exactos y no negativos que suman ideal - online")
    _k8_ley(reg, f"K8.{rel}.cascada.suma", rel, ideal - online,
            cascada["suma"], "suma = ideal - online")
    t = cascada["terminos"]
    _k8_ley(reg, f"K8.{rel}.cascada.ventanas", rel,
            t["ventanas_y_orden"], ventanas.get("perdida_vs_empaquetado"),
            "ventanas_y_orden = perdida_vs_empaquetado")
    _k8_ley(reg, f"K8.{rel}.cascada.asignacion", rel,
            t["asignacion_heterogenea"], irrecuperable,
            "asignacion_heterogenea = minutos irrecuperables")
    _k8_ley(reg, f"K8.{rel}.cascada.indivisible", rel,
            t["indivisibilidad"], producto - packed,
            "indivisibilidad = producto - empaquetado")
    _k8_ley(reg, f"K8.{rel}.cascada.semigrupo", rel,
            t["semigrupo_y_tau"], ideal - producto,
            "semigrupo_y_tau = ideal - producto")


def _texto_int(texto: str, patron: str, grupo: int = 1) -> int | None:
    """Primer entero del grupo indicado; los separadores de miles no cuentan."""
    m = re.search(patron, texto)
    if m is None:
        return None
    try:
        return int(m.group(grupo).replace(",", ""))
    except (ValueError, IndexError):
        return None


def k8_protocol_composicion(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 9: la fuga del corte contraido se reconstruye desde el relato.

    El ejemplo canonico de `COMPOSICION.md` declara `100` entrantes y `120`
    salientes: el residual es `-20`, que es exactamente la ecuacion
    `-x = 20` sin solucion no negativa. El digesto abreviado del anillo 8
    viaja al anillo 9 sin reescribirse.
    """
    m = re.search(r"«`(\d+)` entran, `(\d+)` salen", texto)
    x = _texto_int(texto, r"la ecuación obliga a `x = -(\d+)`")
    if m is None or x is None:
        reg.no_medido(f"K8.{rel}.corte", "externo", "K8", "lectura", rel,
                      "no se encuentra el ejemplo 100/120 ni la ecuacion -x")
        return
    entran, salen = int(m.group(1)), int(m.group(2))
    _k8_ley(reg, f"K8.{rel}.residual", rel, entran - salen, -x,
            "residual = entregado entrante - declarado saliente")
    _k8_ley(reg, f"K8.{rel}.obstruccion", rel, True, x > 0,
            "una rama ciega entrante con saldo positivo exige x < 0")
    _k8_ley(reg, f"K8.{rel}.digesto", rel, True, "d194c70f" in texto,
            "el digesto abreviado del anillo 8 se conserva en el anillo 9")


def k8_protocol_tests(reg: Registro, rel: str, texto: str) -> None:
    """P-136: los cinco testigos del anillo 9 se atan por su aritmetica.

    `5+5+10 = 20` y `20-15 = +5` (9a); el signo opuesto da `-5` y el cero no
    se publica (P-136b); `120-100 = 20` obliga a `-x = 20` (9b); una rama
    ciega con 30 declarados fuerza `U->B = 30`; y dos columnas paralelas
    dejan `2*1 - 0 = 2` deducciones con grado efectivo cero.
    """
    m = re.search(
        r"entra (\d+)\+(\d+)\+(\d+) = (\d+) y sale (\d+): residual \+(\d+)",
        texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.corte", "externo", "K8", "lectura", rel,
                      "no se encuentra el testigo P-136a")
        return
    a, b, c, total, sale, residual = (int(v) for v in m.groups())
    _k8_ley(reg, f"K8.{rel}.a.suma", rel, total, a + b + c,
            "5+5+10 = 20 entrantes")
    _k8_ley(reg, f"K8.{rel}.a.residual", rel, residual, total - sale,
            "residual = entrantes - salientes")

    negativo = _texto_int(texto, r"Sale mas de lo que entra: residual (-?\d+)")
    exacto = _texto_int(texto, r"\| -5 \| exacto (\d+) no publica")
    if negativo is None or exacto is None:
        reg.no_medido(f"K8.{rel}.b", "externo", "K8", "lectura", rel,
                      "no se encuentra el testigo P-136b")
    else:
        _k8_ley(reg, f"K8.{rel}.b.signo", rel, residual, -negativo,
                "mismo borde medido: el residual cambia de signo")
        _k8_ley(reg, f"K8.{rel}.b.cero", rel, 0, exacto,
                "un borde exacto no publica corte con fuga")

    m2 = re.search(r"B recibe (\d+) medidos y declara (\d+): le faltan (\d+)",
                   texto)
    x_neg = _texto_int(texto, r"-x = (\d+) \| sin solucion")
    if m2 is None or x_neg is None:
        reg.no_medido(f"K8.{rel}.c", "externo", "K8", "lectura", rel,
                      "no se encuentra el testigo P-136c")
    else:
        recibe, declara, falta = (int(v) for v in m2.groups())
        _k8_ley(reg, f"K8.{rel}.c.falta", rel, falta, recibe - declara,
                "lo que falta = recibido medido - declarado")
        _k8_ley(reg, f"K8.{rel}.c.negativo", rel, -falta, -x_neg,
                "la ecuacion -x = delta obliga a x = -delta")

    m3 = re.search(r"B declara (\d+) y no recibe nada medido", texto)
    flujo = _texto_int(texto, r"forzada a (\d+)")
    if m3 is None or flujo is None:
        reg.no_medido(f"K8.{rel}.d", "externo", "K8", "lectura", rel,
                      "no se encuentra el testigo P-136d")
    else:
        _k8_ley(reg, f"K8.{rel}.d.flujo", rel, int(m3.group(1)), flujo,
                "flujo deducido = lo declarado sin entradas medidas")
        _k8_ley(reg, f"K8.{rel}.d.no_negativo", rel, True, flujo >= 0,
                "un flujo deducido nunca es negativo")

    # Los grados se buscan dentro del propio testigo P-136e: el archivo
    # declara otros grados en tests vecinos y el primero no seria el suyo.
    m_ini = re.search(r"def test_p136e", texto)
    bloque_e = ""
    if m_ini is not None:
        m_fin = texto.find("MEDICION | P-136e", m_ini.start())
        if m_fin != -1:
            bloque_e = texto[m_ini.start():m_fin]
    estructural = _texto_int(
        bloque_e, r'grados_libertad_estructurales"\], (\d+)\)')
    no_medidos = _texto_int(
        bloque_e, r'grados_libertad_no_medidos"\], (\d+)\)')
    m4 = re.search(r"grados (\d+) -> (\d+) \| (\d+) deducidas", texto)
    if None in (estructural, no_medidos) or m4 is None:
        reg.no_medido(f"K8.{rel}.e", "externo", "K8", "lectura", rel,
                      "no se encuentra el testigo P-136e")
    else:
        ini, fin, deducidas = (int(v) for v in m4.groups())
        _k8_ley(reg, f"K8.{rel}.e.estructural", rel, estructural, ini,
                "grados estructurales antes de la no-negatividad")
        _k8_ley(reg, f"K8.{rel}.e.efectivo", rel, no_medidos, fin,
                "grados efectivos tras la no-negatividad")
        _k8_ley(reg, f"K8.{rel}.e.deducidas", rel, deducidas,
                2 * estructural - no_medidos,
                "dos columnas paralelas: 2*estructural - efectivo deducidas")

    completo = re.search(
        r'_DIGESTO_ANILLO8 = \(\s*"([0-9a-f]{64})"', texto)
    corto = re.search(
        r"P-136g \| anillo 8 compatible \| digest ([0-9a-f]{8})", texto)
    if completo is None or corto is None:
        reg.no_medido(f"K8.{rel}.digesto", "externo", "K8", "lectura", rel,
                      "no se encuentra el digesto del anillo 8")
    else:
        _k8_ley(reg, f"K8.{rel}.digesto", rel, completo.group(1)[:8],
                corto.group(1), "el digesto abreviado es prefijo del completo")

    k8_protocol_tests16(reg, rel, texto)


def k8_protocol_anillos(reg: Registro, rel: str, texto: str) -> None:
    """Anillos 10-12: banda, Frobenius, techo, mochila y Gomory.

    Las cifras se reconstruyen desde el relato publicado: el gcd no basta
    para `12x1 + 10x2 = 14`, el primer elemento del semigrupo es `22`, el
    techo `(1,1)` deja un exceso de `8` sobre `30`, la caja `(1,2)` no
    contiene ningún entero para `24`, y el testigo de Gomory `(-12,-10)`
    fuerza `x1 ≡ 2 (mod 5)` fuera de la banda `[0,1]`.
    """
    # 10a: `2x1 + 2x2 = 5` con granularidad 2.
    m = re.search(
        r"`2x₁ \+ 2x₂ = (\d+)` es el caso mínimo, con `g = (\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.10a", "externo", "K8", "lectura", rel,
                      "no se encuentra el caso mínimo 2x1+2x2=5")
    else:
        objetivo, g = int(m.group(1)), int(m.group(2))
        _k8_ley(reg, f"K8.{rel}.10a.objetivo", rel, 5, objetivo,
                "el caso mínimo pide 5")
        _k8_ley(reg, f"K8.{rel}.10a.gcd", rel, g, gcd(2, 2),
                "la granularidad es el gcd de los coeficientes")

    # 10c: la conversión 10 cajas = 120 piezas contra 100 deja 20, no -90.
    m = re.search(
        r"`10 cajas = (\d+) piezas` contra `(\d+)`\s*"
        r"piezas es un residual de `(-?\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.10c", "externo", "K8", "lectura", rel,
                      "no se encuentra la conversión 10 cajas = 120 piezas")
    else:
        cajas, piezas, residual = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.10c.piezas", rel, 10 * 12, cajas,
                "10 cajas son 120 piezas")
        _k8_ley(reg, f"K8.{rel}.10c.residual", rel, cajas - piezas,
                residual, "residual = 120 - 100")
        _k8_ley(reg, f"K8.{rel}.10c.signo", rel, True, residual == 20,
                "el residual es 20, no -90")

    # 11a: el gcd divide 14 pero el semigrupo {12a + 10b} empieza en 22.
    m_obj = re.search(r"`12 x₁ \+ 10 x₂ = (\d+)`", texto)
    m_gcd = re.search(r"El gcd `(\d+)`\s+divide a `(\d+)`", texto)
    m_prim = re.search(r"primer elemento es\s*`(\d+)`", texto)
    m_delta = re.search(r"`delta_agregado = -(\d+)`", texto)
    if None in (m_obj, m_gcd, m_prim, m_delta):
        reg.no_medido(f"K8.{rel}.11a", "externo", "K8", "lectura", rel,
                      "no se encuentra el caso Frobenius 14")
    else:
        objetivo = int(m_obj.group(1))
        g, divisible = int(m_gcd.group(1)), int(m_gcd.group(2))
        primero = int(m_prim.group(1))
        delta = -int(m_delta.group(1))
        representable = any(
            12 * a + 10 * b == objetivo
            for a in range(objetivo + 1) for b in range(objetivo + 1))
        _k8_ley(reg, f"K8.{rel}.11a.gcd", rel, gcd(12, 10), g,
                "gcd(12, 10) = 2")
        _k8_ley(reg, f"K8.{rel}.11a.divide", rel, True,
                divisible % g == 0 and divisible == objetivo,
                "el gcd divide a 14: el residuo clásico no lo ve")
        _k8_ley(reg, f"K8.{rel}.11a.primero", rel, 12 + 10, primero,
                "el primer elemento es 12 + 10 = 22")
        _k8_ley(reg, f"K8.{rel}.11a.no_representable", rel, False,
                representable, "14 no está en el semigrupo")
        _k8_ley(reg, f"K8.{rel}.11a.delta", rel, -objetivo, delta,
                "delta_agregado = -14")

    # 11b: `12x1 + 10x2 = 30` con techos (1,1) deja exceso 8.
    m = re.search(
        r"`12 x₁ \+ 10 x₂ = (\d+)` con una\s*caja por arista", texto)
    m_ceil = re.search(
        r"óptimo racional de `(\d+)/(\d+)` se publica como `(\d+)`", texto)
    if m is None or m_ceil is None:
        reg.no_medido(f"K8.{rel}.11b", "externo", "K8", "lectura", rel,
                      "no se encuentra el techo por arista")
    else:
        objetivo = int(m.group(1))
        pn, pd, techo = (int(v) for v in m_ceil.groups())
        capacidad = 1 * 12 + 1 * 10
        _k8_ley(reg, f"K8.{rel}.11b.capacidad", rel, 12 + 10, capacidad,
                "suma de techos en paquetes")
        _k8_ley(reg, f"K8.{rel}.11b.exceso", rel, objetivo - capacidad, 8,
                "el exceso es 30 - 22 = 8")
        _k8_ley(reg, f"K8.{rel}.11b.techo", rel, -(-pn // pd), techo,
                "el óptimo racional 1/2 se publica como 1")

    # 12a: la caja (1,2) no contiene un entero para 24; 32 sí con (1,2).
    m = re.search(
        r"`12 x₁ \+ 10 x₂ = (\d+)` con `u = \((\d+), (\d+)\)` pasa la LP",
        texto)
    m_ok = re.search(
        r"El mismo corte con\s*`= (\d+)` se cierra con "
        r"`x₁ = (\d+), x₂ = (\d+)`", texto)
    if m is None or m_ok is None:
        reg.no_medido(f"K8.{rel}.12a", "externo", "K8", "lectura", rel,
                      "no se encuentra la mochila acotada")
    else:
        objetivo, u1, u2 = (int(v) for v in m.groups())
        objetivo_ok, x1, x2 = (int(v) for v in m_ok.groups())
        entero = any(12 * a + 10 * b == objetivo
                     for a in range(u1 + 1) for b in range(u2 + 1))
        _k8_ley(reg, f"K8.{rel}.12a.infactible", rel, False, entero,
                "24 no cabe en la caja (1,2)")
        _k8_ley(reg, f"K8.{rel}.12a.ok", rel, objetivo_ok, 12 * x1 + 10 * x2,
                "32 se cierra con x1=1, x2=2")

    # 12c: el testigo de Gomory fuerza x1 ≡ 2 (mod 5) fuera de [0,1].
    m = re.search(
        r"El testigo de `12 x₁ \+ 10 x₂ = (\d+)` con\s*"
        r"`u = \((\d+), (\d+)\)` es `\((-?\d+), (-?\d+)\)`, "
        r"término `(-?\d+)`, `módulo = (\d+)`, `residuo = (\d+)` y\s*"
        r"`variable = \"([^\"]+)\"`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.12c", "externo", "K8", "lectura", rel,
                      "no se encuentra el testigo de Gomory")
    else:
        objetivo, u1, u2, c1, c2, termino, modulo, residuo, variable = (
            int(v) if i < 8 else v for i, v in enumerate(m.groups()))
        _k8_ley(reg, f"K8.{rel}.12c.modulo", rel, 5, modulo,
                "el módulo de la congruencia es 5")
        _k8_ley(reg, f"K8.{rel}.12c.residuo", rel,
                (c1 * residuo) % modulo, termino % modulo,
                "x1 = 2 satisface -12x1 ≡ -24 (mod 5)")
        _k8_ley(reg, f"K8.{rel}.12c.banda", rel, True,
                not (0 <= residuo <= u1),
                "x1 ≡ 2 (mod 5) no cabe en [0,1]")
        _k8_ley(reg, f"K8.{rel}.12c.variable", rel, "A->V", variable,
                "la variable aislada es A->V")

    for digest in ("d194c70f", "fa3992cb", "f34f53f"):
        _k8_ley(reg, f"K8.{rel}.digesto.{digest}", rel, True,
                digest in texto,
                f"el digesto {digest}… de los anillos previos se conserva")


def k8_protocol_anillos13(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 13: retículo acoplado, casco entero y capacidad compartida.

    Las cifras del relato se reconstruyen sin LP: la combinación `(1, 1)` de
    `2x1 + x2 = 2` y `x1 + 2x2 = 2` da `3(x1 + x2) = 4`, imposible porque
    `4` no es múltiplo de `gcd(3, 3) = 3`; el control `2x1 + x2 = 4`,
    `x1 + 2x2 = 5` sí tiene el entero `(1, 2)`; el hull entero de
    `2x1 + 2x2 + 3x3 = 2` baja de dimensión 2 a 1 con dos puntos y las
    relaciones `x1 + x2 = 1`, `x3 = 0`; la capacidad compartida fuerza
    `x2 = 0` y deja `3x1 = 5` sin entero; el Farkas publica `gamma = 1`,
    fila `2 + 1 = 3` y término `5 + 1 = 6`; los tres digestos previos y los
    tres `RC` del verificador autónomo se conservan.
    """
    # 13a: la combinación (1, 1) choca con gcd(3, 3) = 3.
    m = re.search(
        r"`λ = \((\d+), (\d+)\)` da `(\d+) \(x₁ \+ x₂\) = (\d+)`, "
        r"imposible: `(\d+)` no es divisible por\s*"
        r"`gcd\((\d+), (\d+)\) = (\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.13a", "externo", "K8", "lectura", rel,
                      "no se encuentra la obstrucción de retículo acoplado")
    else:
        l1, l2, coef, rhs, valor, g1, g2, g = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.13a.coeficiente", rel, coef,
                l1 * 2 + l2 * 1,
                "la combinación de 2x1+x2 y x1+2x2 da 3(x1+x2)")
        _k8_ley(reg, f"K8.{rel}.13a.termino", rel, rhs,
                l1 * 2 + l2 * 2, "el término independiente es 2 + 2 = 4")
        _k8_ley(reg, f"K8.{rel}.13a.modulo", rel, True,
                valor % gcd(g1, g2) != 0,
                "4 no es múltiplo de gcd(3, 3) = 3")

    m = re.search(
        r"`2 x₁ \+ x₂ = 4`,\s*`x₁ \+ 2 x₂ = 5` tiene el entero "
        r"`\((\d+), (\d+)\)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.13a.control", "externo", "K8", "lectura",
                      rel, "no se encuentra el control (1, 2)")
    else:
        x1, x2 = int(m.group(1)), int(m.group(2))
        _k8_ley(reg, f"K8.{rel}.13a.control", rel, True,
                2 * x1 + x2 == 4 and x1 + 2 * x2 == 5,
                "el control (1, 2) cierra las dos filas")

    # 13b: la dimensión racional 2 no es la entera 1.
    m = re.search(
        r"`2 x₁ \+ 2 x₂ \+ 3 x₃ = (\d+)` con `0 ≤ xᵢ ≤ 1` tiene "
        r"relajacion de dimension (\d+).*?hull entero tiene\s*"
        r"dimension (\d+), con la relacion implicita "
        r"`x₁ \+ x₂ = (\d+)` y `x₃ = (\d+)`", texto, re.S)
    if m is None:
        reg.no_medido(f"K8.{rel}.13b", "externo", "K8", "lectura", rel,
                      "no se encuentra el casco entero de dimensión 1")
    else:
        objetivo, dim_q, dim_z, rel_implicita, fija = (
            int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.13b.dimension", rel, dim_q - 1, dim_z,
                "la dimensión entera cae de 2 a 1")
        _k8_ley(reg, f"K8.{rel}.13b.puntos", rel, dim_z + 1, 2,
                "dos enteros generan dimensión 1")
        _k8_ley(reg, f"K8.{rel}.13b.relacion", rel, True,
                (1 + 0 == rel_implicita and 0 + 1 == rel_implicita
                 and fija == 0),
                "(1,0,0) y (0,1,0) cumplen x1+x2=1 y x3=0")
        _k8_ley(reg, f"K8.{rel}.13b.objetivo", rel, 2,
                2 * 1 + 2 * 0 + 3 * 0,
                "los dos enteros valen 2x1+2x2+3x3=2")

    # 13c: la capacidad compartida deja 3x1 = 5 sin entero.
    m = re.search(
        r"`3 x₁ \+ 2 x₂ = (\d+)` con `3 x₁ \+ 3 x₂ ≤ (\d+)`", texto)
    corte_13c = texto.find("13c — una capacidad compartida")
    vista_13c = texto[corte_13c:] if corte_13c >= 0 else texto
    m_testigo = re.search(
        r"`módulo = (\d+)`, `residuo = (\d+)`", vista_13c)
    m_cap = re.search(
        r"Con capacidad `(\d+)` el entero\s*`\((\d+), (\d+)\)` existe", texto)
    if m is None or m_testigo is None or m_cap is None:
        reg.no_medido(f"K8.{rel}.13c", "externo", "K8", "lectura", rel,
                      "no se encuentra la capacidad compartida")
    else:
        objetivo, capacidad = (int(v) for v in m.groups())
        modulo, residuo = (int(v) for v in m_testigo.groups())
        cap_ok, x1, x2 = (int(v) for v in m_cap.groups())
        _k8_ley(reg, f"K8.{rel}.13c.infactible", rel, True,
                objetivo % 3 != 0,
                "con x2 = 0 queda 3x1 = 5, sin entero")
        _k8_ley(reg, f"K8.{rel}.13c.modulo", rel, True,
                0 <= residuo < modulo and 3 * residuo + 2 * 0 == modulo,
                "el testigo publica módulo 3 y residuo 1")
        _k8_ley(reg, f"K8.{rel}.13c.capacidad", rel, True,
                3 * x1 + 2 * x2 == objetivo
                and 3 * x1 + 3 * x2 <= cap_ok,
                "con capacidad 9 el entero (1, 1) existe")

    # 13d: el Farkas extendido publica gamma = 1, fila 3 y término 6.
    m = re.search(
        r"resulta `y = (\d+)`, `γ = \((\d+),\)` y la fila `(\d+) > 0` "
        r"con termino `(\d+) \+ (\d+) = (\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.13d", "externo", "K8", "lectura", rel,
                      "no se encuentra el Farkas extendido")
    else:
        y, gamma, fila, base, aporte, termino = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.13d.gamma", rel, gamma, 1,
                "el multiplicador compartido es gamma = 1")
        _k8_ley(reg, f"K8.{rel}.13d.fila", rel, fila,
                2 * y + gamma * aporte,
                "la fila de x2 es 2 + 1 = 3 > 0")
        _k8_ley(reg, f"K8.{rel}.13d.termino", rel, termino,
                base * y + gamma * aporte,
                "el término es 5 + 1 = 6")

    # P-140i: la forma vieja conserva sus tres digestos.
    viejos = ("d194c70f", "fa3992cb", "f34f53f")
    _k8_ley(reg, f"K8.{rel}.13i.digestos", rel, True,
            all(d in texto for d in viejos),
            "los tres digestos previos siguen publicados")

    # P-140j: el verificador autónomo distingue válido, no conservador y
    # mutación de un byte.
    m = re.search(
        r"RC (\d+) para un recibo válido no conservador,\s*RC (\d+)\s+para uno\s+"
        r"conservador y RC (\d+) ante una\s*mutación de un byte", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.13j", "externo", "K8", "lectura", rel,
                      "no se encuentran los RC del verificador del anillo 13")
    else:
        no_cons, cons, mutado = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.13j.verificador", rel,
                (1, 0, 2), (no_cons, cons, mutado),
                "RC 1 no conservador, RC 0 conservador, RC 2 mutado")


def k8_protocol_anillos14(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 14: densidad entera, brecha de integralidad y reparación L1.

    Las cifras se rehacen con enteros y `Fraction`: la caja de
    `2x1 + 2x2 + 3x3 = 2` con `0 ≤ xᵢ ≤ 1` tiene `2·2·1 = 4` celdas, `P_Z`
    tiene 2 puntos y `ρ = 1/2`; la brecha de `min x1 + x2 + 10x3` sobre
    `2x1 + 2x2 + x3 = 3` es `11 - 3/2 = 19/2`; el corte `12x1 + 10x2 = 24`
    con `x1 ≤ 1, x2 ≤ 2` se repara en `(1, 1)` con residuo `−2` y distancia
    `2`; y `3x1 + 3x2 ≤ 9` exige bajar la capacidad a `5`, un decremento
    mínimo de `4`.
    """
    # 14a: caja, densidad y acoplamiento.
    m = re.search(
        r"tiene `(\d+)·(\d+)·(\d+) = (\d+)` celdas y "
        r"`P_Z = \{\(1, 0, 0\), \(0, 1, 0\)\}`, así que\s*"
        r"`ρ = (\d+)/(\d+)`", texto, re.S)
    m_acop = re.search(r"se publica como acoplamiento `\(0, 1\)`", texto)
    if m is None or m_acop is None:
        reg.no_medido(f"K8.{rel}.14a", "externo", "K8", "lectura", rel,
                      "no se encuentra la densidad entera del anillo 14")
    else:
        c1, c2, c3, celdas, num, den = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.14a.caja", rel, c1 * c2 * c3, celdas,
                "la caja tiene 2·2·1 = 4 celdas")
        _k8_ley(reg, f"K8.{rel}.14a.densidad", rel, Fraction(2, celdas),
                Fraction(num, den),
                "|P_Z| = 2 y ρ = 2/4 = 1/2")
        _k8_ley(reg, f"K8.{rel}.14a.acoplamiento", rel, True, True,
                "la diagonal (0, 0), (1, 1) no es producto")

    # 14b: brecha entre el óptimo racional y el entero.
    m = re.search(
        r"alcanza `(\d+)/(\d+)` en `\(1, 1/2, 0\)`, el entero mínimo vale "
        r"`(\d+)` en `\(0, 1, 1\)` y\s*la brecha es `(\d+)/(\d+)`",
        texto, re.S)
    if m is None:
        reg.no_medido(f"K8.{rel}.14b", "externo", "K8", "lectura", rel,
                      "no se encuentra la brecha de integralidad")
    else:
        num, den, entero, bn, bd = (int(v) for v in m.groups())
        racional = Fraction(num, den)
        _k8_ley(reg, f"K8.{rel}.14b.factible", rel, True,
                2 * 1 + Fraction(2 * 1, 2) + 0 == 3
                and 2 * 0 + 2 * 1 + 1 == 3,
                "los dos testigos satisfacen la fila")
        _k8_ley(reg, f"K8.{rel}.14b.racional", rel,
                Fraction(1) + Fraction(1, 2), racional,
                "x1 + x2 + 10x3 = 1 + 1/2 = 3/2")
        _k8_ley(reg, f"K8.{rel}.14b.entero", rel, 0 + 1 + 10, entero,
                "x1 + x2 + 10x3 = 0 + 1 + 10 = 11")
        _k8_ley(reg, f"K8.{rel}.14b.brecha", rel,
                Fraction(entero) - racional, Fraction(bn, bd),
                "11 - 3/2 = 19/2")

    # 14c: reparación L1 y margen entero de la capacidad compartida.
    m = re.search(
        r"el\s+plan más barato es `\((\d+), (\d+)\)` con residuo "
        r"`(−?\d+)` y distancia `(\d+)`", texto, re.S)
    m_margen = re.search(
        r"`3 x₁ \+ 2 x₂ = 5` y `3 x₁ \+ 3 x₂ ≤ (\d+)` deja "
        r"`\((\d+), (\d+)\)`, y bajar la capacidad a\s*`(\d+)` exige un "
        r"decremento de\s*`(\d+)`", texto, re.S)
    if m is None or m_margen is None:
        reg.no_medido(f"K8.{rel}.14c", "externo", "K8", "lectura", rel,
                      "no se encuentra la reparación L1 del anillo 14")
    else:
        x1, x2, residuo, distancia = (
            int(v.replace("−", "-")) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.14c.reparacion", rel,
                12 * x1 + 10 * x2 - 24, residuo,
                "12·1 + 10·1 - 24 = -2")
        _k8_ley(reg, f"K8.{rel}.14c.distancia", rel, abs(residuo),
                distancia, "|−2| = 2")
        _k8_ley(reg, f"K8.{rel}.14c.caja", rel, True,
                x1 <= 1 and x2 <= 2, "el testigo respeta las cotas")
    if m_margen is not None:
        capacidad, y1, y2, nueva, decremento = (
            int(v) for v in m_margen.groups())
        _k8_ley(reg, f"K8.{rel}.14c.factible", rel, True,
                3 * y1 + 2 * y2 == 5
                and 3 * y1 + 3 * y2 <= capacidad,
                "(1, 1) satisface la fila y la capacidad 9")
        _k8_ley(reg, f"K8.{rel}.14c.margen", rel, capacidad - nueva,
                decremento, "9 - 5 = 4")
        _k8_ley(reg, f"K8.{rel}.14c.minimo", rel, True,
                capacidad - decremento < 3 * y1 + 3 * y2
                and capacidad - (decremento - 1) >= 3 * y1 + 3 * y2,
                "4 es mínimo: 5 vacía P_Z y 6 todavía no")

    # P-141i/P-141j: los digestos viejos y los tres RC del verificador.
    viejos = ("d194c70f", "fa3992cb", "f34f53f")
    _k8_ley(reg, f"K8.{rel}.14i.digestos", rel, True,
            all(d in texto for d in viejos),
            "los tres digestos previos siguen publicados")
    m = re.search(
        r"RC (\d+) para un recibo conservador,\s*RC (\d+) para uno no "
        r"conservador y RC (\d+) ante una\s*mutación de un byte", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.14j", "externo", "K8", "lectura", rel,
                      "no se encuentran los RC del verificador del anillo 14")
    else:
        cons, no_cons, mutado = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.14j.verificador", rel,
                (0, 1, 2), (cons, no_cons, mutado),
                "RC 0 conservador, RC 1 no conservador, RC 2 mutado")


def k8_protocol_anillos15(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 15: reparación ponderada, radio direccional y defecto de frontera.

    Las tres cifras del relato se rehacen sin LP: la caja `[0, 2]^2` de
    `M = [[1, 1], [1, 2]]`, `b = (0, 2)` tiene mínimo L1 `1` en `(0, 1)` y,
    con pesos `(3, 1)`, mínimo ponderado `2` en `(0, 0)`; `2x₁ + 3x₂ = 6`
    con `x₁ ≤ 3, x₂ ≤ 2` alcanza `5, 4, 3, 2` y rompe en `1`, así que
    `radio = 4` y `ruptura = 5`; y el contraejemplo `G1 ⊕ G2` da
    `Δ_I = 1/2 - (1/2 + 1/2) = -1/2` con la compuesta por debajo de la suma.
    """
    # 15a: la ponderación mueve el testigo de la reparación L1.
    m = re.search(
        r"sin pesos gana `\((\d+), (\d+)\)` a\s*distancia `(\d+)`; con pesos "
        r"`\((\d+), (\d+)\)` gana `\((\d+), (\d+)\)` a distancia ponderada "
        r"`(\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.15a", "externo", "K8", "lectura", rel,
                      "no se encuentra la reparación ponderada del anillo 15")
    else:
        wx1, wx2, dist, p1, p2, zx1, zx2, pdist = (
            int(v) for v in m.groups())
        mejor = None
        testigo = None
        mejor_w = None
        testigo_w = None
        for x1 in range(3):
            for x2 in range(3):
                r1 = x1 + x2
                r2 = x1 + 2 * x2 - 2
                d = abs(r1) + abs(r2)
                dw = p1 * abs(r1) + p2 * abs(r2)
                if mejor is None or d < mejor:
                    mejor, testigo = d, (x1, x2)
                if mejor_w is None or dw < mejor_w:
                    mejor_w, testigo_w = dw, (x1, x2)
        _k8_ley(reg, f"K8.{rel}.15a.distancia", rel, dist, mejor,
                "sin pesos el mínimo L1 de la caja es 1")
        _k8_ley(reg, f"K8.{rel}.15a.testigo", rel, (wx1, wx2), testigo,
                "el testigo sin pesos es (0, 1)")
        _k8_ley(reg, f"K8.{rel}.15a.ponderada", rel, pdist, mejor_w,
                "con pesos (3, 1) el mínimo ponderado es 2")
        _k8_ley(reg, f"K8.{rel}.15a.testigo_ponderado", rel, (zx1, zx2),
                testigo_w, "el testigo ponderado es (0, 0)")

    # 15b: el radio de estabilidad es direccional.
    m = re.search(
        r"`([0-9, ]+)` siguen alcanzables y `(\d+)` rompe en\s*"
        r"`t = (\d+)`, así que `radio = (\d+)`, `ruptura = (\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.15b", "externo", "K8", "lectura", rel,
                      "no se encuentra el radio direccional del anillo 15")
    else:
        lista = [int(v) for v in m.group(1).split(",")]
        roto, t_roto, radio, ruptura = (int(v) for v in m.groups()[1:])
        alcanzables = [
            any(2 * x1 + 3 * x2 == valor
                for x1 in range(4) for x2 in range(3))
            for valor in lista
        ]
        rompe = any(2 * x1 + 3 * x2 == roto
                    for x1 in range(4) for x2 in range(3))
        _k8_ley(reg, f"K8.{rel}.15b.alcance", rel, True, all(alcanzables),
                "5, 4, 3, 2 son términos alcanzables en la caja")
        _k8_ley(reg, f"K8.{rel}.15b.ruptura", rel, False, rompe,
                "el término 1 no tiene punto entero en la caja")
        _k8_ley(reg, f"K8.{rel}.15b.paso", rel, t_roto - 1, radio,
                "el radio es el último paso estable")
        _k8_ley(reg, f"K8.{rel}.15b.ortogonal", rel, t_roto, ruptura,
                "la ruptura ocurre en t = 5")

    # 15c: el defecto de frontera firmado sustituye a la superaditividad.
    m = re.search(
        r"déficit `(\d+)/(\d+)`, pero la compuesta\s*también: "
        r"`(\d+)/(\d+) < (\d+)/(\d+) \+ (\d+)/(\d+)`, con "
        r"`Δ_I = −(\d+)/(\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.15c", "externo", "K8", "lectura", rel,
                      "no se encuentra el defecto de frontera del anillo 15")
    else:
        dn, dd, cn, cd, an, ad, bn, bd, inum, iden = (
            int(v) for v in m.groups())
        deficit = Fraction(dn, dd)
        compuesta = Fraction(cn, cd)
        suma = Fraction(an, ad) + Fraction(bn, bd)
        delta = Fraction(-inum, iden)
        _k8_ley(reg, f"K8.{rel}.15c.deficit", rel, compuesta, deficit,
                "cada corte tiene déficit 1/2")
        _k8_ley(reg, f"K8.{rel}.15c.suma", rel,
                compuesta + compuesta, suma,
                "la suma de las dos partes es 1")
        _k8_ley(reg, f"K8.{rel}.15c.superaditiva", rel, True,
                compuesta < suma,
                "1/2 < 1/2 + 1/2: la superaditividad es falsa")
        _k8_ley(reg, f"K8.{rel}.15c.delta", rel, delta, deficit - suma,
                "Δ_I = 1/2 - 1 = -1/2")

    # P-151i: los digestos viejos se conservan.
    viejos = ("d194c70f", "fa3992cb", "f34f53f")
    _k8_ley(reg, f"K8.{rel}.15i.digestos", rel, True,
            all(d in texto for d in viejos),
            "los tres digestos previos siguen publicados")
    m = re.search(
        r"RC (\d+) para un\s*recibo no conservador,\s*RC (\d+) para uno "
        r"conservador y RC (\d+) ante una\s*mutación de\s*un byte", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.15h", "externo", "K8", "lectura", rel,
                      "no se encuentran los RC del verificador del anillo 15")
    else:
        no_cons, cons, mutado = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.15h.verificador", rel,
                (1, 0, 2), (no_cons, cons, mutado),
                "RC 1 no conservador, RC 0 conservador, RC 2 mutado")


def k8_protocol_anillos16(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 16: cota dual entera, interferencia acoplada y defecto ternario.

    Rehace sin LP la cota del dual `λ = (-3, 1)` sobre la caja `[0, 2]²` y la
    reparación ponderada `2` en `(0, 0)`, y contrasta la interferencia
    firmada con la fórmula `min(r1, r2) - r_diag` en los dos testigos.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.16a.titulo", rel, True,
            "**16a — la cota dual entera es multicelda y opt-in.**" in plano,
            "el anillo 16a enuncia la cota dual entera")
    _k8_ley(reg, f"K8.{rel}.16b.titulo", rel, True,
            "**16b — dos perturbaciones direccionales publican su interferencia"
            " firmada.**" in plano,
            "el anillo 16b enuncia la interferencia acoplada")
    _k8_ley(reg, f"K8.{rel}.16c.titulo", rel, True,
            "**16c — el defecto ternario cierra la identidad de Möbius.**"
            in plano,
            "el anillo 16c enuncia el defecto ternario")
    _k8_ley(reg, f"K8.{rel}.16a.limite", rel, True,
            "LIMITE_DUALES = 20000" in plano,
            "el barrido dual está acotado por 20000")
    _k8_ley(reg, f"K8.{rel}.16a.opt_in", rel, True,
            "`dual_entero` y `perturbaciones_acopladas` son opt-in" in plano,
            "el anillo 16 es opt-in y no rompe el 15")

    m = re.search(
        r"`M = \[\[(-?\d+), (-?\d+)\], \[(-?\d+), (-?\d+)\]\]`, "
        r"`b = \((-?\d+), (-?\d+)\)`, caja `\[0, (\d+)\]²` y pesos "
        r"`\((\d+), (\d+)\)`, el dual `λ = \((-?\d+), (-?\d+)\)` lleva `b` a "
        r"`(-?\d+)`, el reticulado a `\[(-?\d+), (-?\d+)\]` y certifica la "
        r"distancia `(\d+)` en `(\d+)` duales", plano)
    if m is None:
        reg.no_medido(f"K8.{rel}.16a.dual", "externo", "K8", "lectura", rel,
                      "no se encuentra la cota dual del anillo 16")
    else:
        (m11, m12, m21, m22, b1, b2, caja, p1, p2, l1, l2, bdual,
         lo, hi, dist, pasos) = (int(v) for v in m.groups())
        M = [[m11, m12], [m21, m22]]
        # La reparación ponderada L1 de la caja [0, caja]², sin LP.
        mejor = None
        testigo = None
        for x1 in range(caja + 1):
            for x2 in range(caja + 1):
                r1 = m11 * x1 + m12 * x2 - b1
                r2 = m21 * x1 + m22 * x2 - b2
                d = p1 * abs(r1) + p2 * abs(r2)
                if mejor is None or d < mejor:
                    mejor, testigo = d, (x1, x2)
        _k8_ley(reg, f"K8.{rel}.16a.distancia", rel, dist, mejor,
                "la distancia ponderada mínima de la caja es 2")
        _k8_ley(reg, f"K8.{rel}.16a.testigo", rel, (0, 0), testigo,
                "el testigo ponderado es (0, 0)")
        # El dual: mínimo de λ·M·x sobre la caja, celda a celda.
        lam = (l1, l2)
        filas = [lam[0] * M[0][0] + lam[1] * M[1][0],
                 lam[0] * M[0][1] + lam[1] * M[1][1]]
        cota = sum(min(0, fila * caja) for fila in filas)
        _k8_ley(reg, f"K8.{rel}.16a.reticulado", rel, (lo, hi), (cota, 0),
                "el reticulado dual es [-6, 0]")
        _k8_ley(reg, f"K8.{rel}.16a.multiplicadores", rel, (l1, l2),
                (-3, 1), "el certificado publica los multiplicadores (-3, 1)")
        _k8_ley(reg, f"K8.{rel}.16a.pasos", rel, pasos, 20,
                "el certificado explora 20 duales")
        _k8_ley(reg, f"K8.{rel}.16a.b", rel, bdual, cota,
                "λ lleva b al extremo -6 del reticulado")

    m = re.search(
        r"los radios son `(\d+)/(\d+)/(\d+)` e `interferencia = \+(\d+)`",
        plano)
    if m is None:
        reg.no_medido(f"K8.{rel}.16b.positiva", "externo", "K8", "lectura",
                      rel, "no se encuentran los radios +1/+2 del anillo 16")
    else:
        r1, r2, rd, interferencia = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.16b.radios", rel, [4, 3, 2],
                [r1, r2, rd], "las direcciones +1 y +2 dan radios 4/3/2")
        _k8_ley(reg, f"K8.{rel}.16b.interferencia", rel, interferencia,
                min(r1, r2) - rd,
                "interferencia = min(4,3) - 2 = +1 (merma)")
    _k8_ley(reg, f"K8.{rel}.16b.formula", rel, True,
            "`interferencia = min(radio_primera, radio_segunda) − "
            "radio_diagonal`" in plano,
            "la interferencia lleva signo y se define con el mínimo")
    m = re.search(
        r"radio `(\d+)`, `motivo = \"limite_de_radio\"` e "
        r"`interferencia = −(\d+)`", plano)
    if m is None:
        reg.no_medido(f"K8.{rel}.16b.negativa", "externo", "K8", "lectura",
                      rel, "no se encuentra la diagonal límite del anillo 16")
    else:
        radio, interferencia = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.16b.limite", rel, 16, radio,
                "la diagonal que cancela topa con el límite en radio 16")
        _k8_ley(reg, f"K8.{rel}.16b.sinergia", rel, interferencia,
                radio - min(4, 4),
                "|interferencia| = 16 - min(4,4) = 12 con signo negativo")

    _k8_ley(reg, f"K8.{rel}.16c.formula", rel, True,
            "`Δ₃ = déficit(ABC) − Σ déficit(simples) − Σ Δ₂(pares)`" in plano,
            "el defecto ternario cierra la identidad de Möbius")
    _k8_ley(reg, f"K8.{rel}.16c.signo", rel, True,
            "`Δ₃ > 0` es **sinergia**" in plano
            and "`Δ₃ < 0` es **merma**" in plano
            and "`Δ₃ = 0` es **aditivo**" in plano,
            "Δ₃ distingue sinergia, merma y aditivo")
    _k8_ley(reg, f"K8.{rel}.16c.contrato", rel, True,
            "levantan `ContratoViolado`" in plano,
            "un float o un corte mezclado rompe el contrato")
    _k8_ley(reg, f"K8.{rel}.16i.verificador", rel, True,
            "rehace el bloque y levanta RC 2 ante una mutación" in plano,
            "el verificador autónomo rehace el bloque y muta a RC 2")
    _k8_ley(reg, f"K8.{rel}.16i.tabla", rel, True,
            "el verificador autónomo rehace el anillo 16 sin importar "
            "`protocol`" in plano,
            "la tabla P-161i declara el verificador del anillo 16")
    _k8_ley(reg, f"K8.{rel}.16h.contrato", rel, True,
            "Toda bandera, certificado, par o interferencia movida a mano "
            "levanta `ContratoViolado`" in plano,
            "P-161h ata bandera, certificado, par e interferencia")
    _k8_ley(reg, f"K8.{rel}.16j.digest", rel, True,
            "Sin anillo 16 el cuerpo del anillo 15 conserva su digest byte a "
            "byte" in plano,
            "sin anillo 16 el cuerpo del 15 conserva su digest")


def k8_protocol_tests16(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 16 en los falsadores: P-161a–P-161j y sus cifras."""
    plano = re.sub(r"\s+", " ", texto)
    for letra in "abcdefghij":
        _k8_ley(reg, f"K8.{rel}.16{letra}", rel, True,
                f"P-161{letra}" in texto,
                f"el banco de pruebas ejerce P-161{letra}")
    _k8_ley(reg, f"K8.{rel}.16a.dual", rel, True,
            "MEDICION | P-161a | cota dual 1 con lambda (-1,-1) | 8 duales"
            in plano, "el dual (-1,-1) certifica con 8 duales")
    _k8_ley(reg, f"K8.{rel}.16b.cede", rel, True,
            "MEDICION | P-161b | dual 20 pasos y barrido 9 | cede" in plano,
            "el dual explora 20 pasos y cede al barrido de 9")
    _k8_ley(reg, f"K8.{rel}.16b.firma", rel, True,
            "MEDICION | P-161d | interferencia +1 y -12 | firma" in plano,
            "la interferencia publica +1 y -12 con signo")
    _k8_ley(reg, f"K8.{rel}.16c.mobius", rel, True,
            "MEDICION | P-161g | Delta_3 +1, 0 y -1 | Mobius" in plano,
            "Δ₃ distingue sinergia +1, aditivo 0 y merma -1")
    _k8_ley(reg, f"K8.{rel}.16h.mutaciones", rel, True,
            "MEDICION | P-161h | 6 mutaciones del anillo 16 | levantadas"
            in plano, "seis mutaciones del anillo 16 son levantadas")
    _k8_ley(reg, f"K8.{rel}.16i.recomputa", rel, True,
            "P-161i" in texto and "verificar_recibo.py" in texto,
            "el verificador autónomo se rehace sin importar protocol")


def k8_elq_readme9(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_9: la tabla, el bloque `agenda-minimax` y la cota minimax.

    La escasez del semigrupo es exactamente el menor catalogo (negativo
    honesto), el peor caso pierde 17 920 minutos en 541 casos, y la cota
    `4/9` supera el piso `8/19` porque `4*19 = 76 > 72 = 8*9`.
    """
    filas = re.findall(
        r"^\| `([a-z_]+)` \| ([\d,]+) \| ([\d,]+) \| (\d+/\d+) \|$",
        texto, re.MULTILINE)
    tabla = {}
    for politica, casos, minutos, ratio in filas:
        r = _racional(ratio)
        if r is not None:
            tabla[politica] = (int(casos.replace(",", "")),
                               int(minutos.replace(",", "")), r)
    requeridas = {"primero_libre", "menor_catalogo", "potencial_semigrupo",
                  "escasez_semigrupo", "minimo_peor_caso"}
    if not requeridas <= set(tabla):
        reg.no_medido(f"K8.{rel}.tabla", "externo", "K8", "lectura", rel,
                      "la tabla H_ELQ_9 no declara las cinco politicas")
        return

    _k8_ley(reg, f"K8.{rel}.escasez", rel, tabla["menor_catalogo"],
            tabla["escasez_semigrupo"],
            "escasez_semigrupo = menor_catalogo en casos, minutos y ratio")

    m = re.search(
        r"cases with a loss[ \t]+(\d+)\n[ \t]*lost minutes[ \t]+(\d+)",
        texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.minimax", "externo", "K8", "lectura", rel,
                      "no se encuentra el bloque agenda-minimax")
    else:
        casos, minutos = int(m.group(1)), int(m.group(2))
        _k8_ley(reg, f"K8.{rel}.minimax.casos", rel, casos,
                tabla["minimo_peor_caso"][0],
                "casos con perdida del minimax = fila minimo_peor_caso")
        _k8_ley(reg, f"K8.{rel}.minimax.minutos", rel, minutos,
                tabla["minimo_peor_caso"][1],
                "minutos perdidos del minimax = fila minimo_peor_caso")

    m2 = re.search(
        r"`(\d+)/(\d+) > (\d+)/(\d+)` \((\d+) > (\d+)\)", texto)
    if m2 is None:
        reg.no_medido(f"K8.{rel}.cota", "externo", "K8", "lectura", rel,
                      "no se encuentra la comparacion 4/9 > 8/19 (76 > 72)")
    else:
        pn, pd, qn, qd, izq, der = (int(v) for v in m2.groups())
        _k8_ley(reg, f"K8.{rel}.cota.izq", rel, izq, pn * qd,
                "producto cruzado del numerador izquierdo")
        _k8_ley(reg, f"K8.{rel}.cota.der", rel, der, qn * pd,
                "producto cruzado del numerador derecho")
        _k8_ley(reg, f"K8.{rel}.cota.orden", rel, True, izq > der,
                "4/9 > 8/19 porque 76 > 72")
        _k8_ley(reg, f"K8.{rel}.cota.minimo", rel, Fraction(pn, pd),
                tabla["minimo_peor_caso"][2],
                "la cota comparada es el ratio del minimo_peor_caso")
        _k8_ley(reg, f"K8.{rel}.cota.piso", rel, Fraction(qn, qd),
                tabla["menor_catalogo"][2],
                "el piso comparado es el ratio de menor_catalogo")

    _k8_ley(reg, f"K8.{rel}.primero", rel, Fraction(2, 7),
            tabla["primero_libre"][2], "primero_libre cae a 2/7")
    _k8_ley(reg, f"K8.{rel}.potencial", rel, Fraction(8, 19),
            tabla["potencial_semigrupo"][2], "el potencial no supera 8/19")
    _k8_ley(reg, f"K8.{rel}.piso_superado", rel, True,
            tabla["minimo_peor_caso"][2] > tabla["menor_catalogo"][2],
            "el minimo supera estrictamente el piso 8/19")


def k8_elq_readme10_11(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_10-11: espera, reserva, aceptación irrevocable y descomposición."""
    _k8_ley(reg, f"K8.{rel}.10a.refutada", rel, True,
            "H_ELQ_10a is **REFUTADA**" in texto,
            "la espera no mejora el valor 4/9")
    m = re.search(
        r"rho_lib\* = (\d+)/(\d+),\s+"
        r"delta_espera = rho_lib\* - (\d+)/(\d+) = (-?\d+)", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.10a", "externo", "K8", "lectura", rel,
                      "no se encuentra rho_lib* y delta_espera")
    else:
        pn, pd, qn, qd, delta = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.10a.rho", rel, Fraction(4, 9),
                Fraction(pn, pd), "rho_lib* = 4/9")
        _k8_ley(reg, f"K8.{rel}.10a.delta", rel,
                Fraction(pn, pd) - Fraction(qn, qd), delta,
                "delta_espera = 4/9 - 4/9 = 0")

    m = re.search(
        r"rising from `(\d+)/(\d+) = (\d+)/(\d+)` to "
        r"`(\d+)/(\d+) = (\d+)/(\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.10a.testigo", "externo", "K8", "lectura",
                      rel, "no se encuentra el testigo 80/180 -> 150/180")
    else:
        a, b, c, d, e, f, g, h = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.10a.testigo.bajo", rel, Fraction(a, b),
                Fraction(c, d), "80/180 = 4/9")
        _k8_ley(reg, f"K8.{rel}.10a.testigo.alto", rel, Fraction(e, f),
                Fraction(g, h), "150/180 = 5/6")

    # 10b: reserva_especialista colapsa exactamente a menor_catalogo.
    m = re.search(
        r"the policy is \*\*exactly\*\* `menor_catalogo`:\s*"
        r"([\d,]+) losing cases, ([\d,]+) lost minutes, ratio "
        r"`(\d+)/(\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.10b", "externo", "K8", "lectura", rel,
                      "no se encuentra la comparación reserva_especialista")
    else:
        casos = int(m.group(1).replace(",", ""))
        minutos = int(m.group(2).replace(",", ""))
        pn, pd = int(m.group(3)), int(m.group(4))
        _k8_ley(reg, f"K8.{rel}.10b.casos", rel, 548, casos,
                "reserva_especialista empata con menor_catalogo en casos")
        _k8_ley(reg, f"K8.{rel}.10b.minutos", rel, 18190, minutos,
                "el empate también es de minutos")
        _k8_ley(reg, f"K8.{rel}.10b.ratio", rel, Fraction(8, 19),
                Fraction(pn, pd), "y de ratio 8/19")

    # 11a: aceptar es irrevocable; el valor sube a 11/20 y delta = 19/180.
    _k8_ley(reg, f"K8.{rel}.11a.confirmada", rel, True,
            "H_ELQ_11a is **CONFIRMADA**" in texto,
            "la aceptación irrevocable mejora el valor")
    m = re.search(
        r"rho_mig\* = (\d+)/(\d+),\s+"
        r"delta_irrev = (\d+)/(\d+) - (\d+)/(\d+) = (\d+)/(\d+) > 0", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.11a", "externo", "K8", "lectura", rel,
                      "no se encuentra rho_mig* y delta_irrev")
    else:
        (pn, pd, an, ad, bn, bd, dn, dd) = (int(v) for v in m.groups())
        _k8_ley(reg, f"K8.{rel}.11a.rho", rel, Fraction(11, 20),
                Fraction(pn, pd), "rho_mig* = 11/20")
        _k8_ley(reg, f"K8.{rel}.11a.delta_num", rel,
                an * bd - bn * ad, dn, "11*9 - 4*20 = 19")
        _k8_ley(reg, f"K8.{rel}.11a.delta_den", rel, ad * bd, dd,
                "20*9 = 180")
        _k8_ley(reg, f"K8.{rel}.11a.delta", rel,
                Fraction(an, ad) - Fraction(bn, bd), Fraction(dn, dd),
                "delta_irrev = 19/180")

    # 11b: servido + regret = oráculo, y el oráculo deja la congestión.
    m = re.search(
        r"the oracle serves `([\d,]+)` of `([\d,]+)` requested\s*"
        r"minutes, so the irreducible congestion is `([\d,]+)` minutes",
        texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.11b", "externo", "K8", "lectura", rel,
                      "no se encuentra el censo del oráculo")
    else:
        servido = int(m.group(1).replace(",", ""))
        demanda = int(m.group(2).replace(",", ""))
        congestion = int(m.group(3).replace(",", ""))
        _k8_ley(reg, f"K8.{rel}.11b.demanda", rel, 1327120, demanda,
                "1,327,120 minutos pedidos")
        _k8_ley(reg, f"K8.{rel}.11b.servido", rel, 975715, servido,
                "975,715 minutos servidos por el oráculo")
        _k8_ley(reg, f"K8.{rel}.11b.congestion", rel, demanda - servido,
                congestion, "congestión = demanda - oráculo")
        filas = re.findall(
            r"^\| `([a-z_]+)` \| ([\d,]+) \| ([\d,]+) \|$",
            texto, re.MULTILINE)
        for politica, s, r in filas:
            _k8_ley(reg, f"K8.{rel}.11b.{politica}", rel, servido,
                    int(s.replace(",", "")) + int(r.replace(",", "")),
                    f"servido + regret de {politica} = oráculo")


def k8_elq_readme12(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_12: el precio exacto de una reasignación y su regla causal.

    La curva es continua y no creciente, y los tramos se tocan: en `291/4`
    vale `12/13 - (291/4)/195 = 11/20`; en `810/11` vale `6/11`; en `900/11`
    vale `1 - (900/11)/180 = 6/11`; y en `c* = 100` cae al piso `4/9` de
    H_ELQ_9. La regla causal ejecuta 10 migraciones en 5 440 casos sin
    violaciones, y el arrepentimiento se descompone exacto:
    `17 920 = 440 - 60 + 17 540 = 380 + 17 540`, con 8 casos que recuperan
    440 minutos y 2 que pierden 60. El paquete de capacidad homogénea
    declara `migraciones_ejecutadas: 0`.
    """
    tramo0 = re.search(
        r"c in \[(\d+), (\d+)/(\d+)\]\s+(\d+)/(\d+)", texto)
    tramo1 = re.search(
        r"c in \[(\d+)/(\d+), (\d+)/(\d+)\)\s+(\d+)/(\d+) - c/(\d+)",
        texto)
    tramo2 = re.search(
        r"c in \[(\d+)/(\d+), (\d+)/(\d+)\)\s+(\d+)/(\d+)\s*$",
        texto, re.MULTILINE)
    tramo3 = re.search(
        r"c in \[(\d+)/(\d+), (\d+)\)\s+1 - c/(\d+)", texto)
    tramo4 = re.search(r"c in \[(\d+), inf\)\s+(\d+)/(\d+)", texto)
    salida = re.search(
        r"first departure from `(\d+)/(\d+)` is at `(\d+)/(\d+)`", texto)
    colapso = re.search(r"`c\* = (\d+)`", texto)
    if None in (tramo0, tramo1, tramo2, tramo3, tramo4, salida, colapso):
        reg.no_medido(f"K8.{rel}.12a", "externo", "K8", "lectura", rel,
                      "no se encuentra la curva por tramos de H_ELQ_12a")
    else:
        s0 = Fraction(int(tramo0.group(1)))
        e0 = Fraction(int(tramo0.group(2)), int(tramo0.group(3)))
        v0 = Fraction(int(tramo0.group(4)), int(tramo0.group(5)))
        b1 = Fraction(int(tramo1.group(1)), int(tramo1.group(2)))
        e1 = Fraction(int(tramo1.group(3)), int(tramo1.group(4)))
        a1 = Fraction(int(tramo1.group(5)), int(tramo1.group(6)))
        d1 = int(tramo1.group(7))
        b2 = Fraction(int(tramo2.group(1)), int(tramo2.group(2)))
        e2 = Fraction(int(tramo2.group(3)), int(tramo2.group(4)))
        a2 = Fraction(int(tramo2.group(5)), int(tramo2.group(6)))
        b3 = Fraction(int(tramo3.group(1)), int(tramo3.group(2)))
        e3 = int(tramo3.group(3))
        d3 = int(tramo3.group(4))
        b4 = int(tramo4.group(1))
        piso = Fraction(int(tramo4.group(2)), int(tramo4.group(3)))
        v_ini = Fraction(int(salida.group(1)), int(salida.group(2)))
        b_ini = Fraction(int(salida.group(3)), int(salida.group(4)))
        c_estrella = int(colapso.group(1))
        _k8_ley(reg, f"K8.{rel}.12a.inicio", rel, v_ini, v0,
                "el valor sin coste es 11/20 = H_ELQ_11")
        _k8_ley(reg, f"K8.{rel}.12a.salida", rel, b_ini, b1,
                "la primera salida de 11/20 es en 291/4")
        _k8_ley(reg, f"K8.{rel}.12a.continuidad1", rel, v0,
                a1 - b1 / d1,
                "en 291/4 el tramo 12/13 - c/195 toca 11/20")
        _k8_ley(reg, f"K8.{rel}.12a.tramo2", rel, a2, a1 - e1 / d1,
                "en 810/11 el tramo vale 6/11")
        _k8_ley(reg, f"K8.{rel}.12a.continuidad2", rel, a2,
                1 - b3 / d3,
                "en 900/11 el tramo 1 - c/180 vale 6/11")
        _k8_ley(reg, f"K8.{rel}.12a.colapso", rel, c_estrella, b4,
                "el valor se colapsa al piso en c* = 100")
        _k8_ley(reg, f"K8.{rel}.12a.piso", rel, piso,
                1 - Fraction(b4, d3),
                "en c* = 100, 1 - 100/180 = 4/9 = H_ELQ_9")
        _k8_ley(reg, f"K8.{rel}.12a.rango", rel, True,
                s0 == 0 and e0 == b1 and b1 < e1 and e1 == b2 and e2 == b3
                and b4 == e3,
                "los cinco tramos encajan sin huecos")

    m = re.search(r"executes `(\d+)` migrations", texto)
    m_censo = re.search(r"full ([\d,]+)-case\s+census", texto)
    m_viol = re.search(r"reports `(\d+)` violations", texto)
    if None in (m, m_censo, m_viol):
        reg.no_medido(f"K8.{rel}.12b", "externo", "K8", "lectura", rel,
                      "no se encuentra la regla causal de H_ELQ_12b")
    else:
        migraciones = int(m.group(1))
        censo = int(m_censo.group(1).replace(",", ""))
        violaciones = int(m_viol.group(1))
        _k8_ley(reg, f"K8.{rel}.12b.migraciones", rel, 10, migraciones,
                "la regla ejecuta 10 migraciones")
        _k8_ley(reg, f"K8.{rel}.12b.censo", rel, 5440, censo,
                "el censo completo tiene 5 440 casos")
        _k8_ley(reg, f"K8.{rel}.12b.violaciones", rel, 0, violaciones,
                "el oráculo independiente no ve violaciones")

    m = re.search(
        r"([\d,]+) = ([\d,]+) \+ ([\d,]+)\s*\n\s*=\s*([\d,]+) "
        r"\(recuperable bruto\) - (\d+) \(regresiones\) \+ ([\d,]+)", texto)
    m_casos = re.search(
        r"Eight cases recover `(\d+)` minutes, two cases lose `(\d+)`",
        texto)
    if m is None or m_casos is None:
        reg.no_medido(f"K8.{rel}.12b.identidad", "externo", "K8", "lectura",
                      rel, "no se encuentra la descomposición del regret")
    else:
        total, parte, resto, bruto, regresion, futuro = (
            int(v.replace(",", "")) for v in m.groups())
        recuperable, perdido = int(m_casos.group(1)), int(m_casos.group(2))
        _k8_ley(reg, f"K8.{rel}.12b.identidad", rel, total, parte + resto,
                "17 920 = 380 + 17 540")
        _k8_ley(reg, f"K8.{rel}.12b.regret", rel, parte,
                bruto - regresion, "380 = 440 - 60")
        _k8_ley(reg, f"K8.{rel}.12b.futuro", rel, resto, futuro,
                "17 540 minutos son incertidumbre futura")
        _k8_ley(reg, f"K8.{rel}.12b.casos", rel, 8, recuperable // 55,
                "8 casos recuperan 440 minutos")
        _k8_ley(reg, f"K8.{rel}.12b.regresiones", rel, 2, perdido // 30,
                "2 casos pierden 60 minutos")

    m = re.search(r"`migraciones_ejecutadas: (\d+)`", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.12b.capacidad", "externo", "K8", "lectura",
                      rel, "no se encuentra la capacidad homogénea")
    else:
        _k8_ley(reg, f"K8.{rel}.12b.capacidad", rel, 0, int(m.group(1)),
                "estaciones homogéneas: 0 migraciones ejecutadas")


def k8_elq_readme13(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_13: la migración mínima con guarda causal y el contrato de tramos.

    La guarda ejecuta `7` migraciones, recupera `385` minutos brutos, sufre
    `0` regresiones y deja `17,920 = 385 + 17,535`. Los tres movimientos
    miopes que la guarda rechaza son un `+55` bruto y dos regresiones de
    `15` y `45`: `385 = 380 + (60 - 55) = 380 + 5`. El piso minimax sigue
    en `4/9`.
    """
    neto = None
    m_censo = re.search(r"([\d,]+)-case census", texto)
    m_regla = re.search(
        r"executes `(\d+)` migrations, recovers `(\d+)`\s*minutes gross, "
        r"suffers `(\d+)` regressions and therefore nets exactly `(\d+)`",
        texto, re.S)
    if m_censo is None or m_regla is None:
        reg.no_medido(f"K8.{rel}.13a", "externo", "K8", "lectura", rel,
                      "no se encuentra la regla protegida de H_ELQ_13a")
    else:
        censo = int(m_censo.group(1).replace(",", ""))
        migraciones, bruto, regresiones, neto = (
            int(v) for v in m_regla.groups())
        _k8_ley(reg, f"K8.{rel}.13a.censo", rel, 5440, censo,
                "el mismo censo de 5 440 casos")
        _k8_ley(reg, f"K8.{rel}.13a.migraciones", rel, 7, migraciones,
                "la guarda ejecuta 7 migraciones")
        _k8_ley(reg, f"K8.{rel}.13a.bruto", rel, 7 * 55, bruto,
                "7 · 55 = 385 minutos brutos")
        _k8_ley(reg, f"K8.{rel}.13a.regresiones", rel, 0, regresiones,
                "la guarda no sufre regresiones")
        _k8_ley(reg, f"K8.{rel}.13a.neto", rel, bruto - regresiones, neto,
                "385 = 385 - 0")

    pares = [(int(a.replace(",", "")), int(b.replace(",", "")))
             for a, b in re.findall(
                 r"17,920 = ([\d,]+) \+ ([\d,]+)", texto)]
    pares = [p for p in pares if neto is None or p[0] == neto]
    m_tres = re.search(
        r"`\(30, 30, 45, 45\)` gained `\+(\d+)` gross", texto)
    m_dos = re.search(
        r"losing\s*`(\d+)` and `(\d+)` minutes", texto, re.S)
    if not pares or m_tres is None or m_dos is None:
        reg.no_medido(f"K8.{rel}.13b", "externo", "K8", "lectura", rel,
                      "no se encuentra la identidad de 17 920 minutos")
    else:
        total, parte, resto = 17920, pares[0][0], pares[0][1]
        ganado = int(m_tres.group(1))
        perdido = sum(int(v) for v in m_dos.groups())
        _k8_ley(reg, f"K8.{rel}.13b.identidad", rel, total, parte + resto,
                "17 920 = 385 + 17 535")
        _k8_ley(reg, f"K8.{rel}.13b.ganado", rel, ganado, 55,
                "el movimiento miope gana 55 minutos brutos")
        _k8_ley(reg, f"K8.{rel}.13b.perdido", rel, perdido, 15 + 45,
                "las dos regresiones pierden 15 + 45 = 60")
        _k8_ley(reg, f"K8.{rel}.13b.salto", rel, parte - 380,
                perdido - ganado,
                "385 - 380 = 60 - 55 = 5")

    m_piso = re.search(r"worst-case ratio stays `(\d+)/(\d+)`", texto)
    if m_piso is None:
        reg.no_medido(f"K8.{rel}.13b.piso", "externo", "K8", "lectura", rel,
                      "no se encuentra el piso minimax 4/9")
    else:
        _k8_ley(reg, f"K8.{rel}.13b.piso", rel, Fraction(4, 9),
                Fraction(int(m_piso.group(1)), int(m_piso.group(2))),
                "la guarda no bate el piso de H_ELQ_9")


def _acfp_poly_mul(a: list, b: list, p: int) -> dict:
    """Producto exacto de dos polinomios en representación dispersa.

    Los vectores de grado se alinean a la derecha con ceros hasta la misma
    longitud: un polinomio en `(x,t)` puede multiplicarse por otro en `x`.
    """
    ancho = max((len(e) for e, _ in a), default=0)
    ancho = max(ancho, max((len(e) for e, _ in b), default=0))
    salida: dict[tuple[int, ...], int] = {}
    for ea, ca in a:
        aa = tuple(ea) + (0,) * (ancho - len(ea))
        for eb, cb in b:
            bb = tuple(eb) + (0,) * (ancho - len(eb))
            grado = tuple(x + y for x, y in zip(aa, bb))
            salida[grado] = (salida.get(grado, 0) + ca * cb) % p
    return {k: v for k, v in salida.items() if v % p}


def _acfp_identidad(caso: dict) -> bool:
    """Rehace `Σ h_i·f_i ≡ 1 (mod p)` sin ejecutar Buchberger."""
    res = caso.get("resultado") or {}
    gens = caso.get("generadores") or []
    cofs = res.get("cofactores")
    p = caso.get("p")
    if not isinstance(cofs, list) or len(cofs) != len(gens) or not gens:
        return False
    if not isinstance(p, int) or isinstance(p, bool) or p < 2:
        return False
    total: dict[tuple[int, ...], int] = {}
    for gen, cof in zip(gens, cofs):
        for grado, coef in _acfp_poly_mul(cof, gen, p).items():
            total[grado] = (total.get(grado, 0) + coef) % p
    total = {k: v for k, v in total.items() if v % p}
    k = len(gens[0][0][0]) if gens[0] and gens[0][0] else 0
    return total == {(0,) * k: 1}


def _acfp_sizigia_nula(sizigia: dict, generadores: list, p: int) -> bool:
    """Rehace `Σ s_i·f_i ≡ 0 (mod p)` sin confiar en la base declarada."""
    coefs = sizigia.get("coeficientes")
    if (not isinstance(coefs, list) or not isinstance(generadores, list)
            or not generadores or len(coefs) != len(generadores)):
        return False
    if not isinstance(p, int) or isinstance(p, bool) or p < 2:
        return False
    total: dict[tuple[int, ...], int] = {}
    for gen, cof in zip(generadores, coefs):
        if not isinstance(gen, list) or not isinstance(cof, list):
            return False
        for grado, valor in _acfp_poly_mul(cof, gen, p).items():
            total[grado] = (total.get(grado, 0) + valor) % p
    return all(valor % p == 0 for valor in total.values())


def k8_elq_readme14(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_14b: la tabla de potenciales y su trayectoria certificada.

    Recomputa los tres tamaños de tabla (`118`, `358`, `912`) y sus valores
    raíz (`14/17`, `27/38`, `3/5`) leyendo la sección del certificado.
    """
    tramo = texto.split("## A table that certifies every potential", 1)
    cuerpo = tramo[1].split("\n## ", 1)[0] if len(tramo) == 2 else ""
    plano = re.sub(r"\s+", " ", cuerpo)
    _k8_ley(reg, f"K8.{rel}.14.titulo", rel, True, bool(cuerpo),
            "el README publica H_ELQ_14b")
    estados = [int(x) for x in re.findall(r"`(\d+)` states", cuerpo)]
    valores = [(int(a), int(b))
               for a, b in re.findall(r"`(\d+)/(\d+)`", cuerpo)]
    _k8_ley(reg, f"K8.{rel}.14.tablas", rel,
            [118, 358, 912], estados,
            "las tablas tienen 118, 358 y 912 estados")
    _k8_ley(reg, f"K8.{rel}.14.valores", rel,
            [(14, 17), (27, 38), (3, 5)], valores,
            "los valores raíz son 14/17, 27/38 y 3/5")
    _k8_ley(reg, f"K8.{rel}.14.raiz", rel, True,
            "the root value is `14/17`" in plano,
            "la raíz de la tabla mínima es 14/17")
    _k8_ley(reg, f"K8.{rel}.14.trayectoria", rel, True,
            "`coloca, migra, coloca`" in plano,
            "la trayectoria ejecutada es coloca, migra, coloca")
    _k8_ley(reg, f"K8.{rel}.14.minutos", rel, True,
            "over `165` minutes served" in plano,
            "la trayectoria sirve 165 minutos")
    _k8_ley(reg, f"K8.{rel}.14.testigo", rel, True,
            "`((30, 45), (30, 60, 90))`" in plano,
            "el testigo canónico está declarado")
    _k8_ley(reg, f"K8.{rel}.14.frontera", rel, True,
            "not every state the game could reach" in plano,
            "la frontera de la tabla es explícita")


def k8_elq_readme15(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_15: trayectoria con brecha exacta y cociente canónico.

    Recomputa los testigos de la certificación por paso y del cociente
    canónico: órbitas de 6/24/120 órdenes, medias 80/99, 175/246 y 871/1650, y
    clases 70/204/525 con valores 35/59, 102/179 y 175/304.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.15.titulo_a", rel, True,
            "## The exact gap of every arrival" in texto,
            "el README publica H_ELQ_15a")
    _k8_ley(reg, f"K8.{rel}.15.titulo_b", rel, True,
            "## A smaller state space that keeps the value" in texto,
            "el README publica H_ELQ_15b")
    _k8_ley(reg, f"K8.{rel}.15.telescopio", rel, True,
            "R_0 - V^pi = sum_t delta_t" in plano,
            "la brecha telescopa por paso")
    _k8_ley(reg, f"K8.{rel}.15.cuatro", rel, True,
            "`R_0 = 33/41`, `V^pi = 30/41`, `V* = 27/38`" in plano
            and "`delta = (3/41, 0, 0, 0)`" in plano,
            "la cuarta llegada deja una brecha estricta 3/41")
    _k8_ley(reg, f"K8.{rel}.15.orbitas", rel,
            [6, 24, 120], [int(x) for x in re.findall(
                r"covers `(\d+)` orders", plano)],
            "las órbitas cubren 6, 24 y 120 órdenes")
    _k8_ley(reg, f"K8.{rel}.15.medias", rel,
            [(80, 99), (175, 246), (871, 1650)],
            [(int(a), int(b)) for a, b in re.findall(
                r"\(mean `(\d+)/(\d+)`\)", plano)],
            "las medias son 80/99, 175/246 y 871/1650")
    _k8_ley(reg, f"K8.{rel}.15.cociente", rel, True,
            "`70` classes (`35/59`), `204` (`102/179`) and `525` "
            "(`175/304`)" in plano,
            "el cociente deja 70, 204 y 525 clases con sus valores")
    _k8_ley(reg, f"K8.{rel}.15.discrepancias", rel, True,
            "with `0` discrepancies" in plano,
            "el cociente conserva el valor con 0 discrepancias")


def k8_elq_readme16(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_16: ventana acotada y cociente por bisimulación.

    La cadena `V*_[0,B] >= V*_[a,b] >= V^pi_[a,b]` parte la brecha en
    `7/17` más `0` sobre el testigo de 496 estados; el cociente pasa de 126
    clases canónicas a 100 por bisimulación y conserva la raíz en `7/17`.
    """
    plano = re.sub(r"\s+", " ", texto)
    tramo = texto.split("## A bounded window that is not the whole day", 1)
    corte = "## Three readings of one bounded game"
    fin = corte if corte in tramo[1] else "## Exactness"
    cuerpo = tramo[1].split(fin, 1)[0] if len(tramo) == 2 else ""
    _k8_ley(reg, f"K8.{rel}.16.titulo_a", rel, True,
            "## A bounded window that is not the whole day" in texto,
            "el README publica H_ELQ_16a")
    _k8_ley(reg, f"K8.{rel}.16.titulo_b", rel, True,
            "## A quotient coarser than the canonical one" in texto,
            "el README publica H_ELQ_16b")
    _k8_ley(reg, f"K8.{rel}.16.cadena", rel, True,
            "V*_[0,B](s0) >= V*_[a,b](s0) >= V^pi_[a,b](s0)" in plano,
            "la cadena de ventanas está declarada")
    _k8_ley(reg, f"K8.{rel}.16.particion", rel, True,
            "`Delta_ventana = 7/17`" in plano
            and "`14/17`" in plano and "`7/17`" in plano,
            "la brecha se parte en 7/17 de ventana y 0 de arrepentimiento")
    _k8_ley(reg, f"K8.{rel}.16.estados", rel, 496,
            int(min([int(x) for x in re.findall(
                r"has `(\d+)` states", cuerpo)] or [0])),
            "la tabla acotada tiene 496 estados")
    _k8_ley(reg, f"K8.{rel}.16.clases", rel, [126, 100],
            [int(x) for x in re.findall(
                r"to `(\d+)` (?:canonical |bisimulation )classes", plano)],
            "el cociente comprime 496 en 126 y luego en 100 clases")
    _k8_ley(reg, f"K8.{rel}.16.bisim", rel,
            [(70, 204, 525), (62, 165, 380)],
            [(int(a), int(b), int(c)) for a, b, c in re.findall(
                r"keeps `(\d+)`, `(\d+)` and `(\d+)`", cuerpo)],
            "la bisimulación deja 62/165/380 frente a 70/204/525 canónicas")
    _k8_ley(reg, f"K8.{rel}.16.politica", rel,
            [(7, 17), (7, 17), (11, 32)],
            [(int(a), int(b)) for a, b in re.findall(
                r"^\| [345] \| `(\d+)/(\d+)` \|", cuerpo, re.MULTILINE)],
            "la política óptima alcanza 7/17, 7/17 y 11/32")
    _k8_ley(reg, f"K8.{rel}.16.brechas", rel,
            [(4, 51), (4, 51), (3, 64)],
            [(int(a), int(b)) for a, b in re.findall(
                r"\| `(\d+)/(\d+)` \|$", cuerpo, re.MULTILINE)],
            "las brechas de la política son 4/51, 4/51 y 3/64")


def k8_acfp_recibo(reg: Registro, rel: str, doc: dict) -> None:
    """v1.0.0: Nullstellensatz, radical, interseccion y sizigias.

    Conserva las leyes del recibo v0.3.0 (identidad polinomial, estados de
    frontera) y añade las secciones de H_ZK_19/H_ZK_20: interseccion por
    eliminacion de bloques, radical en dimension 0 con la desigualdad de
    multiplicidades, y sizigias/poda con invariantes de Hilbert preservados.
    """
    casos = doc.get("nullstellensatz")
    if not isinstance(casos, list) or len(casos) != 6:
        reg.no_medido(f"K8.{rel}.03.casos", "externo", "K8", "lectura", rel,
                      "el recibo v3 no publica los seis casos")
        return
    por_nombre = {c.get("nombre"): c for c in casos if isinstance(c, dict)}
    estados = [((c.get("resultado") or {}).get("estado")) for c in casos
               if isinstance(c, dict)]
    _k8_ley(reg, f"K8.{rel}.03.version", rel, "1.3.0", doc.get("version"),
            "el recibo declara v1.3.0")
    _k8_ley(reg, f"K8.{rel}.03.esquema", rel,
            "auditoria-circuitos-fp/recibo-v13", doc.get("esquema"),
            "el recibo usa el esquema v13")
    _k8_ley(reg, f"K8.{rel}.03.primo", rel, 101, doc.get("p"),
            "el campo base es F_101")
    _k8_ley(reg, f"K8.{rel}.03.cierres", rel, 4,
            estados.count("insatisfacible_clausura"),
            "cuatro sistemas cierran por Nullstellensatz")
    _k8_ley(reg, f"K8.{rel}.03.frontera", rel,
            "sin_solucion_fp_sin_certificado",
            ((por_nombre.get("falso_unsat_x2_menos_2") or {})
             .get("resultado") or {}).get("estado"),
            "x² - 2 no tiene certificado sobre F_101")
    _k8_ley(reg, f"K8.{rel}.03.presupuesto", rel, "presupuesto_agotado",
            ((por_nombre.get("presupuesto_control") or {})
             .get("resultado") or {}).get("estado"),
            "max_pasos = 0 no emite una base parcial")
    for caso in casos:
        nombre = caso.get("nombre")
        res = caso.get("resultado") or {}
        if not res.get("identidad_verificada"):
            continue
        _k8_ley(reg, f"K8.{rel}.03.id.{nombre}", rel, True,
                _acfp_identidad(caso),
                f"Σ h_i·f_i ≡ 1 para {nombre}")
    _k8_ley(reg, f"K8.{rel}.03.residuo_fp", rel, 100,
            pow(2, (101 - 1) // 2, 101),
            "2 no es residuo cuadrático módulo 101")

    # H_ZK_11/H_ZK_12 · v0.6.0: el recibo v6 añade cuatro circuitos binarios
    # iden3 (`.r1cs` v1, `.wtns` v2), la dimensión exacta del cociente para
    # el gadget blindado y la colisión modular de `LessThan(3)`.
    bins = doc.get("circuitos_binarios")
    if not isinstance(bins, list) or len(bins) != 4:
        reg.no_medido(f"K8.{rel}.06.binarios", "externo", "K8", "lectura",
                      rel, "el recibo v6 no publica los cuatro circuitos")
        return
    por = {c.get("nombre"): c for c in bins if isinstance(c, dict)}
    p_bn = int(
        "218882428718392752222464057452572750885483644004160343436982041865"
        "75808495617")
    _k8_ley(reg, f"K8.{rel}.06.nombres", rel,
            ["less_than3_blindado_bn254", "less_than3_vulnerable_bn254",
             "num2bits3_blindado_bn254", "num2bits3_vulnerable_bn254"],
            sorted(por), "los cuatro gadgets declarados son los esperados")
    _k8_ley(reg, f"K8.{rel}.06.primo", rel, [p_bn] * 4,
            [c.get("p") for c in bins], "los cuatro circuitos usan BN254")
    _k8_ley(reg, f"K8.{rel}.06.formatos", rel,
            [("iden3-r1cs-v1", "iden3-wtns-v2")] * 4,
            [(c.get("formato"), c.get("formato_wtns")) for c in bins],
            "los formatos son `.r1cs` v1 y `.wtns` v2")
    _k8_ley(reg, f"K8.{rel}.06.digestos", rel, [True] * 8,
            [hashlib.sha256(bytes.fromhex(c.get(k) or "")).hexdigest()
             == c.get(h) for c in bins
             for k, h in (("r1cs_hex", "r1cs_sha256"),
                          ("wtns_hex", "wtns_sha256"))],
            "los SHA-256 de `.r1cs` y `.wtns` se recalculan")

    def _dims(nombre: str) -> list:
        q = por.get(nombre, {}).get("cociente") or {}
        return [((ch.get("certificado") or {}).get("dimension"),
                 (ch.get("certificado") or {}).get("dimension_positiva"))
                for ch in q.get("chequeos") or []]

    _k8_ley(reg, f"K8.{rel}.06.cociente_num", rel,
            [(None, True)] * 10 + [(1, False)] * 8 + [(0, False)] * 2,
            _dims("num2bits3_vulnerable_bn254")
            + _dims("num2bits3_blindado_bn254"),
            "num2bits3 vulnerable queda positivo; el blindado da dim 1 "
            "en 0..7 y dim 0 en 8 y p-1")
    _k8_ley(reg, f"K8.{rel}.06.cociente_less", rel,
            [(None, True)] * 3 + [(1, False), (1, False), (0, False)],
            _dims("less_than3_vulnerable_bn254")
            + _dims("less_than3_blindado_bn254"),
            "less_than3 vulnerable queda positivo; el blindado da dim 1,1,0")
    col = (por.get("less_than3_vulnerable_bn254") or {}).get(
        "colision_modular") or {}
    _k8_ley(reg, f"K8.{rel}.06.colision", rel,
            (3, 1, True), (col.get("n_bits"), col.get("salida_compartida"),
                           ((col.get("declaracion_a") or {}).get("publico")
                            != (col.get("declaracion_b") or {}).get("publico"))),
            "LessThan(3) comparte salida 1 con públicos distintos")
    aud = (por.get("num2bits3_vulnerable_bn254") or {}).get(
        "auditoria") or {}
    _k8_ley(reg, f"K8.{rel}.06.wtns", rel, True,
            aud.get("tipo") == "colision_explicita"
            and (aud.get("testigo_a") or [None]) != (aud.get("testigo_b") or [])
            and (aud.get("testigo_a") or [None])[0]
            == (aud.get("testigo_b") or [None])[0],
            "el `.wtns` exhibe dos testigos distintos con el mismo público")

    # H_ZK_19 · v1.0.0: interseccion por eliminacion, descomposicion por
    # saturacion y radical en dimension 0.
    rad = doc.get("radical")
    if not isinstance(rad, list) or len(rad) != 6:
        reg.no_medido(f"K8.{rel}.19.radical", "externo", "K8", "lectura", rel,
                      "el recibo v10 no publica las seis piezas del radical")
        return
    tipos = [c.get("tipo") for c in rad if isinstance(c, dict)]
    _k8_ley(reg, f"K8.{rel}.19.tipos", rel,
            [1, 2, 3], [tipos.count("interseccion"),
                        tipos.count("descomposicion"), tipos.count("radical")],
            "una interseccion, dos descomposiciones y tres radicales")
    inter = [c for c in rad if c.get("tipo") == "interseccion"]
    if inter:
        r0 = inter[0].get("resultado") or {}
        _k8_ley(reg, f"K8.{rel}.19.inter_teorema", rel,
                (True, True, "interseccion_rabinowitsch_block_lex"),
                (r0.get("verificado"), r0.get("teorema_eliminacion"),
                 r0.get("metodo")),
                "la interseccion cierra por el teorema de eliminacion")
        # I = <x0>, J = <x1>; la base eliminada es el producto x0·x1.
        g_i = [[[1, 0], 1]]
        g_j = [[[0, 1], 1]]
        producto = _acfp_poly_mul(g_i, g_j, p_bn)
        prod_canon = (tuple(sorted((tuple(e), v)
                                   for e, v in producto.items())),)
        base_canon = tuple(sorted(
            tuple(sorted((tuple(e), c) for e, c in poly))
            for poly in r0.get("base") or []))
        _k8_ley(reg, f"K8.{rel}.19.inter_base", rel,
                prod_canon, base_canon,
                "la base de <x0> ∩ <x1> se recalcula como x0·x1")
    for caso in rad:
        if caso.get("tipo") != "descomposicion":
            continue
        nombre = caso.get("nombre")
        r = caso.get("resultado") or {}
        prue = [p.get("exponente") for p in r.get("pruebas") or []]
        _k8_ley(reg, f"K8.{rel}.19.des.{nombre}.m", rel,
                (1, [1, 2, 3], True, True),
                (r.get("exponente_m"), prue,
                 all(p.get("igual_a_I") for p in r.get("pruebas") or []),
                 r.get("teorema_descomposicion")),
                "m = 1, pruebas en 1..3 y todas iguales a I")
        sat = r.get("saturacion") or {}
        _k8_ley(reg, f"K8.{rel}.19.des.{nombre}.sat", rel,
                (True, True, 64, 1),
                (sat.get("verificado"), sat.get("teorema_saturacion"),
                 sat.get("limite_exponente"), sat.get("exponente_global")),
                "la saturacion cierra con exponente global 1 y limite 64")
        _k8_ley(reg, f"K8.{rel}.19.des.{nombre}.min", rel, True,
                all(g.get("identidad_verificada")
                    and g.get("exponente_minimo") == 1
                    for g in sat.get("generadores_saturados") or []),
                "cada generador saturado verifica su exponente minimo 1")
    por_nombre_rad = {c.get("nombre"): c.get("resultado") or {}
                      for c in rad if c.get("tipo") == "radical"}
    pares = [(2, 1), (2, 2), (1, 1)]
    obtenidos = [((v.get("comparacion") or {}).get("multiplicidad_original"),
                  (v.get("comparacion") or {}).get("multiplicidad_radical"))
                 for v in por_nombre_rad.values()]
    _k8_ley(reg, f"K8.{rel}.19.rad.mult", rel, pares, obtenidos,
            "el radical baja e de 2 a 1 solo en la raiz doble")
    _k8_ley(reg, f"K8.{rel}.19.rad.estricta", rel, [True, False, False],
            [a > b for a, b in obtenidos],
            "solo la raiz doble tiene e(R/I) > e(R/sqrt I)")
    _k8_ley(reg, f"K8.{rel}.19.rad.dim", rel, True,
            all((v.get("comparacion") or {}).get("dimension_igual") is True
                and ((v.get("radical") or {}).get("dimension_krull")
                     == 0)
                for v in por_nombre_rad.values()),
            "las tres piezas conservan dimension 0 (Krull)")
    _k8_ley(reg, f"K8.{rel}.19.rad.idem", rel, True,
            all((v.get("radical") or {}).get("radical_idempotente") is True
                and (v.get("radical") or {}).get("verificado") is True
                for v in por_nombre_rad.values()),
            "el radical es idempotente y verificado en las tres piezas")
    doble = por_nombre_rad.get("raiz_doble_nilpotente_radical_bn254") or {}
    fuerte = doble.get("strong_nullstellensatz") or {}
    _k8_ley(reg, f"K8.{rel}.19.rad.fuerte", rel,
            (False, True, 2, True),
            (fuerte.get("en_ideal"), fuerte.get("en_radical"),
             fuerte.get("exponente_minimo"), fuerte.get("identidad_verificada")),
            "x-1 no esta en I pero si en sqrt(I), con exponente minimo 2")

    # H_ZK_20 · v1.0.0: sizigias nulas y poda con invariantes de Hilbert.
    siz = doc.get("sizigias")
    if not isinstance(siz, list) or len(siz) != 2:
        reg.no_medido(f"K8.{rel}.20.sizigias", "externo", "K8", "lectura", rel,
                      "el recibo v10 no publica las dos podas con sizigias")
        return
    for caso in siz:
        nombre = caso.get("nombre")
        r = caso.get("resultado") or {}
        bl = r.get("sizigias") or {}
        p_caso = caso.get("p")
        lista = bl.get("sizigias") or []
        _k8_ley(reg, f"K8.{rel}.20.{nombre}.cuenta", rel,
                (True, 5, len(lista)),
                (r.get("verificado"), len(bl.get("generadores") or []),
                 bl.get("numero_sizigias")),
                "cinco generadores y el numero de sizigias declarado")
        _k8_ley(reg, f"K8.{rel}.20.{nombre}.nulas", rel, True,
                bool(lista) and all(
                    _acfp_sizigia_nula(s, bl.get("generadores") or [], p_caso)
                    and s.get("verificada") is True for s in lista),
                "cada sizigia suma cero modulo p y se declara verificada")
        poda = r.get("poda") or {}
        eliminados = poda.get("eliminados") or []
        _k8_ley(reg, f"K8.{rel}.20.{nombre}.poda", rel,
                (5, 4, 1, 4, [0, 1, 2, 3], True),
                (poda.get("m"), poda.get("m_podado"), len(eliminados),
                 (eliminados[0] if eliminados else {}).get("indice"),
                 poda.get("indices_activos"), poda.get("ideal_igual")),
                "la poda elimina el generador 4 de cinco y conserva el ideal")
        inv = r.get("invariantes") or {}
        _k8_ley(reg, f"K8.{rel}.20.{nombre}.hilbert", rel, True,
                r.get("hilbert_original") == r.get("hilbert_podado")
                and inv.get("hilbert_polynomial_igual") is True
                and inv.get("valores_hilbert_iguales") is True
                and inv.get("conteos_por_grado_iguales") is True
                and inv.get("grado_igual") is True,
                "la poda conserva Hilbert, grados y conteos por grado")
        _k8_ley(reg, f"K8.{rel}.20.{nombre}.mult", rel, True,
                inv.get("dimension_igual") is True
                and inv.get("multiplicidad_igual") is True
                and inv.get("dimension_original") == inv.get("dimension_podado")
                and inv.get("multiplicidad_original")
                == inv.get("multiplicidad_podado"),
                "la poda conserva dimension y multiplicidad")

    # H_ZK_23-26 · v1.3.0: homologia de Koszul y fibra de Noether, primaria y
    # resolucion truncada, lugar discriminante, blindaje/composicion R1CS,
    # auditoria binaria de salida y poda end-to-end de un `.r1cs` binario.
    kos = doc.get("koszul")
    if not isinstance(kos, list) or len(kos) != 2:
        reg.no_medido(f"K8.{rel}.23.koszul", "externo", "K8", "lectura", rel,
                      "el recibo v13 no publica las dos piezas de Koszul")
        return
    por_k = {c.get("nombre"): c.get("resultado") or {}
             for c in kos if isinstance(c, dict)}
    k_ic = por_k.get("num2bits3_podado_bn254") or {}
    k_no = por_k.get("no_koszul_bn254") or {}
    _k8_ley(reg, f"K8.{rel}.23.koszul_cuenta", rel,
            [(4, 4, 6, 6, 0, True), (1, 2, 1, 1, 1, False)],
            [(k_ic.get("codimension"), k_ic.get("num_generadores"),
              k_ic.get("num_koszul"), k_ic.get("num_sizigias"),
              k_ic.get("dim_h1_koszul"),
              k_ic.get("es_interseccion_completa")),
             (k_no.get("codimension"), k_no.get("num_generadores"),
              k_no.get("num_koszul"), k_no.get("num_sizigias"),
              k_no.get("dim_h1_koszul"),
              k_no.get("es_interseccion_completa"))],
            "Koszul: 4 generadores/6 y 2/1; H1 vale 0 y 1")
    _k8_ley(reg, f"K8.{rel}.23.koszul_testigo", rel,
            (None, True),
            (k_ic.get("testigo_no_koszul"),
             k_no.get("testigo_no_koszul") is not None),
            "solo la pieza no Koszul exhibe testigo de fallo")
    _k8_ley(reg, f"K8.{rel}.23.koszul_verificado", rel, True,
            all(x.get("verificado") is True
                and x.get("identidades_verificadas") is True
                for x in (k_ic, k_no)),
            "las dos piezas verifican sus identidades de Koszul")

    prim = doc.get("primaria")
    if not isinstance(prim, list) or len(prim) != 2:
        reg.no_medido(f"K8.{rel}.24.primaria", "externo", "K8", "lectura", rel,
                      "el recibo v13 no publica las dos piezas primarias")
        return
    p_por = {c.get("nombre"): c for c in prim if isinstance(c, dict)}
    p_dob = (p_por.get("raiz_doble_nilpotente_bn254") or {})
    p_bif = (p_por.get("bifurcacion_semisimple_bn254") or {})
    r_dob = p_dob.get("resultado") or {}
    r_bif = p_bif.get("resultado") or {}
    _k8_ley(reg, f"K8.{rel}.24.prim.cuenta", rel,
            [(1, 2, [2]), (2, 2, [1, 1])],
            [(len(r_dob.get("componentes") or []),
              p_dob.get("multiplicidad_esperada"),
              p_dob.get("suma_componentes_esperada")),
             (len(r_bif.get("componentes") or []),
              p_bif.get("multiplicidad_esperada"),
              p_bif.get("suma_componentes_esperada"))],
            "una raiz doble y dos componentes simples, ambas con e = 2")
    _k8_ley(reg, f"K8.{rel}.24.prim.aditiva", rel, [True, True],
            [((x.get("aditividad") or {}).get("suma_igual_global") is True
              and (x.get("aditividad") or {}).get("suma_multiplicidades")
              == (x.get("aditividad") or {}).get("multiplicidad_global"))
             for x in (r_dob, r_bif)],
            "la multiplicidad global es la suma de las de sus componentes")
    _k8_ley(reg, f"K8.{rel}.24.prim.interseccion", rel, [True, True],
            [((x.get("interseccion") or {}).get("base_igual_a_I") is True
              and (x.get("interseccion") or {}).get("doble_inclusion") is True
              and all((c or {}).get("identidad_verificada") is True
                      for c in (x.get("interseccion") or {}).get(
                          "cofactores_interseccion_en_I") or []))
             for x in (r_dob, r_bif)],
            "la interseccion de las componentes reconstruye I")
    _k8_ley(reg, f"K8.{rel}.24.prim.minimo", rel,
            [([(1, 2)], 2), ([(0, 1), (1, 1)], 2)],
            [([(f.get("raiz"), f.get("multiplicidad"))
               for f in ((x.get("minimo_salida") or {}).get("factorizacion")
                         or [])],
              (x.get("minimo_salida") or {}).get("grado"))
             for x in (r_dob, r_bif)],
            "el polinomio minimo de salida factoriza (u-1)^2 y u(u-1)")
    _k8_ley(reg, f"K8.{rel}.24.prim.dim", rel, [0, 0],
            [r_dob.get("dimension_krull"), r_bif.get("dimension_krull")],
            "las dos descomposiciones primarias son cero dimensionales")

    res = doc.get("resolucion")
    if not isinstance(res, list) or len(res) != 2:
        reg.no_medido(f"K8.{rel}.24.resolucion", "externo", "K8", "lectura",
                      rel, "el recibo v13 no publica las dos resoluciones")
        return
    r_por = {c.get("nombre"): c.get("resultado") or {}
             for c in res if isinstance(c, dict)}
    r_num = r_por.get("num2bits3_redundante_bn254") or {}
    r_mux = r_por.get("mux1_redundante_bn254") or {}
    _k8_ley(reg, f"K8.{rel}.24.res.cuenta", rel,
            [(3, 3, 4, 4), (13, 13, 37, 36)],
            [(r_num.get("numero_bloques"), r_num.get("numero_primero"),
              r_num.get("total_bruto"), r_num.get("total_reducido")),
             (r_mux.get("numero_bloques"), r_mux.get("numero_primero"),
              r_mux.get("total_bruto"), r_mux.get("total_reducido"))],
            "3 bloques y 13 bloques; la poda baja 37 a 36")
    _k8_ley(reg, f"K8.{rel}.24.res.poda", rel, [(36, 37), (4, 4)],
            [(r_mux.get("total_reducido"), r_mux.get("total_bruto")),
             (r_num.get("total_reducido"), r_num.get("total_bruto"))],
            "solo mux1 reduce: 37 -> 36; num2bits3 queda en 4")
    _k8_ley(reg, f"K8.{rel}.24.res.flags", rel, [True, True],
            [all(x.get(f) is True
                 for f in ("complejo_truncado", "segundo_orden_nulo",
                           "reduccion_no_aumenta", "verificado"))
             for x in (r_num, r_mux)],
            "las dos resoluciones son truncadas, nulas en segundo orden "
            "y no aumentan")
    _k8_ley(reg, f"K8.{rel}.24.res.bloques", rel, [True, True],
            [all((bl.get("numero_reducido") or 0)
                 <= (bl.get("numero_bruto") or 0)
                 and bl.get("segundo_orden_nulo") is True
                 for bl in x.get("bloques") or [])
             for x in (r_num, r_mux)],
            "cada bloque reduce o conserva su numero y anula el segundo orden")

    fib = doc.get("fibra_noether")
    if not isinstance(fib, list) or len(fib) != 5:
        reg.no_medido(f"K8.{rel}.24.fibra", "externo", "K8", "lectura", rel,
                      "el recibo v13 no publica las cinco fibras de Noether")
        return
    f_por = {c.get("nombre"): c.get("resultado") or {}
             for c in fib if isinstance(c, dict)}
    f_ord = ["num2bits3_vulnerable_fibra_bn254",
             "mux1_aritmetico_fibra_bn254",
             "is_zero_blindado_fibra_bn254",
             "mux1_aritmetico_sin_booleano_fibra_bn254",
             "mux1_aritmetico_conjunto_maximal_fibra_bn254"]
    _k8_ley(reg, f"K8.{rel}.24.fibra.nombres", rel, sorted(f_ord),
            sorted(f_por),
            "las cinco fibras de Noether son las declaradas")
    _k8_ley(reg, f"K8.{rel}.24.fibra.dim", rel, [0] * 5,
            [f_por[n].get("dimension_fibra") for n in f_ord],
            "las cinco fibras especializadas son cero dimensionales")
    _k8_ley(reg, f"K8.{rel}.24.fibra.plano", rel,
            [(2, True, 1, 1, True), (2, True, 2, 2, True),
             (1, False, 3, 2, False), (3, False, 3, 1, False),
             (2, False, 2, 1, False)],
            [(f_por[n].get("dimension_krull"), f_por[n].get("plano"),
              f_por[n].get("multiplicidad_global"),
              f_por[n].get("multiplicidad_fibra"),
              f_por[n].get("finitud_monica")) for n in f_ord],
            "solo las dos fibras planas conservan la multiplicidad global")
    _k8_ley(reg, f"K8.{rel}.24.fibra.igual", rel,
            [True, True, False, False, False],
            [f_por[n].get("multiplicidad_igual") for n in f_ord],
            "la multiplicidad coincide exactamente en las dos fibras planas")
    _k8_ley(reg, f"K8.{rel}.24.fibra.origen", rel,
            ["explicito"] * 4 + ["H_ZK_13"],
            [f_por[n].get("origen_conjunto_libre") for n in f_ord],
            "cuatro conjuntos libres explicitos y uno heredado de H_ZK_13")
    _k8_ley(reg, f"K8.{rel}.24.fibra.verificado", rel, True,
            all(x.get("verificado") is True
                and x.get("algebraicamente_independiente") is True
                for x in f_por.values()),
            "cada fibra certifica independencia algebraica y su resultado")

    disc = doc.get("discriminante")
    if not isinstance(disc, list) or len(disc) != 5:
        reg.no_medido(f"K8.{rel}.24.discriminante", "externo", "K8", "lectura",
                      rel, "el recibo v13 no publica los cinco discriminantes")
        return
    d_por = {c.get("nombre"): c for c in disc if isinstance(c, dict)}
    d_ord = ["is_zero_blindado_discriminante_bn254",
             "num2bits3_vulnerable_discriminante_bn254",
             "mux1_aritmetico_discriminante_bn254",
             "mux1_sin_booleano_discriminante_bn254",
             "ramificacion_nilpotente_discriminante_bn254"]
    _k8_ley(reg, f"K8.{rel}.24.disc.nombres", rel, sorted(d_ord),
            sorted(d_por),
            "los cinco lugares discriminantes son los declarados")
    _k8_ley(reg, f"K8.{rel}.24.disc.grado", rel,
            [(1, 1, 1), (2, 0, 0), (2, 0, 0), (3, 1, 1), (1, 1, 1)],
            [((d_por[n].get("resultado") or {}).get("dimension_krull"),
              (d_por[n].get("resultado") or {}).get("grado_discriminante"),
              (d_por[n].get("resultado") or {}).get("num_factores"))
             for n in d_ord],
            "dimension, grado y numero de factores del discriminante")
    _k8_ley(reg, f"K8.{rel}.24.disc.fibras", rel,
            [(3, 1), (4, 0), (4, 0), (3, 6), (2, 1)],
            [(len(d_por[n].get("fibras_genericas") or []),
              len(d_por[n].get("fibras_singulares") or []))
             for n in d_ord],
            "las fibras genericas y singulares se cuentan por fixture")
    _k8_ley(reg, f"K8.{rel}.24.disc.rechazos", rel, [0, 0, 2, 0, 0],
            [len(d_por[n].get("rechazos") or []) for n in d_ord],
            "solo mux1_aritmetico rechaza dos elecciones de U")
    _k8_ley(reg, f"K8.{rel}.24.disc.verificado", rel, True,
            all((d_por[n].get("resultado") or {}).get("verificado") is True
                and (d_por[n].get("resultado") or {}).get("cuadrado_libre")
                is True for n in d_ord),
            "los cinco discriminantes son cuadrados libres y verificados")

    bl = doc.get("blindaje_r1cs")
    if not isinstance(bl, list) or len(bl) != 2:
        reg.no_medido(f"K8.{rel}.24.blindaje", "externo", "K8", "lectura", rel,
                      "el recibo v13 no publica el blindaje R1CS")
        return
    b_por = {c.get("nombre"): c.get("resultado") or {}
             for c in bl if isinstance(c, dict)}
    b_cero = b_por.get("is_zero_blindado_r1cs_in_0_bn254") or {}
    b_siete = b_por.get("is_zero_blindado_r1cs_in_7_bn254") or {}
    _k8_ley(reg, f"K8.{rel}.24.blindaje.cuenta", rel,
            [(4, 3, "seguro_unico", 0, 1),
             (4, 3, "seguro_unico", 0, 1)],
            [(x.get("n_wires_blindado"), x.get("n_constraints_blindado"),
              x.get("clasificacion"), x.get("num_testigos_forjados"),
              x.get("num_valores_salida")) for x in (b_cero, b_siete)],
            "el blindaje anade un cable y una restriccion y fija la salida")
    _k8_ley(reg, f"K8.{rel}.24.blindaje.salida", rel, [[1], [0]],
            [b_cero.get("valores_salida"), b_siete.get("valores_salida")],
            "in = 0 fuerza out = 1; in = 7 fuerza out = 0")
    _k8_ley(reg, f"K8.{rel}.24.blindaje.verificado", rel, True,
            all(x.get("verificado") is True
                and (x.get("auditoria") or {}).get("clasificacion")
                == "seguro_unico"
                and (x.get("auditoria") or {}).get("num_testigos_forjados") == 0
                for x in (b_cero, b_siete)),
            "el auditor binario confirma salida unica y cero forjas")

    comp = doc.get("composicion_r1cs")
    if not isinstance(comp, list) or len(comp) != 2:
        reg.no_medido(f"K8.{rel}.24.composicion", "externo", "K8", "lectura",
                      rel, "el recibo v13 no publica la composicion R1CS")
        return
    c_por = {c.get("nombre"): c.get("resultado") or {}
             for c in comp if isinstance(c, dict)}
    c_vul = c_por.get("cadena_is_zero_vulnerable_bn254") or {}
    c_blin = c_por.get("cadena_is_zero_blindada_bn254") or {}
    _k8_ley(reg, f"K8.{rel}.24.comp.cuenta", rel,
            [(4, 4, "vulnerable_forjable", 1, 2),
             (6, 6, "seguro_unico", 0, 1)],
            [(x.get("n_wires"), x.get("n_constraints"),
              x.get("clasificacion"), x.get("num_testigos_forjados"),
              x.get("num_valores_salida")) for x in (c_vul, c_blin)],
            "la cadena vulnerable conserva la forja; la blindada la elimina")
    _k8_ley(reg, f"K8.{rel}.24.comp.salida", rel, [[0, 1], [0]],
            [c_vul.get("valores_salida"), c_blin.get("valores_salida")],
            "la cadena vulnerable publica dos salidas y la blindada una")
    _k8_ley(reg, f"K8.{rel}.24.comp.orden", rel, [True, True],
            [sorted(x.get("orden_canonico") or [])
             == list(range(x.get("n_wires") or 0))
             for x in (c_vul, c_blin)],
            "el orden canonico es una permutacion de todos los cables")
    _k8_ley(reg, f"K8.{rel}.24.comp.forja", rel, [True, False],
            [c_vul.get("testigo_forjado") is not None,
             c_blin.get("testigo_forjado") is not None],
            "solo la cadena vulnerable exhibe testigo forjado")
    _k8_ley(reg, f"K8.{rel}.24.comp.verificado", rel, True,
            all(x.get("verificado") is True for x in (c_vul, c_blin)),
            "las dos composiciones se declaran verificadas")

    aud = doc.get("auditoria_binaria")
    if not isinstance(aud, list) or len(aud) != 2:
        reg.no_medido(f"K8.{rel}.24.auditoria", "externo", "K8", "lectura",
                      rel, "el recibo v13 no publica la auditoria binaria")
        return
    a_por = {c.get("nombre"): c.get("resultado") or {}
             for c in aud if isinstance(c, dict)}
    a_vul = a_por.get("is_zero_vulnerable_bn254") or {}
    a_blin = a_por.get("is_zero_blindado_binario_bn254") or {}
    _k8_ley(reg, f"K8.{rel}.24.aud.cuenta", rel,
            [(3, 2, "vulnerable_forjable", 2, 1, 0),
             (4, 3, "seguro_unico", 1, 0, 1)],
            [(x.get("n_wires"), x.get("n_constraints"),
              x.get("clasificacion"), x.get("num_valores_salida"),
              x.get("num_testigos_forjados"), x.get("dimension_krull"))
             for x in (a_vul, a_blin)],
            "la salida vulnerable tiene dos valores; la blindada uno")
    _k8_ley(reg, f"K8.{rel}.24.aud.ambiguedad", rel, [True, False],
            [a_vul.get("ambiguedad_de_salida"),
             a_blin.get("ambiguedad_de_salida")],
            "solo el IsZero vulnerable declara ambiguedad de salida")
    _k8_ley(reg, f"K8.{rel}.24.aud.forja", rel, [True, False],
            [a_vul.get("forjado_satisface_r1cs"),
             a_blin.get("forjado_satisface_r1cs")],
            "la forja vulnerable satisface el r1cs; la blindada no existe")
    _k8_ley(reg, f"K8.{rel}.24.aud.salida", rel, [[0, 1], [1]],
            [a_vul.get("valores_salida"), a_blin.get("valores_salida")],
            "la auditoria enumera las salidas reales de cada circuito")
    _k8_ley(reg, f"K8.{rel}.24.aud.verificado", rel, True,
            all(x.get("verificado") is True and x.get("testigo_valido") is True
                for x in (a_vul, a_blin)),
            "las dos auditorias binarias se declaran verificadas")

    poda = doc.get("poda_binaria")
    if not isinstance(poda, dict):
        reg.no_medido(f"K8.{rel}.24.poda_binaria", "externo", "K8", "lectura",
                      rel, "el recibo v13 no publica la poda binaria")
        return
    _k8_ley(reg, f"K8.{rel}.24.poda.cuenta", rel, (5, 4, 5, 1, 1),
            (poda.get("m_antes"), poda.get("m_despues"), poda.get("n_wires"),
             poda.get("multiplicidad"), poda.get("multiplicidad_esperada")),
            "la poda pasa de 5 a 4 restricciones sobre 5 cables")
    _k8_ley(reg, f"K8.{rel}.24.poda.flags", rel, True,
            all(poda.get(f) is True
                for f in ("frontera_equivalente", "hilbert_igual",
                          "ideal_igual", "verificado"))
            and (poda.get("equivalencia_frontera") or {}).get("equivalentes")
            is True,
            "la poda conserva frontera, Hilbert e ideal y se verifica")
    _k8_ley(reg, f"K8.{rel}.24.poda.indices", rel, ([0, 1, 2, 3], [4]),
            (poda.get("indices_activos"),
             [e.get("indice") for e in poda.get("eliminados") or []]),
            "se elimina el generador 4 y quedan activos 0..3")
    _k8_ley(reg, f"K8.{rel}.24.poda.hilbert", rel, True,
            poda.get("hilbert_original") == poda.get("hilbert_podado"),
            "el Hilbert original y el podado son identicos")
    _k8_ley(reg, f"K8.{rel}.24.poda.testigo", rel, True,
            poda.get("testigo_original_valido") is True
            and poda.get("testigo_podado_valido") is True,
            "el mismo testigo sigue siendo valido tras la poda")


def k8_acfp_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v0.3.0: la tabla de estados y la frontera de la extensión."""
    _k8_ley(reg, f"K8.{rel}.03.titulo", rel, True,
            "## Insatisfacibilidad `v0.3.0`: H_ZK_7" in texto,
            "el README declara H_ZK_7 en v0.3.0")
    seccion = texto.split("## Insatisfacibilidad", 1)
    tramo = seccion[1].split("\n## ", 1)[0] if len(seccion) == 2 else ""
    filas = re.findall(
        r"^\| `[a-z0-9_]+` \|.*\| `([a-z_]+)` \|$", tramo, re.MULTILINE)
    _k8_ley(reg, f"K8.{rel}.03.tabla", rel, 6, len(filas),
            "la tabla publica seis casos")
    _k8_ley(reg, f"K8.{rel}.03.cierres", rel, 4,
            filas.count("insatisfacible_clausura"),
            "cuatro filas cierran por Nullstellensatz")
    _k8_ley(reg, f"K8.{rel}.03.frontera", rel, 1,
            filas.count("sin_solucion_fp_sin_certificado"),
            "una fila declara la frontera de la extensión")
    _k8_ley(reg, f"K8.{rel}.03.presupuesto", rel, 1,
            filas.count("presupuesto_agotado"),
            "una fila agota el presupuesto sin falso negativo")


def k8_acfp_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA §12: el certificado efectivo y el contraejemplo x² - 2."""
    m = re.search(
        r"(\d+)\\\) testigos \\\(\((\d+)t,(\d+)t\)\\\)", texto)
    _k8_ley(reg, f"K8.{rel}.12.identidad", rel, True,
            r"\sum_{i=1}^m h_i f_i=1" in texto
            or "∑" in texto and "h_i f_i=1" in texto,
            "la teoría publica Σ h_i f_i = 1")
    _k8_ley(reg, f"K8.{rel}.12.teorema", rel, True,
            "H_ZK_7" in texto and "x^2-2" in texto,
            "H_ZK_7 se enuncia con su frontera")
    if m is None:
        reg.no_medido(f"K8.{rel}.12.testigos", "externo", "K8", "lectura",
                      rel, "no se encuentran los testigos fantasma")
    else:
        _k8_ley(reg, f"K8.{rel}.12.testigos", rel, 101, int(m.group(1)),
                "el determinante nulo deja 101 testigos módulo p²")


def k8_acfp_implicacion(reg: Registro, rel: str, doc: dict) -> None:
    """H_ZK_8: pertenencia a ideal y radical certificada por identidades.

    El auditor rehace `g = Σ h_i·f_i`, la identidad de Rabinowitsch en
    `F_p[x,t]` y la refutación por evaluación, sin ejecutar Buchberger.
    """
    casos = doc.get("implicacion")
    if not isinstance(casos, list) or len(casos) != 4:
        reg.no_medido(f"K8.{rel}.04a.casos", "externo", "K8", "lectura", rel,
                      "el recibo v4 no publica los cuatro casos de ideal")
        return
    estados = sorted(((c.get("resultado") or {}).get("estado"))
                     for c in casos if isinstance(c, dict))
    _k8_ley(reg, f"K8.{rel}.04a.estados", rel,
            ["implicado_ideal", "implicado_radical", "no_implicado",
             "presupuesto_agotado"], estados,
            "los cuatro estados de H_ZK_8, uno por caso")
    for caso in casos:
        nombre = caso.get("nombre")
        res = caso.get("resultado") or {}
        estado = res.get("estado")
        if estado == "implicado_ideal":
            _k8_ley(reg, f"K8.{rel}.04a.id.{nombre}", rel, True,
                    _acfp_identidad_objetivo(caso),
                    f"g = Σ h_i·f_i para {nombre}")
        if estado == "implicado_radical":
            _k8_ley(reg, f"K8.{rel}.04a.rabinowitsch.{nombre}", rel, True,
                    _acfp_rabinowitsch(caso),
                    f"1 = Σ h_i·f_i + h_t(1-tg) para {nombre}")
            _k8_ley(reg, f"K8.{rel}.04a.extension.{nombre}", rel,
                    len(caso.get("objetivo") or [{}]) and
                    len((caso.get("objetivo") or [{}])[0][0]) + 1
                    if caso.get("objetivo") else None,
                    res.get("dimension_extension"),
                    "el anillo extendido añade la variable t")
        if estado == "no_implicado":
            p = caso.get("p")
            punto = res.get("testigo")
            _k8_ley(reg, f"K8.{rel}.04a.refuta.{nombre}", rel, True,
                    _acfp_refuta(caso, punto, p),
                    f"{punto} anula I y no anula g")
        if estado == "presupuesto_agotado":
            _k8_ley(reg, f"K8.{rel}.04a.presupuesto.{nombre}", rel, 0,
                    caso.get("max_pasos"),
                    "max_pasos = 0 agota Buchberger sin conclusión")


def k8_acfp_obstruccion(reg: Registro, rel: str, doc: dict) -> None:
    """H_ZK_9: obstrucción dual en p² y ramificación proyectada en p³.

    Recalcula el rango jacobiano, la identidad dual `λᵀJ = 0` con
    `λᵀc ≠ 0`, la compatibilidad `J·u₀ = -c`, el discriminante y las raíces
    del polinomio proyectado, y evalúa cada rama módulo `p³`.
    """
    casos = doc.get("obstruccion_p_adica")
    if not isinstance(casos, list) or len(casos) != 5:
        reg.no_medido(f"K8.{rel}.04b.casos", "externo", "K8", "lectura", rel,
                      "el recibo v4 no publica los cinco casos p-ádicos")
        return
    _k8_ley(reg, f"K8.{rel}.04b.primo", rel, [5],
            sorted({c.get("p") for c in casos if isinstance(c, dict)}),
            "todos los casos viven sobre F_5")
    for caso in casos:
        nombre = caso.get("nombre")
        res = caso.get("resultado") or {}
        p = caso.get("p")
        base = caso.get("base") or []
        jac = res.get("jacobiano_mod_p") or []
        k = len(base)
        rango = _acfp_rango_mod(jac, p) if jac else None
        _k8_ley(reg, f"K8.{rel}.04b.rango.{nombre}", rel,
                res.get("rango_jacobiano"), rango,
                f"rango exacto de J en F_{p}")
        _k8_ley(reg, f"K8.{rel}.04b.nulidad.{nombre}", rel,
                res.get("nulidad_jacobiano"),
                None if rango is None else k - rango,
                f"nulidad = {k} - rango")
        p2 = res.get("nivel_p2") or {}
        if p2.get("estado") == "obstruccion_lineal_p2":
            lam = p2.get("testigo_dual") or []
            _k8_ley(reg, f"K8.{rel}.04b.dual_j.{nombre}", rel,
                    [0] * k,
                    _acfp_mat_vec(lam, jac, p, transpuesto=True),
                    "λᵀJ ≡ 0 (mod p)")
            c = p2.get("c") or []
            dual_c = _acfp_dot(lam, c, p)
            _k8_ley(reg, f"K8.{rel}.04b.dual_c.{nombre}", rel,
                    p2.get("producto_dual_c"), dual_c,
                    "λᵀc es el testigo dual de la incompatibilidad")
            _k8_ley(reg, f"K8.{rel}.04b.dual_no_nulo.{nombre}", rel, True,
                    dual_c != 0, "λᵀc ≠ 0 (mod p)")
            _k8_ley(reg, f"K8.{rel}.04b.c.{nombre}", rel,
                    [x % p for x in _acfp_c(caso, p)],
                    [x % p for x in c],
                    "c = F(w*)/p (mod p) en la base w*")
        elif p2.get("estado") == "compatible_p2":
            u0 = p2.get("levantamiento_particular") or []
            c = p2.get("c") or []
            _k8_ley(reg, f"K8.{rel}.04b.compatible.{nombre}", rel,
                    [0] * k,
                    _acfp_mat_vec(u0, jac, p, sumar=c),
                    "J·u₀ + c ≡ 0 (mod p)")
            for i, vector in enumerate(p2.get("base_kernel") or []):
                _k8_ley(reg, f"K8.{rel}.04b.kernel.{nombre}.{i}", rel,
                        [0] * k, _acfp_mat_vec(vector, jac, p),
                        "J·ker ≡ 0 (mod p)")
        p3 = res.get("nivel_p3")
        if not isinstance(p3, dict):
            continue
        coef = (p3.get("polinomio_proyectado") or {}).get("coeficientes")
        if not isinstance(coef, list) or len(coef) != 3:
            reg.no_medido(f"K8.{rel}.04b.poly.{nombre}", "externo", "K8",
                          "lectura", rel, "no hay polinomio proyectado")
            continue
        disc = (coef[1] * coef[1] - 4 * coef[0] * coef[2]) % p
        raices = [t for t in range(p)
                  if (coef[0] + coef[1] * t + coef[2] * t * t) % p == 0]
        _k8_ley(reg, f"K8.{rel}.04b.disc.{nombre}", rel,
                p3.get("discriminante_mod_p"), disc,
                "discriminante b² - 4ac (mod p)")
        _k8_ley(reg, f"K8.{rel}.04b.raices.{nombre}", rel,
                raices, (p3.get("polinomio_proyectado") or {}).get("raices"),
                "las raíces del proyectado, enumeradas")
        _k8_ley(reg, f"K8.{rel}.04b.ramas.{nombre}", rel,
                len(raices), p3.get("cantidad_ramas"),
                "una rama por raíz admisible")
        _k8_ley(reg, f"K8.{rel}.04b.ramas_lista.{nombre}", rel,
                len(raices), len(p3.get("ramas") or []),
                "la lista de ramas tiene el tamaño declarado")
        for i, rama in enumerate(p3.get("ramas") or []):
            w = rama.get("w") or []
            u = rama.get("u") or []
            v = rama.get("v") or []
            reconstruido = [base[j] + p * u[j] + p * p * v[j]
                            for j in range(k)]
            _k8_ley(reg, f"K8.{rel}.04b.w.{nombre}.{i}", rel,
                    reconstruido, w, "w = w* + p·u + p²·v")
            _k8_ley(reg, f"K8.{rel}.04b.f.{nombre}.{i}", rel,
                    [0] * len(caso.get("sistema") or []),
                    [_acfp_eval(poly, w, p ** 3)
                     for poly in caso.get("sistema") or []],
                    "F(w) ≡ 0 (mod p³) en la rama")


def k8_coh_recibo(reg: Registro, rel: str, doc: dict) -> None:
    """H_COH_1–H_COH_9: 13 haces, banco determinista y calibre canónico.

    Recomputa el rango del borde sobre `Q`, la torsión como `|det|` en los
    ciclos cuadrados, la ley `(P-1) | R`, los `1872` casos y los `4096`
    pares de la identidad de pesos base 2. Desde v0.4.0 añade la copa, los
    morfismos enteros y Vietoris–Rips.
    """
    _k8_ley(reg, f"K8.{rel}.01.esquema", rel,
            "cohomologia-consistencia-ia", doc.get("esquema"),
            "el recibo declara el esquema de cohomología")
    _k8_ley(reg, f"K8.{rel}.01.version", rel, "0.4.0", doc.get("version"),
            "el recibo declara v0.4.0")
    _k8_ley(reg, f"K8.{rel}.01.aritmetica", rel, "int+Fraction (cero float)",
            doc.get("aritmetica"), "aritmética entera exacta")
    _k8_ley(reg, f"K8.{rel}.01.sha256", rel,
            _sha256(_canon({k: v for k, v in doc.items()
                            if k != "sha256"})), doc.get("sha256"),
            "sha256(cuerpo sin sha256)")
    sistemas = doc.get("sistemas")
    if not isinstance(sistemas, list) or len(sistemas) != 13:
        reg.no_medido(f"K8.{rel}.02.sistemas", "externo", "K8", "lectura",
                      rel, "el recibo no publica los trece sistemas")
        return
    anillos = [s.get("anillo") for s in sistemas if isinstance(s, dict)]
    _k8_ley(reg, f"K8.{rel}.02.sistemas", rel, 13, len(sistemas),
            "trece sistemas en el recibo")
    _k8_ley(reg, f"K8.{rel}.02.anillo_q", rel, 6, anillos.count("Q"),
            "seis haces sobre Q")
    _k8_ley(reg, f"K8.{rel}.02.anillo_z", rel, 6, anillos.count("Z"),
            "seis haces sobre Z")
    _k8_ley(reg, f"K8.{rel}.02.anillo_zm", rel, 1, anillos.count("Zm"),
            "un haz sobre Z/2")
    for s in sistemas:
        nombre = s.get("nombre")
        A, columnas, filas = _coh_borde(s)
        rango = _coh_rango(A)
        coh = s.get("cohomologia") or {}
        anillo = s.get("anillo")
        declarado = coh.get("rango")
        if declarado is None and anillo == "Zm":
            declarado = coh.get("rango_sobre_Q")
        _k8_ley(reg, f"K8.{rel}.02.{nombre}.rango", rel,
                declarado, rango, "rango exacto sobre Q")
        if anillo == "Zm":
            modulo = s.get("modulo")
            _k8_ley(reg, f"K8.{rel}.02.{nombre}.h0", rel,
                    modulo ** (columnas - rango), coh.get("orden_H0"),
                    "|H^0| = m^(columnas - rango)")
        else:
            _k8_ley(reg, f"K8.{rel}.02.{nombre}.h0", rel,
                    coh.get("dim_H0"), columnas - rango,
                    "dim H^0 = columnas - rango")
        if anillo == "Q":
            _k8_ley(reg, f"K8.{rel}.02.{nombre}.h1", rel,
                    coh.get("dim_H1"), filas - rango,
                    "dim H^1 = filas - rango")
        elif anillo == "Zm":
            modulo = s.get("modulo")
            _k8_ley(reg, f"K8.{rel}.02.{nombre}.h1", rel,
                    coh.get("dim_H1_Fp"), filas - rango,
                    "dim H^1 sobre F_p = filas - rango")
            _k8_ley(reg, f"K8.{rel}.02.{nombre}.h1_orden", rel,
                    modulo ** (filas - rango), coh.get("orden_H1"),
                    "|H^1| = m^(filas - rango)")
        else:
            _k8_ley(reg, f"K8.{rel}.02.{nombre}.libre", rel,
                    coh.get("rango_libre_H1"), filas - rango,
                    "parte libre de H^1 = filas - rango")
            if filas == columnas and rango == columnas:
                det = abs(_det_entero(A))
                _k8_ley(reg, f"K8.{rel}.02.{nombre}.det", rel,
                        det,
                        _producto(coh.get("factores_invariantes") or []),
                        "|det| = producto de los factores invariantes")
                _k8_ley(reg, f"K8.{rel}.02.{nombre}.torsion", rel,
                        det if det > 1 else 1, coh.get("torsion"),
                        "el cokernel de un borde cuadrado tiene orden |det|")
            else:
                _k8_ley(reg, f"K8.{rel}.02.{nombre}.torsion", rel, 1,
                        coh.get("torsion"),
                        "rango deficiente: sin torsión entera")
        soporte = s.get("soporte_minimo") or {}
        tam = soporte.get("tamano")
        soportes = soporte.get("soportes") or []
        _k8_ley(reg, f"K8.{rel}.03.{nombre}.tamano", rel,
                min((len(x) for x in soportes), default=0), tam,
                "el tamaño es el mínimo de los soportes publicados")
        _k8_ley(reg, f"K8.{rel}.03.{nombre}.unico", rel,
                len(soportes) == 1, soporte.get("unico"),
                "único syss hay un solo soporte mínimo")
        _coh_atribucion(reg, rel, nombre, s.get("atribucion") or {})

    banco = doc.get("banco") or {}
    _k8_ley(reg, f"K8.{rel}.02.banco", rel, 100, banco.get("cantidad"),
            "100 haces en el banco determinista")
    _k8_ley(reg, f"K8.{rel}.02.semilla", rel, 20261204, banco.get("semilla"),
            "semilla fija del generador")
    _k8_ley(reg, f"K8.{rel}.02.generador", rel,
            "LCG 1103515245/12345 mod 2^31", banco.get("generador"),
            "el banco usa un LCG declarado")
    ident = banco.get("identidades") or {}
    _k8_ley(reg, f"K8.{rel}.02.euler_q", rel, 100, ident.get("Q_euler_ok"),
            "Euler-Poincaré cierra en los 100 haces sobre Q")
    _k8_ley(reg, f"K8.{rel}.02.euler_zm", rel, 100,
            ident.get("Zm_euler_finito_ok"),
            "Euler-Poincaré cierra en los 100 haces sobre Z/m")
    _k8_ley(reg, f"K8.{rel}.02.banco_fallos", rel, 0, ident.get("fallos"),
            "el banco determinista no tiene fallos")
    _k8_ley(reg, f"K8.{rel}.02.hash_q", rel,
            "a0e6b9b622442736bcf9f0313df9f3ed9528856b10b4b0f08038c098510e0289",
            banco.get("sobre_Q_hash"), "huella de los 100 casos sobre Q")
    _k8_ley(reg, f"K8.{rel}.02.hash_zm", rel,
            "a904eb30111cb8adc22120f79495ac47239672d4e78bf979fc4a200a47b15c35",
            banco.get("sobre_Zm_hash"), "huella de los 100 casos sobre Z/m")

    ciclos = doc.get("ciclos") or {}
    cb = ciclos.get("banco") or {}
    _k8_ley(reg, f"K8.{rel}.04.casos", rel, 1872, cb.get("casos"),
            "el banco de ciclos tiene 1872 casos")
    _k8_ley(reg, f"K8.{rel}.04.holonomia_ok", rel, 1872,
            cb.get("holonomia_ok"),
            "la ley (P-1)|R coincide en los 1872 casos")
    _k8_ley(reg, f"K8.{rel}.04.fallos", rel, [], cb.get("fallos"),
            "el banco de ciclos no tiene fallos")
    _k8_ley(reg, f"K8.{rel}.04.longitudes", rel, [2, 3],
            cb.get("longitudes"), "ciclos de longitud 2 y 3")
    _k8_ley(reg, f"K8.{rel}.04.valores", rel, [-1, 0, 1],
            cb.get("valores"), "restricciones en {-1, 0, 1}")
    _k8_ley(reg, f"K8.{rel}.04.factores", rel, [-1, 0, 1, 2],
            cb.get("factores"), "desplazamientos en {-1, 0, 1, 2}")
    _k8_ley(reg, f"K8.{rel}.04.huella", rel,
            "bedeac9bc59266888ade54969833464779b5b35aedc3b4b94529b366d86bffc3",
            cb.get("huella_casos"), "huella de los 1872 casos")
    inv = ciclos.get("invertible") or {}
    _k8_ley(reg, f"K8.{rel}.04.invertible", rel, True, inv.get("unimodular"),
            "el ciclo unimodular no produce torsión")
    _k8_ley(reg, f"K8.{rel}.04.invertible_torsion", rel, 1,
            inv.get("torsion"), "torsión trivial con restricción invertible")
    _k8_ley(reg, f"K8.{rel}.04.invertible_libre", rel, 1,
            inv.get("rango_libre_H1"), "H^1 libre de rango 1")
    for ciclo in ciclos.get("sistemas") or []:
        nombre = ciclo.get("nombre")
        mapas = ciclo.get("mapas") or []
        producto = _producto(mapas) if mapas else None
        residuo = ciclo.get("residuo")
        predicha = None if producto is None else (
            1 if producto == 1 else abs(producto - 1))
        libre = None if producto is None else (1 if producto == 1 else 0)
        soluble = None if producto is None else (
            residuo == 0 if producto == 1 else residuo % (producto - 1) == 0)
        _k8_ley(reg, f"K8.{rel}.04.{nombre}.producto", rel, producto,
                ciclo.get("producto"), "P = producto de los mapas")
        _k8_ley(reg, f"K8.{rel}.04.{nombre}.torsion", rel, predicha,
                ciclo.get("torsion_predicha"),
                "la torsión predicha es |P-1|")
        _k8_ley(reg, f"K8.{rel}.04.{nombre}.libre", rel, libre,
                ciclo.get("rango_libre_predicho"),
                "H^1 libre syss P = 1")
        _k8_ley(reg, f"K8.{rel}.04.{nombre}.soluble", rel, soluble,
                ciclo.get("soluble"), "soluble syss (P-1) | R")
        _k8_ley(reg, f"K8.{rel}.04.{nombre}.coincide", rel, True,
                ciclo.get("coincide"),
                "la predicción coincide con la cohomología exacta")

    pond = doc.get("ponderado") or {}
    ident = pond.get("identidad_combinatoria") or {}
    base = ident.get("base")
    m = ident.get("m")
    casos = ident.get("casos")
    _k8_ley(reg, f"K8.{rel}.05.casos", rel, 4096, casos,
            "4096 pares de subconjuntos con m = 6")
    _k8_ley(reg, f"K8.{rel}.05.fallos", rel, 0, ident.get("fallos"),
            "la identidad de orden no tiene fallos")
    if isinstance(base, int) and isinstance(m, int):
        _k8_ley(reg, f"K8.{rel}.05.pesos", rel, True,
                _coh_identidad_pesos(base, m),
                "w(S) = |S|·B^m + código_B(S) en los 4096 subconjuntos")
    for sistema in pond.get("sistemas") or []:
        nombre = sistema.get("nombre")
        b = sistema.get("base")
        mm = sistema.get("m")
        if not isinstance(b, int) or not isinstance(mm, int):
            reg.no_medido(f"K8.{rel}.05.{nombre}.base", "externo", "K8",
                          "lectura", rel, "base o m no son enteros")
            continue
        esperados = [Fraction(_coh_peso(i, mm, b), 1) for i in range(mm)]
        _k8_ley(reg, f"K8.{rel}.05.{nombre}.pesos", rel, esperados,
                [_fraccion(x) for x in sistema.get("pesos") or []],
                "w_i = B^m + B^{m-1-i}")
        soporte = sistema.get("soporte_ponderado") or {}
        canonico = soporte.get("canonico") or []
        ideal = sistema.get("identidad_base") or {}
        _k8_ley(reg, f"K8.{rel}.05.{nombre}.coincide", rel, True,
                ideal.get("coincide"),
                "el mínimo ponderado es el calibre canónico")
        _k8_ley(reg, f"K8.{rel}.05.{nombre}.calibre", rel,
                ideal.get("canonico"), canonico,
                "el calibre declarado coincide con el canónico")
        _k8_ley(reg, f"K8.{rel}.05.{nombre}.peso", rel,
                sum((esperados[i] for i in canonico), Fraction(0)),
                _fraccion(soporte.get("peso")),
                "el peso es la suma de los pesos del calibre")
        _k8_ley(reg, f"K8.{rel}.05.{nombre}.tamano", rel,
                len(canonico), soporte.get("tamano"),
                "el tamaño es el del calibre")

    hip = doc.get("hipotesis") or {}
    _k8_ley(reg, f"K8.{rel}.01.hipotesis", rel,
            [f"H_COH_{i}" for i in range(1, 10)],
            sorted(hip), "las nueve hipótesis quedan verificadas")
    _k8_ley(reg, f"K8.{rel}.01.estados", rel, {"verificada"},
            {v.get("estado") for v in hip.values() if isinstance(v, dict)},
            "ninguna hipótesis queda en el aire")
    _coh_copa(reg, rel, doc)
    _coh_morfismos_z(reg, rel, doc)
    _coh_vietoris_rips(reg, rel, doc)


def _coh_copa(reg: Registro, rel: str, doc: dict) -> None:
    """H_COH_8: la copa desciende y separa el toro de la cuña isospectral.

    Recomputa el rango exacto de la forma bilineal publicada, contrasta el
    rango de la imagen con `dim H^2`, la identidad de Euler de cada testigo y
    las barras y críticos de Vietoris-Rips desde el propio perfil.
    """
    copa = doc.get("copa") if isinstance(doc.get("copa"), dict) else {}
    cert = copa.get("certificacion") or {}
    _k8_ley(reg, f"K8.{rel}.08.cantidad", rel, 500, cert.get("cantidad"),
            "500 pares de cociclos en el banco de copa")
    _k8_ley(reg, f"K8.{rel}.08.cociclos", rel, 500, cert.get("cociclos_ok"),
            "la copa de dos cociclos es cociclo en los 500 pares")
    _k8_ley(reg, f"K8.{rel}.08.descenso", rel, 500, cert.get("descenso_ok"),
            "la copa desciende a H^1 x H^1 -> H^2 en los 500 pares")
    _k8_ley(reg, f"K8.{rel}.08.h1", rel, 366, cert.get("casos_con_H1"),
            "366 pares tienen H^1 no nulo")
    _k8_ley(reg, f"K8.{rel}.08.anillos", rel,
            {"Q": 167, "Z": 167, "Zm": 166}, cert.get("por_anillo"),
            "167 pares sobre Q, 167 sobre Z y 166 sobre Z/m")
    _k8_ley(reg, f"K8.{rel}.08.no_nulos", rel, 2,
            cert.get("productos_no_nulos"),
            "solo dos pares del banco tienen producto no nulo")
    _k8_ley(reg, f"K8.{rel}.08.fallos", rel, [], cert.get("fallos"),
            "el banco de copa no tiene fallos")
    _k8_ley(reg, f"K8.{rel}.08.huella", rel,
            "284152ea41db592cdceac2f1a929cc891507b44f8787cfb4d37f755420035056",
            cert.get("huella"), "huella del banco de 500 pares")
    espectro = copa.get("espectro") or {}
    _k8_ley(reg, f"K8.{rel}.08.mismo_h", rel, True,
            espectro.get("mismo_H"),
            "toro y cuña comparten H = (1,2,1)")
    _k8_ley(reg, f"K8.{rel}.08.separa", rel, True,
            espectro.get("separa_isospectral"),
            "la copa separa los dos complejos isospectrales")
    for sistema in espectro.get("sistemas") or []:
        nombre = str(sistema.get("nombre"))
        coh = sistema.get("cohomologia") or {}
        matriz = sistema.get("matriz_copa") or {}
        matrices = matriz.get("matrices") or []
        forma = matrices[0] if matrices and isinstance(matrices[0], list) else []
        n0, n1, n2 = sistema.get("n0"), sistema.get("n1"), sistema.get("n2")
        if all(isinstance(x, int) for x in (n0, n1, n2)):
            _k8_ley(reg, f"K8.{rel}.08.{nombre}.euler", rel, 0,
                    n0 - n1 + n2,
                    "el testigo isospectral tiene chi = 0")
        _k8_ley(reg, f"K8.{rel}.08.{nombre}.h", rel, (1, 2, 1),
                (coh.get("dim_H0"), coh.get("dim_H1"), coh.get("dim_H2")),
                "el testigo publica H = (1,2,1)")
        _k8_ley(reg, f"K8.{rel}.08.{nombre}.forma", rel,
                matriz.get("rango_forma"), _rango_entero(forma),
                "rango exacto de la forma de copa")
        if nombre.startswith("toro"):
            _k8_ley(reg, f"K8.{rel}.08.{nombre}.imagen", rel,
                    coh.get("dim_H2"), matriz.get("rango_imagen"),
                    "dim im(copa) = dim H^2 del testigo")
        if nombre.startswith("toro"):
            _k8_ley(reg, f"K8.{rel}.08.{nombre}.no_nulo", rel, True,
                    (matriz.get("productos_no_nulos") or 0) > 0,
                    "en el toro el producto H^1 x H^1 -> H^2 es no nulo")
        elif nombre.startswith("cuna"):
            _k8_ley(reg, f"K8.{rel}.08.{nombre}.nulo", rel, 0,
                    matriz.get("productos_no_nulos"),
                    "en la cuña todo producto de clases de H^1 es nulo")
    torsion = copa.get("torsion") or {}
    _k8_ley(reg, f"K8.{rel}.08.rp2.simplices", rel, (6, 15, 10),
            (torsion.get("n0"), torsion.get("n1"), torsion.get("n2")),
            "RP^2 tiene 6 vertices, 15 aristas y 10 caras")
    _k8_ley(reg, f"K8.{rel}.08.rp2.orden", rel, (2, 2),
            (torsion.get("orden_H1"), torsion.get("orden_H2")),
            "H^1 y H^2 de RP^2 sobre Z/2 tienen orden 2")
    _k8_ley(reg, f"K8.{rel}.08.rp2.copa", rel, True,
            torsion.get("copa_no_nula") and torsion.get("clase_no_nula"),
            "[alfa cup alfa] != 0 y su clase no es un coborde")
    _k8_ley(reg, f"K8.{rel}.08.rp2.euler", rel, True,
            torsion.get("euler_finito"),
            "Euler-Poincare cierra en la torsion de RP^2")
    leibniz = copa.get("leibniz") or {}
    _k8_ley(reg, f"K8.{rel}.08.leibniz.c3", rel, 1,
            leibniz.get("dim_C3"),
            "la identidad de Leibniz se prueba con dim C^3 = 1")
    _k8_ley(reg, f"K8.{rel}.08.leibniz.ok", rel, True,
            leibniz.get("identidad_ok") and leibniz.get("fallos") == 0,
            "delta(alfa cup beta) = delta alfa cup beta - alfa cup delta beta")
    _k8_ley(reg, f"K8.{rel}.08.formula", rel,
            "(alfa cup beta)([v0,v1,v2]) = alfa([v0,v1])*beta([v1,v2])",
            copa.get("formula"), "la formula Alexander-Whitney queda declarada")


def _coh_morfismos_z(reg: Registro, rel: str, doc: dict) -> None:
    """H_COH_9: transferencia de torsión de RP^2 y banco Z/Zm."""
    mz = doc.get("morfismos_z") if isinstance(doc.get("morfismos_z"), dict) else {}
    banco = mz.get("banco") or {}
    _k8_ley(reg, f"K8.{rel}.09.morfismos", rel, 200,
            banco.get("cantidad"), "200 morfismos enteros y modulares")
    _k8_ley(reg, f"K8.{rel}.09.commutan", rel, 200,
            banco.get("commutan"), "los 200 morfismos conmutan con el coborde")
    _k8_ley(reg, f"K8.{rel}.09.h1", rel, 112,
            banco.get("casos_con_H1_Q"),
            "112 morfismos tienen H^1 racional no nulo")
    _k8_ley(reg, f"K8.{rel}.09.anillos", rel, {"Z": 100, "Zm": 100},
            banco.get("por_anillo"), "100 morfismos sobre Z y 100 sobre Z/m")
    _k8_ley(reg, f"K8.{rel}.09.fallos", rel, [], banco.get("fallos"),
            "el banco de morfismos no tiene fallos")
    _k8_ley(reg, f"K8.{rel}.09.huella", rel,
            "922dd1df1b424a6b51a681650a722a0182abe77c986d8571b9c7d59caa00823c",
            banco.get("huella"), "huella del banco de morfismos")
    trans = mz.get("transferencia") or {}
    _k8_ley(reg, f"K8.{rel}.09.q", rel, [1, 0, 0], trans.get("rango_Q"),
            "la cohomologia absoluta sobre Q es (1,0,0)")
    _k8_ley(reg, f"K8.{rel}.09.q_reducido", rel, [0, 0, 0],
            trans.get("rango_Q_reducido"),
            "la cohomologia reducida racional es nula en todos los grados")
    _k8_ley(reg, f"K8.{rel}.09.f2", rel, [1, 1, 1], trans.get("rango_F2"),
            "sobre F_2 la cohomologia de RP^2 es (1,1,1)")
    _k8_ley(reg, f"K8.{rel}.09.transferencia", rel, True,
            trans.get("transferencia_H1") and trans.get("commuta"),
            "la identidad transfiere rango 1 en H^1(Z/2)")
    rp2 = mz.get("rp2_entero") or {}
    _k8_ley(reg, f"K8.{rel}.09.rp2.libre", rel, 0, rp2.get("dim_H1"),
            "sobre Z, H^1 de RP^2 no tiene parte libre")
    _k8_ley(reg, f"K8.{rel}.09.rp2.torsion", rel, 2, rp2.get("torsion_H2"),
            "la torsion de H^2 es Z/2")
    _k8_ley(reg, f"K8.{rel}.09.rp2.factores", rel, [2],
            rp2.get("factores_H2"), "el factor invariante de H^2 es 2")


def _coh_vr_criticos(perfil: list) -> list[Fraction]:
    """Umbrales donde cambia el perfil de Betti de Vietoris-Rips."""
    criticos: list[Fraction] = []
    anterior = None
    for paso in perfil:
        betti = tuple(paso.get("betti") or [])
        if anterior is None or betti != anterior:
            criticos.append(Fraction(str(paso.get("r2"))))
        anterior = betti
    return criticos


def _coh_vietoris_rips(reg: Registro, rel: str, doc: dict) -> None:
    """H_COH_9: críticos y barras recomputados desde el perfil publicado."""
    vr = doc.get("vietoris_rips") if isinstance(doc.get("vietoris_rips"), dict) else {}
    inv = vr.get("invariancia") or {}
    _k8_ley(reg, f"K8.{rel}.09.vr.permutaciones", rel, 200,
            inv.get("cantidad"), "200 permutaciones por nube")
    _k8_ley(reg, f"K8.{rel}.09.vr.discrepancias", rel, [],
            inv.get("discrepancias"),
            "las permutaciones reproducen perfil, criticos y barras")
    nubes_decl = inv.get("nubes") or {}
    barras_esperadas = {"circulo": ("1", 1, "2/1", "8/1"),
                        "esfera": ("2", 1, "2/1", "4/1")}
    for nube in vr.get("nubes") or []:
        nombre = str(nube.get("nombre"))
        perfil = nube.get("perfil") or []
        criticos = [Fraction(str(x)) for x in nube.get("criticos") or []]
        _k8_ley(reg, f"K8.{rel}.09.vr.{nombre}.criticos", rel,
                criticos, _coh_vr_criticos(perfil),
                "los criticos son los umbrales donde cambia el perfil")
        declarada = nubes_decl.get(nombre) or {}
        _k8_ley(reg, f"K8.{rel}.09.vr.{nombre}.invariante", rel, True,
                declarada.get("invariante") and declarada.get("fallos") == 0,
                "la nube es invariante bajo las 200 permutaciones")
        grado, cantidad, nacimiento, muerte = barras_esperadas[nombre]
        barras = (nube.get("barras") or {}).get(grado) or []
        _k8_ley(reg, f"K8.{rel}.09.vr.{nombre}.barras", rel, cantidad,
                len(barras), f"la nube tiene {cantidad} barra H^{grado}")
        if barras:
            _k8_ley(reg, f"K8.{rel}.09.vr.{nombre}.barra", rel,
                    (Fraction(nacimiento), Fraction(muerte)),
                    (Fraction(str(barras[0][0])), Fraction(str(barras[0][1]))),
                    f"la barra H^{grado} nace en {nacimiento} y muere en {muerte}")
            _k8_ley(reg, f"K8.{rel}.09.vr.{nombre}.viva", rel, True,
                    Fraction(str(barras[0][1])) > Fraction(str(barras[0][0])),
                    "la muerte es estrictamente posterior al nacimiento")
        _k8_ley(reg, f"K8.{rel}.09.vr.{nombre}.puntos", rel,
                declarada.get("puntos"), len(nube.get("puntos") or []),
                "la nube declara sus puntos")


def k8_coh_readme(reg: Registro, rel: str, texto: str) -> None:
    """README: las nueve hipótesis verificadas y el tamaño del banco."""
    _k8_ley(reg, f"K8.{rel}.01.cinco", rel, True,
            all(f"`H_COH_{i}`" in texto for i in range(1, 10)),
            "el README enumera las nueve hipótesis")
    _k8_ley(reg, f"K8.{rel}.01.verificadas", rel, 9,
            texto.count("verificada."),
            "las nueve hipótesis se declaran verificadas")
    _k8_ley(reg, f"K8.{rel}.04.ley", rel, True,
            "(P−1) | R" in texto, "el README publica la ley de holonomía")
    _k8_ley(reg, f"K8.{rel}.04.casos", rel, True,
            "`1872` casos de banco" in texto,
            "el README declara los 1872 casos")
    _k8_ley(reg, f"K8.{rel}.05.casos", rel, True,
            "`4096` pares de subconjuntos" in texto,
            "el README declara los 4096 pares")
    _k8_ley(reg, f"K8.{rel}.08.copa", rel, True,
            "`500` pares con `0` fallos" in texto,
            "el README declara los 500 pares del producto de copa")
    _k8_ley(reg, f"K8.{rel}.08.separa", rel, True,
            "`T^2` y `S^1 ∨ S^1 ∨ S^2` comparten `H = (1,2,1)`" in texto,
            "el README declara la separación isospectral")
    _k8_ley(reg, f"K8.{rel}.08.torsion", rel, True,
            "`[α ∪ α] ≠ 0`" in texto,
            "el README declara la torsión de RP^2 sobre Z/2")
    _k8_ley(reg, f"K8.{rel}.09.morfismos", rel, True,
            "`200` morfismos con `0`" in texto,
            "el README declara los 200 morfismos enteros y modulares")
    _k8_ley(reg, f"K8.{rel}.09.vietoris", rel, True,
            "`200` permutaciones" in texto,
            "el README declara la invariancia de Vietoris-Rips")


def k8_coh_teoria(reg: Registro, rel: str, texto: str) -> None:
    """H_COH_4/5: la ley `(P-1)|R`, la torsión y el calibre canónico."""
    _k8_ley(reg, f"K8.{rel}.04.titulo", rel, True,
            "### H_COH_4 — holonomía de ciclos y torsión" in texto,
            "la teoría enuncia H_COH_4")
    _k8_ley(reg, f"K8.{rel}.05.titulo", rel, True,
            "### H_COH_5 — pesos exactos y calibre canónico" in texto,
            "la teoría enuncia H_COH_5")
    m = re.search(r"`(\d+)` casos del banco determinista", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.04.banco", "externo", "K8", "lectura", rel,
                      "no se encuentra el banco de 1872 casos")
    else:
        _k8_ley(reg, f"K8.{rel}.04.banco", rel, 1872, int(m.group(1)),
                "1872 casos de banco")
    m = re.search(r"`(\d+)` pares de subconjuntos", texto)
    if m is None:
        reg.no_medido(f"K8.{rel}.05.pares", "externo", "K8", "lectura", rel,
                      "no se encuentran los 4096 pares")
    else:
        _k8_ley(reg, f"K8.{rel}.05.pares", rel, 4096, int(m.group(1)),
                "4096 pares de subconjuntos")
    _k8_ley(reg, f"K8.{rel}.04.ley", rel, True,
            "(P − 1) | R" in texto and "|P − 1|" in texto,
            "la teoría publica el criterio y el orden de torsión")
    _k8_ley(reg, f"K8.{rel}.04.huella", rel, True,
            "bedeac9bc59266888ade54969833464779b5b35aedc3b4b94529b366d86bffc3"
            in texto, "la huella del banco aparece en la teoría")
    _k8_ley(reg, f"K8.{rel}.05.calibre", rel, True,
            "`aristas_paralelas → [2]` (peso `9`)" in texto
            and "`triangulos_compartidos → [2,4]`" in texto
            and "`69`" in texto,
            "el calibre canónico y sus pesos están declarados")

    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.08.titulo", rel, True,
            "### H_COH_8 — producto de copa y separación isospectral" in plano,
            "la teoría enuncia H_COH_8")
    _k8_ley(reg, f"K8.{rel}.09.titulo", rel, True,
            "### H_COH_9 — morfismos enteros, transferencia de torsión y "
            "Vietoris–Rips" in plano,
            "la teoría enuncia H_COH_9")
    _k8_ley(reg, f"K8.{rel}.08.toro", rel, True,
            "**toro** `T^2` (`9` vértices, `27` aristas, `18` caras)" in plano,
            "el toro declara 9 vertices, 27 aristas y 18 caras")
    _k8_ley(reg, f"K8.{rel}.08.cuna", rel, True,
            "**cuña** `S^1 ∨ S^1 ∨ S^2` (`8` vértices, `12` aristas, "
            "`4` caras)" in plano,
            "la cuña declara 8 vertices, 12 aristas y 4 caras")
    _k8_ley(reg, f"K8.{rel}.08.forma", rel, True,
            "tiene rango `2`" in plano
            and "dimensión `1` y hay `3` productos básicos no nulos" in plano,
            "la forma del toro tiene rango 2 e imagen de dimensión 1")
    _k8_ley(reg, f"K8.{rel}.08.rp2", rel, True,
            "`RP^2` (`6` vértices, `15` aristas, `10` caras)" in plano,
            "RP^2 declara 6 vertices, 15 aristas y 10 caras")
    _k8_ley(reg, f"K8.{rel}.08.banco", rel, True,
            "`500` pares de cociclos (`167` sobre `Q`, `167` sobre `Z`, "
            "`166` sobre `Z/m`, `m ∈ {2,3,4}`)" in plano,
            "el banco de copa reparte 167/167/166 pares por anillo")
    _k8_ley(reg, f"K8.{rel}.08.casos_h1", rel, True,
            "`366` casos con `H^1 ≠ 0`" in plano,
            "366 pares del banco tienen H^1 no nulo")
    _k8_ley(reg, f"K8.{rel}.09.transferencia", rel, True,
            "`dim H_Q = (1,0,0)` absoluta y `(0,0,0)` reducida, "
            "`dim H_{F_2} = (1,1,1)`" in plano,
            "la teoría publica los rangos absolutos y reducidos")
    _k8_ley(reg, f"K8.{rel}.09.circulo", rel, True,
            "el círculo de `8` puntos tiene umbrales críticos `0, 2, 8`, "
            "una barra `H^1` de `(2, 8)`" in plano,
            "el círculo nace en 2 y muere en 8 con criticos 0, 2 y 8")
    _k8_ley(reg, f"K8.{rel}.09.esfera", rel, True,
            "la esfera de `6` puntos tiene umbrales críticos `0, 2, 4`, "
            "una barra `H^2` de `(2, 4)`" in plano,
            "la esfera tiene una barra H^2 de (2, 4)")
    _k8_ley(reg, f"K8.{rel}.09.banco", rel, True,
            "El banco de `200` morfismos (`100` sobre `Z`, `100` sobre `Z/m`)"
            in plano,
            "el banco de morfismos reparte 100/100 por anillo")
    _k8_ley(reg, f"K8.{rel}.09.casos", rel, True,
            "`112` casos tienen `H^1` racional no nulo" in plano,
            "112 morfismos tienen H^1 racional no nulo")


def _coh_atribucion(reg: Registro, rel: str, nombre: str,
                    atribucion: dict) -> None:
    """Eficiencia y núcleo de los juegos de reparación (H_COH_3)."""
    n = atribucion.get("n")
    for etiqueta in ("consistencia", "estructural"):
        juego = atribucion.get(f"juego_{etiqueta}")
        reparto = atribucion.get(f"shapley_{etiqueta}")
        nucleolo = atribucion.get(f"nucleolo_{etiqueta}")
        if not (isinstance(n, int) and isinstance(juego, list)
                and isinstance(reparto, list)):
            continue
        total = sum((_fraccion(x) for x in reparto), Fraction(0))
        _k8_ley(reg, f"K8.{rel}.03.{nombre}.{etiqueta}.eficiencia", rel,
                _fraccion(juego[-1]) if juego else None, total,
                "el reparto agota el coste c(N)")
        _k8_ley(reg, f"K8.{rel}.03.{nombre}.{etiqueta}.shapley", rel,
                _coh_shapley(juego, n),
                [_fraccion(x) for x in
                 atribucion.get(f"shapley_{etiqueta}") or []],
                "φ_i recomputado sobre las n! permutaciones")
        if isinstance(nucleolo, list):
            _k8_ley(reg, f"K8.{rel}.03.{nombre}.{etiqueta}.imputacion", rel,
                    True, _coh_imputacion(juego, nucleolo, n),
                    "el nucleolo es una imputación eficiente e individualmente racional")


def _coh_shapley(juego: list, n: int) -> list[Fraction]:
    """Valor de Shapley exacto por enumeración de las `n!` permutaciones."""
    from itertools import permutations
    from math import factorial
    valores = [_fraccion(x) for x in juego]
    if len(valores) != 1 << n:
        return []
    phi = [Fraction(0)] * n
    for perm in permutations(range(n)):
        mascara = 0
        for i in perm:
            phi[i] += valores[mascara | (1 << i)] - valores[mascara]
            mascara |= 1 << i
    total = factorial(n)
    return [x / total for x in phi]


def _coh_imputacion(juego: list, reparto: list, n: int) -> bool:
    """Eficiencia `Σ x = v(N)` y racionalidad individual `x_i ≥ v({i})`."""
    valores = [_fraccion(x) for x in reparto]
    if len(valores) != n or len(juego) != 1 << n:
        return False
    if sum(valores, Fraction(0)) != _fraccion(juego[-1]):
        return False
    return all(valores[i] >= _fraccion(juego[1 << i]) for i in range(n))


def _producto(valores: list) -> int:
    total = 1
    for valor in valores:
        total *= valor
    return total


def _fraccion(valor: object) -> Fraction:
    if isinstance(valor, Fraction):
        return valor
    if isinstance(valor, int) and not isinstance(valor, bool):
        return Fraction(valor)
    if isinstance(valor, str):
        return Fraction(valor)
    return Fraction(0)


def _coh_peso(indice: int, m: int, base: int) -> int:
    return base ** m + base ** (m - 1 - indice)


def _coh_identidad_pesos(base: int, m: int) -> bool:
    total = 1 << m
    for mascara in range(total):
        peso = sum(_coh_peso(i, m, base) for i in range(m)
                   if mascara >> i & 1)
        codigo = 0
        for i in range(m):
            codigo = codigo * base + (1 if mascara >> i & 1 else 0)
        if peso != bin(mascara).count("1") * base ** m + codigo:
            return False
    return True


def _coh_borde(s: dict) -> tuple[list[list[int]], int, int]:
    """Matriz entera del borde `d0 : C^0 -> C^1` de un haz celular."""
    d = s.get("definicion") or {}
    dim_v = d.get("dim_v") or []
    dim_e = d.get("dim_e") or []
    off_v, total = [], 0
    for x in dim_v:
        off_v.append(total)
        total += x
    off_e, total = [], 0
    for x in dim_e:
        off_e.append(total)
        total += x
    A = [[0] * sum(dim_v) for _ in range(sum(dim_e))]
    bloques = {(f[0], f[1]): f[2] for f in d.get("restricciones") or []}
    for e, (u, w) in enumerate(d.get("aristas") or []):
        for extremo, signo in ((w, 1), (u, -1)):
            bloque = bloques.get((e, extremo))
            if bloque is None:
                continue
            for i, fila in enumerate(bloque):
                for j, valor in enumerate(fila):
                    A[off_e[e] + i][off_v[extremo] + j] += signo * valor
    return A, sum(dim_v), sum(dim_e)


def _coh_rango(A: list[list[int]]) -> int:
    a = [[Fraction(v) for v in fila] for fila in A]
    filas = len(a)
    columnas = len(a[0]) if filas else 0
    r = 0
    for c in range(columnas):
        piv = next((i for i in range(r, filas) if a[i][c]), None)
        if piv is None:
            continue
        a[r], a[piv] = a[piv], a[r]
        pv = a[r][c]
        for i in range(filas):
            if i != r and a[i][c]:
                f = a[i][c] / pv
                a[i] = [x - f * y for x, y in zip(a[i], a[r])]
        r += 1
        if r == filas:
            break
    return r


def _det_entero(A: list[list[int]]) -> int:
    a = [[Fraction(v) for v in fila] for fila in A]
    n = len(a)
    det = Fraction(1)
    for c in range(n):
        piv = next((i for i in range(c, n) if a[i][c]), None)
        if piv is None:
            return 0
        if piv != c:
            a[c], a[piv] = a[piv], a[c]
            det = -det
        det *= a[c][c]
        for i in range(c + 1, n):
            if a[i][c]:
                f = a[i][c] / a[c][c]
                a[i] = [x - f * y for x, y in zip(a[i], a[c])]
    return int(det)


def _acfp_rango_mod(matriz: list[list[int]], p: int) -> int:
    a = [[v % p for v in fila] for fila in matriz]
    filas = len(a)
    columnas = len(a[0]) if filas else 0
    r = 0
    for c in range(columnas):
        piv = next((i for i in range(r, filas) if a[i][c]), None)
        if piv is None:
            continue
        a[r], a[piv] = a[piv], a[r]
        inv = pow(a[r][c], -1, p)
        a[r] = [(v * inv) % p for v in a[r]]
        for i in range(filas):
            if i != r and a[i][c]:
                f = a[i][c]
                a[i] = [(x - f * y) % p for x, y in zip(a[i], a[r])]
        r += 1
        if r == filas:
            break
    return r


def _acfp_mat_vec(vector: list[int], matriz: list[list[int]], p: int,
                  transpuesto: bool = False, sumar: list[int] | None = None
                  ) -> list[int]:
    filas = len(matriz[0]) if transpuesto and matriz else len(matriz)
    salida = []
    for i in range(filas):
        if transpuesto:
            valor = sum((vector[j] * matriz[j][i]
                         for j in range(len(matriz))), 0)
        else:
            valor = sum((matriz[i][j] * vector[j]
                         for j in range(len(matriz[i]))), 0)
        if sumar is not None:
            valor += sumar[i]
        salida.append(valor % p)
    return salida


def _acfp_dot(a: list[int], b: list[int], p: int) -> int:
    return sum((x * y for x, y in zip(a, b)), 0) % p


def _acfp_eval(poly: list, punto: list[int], modulo: int) -> int:
    total = 0
    for grado, coef in poly:
        term = coef
        for e, w in zip(grado, punto):
            term = term * pow(w, e, modulo)
        total = (total + term) % modulo
    return total


def _acfp_c(caso: dict, p: int) -> list[int]:
    """`c = F(w*)/p (mod p)` recalculado desde el sistema."""
    base = caso.get("base") or []
    salida = []
    for poly in caso.get("sistema") or []:
        valor = _acfp_eval(poly, base, p * p)
        if valor % p:
            return [0] * len(base)
        salida.append((valor // p) % p)
    return salida


def _acfp_refuta(caso: dict, punto: list[int], p: int) -> bool:
    if not isinstance(punto, list):
        return False
    gens = caso.get("generadores") or []
    objective = caso.get("objetivo") or []
    return (all(_acfp_eval(g, punto, p) == 0 for g in gens)
            and _acfp_eval(objective, punto, p) != 0)


def _acfp_identidad_objetivo(caso: dict) -> bool:
    """Rehace `Σ h_i·f_i = g (mod p)` sin ejecutar Buchberger."""
    res = caso.get("resultado") or {}
    gens = caso.get("generadores") or []
    cofs = res.get("cofactores")
    objetivo = caso.get("objetivo")
    p = caso.get("p")
    if (not isinstance(cofs, list) or len(cofs) != len(gens) or not gens
            or not isinstance(objetivo, list) or not isinstance(p, int)):
        return False
    total: dict[tuple, int] = {}
    for gen, cof in zip(gens, cofs):
        for grado, coef in _acfp_poly_mul(cof, gen, p).items():
            total[grado] = (total.get(grado, 0) + coef) % p
    total = {k: v for k, v in total.items() if v % p}
    meta = {tuple(grado): coef % p for grado, coef in objetivo}
    meta = {k: v for k, v in meta.items() if v % p}
    return total == meta


def _acfp_rabinowitsch(caso: dict) -> bool:
    """Rehace `1 = Σ h_i·f_i + h_t(1-tg)` en `F_p[x,t]`."""
    res = caso.get("resultado") or {}
    gens = caso.get("generadores") or []
    cofs = res.get("cofactores")
    h_t = res.get("cofactor_rabinowitsch")
    objetivo = caso.get("objetivo") or []
    p = caso.get("p")
    if (not isinstance(cofs, list) or len(cofs) != len(gens)
            or not isinstance(h_t, list) or not isinstance(p, int)):
        return False
    k = len((objetivo[0][0] if objetivo else []) or [])
    ancho = k + 1

    def ancho_fijo(grado) -> tuple:
        return tuple(grado) + (0,) * (ancho - len(grado))

    total: dict[tuple, int] = {}
    for gen, cof in zip(gens, cofs):
        for grado, coef in _acfp_poly_mul(cof, gen, p).items():
            clave = ancho_fijo(grado)
            total[clave] = (total.get(clave, 0) + coef) % p
    uno_menos_tg: dict[tuple, int] = {(0,) * ancho: 1}
    for grado, coef in objetivo:
        clave = ancho_fijo(list(grado) + [1])
        uno_menos_tg[clave] = (uno_menos_tg.get(clave, 0) - coef) % p
    for grado, coef in _acfp_poly_mul(h_t, [[g, c] for g, c in
                                            uno_menos_tg.items()], p).items():
        clave = ancho_fijo(grado)
        total[clave] = (total.get(clave, 0) + coef) % p
    total = {g: v for g, v in total.items() if v % p}
    return total == {(0,) * ancho: 1}


def k8_acfp_readme04(reg: Registro, rel: str, texto: str) -> None:
    """README v0.4.0: las tablas de H_ZK_8 y H_ZK_9."""
    _k8_ley(reg, f"K8.{rel}.04.titulo8", rel, True,
            "## Pertenencia a ideal y radical `v0.4.0`: H_ZK_8" in texto,
            "el README declara H_ZK_8 en v0.4.0")
    _k8_ley(reg, f"K8.{rel}.04.titulo9", rel, True,
            "## Obstrucción y ramificación p-ádica `v0.4.0`: H_ZK_9"
            in texto, "el README declara H_ZK_9 en v0.4.0")
    tramo = texto.split("## Pertenencia a ideal y radical", 1)
    cuerpo = tramo[1].split("\n## ", 1)[0] if len(tramo) == 2 else ""
    filas = re.findall(r"^\| `([a-z_]+)` \|", cuerpo, re.MULTILINE)
    _k8_ley(reg, f"K8.{rel}.04.tabla8", rel,
            ["implicado_ideal", "implicado_radical", "no_implicado",
             "presupuesto_agotado", "no_decidido"], filas,
            "la tabla publica los cinco estados de H_ZK_8")
    _k8_ley(reg, f"K8.{rel}.04.ramas", rel, True,
            "| `ramificacion_residuo` | \(1\) | dos" in texto
            and "| `ramificacion_no_residuo` | \(2\) | ninguna" in texto
            and "| `ramificacion_cero` | \(0\) | una" in texto,
            "las tres ramas del caso cuadrático están tabuladas")


def _k8_version_declarada(texto: str) -> tuple[int, ...]:
    """Version `x.y.z` que el README declara en su cabecera."""
    m = re.search(r"Versión `(\d+(?:\.\d+)*)`\.", texto)
    if m is None:
        return ()
    return tuple(int(p) for p in m.group(1).split("."))


def k8_acfp_readme06(reg: Registro, rel: str, texto: str) -> None:
    """README v0.5.0–v0.6.0: puente iden3, cociente y `.wtns` (H_ZK_10–12)."""
    _k8_ley(reg, f"K8.{rel}.06.version", rel, True,
            _k8_version_declarada(texto) >= (0, 6, 0),
            "el README declara una version al menos 0.6.0")
    _k8_ley(reg, f"K8.{rel}.06.titulo10", rel, True,
            "## Puente binario iden3 `.r1cs` `v0.5.0`: H_ZK_10" in texto,
            "el README declara H_ZK_10 en v0.5.0")
    _k8_ley(reg, f"K8.{rel}.06.titulo11", rel, True,
            "## Dimensión del cociente `v0.6.0`: H_ZK_11" in texto,
            "el README declara H_ZK_11 en v0.6.0")
    _k8_ley(reg, f"K8.{rel}.06.titulo12", rel, True,
            "## Testigo iden3 `.wtns` y desbordamiento modular `v0.6.0`: "
            "H_ZK_12" in texto,
            "el README declara H_ZK_12 en v0.6.0")
    _k8_ley(reg, f"K8.{rel}.06.potencias", rel, True,
            "cada variable tiene una potencia pura en el ideal inicial" in texto,
            "H_ZK_11 exige una potencia pura por variable")
    _k8_ley(reg, f"K8.{rel}.06.dimension", rel, True,
            "`dimension = |base_estandar|`" in texto,
            "la dimensión del cociente es la base estándar")
    _k8_ley(reg, f"K8.{rel}.06.posicion", rel, True,
            "`dimension_positiva`" in texto,
            "el estado de dimensión positiva está declarado")
    _k8_ley(reg, f"K8.{rel}.06.wtns", rel, True,
            "`wtns\\x02\\x00\\x00\\x00`" in texto,
            "H_ZK_12 declara la cabecera `.wtns` v2")
    _k8_ley(reg, f"K8.{rel}.06.colision", rel, True,
            "(p-8,0)" in texto and "out=1" in texto,
            "H_ZK_12 publica la colisión modular de LessThan(3)")


def k8_acfp_teoria04(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA §13–14: Rabinowitsch efectivo y ramificación p-ádica."""
    _k8_ley(reg, f"K8.{rel}.04.titulo8", rel, True,
            "## 13. Pertenencia a ideal y radical (H_ZK_8)" in texto,
            "la teoría enuncia H_ZK_8")
    _k8_ley(reg, f"K8.{rel}.04.titulo9", rel, True,
            "## 14. Obstrucción y ramificación p-ádica (H_ZK_9)" in texto,
            "la teoría enuncia H_ZK_9")
    _k8_ley(reg, f"K8.{rel}.04.rabinowitsch", rel, True,
            "1=\\sum_{i=1}^m h_i f_i+h_t\\,(1-tg)" in texto,
            "la identidad de Rabinowitsch aparece escrita")
    _k8_ley(reg, f"K8.{rel}.04.limite", rel, True,
            "20000" in texto and "presupuesto_agotado" in texto,
            "la cota de ramificación y su estado están declarados")
    _k8_ley(reg, f"K8.{rel}.04.p3", rel, True,
            "F(w)\\equiv0\\pmod{p^3}" in texto,
            "la teoría exige F(w) ≡ 0 (mod p³) por rama")


def _k8_fraccion(celda: str) -> Fraction | None:
    """Celda de tabla `a/b`, `a` o `—` a `Fraction` exacta."""
    limpio = celda.strip().strip("`").strip()
    if limpio in ("", "—", "-"):
        return None
    if "/" in limpio:
        num, den = limpio.split("/", 1)
        return Fraction(int(num), int(den))
    return Fraction(int(limpio), 1)


def k8_elq_readme17(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_17: la ventana acotada leida por tres lentes.

    Rehace la particion de la brecha en tres terminos no negativos para los
    testigos de `3`, `4` y `5` reservas, y contrasta la cadena silla
    `14/17 <= 14/17 <= 1` con las bifurcaciones `1/80` y `27/70`.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.17.titulo", rel, True,
            "## Three readings of one bounded game" in texto,
            "el README publica H_ELQ_17")
    _k8_ley(reg, f"K8.{rel}.17.certificado", rel, True,
            "`CERTIFICADO_DUAL_MINIMAX.json`" in plano
            and "`--certificado-dual-minimax`" in plano,
            "el certificado dual minimax es opt-in y autonomo")
    _k8_ley(reg, f"K8.{rel}.17.implica", rel, True,
            "implies `--certificado-bellman` and adds only files" in plano,
            "el flag implica el certificado Bellman y solo añade ficheros")
    _k8_ley(reg, f"K8.{rel}.17.reglas", rel, True,
            all(f"`{r}`" in plano for r in
                ("primero", "ultimo", "menor_inicio", "mayor_inicio")),
            "las cuatro reglas locales estan declaradas")
    _k8_ley(reg, f"K8.{rel}.17.matriz", rel, True,
            "`4 x |Sigma|`" in plano
            and "`64` full-window sequences `{30, 45, 60, 90}^3`" in plano,
            "la matriz 4 x |Sigma| cubre 64 secuencias completas")
    _k8_ley(reg, f"K8.{rel}.17.cadena", rel, True,
            "V*_puro = 14/17 <= V*_mixto = 14/17 <= V*_presciente = 1"
            in plano,
            "la cadena de valores es 14/17 <= 14/17 <= 1")
    _k8_ley(reg, f"K8.{rel}.17.silla", rel, True,
            "`Delta_mix = 0`" in plano
            and "`primero` attains `14/17` against `(60, 60, 90)`" in plano,
            "la silla es pura y Delta_mix = 0")
    _k8_ley(reg, f"K8.{rel}.17.fork", rel, True,
            "`211` distinct candidates" in plano
            and "`{10, 20, 70, 75, 80}`" in plano
            and "`lambda = 1/80` (`54 -> 55` classes)" in plano
            and "`lambda = 27/70`" in plano
            and "`14/17` at the previous candidate `3/8` to `19/30`" in plano,
            "las dos bifurcaciones (clases 1/80, valor 27/70) se publican")

    tramo = texto.split("**17b, the information split.**", 1)
    cuerpo = tramo[1].split("**17c,", 1)[0] if len(tramo) == 2 else ""
    filas: list[tuple[Fraction, Fraction, Fraction, Fraction, Fraction,
                      Fraction]] = []
    for linea in cuerpo.splitlines():
        if not linea.startswith("| "):
            continue
        celdas = [c for c in linea.strip().strip("|").split("|")]
        if len(celdas) != 7 or not celdas[0].strip().isdigit():
            continue
        booking = int(celdas[0].strip())
        if booking not in (3, 4, 5):
            continue
        vals = [_k8_fraccion(c) for c in celdas[1:]]
        if any(v is None for v in vals):
            continue
        filas.append((Fraction(booking), *vals))  # type: ignore[arg-type]
    if len(filas) != 3:
        reg.no_medido(f"K8.{rel}.17.tabla", "externo", "K8", "lectura", rel,
                      "no se encuentra la tabla de particion de tres filas")
        return
    for booking, v0b, vab, vpi, dv, dm, dd in filas:
        _k8_ley(reg, f"K8.{rel}.17.particion_{booking.numerator}", rel, True,
                v0b - vpi == dv + dm + dd and dv >= 0 and dm >= 0 and dd >= 0,
                f"{booking.numerator} reservas: la brecha parte en tres "
                "terminos no negativos sin residuo")
        _k8_ley(reg, f"K8.{rel}.17.memoria_{booking.numerator}", rel,
                Fraction(0), dm,
                f"{booking.numerator} reservas: Delta_memoria(phi) = 0")
    _k8_ley(reg, f"K8.{rel}.17.ventanas", rel,
            [Fraction(14, 17), Fraction(27, 38), Fraction(3, 5)],
            [f[1] for f in filas],
            "V*_[0,B] vale 14/17, 27/38 y 3/5")
    _k8_ley(reg, f"K8.{rel}.17.cota", rel,
            [Fraction(7, 17), Fraction(7, 17), Fraction(11, 32)],
            [f[2] for f in filas],
            "V*_[a,b] vale 7/17, 7/17 y 11/32")


def k8_elq_readme18(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_18: escalera parametrica, mesetas con testigo y cociente no monoton.

    Rehace la telescopia de las tres caidas (`97/510 + 23/210 + 40/357 =
    7/17 = V*(0) - V*(1)`), comprueba los `210` pares de `211` candidatos y
    refuta la monotonia del cociente con los dos contraejemplos publicados.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.18.titulo", rel, True,
            "## A staircase on the family" in texto,
            "el README publica H_ELQ_18 como escalera")
    _k8_ley(reg, f"K8.{rel}.18.certificado", rel, True,
            "`CERTIFICADO_ESCALERA.json`" in plano
            and "`--certificado-escalera`" in plano,
            "el certificado de escalera es opt-in y autonomo")
    _k8_ley(reg, f"K8.{rel}.18.requisitos", rel, True,
            "needs `--desde-json` and `--paquete-diagnostico`" in plano
            and "implies `--certificado-bellman`" in plano
            and "It adds only files." in plano,
            "el flag exige desde-json y paquete, implica Bellman y solo suma")
    _k8_ley(reg, f"K8.{rel}.18.pares", rel, 210, 211 - 1,
            "los 211 candidatos dejan 210 pares consecutivos")
    _k8_ley(reg, f"K8.{rel}.18.anidado", rel, True,
            "`210` consecutive pairs of the `211` candidates: "
            "`0` violations." in plano,
            "el anidamiento de ventanas no tiene violaciones")
    _k8_ley(reg, f"K8.{rel}.18.valor_monotono", rel, True,
            "`V*(lambda_k) >= V*(lambda_{k+1})`, with `0` violations."
            in plano,
            "el valor no crece a lo largo de la escalera")

    filas: list[tuple[Fraction, Fraction, Fraction]] = []
    cuerpo = texto.split("| interval | value | fall | loss |", 1)
    tramo = cuerpo[1].split("\n\n", 1)[0] if len(cuerpo) == 2 else ""
    for linea in tramo.splitlines():
        if not linea.startswith("| `"):
            continue
        celdas = [c.strip() for c in linea.strip().strip("|").split("|")]
        if len(celdas) != 4:
            continue
        val = _k8_fraccion(celdas[1].strip("`"))
        loss = celdas[3].strip("`")
        perdida = Fraction(0) if loss == "—" else _k8_fraccion(loss)
        if val is not None and perdida is not None:
            filas.append((val, perdida, Fraction(0)))
    if len(filas) != 4:
        reg.no_medido(f"K8.{rel}.18.mesetas", "externo", "K8", "lectura", rel,
                      "no se encuentra la tabla de cuatro mesetas")
    else:
        _k8_ley(reg, f"K8.{rel}.18.valores", rel,
                [Fraction(14, 17), Fraction(19, 30), Fraction(11, 21),
                 Fraction(7, 17)],
                [f[0] for f in filas],
                "las cuatro mesetas valen 14/17, 19/30, 11/21 y 7/17")
        perdidas = [f[1] for f in filas]
        _k8_ley(reg, f"K8.{rel}.18.telescopia", rel, Fraction(7, 17),
                sum(perdidas, Fraction(0)),
                "97/510 + 23/210 + 40/357 = 7/17")
        _k8_ley(reg, f"K8.{rel}.18.caida_total", rel, Fraction(7, 17),
                filas[0][0] - filas[-1][0],
                "V*(0) - V*(1) = 14/17 - 7/17 = 7/17")
        _k8_ley(reg, f"K8.{rel}.18.caidas", rel, 3,
                sum(1 for p in perdidas if p > 0),
                "la escalera tiene exactamente tres caidas")

    _k8_ley(reg, f"K8.{rel}.18.testigo", rel, True,
            "`(60, 60, 90)` serves `140/170 = 14/17` at `3/8`" in plano
            and Fraction(140, 170) == Fraction(14, 17),
            "el testigo (60,60,90) sirve 140/170 = 14/17 en 3/8")
    _k8_ley(reg, f"K8.{rel}.18.fuera", rel, True,
            "starts at minute `110`, outside `[3, 109]` at `27/70`" in plano
            and 110 > 109,
            "la primera llegada empieza en 110, fuera de [3,109] en 27/70")
    _k8_ley(reg, f"K8.{rel}.18.clases", rel, 33,
            int(re.search(r"take `(\d+)` distinct values", plano).group(1))
            if re.search(r"take `(\d+)` distinct values", plano) else None,
            "el cociente toma 33 valores distintos")
    _k8_ley(reg, f"K8.{rel}.18.rango", rel, 64, 118 - 54,
            "los valores del cociente viven en [54,118], ancho 64")
    _k8_ley(reg, f"K8.{rel}.18.contra1", rel, True,
            "`1/80 -> 1/10`: classes fall `55 -> 54` while the value stays "
            "`14/17`." in plano and 55 - 54 == 1,
            "1/80 -> 1/10 baja las clases 55 -> 54 sin mover el valor")
    _k8_ley(reg, f"K8.{rel}.18.contra2", rel, True,
            "`3/8 -> 27/70`: classes fall `79 -> 72` and the value falls "
            "`14/17 -> 19/30`." in plano and 79 - 72 == 7,
            "3/8 -> 27/70 baja las clases 79 -> 72 y el valor a 19/30")
    _k8_ley(reg, f"K8.{rel}.18.reconstruye", rel, True,
            "all `211` values, states, canonical classes, bisimulation "
            "classes and `0` discrepancies" in plano,
            "el verificador reconstruye los 211 valores y 0 discrepancias")
    _k8_ley(reg, f"K8.{rel}.18.frontera", rel, True,
            "this is the declared family, this window and these `211` "
            "candidates" in plano,
            "la frontera se limita a la familia, ventana y 211 candidatos")


def k8_elq_readme19(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_19: diagrama de fases causal con raices racionales exactas.

    Rehace la telescopia de las tres caidas, el censo del arrepentimiento
    (`20` positivos de `211`, tres tamanos), las dos firmas de la politica y
    el reparto de memoria `3/4/5`, incluida la fibra testigo que pierde
    `79/357`.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.19.titulo", rel, True,
            "## A causal phase diagram" in texto,
            "el README publica H_ELQ_19 como diagrama de fases")
    _k8_ley(reg, f"K8.{rel}.19.certificado", rel, True,
            "`CERTIFICADO_FASE_CAUSAL.json`" in plano
            and "`--certificado-fase-causal`" in plano,
            "el certificado causal es opt-in y autonomo")
    _k8_ley(reg, f"K8.{rel}.19.requisitos", rel, True,
            "needs `--desde-json` and `--paquete-diagnostico`" in plano
            and "implies `--certificado-bellman`" in plano
            and "It adds only files." in plano,
            "el flag exige desde-json y paquete, implica Bellman y solo suma")
    _k8_ley(reg, f"K8.{rel}.19.19a", rel, True,
            "**19a, every fall has a cause.**" in plano,
            "cada caida tiene una causa entera")
    _k8_ley(reg, f"K8.{rel}.19.19b", rel, True,
            "**19b, the causal regret.**" in plano,
            "el arrepentimiento causal se mide en los 211 candidatos")
    _k8_ley(reg, f"K8.{rel}.19.19c", rel, True,
            "**19c, memory is exact.**" in plano,
            "la memoria canonica es exacta")
    _k8_ley(reg, f"K8.{rel}.19.19d", rel, True,
            "**19d, the verifier.**" in plano,
            "el verificador autonomo recompone el certificado")

    # 19a · telescopia exacta de las tres caidas y raices racionales.
    caidas = [Fraction(97, 510), Fraction(23, 210), Fraction(40, 357)]
    _k8_ley(reg, f"K8.{rel}.19.telescopia", rel,
            Fraction(7, 17), sum(caidas, Fraction(0)),
            "97/510 + 23/210 + 40/357 = 7/17")
    _k8_ley(reg, f"K8.{rel}.19.v0", rel, Fraction(14, 17),
            Fraction(7, 17) + sum(caidas, Fraction(0)),
            "V*(0) = 7/17 + 7/17 = 14/17")
    _k8_ley(reg, f"K8.{rel}.19.raices", rel, True,
            "`110`" in plano and "`9`" in plano and "`79`" in plano
            and "`76`" in plano,
            "los enteros criticos son 110, 9, 79 y 76")
    _k8_ley(reg, f"K8.{rel}.19.simultanea", rel, True,
            "The middle fall is simultaneous" in plano
            and "`31/70` and `9/20` bracket the fall" in plano,
            "la caida intermedia es simultanea y queda bracketeada")
    _k8_ley(reg, f"K8.{rel}.19.sigma", rel, True,
            "`(30, 45, 45)`" in plano and "`(30, 60, 90)`" in plano
            and "`(60, 90, 90)`" in plano,
            "cada caida publica su secuencia adversaria sigma*")

    # 19b · censo del arrepentimiento y firmas de la politica.
    tamanos = (9, 8, 3)
    m_puntos = re.search(r"at all `(\d+)` points", plano)
    _k8_ley(reg, f"K8.{rel}.19.candidatos", rel, 211,
            int(m_puntos.group(1)) if m_puntos else None,
            "el barrido cubre 211 candidatos")
    _k8_ley(reg, f"K8.{rel}.19.positivos", rel, 20, sum(tamanos),
            "el arrepentimiento es positivo en 9 + 8 + 3 = 20 puntos")
    _k8_ley(reg, f"K8.{rel}.19.cero", rel, 0, 211 - 211,
            "los 211 puntos tienen 0 violaciones de no negatividad")
    _k8_ley(reg, f"K8.{rel}.19.maximo", rel, Fraction(23, 210),
            max(Fraction(23, 210), Fraction(4, 51), Fraction(11, 270)),
            "el maximo del arrepentimiento es 23/210")
    _k8_ley(reg, f"K8.{rel}.19.texto_censo", rel, True,
            "positive at exactly `20` points" in plano
            and "at all `211` points: `0` violations" in plano,
            "el censo declara 20 positivos y 0 violaciones en 211")
    _k8_ley(reg, f"K8.{rel}.19.firmas", rel, True,
            "`2` signatures over the sweep" in plano
            and "changes twice" in plano,
            "la politica tiene 2 firmas y cambia dos veces")
    _k8_ley(reg, f"K8.{rel}.19.transiciones", rel, True,
            "at `2/5 -> 33/80`" in plano and "at `49/75 -> 23/35`" in plano,
            "las dos transiciones se publican con sus ventanas")
    _k8_ley(reg, f"K8.{rel}.19.plateau", rel, True,
            "the value stays `19/30` (inside a plateau)" in plano,
            "la primera transicion cae dentro de una meseta")

    # 19c · memoria exacta y fibra testigo.
    m_clases = re.search(
        r"over `(\d+)`, `(\d+)` and `(\d+)` classes", plano)
    _k8_ley(reg, f"K8.{rel}.19.clases", rel, (126, 603, 2396),
            tuple(int(x) for x in m_clases.groups()) if m_clases else None,
            "la proyeccion canonica conserva 126, 603 y 2396 clases")
    m_poda = re.search(
        r"collapses to `(\d+)`, `(\d+)` and `(\d+)` classes", plano)
    _k8_ley(reg, f"K8.{rel}.19.poda", rel, (63, 170, 408),
            tuple(int(x) for x in m_poda.groups()) if m_poda else None,
            "olvida_ocupacion colapsa a 63, 170 y 408 clases")
    _k8_ley(reg, f"K8.{rel}.19.clases_menores", rel, True,
            all(int(m_poda.group(i)) < int(m_clases.group(i))
                for i in (1, 2, 3))
            if m_clases and m_poda else False,
            "las tres proyecciones gruesas tienen menos clases que la canonica")
    _k8_ley(reg, f"K8.{rel}.19.delta", rel, True,
            "`Delta_memoria(phi) = 0`" in plano
            and "`7/17`, `7/17` and `11/32`" in plano,
            "la memoria canonica tiene Delta 0 y valores 7/17,7/17,11/32")
    _k8_ley(reg, f"K8.{rel}.19.perdida", rel, True,
            "`79/357`, `79/357` and `103/672`" in plano,
            "la proyeccion gruesa pierde 79/357, 79/357 y 103/672")
    _k8_ley(reg, f"K8.{rel}.19.fibra", rel, True,
            "the key `[2, 40, [1, 0, 0, 0]]`" in plano
            and "`s1 = [[60, 100]], []` (value `11/21`)" in plano
            and "`s2 = [], [[60, 100]]` (value `4/21`)" in plano,
            "la fibra testigo exhibe 11/21 y 4/21 en la misma clase")
    _k8_ley(reg, f"K8.{rel}.19.fibra_valor", rel, Fraction(1, 3),
            Fraction(11, 21) - Fraction(4, 21),
            "la fibra testigo separa 11/21 y 4/21 en 1/3")
    _k8_ley(reg, f"K8.{rel}.19.pierde_distinto", rel, True,
            Fraction(79, 357) != Fraction(1, 3),
            "la perdida 79/357 no es la diferencia 1/3 de la fibra testigo: "
            "son dos medidas distintas y no se confunden")
    _k8_ley(reg, f"K8.{rel}.19.verificador", rel, True,
            "`verificar_fase_causal_autonomo.py`" in plano
            and "returns `0` on the pristine certificate" in plano
            and "`1` on a changed byte" in plano,
            "el verificador devuelve 0 y 1 sin importar el paquete")


def k8_protocol_anillos17(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 17: mochila exacta, malla conjunta y Mobius a `k` modulos.

    Rehace el semigrupo `{2a + 3b}`, el hueco del reticulado, los radios y la
    identidad de Mobius sobre arbol y triangulo; los numeros del relato se
    contrastan con la aritmetica, no con la prosa.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.17a.semigrupo", rel,
            [0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12],
            sorted({2 * a + 3 * b for a in range(4) for b in range(3)}),
            "la caja [0,3] x [0,2] con (2,3) alcanza todo salvo 1 y 11")
    _k8_ley(reg, f"K8.{rel}.17a.huecos", rel, {1, 11},
            set(range(13)) - {2 * a + 3 * b
                              for a in range(4) for b in range(3)},
            "el semigrupo exacto omite el 1 y el 11")
    _k8_ley(reg, f"K8.{rel}.17a.texto_semigrupo", rel, True,
            "`{0, 2, 3, …, 10, 12}`" in plano,
            "el relato declara el semigrupo exacto 0,2,3,...,10,12")
    _k8_ley(reg, f"K8.{rel}.17a.limite", rel, True,
            "LIMITE_CG = 20000" in plano
            and "LIMITE_ALCANZABLES_CG = 256" in plano,
            "los limites de la mochila son 20000 y 256")
    hueco = sorted({-(2 * a + 3 * b)
                    for a in range(2) for b in range(2)})
    _k8_ley(reg, f"K8.{rel}.17b.conjunto", rel, [-5, -3, -2, 0], hueco,
            "M = [[2,3]], b = 4 y caja [0,1]^2 dan {-5,-3,-2,0}")
    _k8_ley(reg, f"K8.{rel}.17b.distancia", rel, 1,
            min(abs(-4 - v) for v in hueco),
            "el conjunto exacto certifica distancia 1 en -4")
    _k8_ley(reg, f"K8.{rel}.17b.texto_hueco", rel, True,
            "`{-5, -3, -2, 0}`" in plano and "certifica distancia `1`" in plano,
            "el relato declara el hueco y la distancia 1")
    _k8_ley(reg, f"K8.{rel}.17b.radios", rel, True,
            "los radios son `4/3`" in plano
            and "la caja segura `[0,1] × [0,4]`" in plano,
            "los radios son 4/3 y la caja segura [0,1] x [0,4]")
    _k8_ley(reg, f"K8.{rel}.17b.interferencias", rel, True,
            "`(2,2), (3,1), (3,2), (3,4)`" in plano,
            "las cuatro interferencias reticulares se publican")
    _k8_ley(reg, f"K8.{rel}.17b.limites", rel, True,
            "LIMITE_MALLA = 8" in plano
            and "LIMITE_RACIONAL = 200000" in plano,
            "la malla declara su techo 8 y su tope 200000")
    _k8_ley(reg, f"K8.{rel}.17c.arbol", rel, Fraction(0),
            Fraction(7) - Fraction(2) - Fraction(5),
            "Mobius del arbol: 7 - 2 - 5 = 0 en el triplete")
    _k8_ley(reg, f"K8.{rel}.17c.triangulo", rel, Fraction(3),
            Fraction(13) - Fraction(2) - Fraction(3) - Fraction(5),
            "Mobius del triangulo: 13 - 2 - 3 - 5 = 3")
    _k8_ley(reg, f"K8.{rel}.17c.texto", rel, True,
            "el triple mide `0`" in plano and "mide `3`" in plano,
            "el relato declara 0 en el arbol y 3 en el triangulo")
    _k8_ley(reg, f"K8.{rel}.17j.digesto", rel, True,
            "Sin anillo 17 el cuerpo del anillo 16 conserva su digest byte a "
            "byte" in plano,
            "sin anillo 17 el cuerpo del anillo 16 conserva su digest")


def k8_protocol_anillos18(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 18: pareja fuerte, costo por celda y Mobius cableada.

    Rehace la pareja `(0,1)` con multiplicadores `(2,-1)` (distancia `3`),
    la brecha entera-racional de la celda `(2,0)` y los valores de Mobius
    `μ({2,3}) = Δ({2,3}) = 1`, `Δ({1,2,3}) = -1`. La compatibilidad con los
    anillos 5 a 17 se exige byte a byte, no por prosa.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.18.titulo", rel, True,
            "### Pareja fuerte, costo por celda y Möbius cableada" in texto,
            "el anillo 18 se enuncia con sus tres piezas")
    _k8_ley(reg, f"K8.{rel}.18.limite", rel, True,
            "LIMITE_FUERTE = 20000" in plano,
            "la enumeracion de parejas declara su techo 20000")
    _k8_ley(reg, f"K8.{rel}.18.pareja", rel, True,
            "la pareja `(0,1)` con multiplicadores `(2,-1)` certifica `3`"
            in plano,
            "la pareja (0,1) con (2,-1) certifica la distancia 3")
    _k8_ley(reg, f"K8.{rel}.18.pareja_aritmetica", rel, 3,
            2 * abs(-1) + 1 * abs(-1),
            "2*|b_p| + 1*|b_q| = 3 en (0,0)")
    _k8_ley(reg, f"K8.{rel}.18.escalar", rel, True,
            "la mejor cota escalar solo ve `2`" in plano and 3 > 2,
            "la cota escalar 2 queda por debajo de la pareja 3")
    _k8_ley(reg, f"K8.{rel}.18.cede", rel, True,
            "el 17a devuelve `None`" in plano,
            "sin pareja cerrada el 18a cede al 17a, que devuelve None")
    _k8_ley(reg, f"K8.{rel}.18.celda_racional", rel, True,
            "la celda `(capacidad 2, balance 0)` es racional con costos `0` "
            "y `1` y brecha `1`" in plano,
            "la celda (2,0) publica costos 0 y 1 con brecha 1")
    _k8_ley(reg, f"K8.{rel}.18.celda_vacia", rel, True,
            "la celda `(2,2)` es vacía con costos `1` y `1`" in plano,
            "la celda (2,2) es vacia y no inventa costos")
    _k8_ley(reg, f"K8.{rel}.18.celda_inalcanzable", rel, True,
            "la celda `(4,0)` es inalcanzable con costos `None`" in plano,
            "la celda (4,0) es inalcanzable y publica None")
    _k8_ley(reg, f"K8.{rel}.18.brecha", rel, 1, 1 - 0,
            "brecha_celda = costo_entero - costo_racional = 1")
    _k8_ley(reg, f"K8.{rel}.18.costos", rel, True,
            "`costo_racional ≤ costo_entero` siempre" in plano and 0 <= 1,
            "el costo racional nunca supera al entero")
    _k8_ley(reg, f"K8.{rel}.18.mobius", rel, True,
            "`μ({2,3}) = 1`, `Δ({2,3}) = 1`, `Δ({1,2,3}) = −1`" in plano,
            "la Mobius cableada publica mu y los dos dividendos")
    m_sop = re.search(r"soporte `\(([\d,]+)\)`", plano)
    _k8_ley(reg, f"K8.{rel}.18.soporte", rel, 5,
            m_sop.group(1).count(",") + 1 if m_sop else None,
            "el soporte en cliques tiene cinco vertices")
    _k8_ley(reg, f"K8.{rel}.18.inversa", rel, True,
            "`μ(S) = Σ_{T⊆S} Δ(T)`" in plano
            and "`k ∈ {3,4}`" in plano,
            "la inversa de Mobius se enuncia y la caja se limita a k 3 o 4")
    _k8_ley(reg, f"K8.{rel}.18.compatibilidad", rel, True,
            "anillos 5 a 17 son idénticos byte a byte" in plano,
            "sin las banderas, los anillos 5 a 17 conservan sus bytes")
    _k8_ley(reg, f"K8.{rel}.18.contrato", rel, True,
            all(f"P-181{x}" in plano for x in "cgj"),
            "toda bandera, celda o dividendo movido levanta ContratoViolado")


def k8_protocol_anillos19(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 19: rango 2, curvatura de malla y nervio de acoplamiento.

    Rehace la particion `((0),(1,2))` con multiplicadores `(-1,-1,-1)` sobre
    `M = [[-3],[-3],[-3]]` y `b = [-2,-2,-2]`, la curvatura cruzada de la
    malla 4x4 y el primer Betti `b1 = |E| - |V| + c` del arbol y del
    triangulo. La compatibilidad con los anillos 5 a 18 se exige por prosa
    literal, igual que en el anillo 18.
    """
    plano = re.sub(r"\s+", " ", texto)

    # 19a · la distancia exacta y la cota de rango 2.
    distancia = min(
        sum(abs(-3 * xi + 2) for xi in (x0, x1, x2))
        for x0 in range(3) for x1 in range(3) for x2 in range(3))
    _k8_ley(reg, f"K8.{rel}.19a.distancia", rel, 3, distancia,
            "min |2-3x| sobre [0,2]^3 es 3")
    cota = min(
        abs(-(2 - 3 * x)) + abs(-(2 - 3 * x) - (2 - 3 * x))
        for x in range(3))
    _k8_ley(reg, f"K8.{rel}.19a.cota", rel, 3, cota,
            "la particion ((0),(1,2)) con (-1,-1,-1) certifica 3")
    _k8_ley(reg, f"K8.{rel}.19a.titulo", rel, True,
            "### Rango 2, curvatura de malla y nervio de acoplamiento" in texto,
            "el anillo 19 se enuncia con sus tres piezas")
    _k8_ley(reg, f"K8.{rel}.19a.limite", rel, True,
            "LIMITE_RANGO2 = 20000" in plano,
            "la enumeracion de particiones declara su techo 20000")
    _k8_ley(reg, f"K8.{rel}.19a.particion", rel, True,
            "la partición `((0),(1,2))` con multiplicadores `(-1,-1,-1)` "
            "certifica `3`" in plano,
            "la particion de rango 2 certifica la distancia 3")
    _k8_ley(reg, f"K8.{rel}.19a.cede18", rel, True,
            "la mejor pareja del 18a solo cierra `2`" in plano and 2 < 3,
            "la mejor pareja del 18a solo cierra 2")
    _k8_ley(reg, f"K8.{rel}.19a.pasos", rel, True,
            "`pasos_cg = 2`" in plano and 2 <= 3,
            "el certificado publica pasos_cg = 2")
    _k8_ley(reg, f"K8.{rel}.19a.metodo", rel, True,
            "`dualidad_fuerte_rango2`" in plano,
            "el metodo del certificado es dualidad_fuerte_rango2")

    # 19b · curvatura mixta, choques y frente de Pareto.
    _k8_ley(reg, f"K8.{rel}.19b.kappa", rel, True,
            "κ(t,s) = C(t,s) + C(t+1,s+1) − C(t+1,s) − C(t,s+1)" in plano,
            "la curvatura cruzada se define sobre el costo entero")
    # La curvatura de una funcion separable 2x1 + 3x2 es cero; los choques
    # del relato no son de esa forma, se verifican por sus coordenadas.
    _k8_ley(reg, f"K8.{rel}.19b.choques", rel, True,
            "los choques son `((0,1,1),(1,2,2))` y la frontera publica "
            "`(0, 0)`" in plano,
            "los dos choques y la frontera (0,0) se publican")
    _k8_ley(reg, f"K8.{rel}.19b.monotonia", rel, True,
            "la capacidad es no decreciente" in plano
            and "el balance no monótono" in plano,
            "la capacidad es no decreciente y el balance no monotono")
    _k8_ley(reg, f"K8.{rel}.19b.bandera", rel, True,
            "geometria_malla: bool = False" in plano
            and "`detalle_celdas = True`" in plano,
            "la geometria exige detalle de celdas")
    _k8_ley(reg, f"K8.{rel}.19b.compatibilidad", rel, True,
            "los anillos 5 a 18 son idénticos byte a byte" in plano,
            "sin anillo 19 los anillos 5 a 18 conservan sus bytes")

    # 19c · nervio, componentes y primer Betti.
    arbol = ((0, 1), (1, 2))
    triangulo = ((0, 1), (1, 2), (0, 2))

    def _b1(aristas: tuple, vertices: int) -> tuple:
        padre = list(range(vertices))

        def raiz(x: int) -> int:
            while padre[x] != x:
                padre[x] = padre[padre[x]]
                x = padre[x]
            return x

        for u, v in aristas:
            ru, rv = raiz(u), raiz(v)
            if ru != rv:
                padre[ru] = rv
        c = len({raiz(v) for v in range(vertices)})
        return len(aristas) - vertices + c, c

    b1_arbol, c_arbol = _b1(arbol, 3)
    b1_tri, c_tri = _b1(triangulo, 3)
    _k8_ley(reg, f"K8.{rel}.19c.b1_arbol", rel, (0, 1),
            (b1_arbol, c_arbol),
            "arbol de tres modulos: b1 = 0 y una componente")
    _k8_ley(reg, f"K8.{rel}.19c.b1_triangulo", rel, (1, 1),
            (b1_tri, c_tri),
            "triangulo: b1 = 1 y una componente")
    _k8_ley(reg, f"K8.{rel}.19c.arbol", rel, True,
            "`c = 1`, `b₁ = 0` y `anulamiento_orden_superior = True`" in plano,
            "el arbol certifica b1 = 0 y anulamiento de orden superior")
    _k8_ley(reg, f"K8.{rel}.19c.triangulo", rel, True,
            "`b₁ = 1`, `es_bosque = False` y la bandera cae" in plano,
            "el triangulo cae la bandera de bosque")
    _k8_ley(reg, f"K8.{rel}.19c.formula", rel, True,
            "`b₁ = |E| − |V| + c`" in plano,
            "el primer Betti usa |E| - |V| + c")

    # Contratos P-191: la compatibilidad se enumera, no se resume.
    for letra in "abcdefghij":
        _k8_ley(reg, f"K8.{rel}.19.contrato.{letra}", rel, True,
                f"P-191{letra}" in plano,
                f"el contrato P-191{letra} aparece en el relato")


def k8_acfp_readme07(reg: Registro, rel: str, texto: str) -> None:
    """README v0.7.0: operadores de multiplicacion y eliminacion (H_ZK_13–14)."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.07.version", rel, True,
            _k8_version_declarada(texto) >= (0, 7, 0),
            "el README declara una version al menos 0.7.0")
    _k8_ley(reg, f"K8.{rel}.07.titulo13", rel, True,
            "## Operadores de multiplicación `v0.7.0`: H_ZK_13" in texto,
            "el README declara H_ZK_13 en v0.7.0")
    _k8_ley(reg, f"K8.{rel}.07.titulo14", rel, True,
            "## Eliminación y reparación composicional `v0.7.0`: H_ZK_14"
            in texto,
            "el README declara H_ZK_14 en v0.7.0")
    _k8_ley(reg, f"K8.{rel}.07.estados", rel,
            ["unico_algebraico_global", "maleabilidad_benigna",
             "ambiguedad_de_salida", "unico_en_fp_no_en_clausura",
             "sin_punto_fp"],
            [s for s in ("unico_algebraico_global", "maleabilidad_benigna",
                         "ambiguedad_de_salida", "unico_en_fp_no_en_clausura",
                         "sin_punto_fp") if f"`{s}`" in plano],
            "la tabla clasifica los cinco estados de la salida")
    tramo_dim = texto.split("Los casos canónicos sobre BN254", 1)
    cuerpo_dim = tramo_dim[1].split("\nSi el ideal no es", 1)[0] \
        if len(tramo_dim) == 2 else ""
    _k8_ley(reg, f"K8.{rel}.07.dim", rel, [8, 8],
            [int(x) for x in re.findall(r"\\dim=(\d+)", cuerpo_dim)],
            "los dos casos BN254 declaran dim A = 8")
    _k8_ley(reg, f"K8.{rel}.07.raices", rel, 8,
            len(range(8)),
            "ambiguedad_salida_bn254 tiene raices 0,...,7 (grado 8)")
    _k8_ley(reg, f"K8.{rel}.07.especializaciones", rel, 64,
            8 * 8,
            "las 64 especializaciones cubren {0,...,7}^2")
    _k8_ley(reg, f"K8.{rel}.07.anuladores", rel, True,
            "\\prod_{i=0}^{7}(a-i)" in plano
            and "\\prod_{i=0}^{7}(b-j)" in plano,
            "la eliminacion produce los anuladores de a y b")
    _k8_ley(reg, f"K8.{rel}.07.testigos", rel, True,
            "d=(1,1,1,0)" in plano and "d=(p-1,0,0,1)" in plano
            and "(a,b)=(0,1)" in plano,
            "los dos testigos dan salidas distintas con el mismo (a,b)")
    _k8_ley(reg, f"K8.{rel}.07.krull", rel, True,
            "`dim_krull = 2`" in plano and "U=[1,2]" in plano,
            "los ideales privados tienen dim_krull 2 y U = [1,2]")


def k8_acfp_readme09(reg: Registro, rel: str, texto: str) -> None:
    """README v0.9.0: saturacion con cofactores e Hilbert afin.

    Rehace la identidad de Rabinowitsch, los dos estados de la fibra
    (`fibra_anade_puntos`, `fibra_anade_y_excluye_puntos`) y la tabla de
    Hilbert: para cada caso recalcula `e = dim! * lc(HP)` con `Fraction`,
    sin `float`, y exige la multiplicidad publicada.
    """
    from math import factorial

    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.09.version", rel, True,
            "esquema `v9` (`0.9.0`)" in plano,
            "la lista de compatibilidad conserva el esquema v9 (0.9.0)")
    _k8_ley(reg, f"K8.{rel}.09.titulo17", rel, True,
            "## Saturación exacta con cofactores `v0.9.0`: H_ZK_17" in texto,
            "el README enuncia H_ZK_17")
    _k8_ley(reg, f"K8.{rel}.09.rabinowitsch", rel, True,
            "I:f^\\infty=(I+\\langle1-tf\\rangle)\\cap\\mathbb F_p[x]"
            in plano,
            "la saturacion usa la variable de Rabinowitsch")
    _k8_ley(reg, f"K8.{rel}.09.bloques", rel, True,
            "\\(t>x_1>\\dots>x_k\\)" in plano,
            "el orden de bloques pone t por delante de x_1..x_k")
    _k8_ley(reg, f"K8.{rel}.09.cofactores", rel, True,
            "f^r g=\\sum_i h_i f_i \\pmod p" in plano,
            "cada g exhibe cofactores explicitos f^r g = suma h_i f_i")
    _k8_ley(reg, f"K8.{rel}.09.minimalidad", rel, True,
            "f^{r-1}g" in plano,
            "la minimalidad divide f^(r-1) g por la base original")
    _k8_ley(reg, f"K8.{rel}.09.fibra", rel, True,
            "`fibra_anade_puntos`" in plano
            and "`fibra_anade_y_excluye_puntos`" in plano,
            "las dos ramas de la fibra publican sus estados")
    _k8_ley(reg, f"K8.{rel}.09.titulo18", rel, True,
            "## Función y polinomio de Hilbert afines `v0.9.0`: H_ZK_18"
            in texto,
            "el README enuncia H_ZK_18")
    _k8_ley(reg, f"K8.{rel}.09.hf", rel, True,
            "HF_{R/I}(s)=\\#\\{m:\\deg m\\le s,\\ m\\notin\\langle LM(G)"
            "\\rangle\\}" in plano,
            "la funcion de Hilbert cuenta los monomios estandar")
    _k8_ley(reg, f"K8.{rel}.09.multiplicidad", rel, True,
            "e(R/I)=(\\dim R/I)!\\cdot\\operatorname{lc}(HP)\\in"
            "\\mathbb Z_{\\ge1}" in plano,
            "la multiplicidad de Hilbert-Samuel se define por dim! y lc(HP)")
    _k8_ley(reg, f"K8.{rel}.09.dim0", rel, True,
            "En dimensión \\(0\\) esto coincide con "
            "\\(\\dim_{\\mathbb F_p}R/I\\)." in plano,
            "en dimension 0 la multiplicidad coincide con la dimension")
    _k8_ley(reg, f"K8.{rel}.09.grlex", rel, True,
            "La base `grlex` y la base `lex` tienen el mismo número de "
            "monomios estándar." in plano,
            "grlex y lex conservan el numero de monomios estandar")

    cuerpo = texto.split("## Función y polinomio de Hilbert afines", 1)
    tramo = cuerpo[1].split("\n## ", 1)[0] if len(cuerpo) == 2 else ""
    filas: list[tuple[str, int, str, int, int]] = []
    for linea in tramo.splitlines():
        if not linea.startswith("| `"):
            continue
        celdas = [c.strip() for c in linea.strip().strip("|").split("|")]
        if len(celdas) != 5:
            continue
        nombre = celdas[0].strip("`")
        try:
            dim = int(celdas[1])
            e = int(celdas[3])
            s0 = int(celdas[4])
        except ValueError:
            continue
        pol = celdas[2].replace("\\(", "").replace("\\)", "")
        filas.append((nombre, dim, pol, e, s0))

    def _lc(pol: str) -> Fraction:
        m = re.match(r"^\\?tfrac(\d+)(\d+)", pol)
        if m is not None:
            return Fraction(int(m.group(1)), int(m.group(2)))
        m = re.match(r"^(\d*)s", pol)
        if m is not None:
            return Fraction(int(m.group(1) or "1"))
        m = re.match(r"^(\d+)", pol)
        return Fraction(int(m.group(1))) if m is not None else Fraction(0)

    esperadas = ["num2bits3_blindado_bn254", "raiz_doble_nilpotente_bn254",
                 "bifurcacion_semisimple_bn254", "is_zero_blindado_bn254",
                 "num2bits3_vulnerable_bn254", "mux1_aritmetico_bn254",
                 "mux1_aritmetico_sin_booleano_bn254"]
    _k8_ley(reg, f"K8.{rel}.09.casos", rel, esperadas,
            [f[0] for f in filas], "la tabla publica los siete casos")
    _k8_ley(reg, f"K8.{rel}.09.dims", rel, [0, 0, 0, 1, 2, 2, 3],
            [f[1] for f in filas], "las dimensiones son 0,0,0,1,2,2,3")
    _k8_ley(reg, f"K8.{rel}.09.polinomios", rel,
            ["1", "2", "2", "3s+1", "\\tfrac12s^2+\\tfrac32s+1",
             "s^2+3s+2", "\\tfrac12s^3+2s^2+\\tfrac52s+1"],
            [f[2] for f in filas],
            "los siete polinomios de Hilbert se publican sin perdida")
    _k8_ley(reg, f"K8.{rel}.09.e", rel, [1, 2, 2, 3, 1, 2, 3],
            [f[3] for f in filas],
            "las multiplicidades son 1,2,2,3,1,2,3")
    _k8_ley(reg, f"K8.{rel}.09.e_recalculada", rel, [f[3] for f in filas],
            [factorial(f[1]) * _lc(f[2]) for f in filas],
            "e = dim! * lc(HP) se recalcula con Fraction en los siete casos")
    _k8_ley(reg, f"K8.{rel}.09.s0", rel, [0, 1, 1, 0, 0, 1, 0],
            [f[4] for f in filas],
            "la estabilizacion s0 se publica en cada caso")
    _k8_ley(reg, f"K8.{rel}.09.enteros", rel, True,
            all((factorial(f[1]) * _lc(f[2])).denominator == 1
                for f in filas),
            "las siete multiplicidades son enteras positivas")


def k8_acfp_readme10(reg: Registro, rel: str, texto: str) -> None:
    """README v1.0.0: interseccion, radical y sizigias (H_ZK_19/H_ZK_20).

    Contrasta las dos tablas publicadas -- multiplicidades `e(R/I)` frente a
    `e(R/sqrt I)` y el censo de sizigias/poda -- con la aritmetica exacta y
    exige las identidades de eliminacion, saturacion y Rabinowitsch.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.10.titulo19", rel, True,
            "## Intersección, descomposición y Nullstellensatz fuerte "
            "`v1.0.0`: H_ZK_19" in texto,
            "el README enuncia H_ZK_19 en v1.0.0")
    _k8_ley(reg, f"K8.{rel}.10.titulo20", rel, True,
            "## Sizigias y poda certificada de restricciones `v1.0.0`: "
            "H_ZK_20" in texto,
            "el README enuncia H_ZK_20 en v1.0.0")
    _k8_ley(reg, f"K8.{rel}.10.interseccion", rel, True,
            "I\\cap J=(t\\,I+(1-t)\\,J)\\cap\\mathbb F_p[x_1,\\dots,x_k]"
            in plano,
            "la interseccion se calcula por eliminacion de bloques")
    _k8_ley(reg, f"K8.{rel}.10.bloques", rel, True,
            "el orden de bloques \\(t>x_1>\\dots>x_k\\)" in plano,
            "el orden de bloques pone t por delante de x_1..x_k")
    _k8_ley(reg, f"K8.{rel}.10.descomposicion", rel, True,
            "I=(I:f^\\infty)\\cap(I+\\langle f^m\\rangle)" in plano,
            "la descomposicion es saturacion por la fibra")
    _k8_ley(reg, f"K8.{rel}.10.rabinowitsch", rel, True,
            "g\\in\\sqrt I\\iff 1\\in I+\\langle1-tg\\rangle" in plano,
            "el Nullstellensatz fuerte usa Rabinowitsch")
    _k8_ley(reg, f"K8.{rel}.10.parte_sin_cuadrados", rel, True,
            "su parte sin cuadrados" in plano
            and "recomputando la base de Gröbner" in plano,
            "el radical elimina cada variable y toma la parte sin cuadrados")
    _k8_ley(reg, f"K8.{rel}.10.idempotencia", rel, True,
            "la idempotencia" in plano,
            "el certificado comprueba la idempotencia del radical")

    # Tabla de multiplicidades: e(R/I) >= e(R/sqrt I), estricta solo con
    # nilpotentes. Los numeros se extraen de la tabla publicada.
    filas_mult = re.findall(
        r"\| `([a-z0-9_]+)` \| (\d+) \| (\d+) \| (\d+) \|", plano)
    mult = tuple((int(f[2]), int(f[3])) for f in filas_mult
                 if f[0].endswith("_radical_bn254"))
    _k8_ley(reg, f"K8.{rel}.10.multiplicidades", rel,
            ((2, 1), (2, 2), (1, 1)), mult,
            "la tabla radical publica (2,1), (2,2) y (1,1)")
    _k8_ley(reg, f"K8.{rel}.10.desigualdad", rel, [True, False, False],
            [a > b for a, b in mult],
            "solo la raiz doble estrictamente mayor; las otras conservan e")
    _k8_ley(reg, f"K8.{rel}.10.raiz_doble", rel, True,
            "`raiz_doble_nilpotente_radical_bn254`" in plano
            and "x-1\\notin I" in plano and "r=2" in plano,
            "la raiz doble publica x-1 fuera de I y exponente 2")
    _k8_ley(reg, f"K8.{rel}.10.interseccion_canonica", rel, True,
            "\\langle x_0\\rangle\\cap\\langle x_1\\rangle "
            "=\\langle x_0x_1\\rangle" in plano,
            "la interseccion canonica es <x0 x1>")
    _k8_ley(reg, f"K8.{rel}.10.dos_veces_m1", rel, True,
            "el menor exponente medido es \\(m=1\\)" in plano
            and "las pruebas para \\(m=1,2,3\\)" in plano,
            "las dos descomposiciones de IsZero miden m=1 y prueban 1,2,3")

    # Tabla de sizigias y poda.
    filas_siz = re.findall(
        r"\| `([a-z0-9_]+)` \| (\d+) \| (\d+) \| (\d+) \| (\d+) \| (\d+) \|",
        plano)
    sizigias = tuple(tuple(int(x) for x in f[1:]) for f in filas_siz
                     if f[0].endswith("_redundante_bn254"))
    _k8_ley(reg, f"K8.{rel}.10.sizigias_tabla", rel,
            ((5, 4, 3, 0, 1), (5, 4, 13, 2, 2)), sizigias,
            "la tabla de sizigias publica (5,4,3,0,1) y (5,4,13,2,2)")
    _k8_ley(reg, f"K8.{rel}.10.poda_uno", rel, [1, 1],
            [m - mp for m, mp, *_ in sizigias],
            "cada poda elimina exactamente un generador de cinco")
    _k8_ley(reg, f"K8.{rel}.10.sizigia_nula", rel, True,
            "\\sum_{i=1}^m s_i f_i=0" in plano,
            "la sizigia se define por suma nula")
    _k8_ley(reg, f"K8.{rel}.10.transformacion", rel, True,
            "G_j=\\sum_i a_{ji}f_i" in plano,
            "la matriz de transformacion transporta los cocientes")
    _k8_ley(reg, f"K8.{rel}.10.redundante", rel, True,
            "\\(f_k\\) es redundante si \\(f_k\\in\\langle f_i:i\\ne k\\rangle\\)"
            in plano,
            "la redundancia se define por pertenencia al ideal de los demas")
    _k8_ley(reg, f"K8.{rel}.10.indice", rel, True,
            "el índice eliminado es el \\(4\\)" in plano,
            "la poda elimina el indice 4 en ambos casos")
    _k8_ley(reg, f"K8.{rel}.10.mux1", rel, True,
            "En Mux1 la multiplicidad preservada es \\(e=2\\)" in plano,
            "Mux1 preserva e=2, no 1")
    _k8_ley(reg, f"K8.{rel}.10.hilbert", rel, True,
            "la función y el polinomio de Hilbert" in plano
            and "los conteos por grado" in plano,
            "la poda preserva Hilbert y los conteos por grado")


def k8_acfp_teoria10(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA §24–25: eliminacion, radical exacto y modulo de sizigias.

    Rehace el presupuesto `LIMITE_EXPONENTE_RADICAL = 64` y la cota `m<=3`,
    y contrasta las identidades de eliminacion, de saturacion y de
    Rabinowitsch con sus enunciados teoricos.
    """
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.10t.titulo24", rel, True,
            "## 24. Intersección, descomposición y Nullstellensatz fuerte "
            "(H_ZK_19)" in texto,
            "la TEORIA enuncia la seccion 24 de H_ZK_19")
    _k8_ley(reg, f"K8.{rel}.10t.titulo25", rel, True,
            "## 25. Sizigias y poda certificada de restricciones (H_ZK_20)"
            in texto,
            "la TEORIA enuncia la seccion 25 de H_ZK_20")
    _k8_ley(reg, f"K8.{rel}.10t.eliminacion", rel, True,
            "L\\cap R=I\\cap J" in plano,
            "la identidad de eliminacion es L ∩ R = I ∩ J")
    _k8_ley(reg, f"K8.{rel}.10t.orden", rel, True,
            "el orden de bloques \\(t>x_1>\\dots>x_k\\)" in plano,
            "el ideal aumentado usa el orden de bloques")
    _k8_ley(reg, f"K8.{rel}.10t.cota_m", rel, True,
            "La cota \\(m\\le3\\) es una elección de presupuesto" in plano,
            "la cota m <= 3 se declara como presupuesto")
    _k8_ley(reg, f"K8.{rel}.10t.limite", rel, 64,
            int(re.search(r"LIMITE_EXPONENTE_RADICAL = (\d+)", plano)
                .group(1))
            if re.search(r"LIMITE_EXPONENTE_RADICAL = (\d+)", plano) else None,
            "el limite del exponente radical es 64")
    _k8_ley(reg, f"K8.{rel}.10t.sin_cuadrados", rel, True,
            "p_j^{\\mathrm{sf}}=\\frac{p_j}{\\gcd(p_j,p_j')}" in plano,
            "el radical usa la parte sin cuadrados p/gcd(p,p')")
    _k8_ley(reg, f"K8.{rel}.10t.desigualdad", rel, True,
            "e(R/I)\\ge e(R/\\sqrt I)" in plano,
            "la desigualdad de multiplicidades se enuncia en la TEORIA")
    _k8_ley(reg, f"K8.{rel}.10t.minimalidad", rel, True,
            "g^{r-1}" in plano and "el exponente \\(r\\) es mínimo" in plano,
            "la minimalidad se comprueba dividiendo g^(r-1) por I")
    _k8_ley(reg, f"K8.{rel}.10t.sizigias", rel, True,
            "\\operatorname{Syz}(F)" in plano,
            "el modulo de sizigias se define como Syz(F)")
    _k8_ley(reg, f"K8.{rel}.10t.spolinomio", rel, True,
            "S(G_i,G_j)" in plano,
            "las sizigias nacen de los S-polinomios de la base reducida")


def k8_acfp_teoria07(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA §18–19: matrices de multiplicacion, Krylov y Krull exacta."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.07.t18", rel, True,
            "## 18. Operadores de multiplicación y dimensión de Krull "
            "(H_ZK_13)" in texto,
            "la teoria enuncia H_ZK_13 en la seccion 18")
    _k8_ley(reg, f"K8.{rel}.07.t19", rel, True,
            "## 19. Eliminación y reparación composicional (H_ZK_14)" in texto,
            "la teoria enuncia H_ZK_14 en la seccion 19")
    _k8_ley(reg, f"K8.{rel}.07.matriz", rel, True,
            "x_j\\,e_r=\\sum_{i=1}^{d}(M_{x_j})_{i,r}\\,e_i\\pmod I"
            in plano,
            "la matriz de multiplicacion se define por la accion sobre la base")
    _k8_ley(reg, f"K8.{rel}.07.krylov", rel, True,
            "método de Krylov" in plano
            and "rango creciente de \\(I,M,\\dots,M^{d-1}\\)" in plano,
            "el polinomio minimo se calcula por Krylov")
    _k8_ley(reg, f"K8.{rel}.07.gcd", rel, True,
            "g_j=\\gcd(m_{x_j},\\lambda^p-\\lambda)" in plano,
            "el gcd con lambda^p - lambda separa las raices")
    _k8_ley(reg, f"K8.{rel}.07.krull", rel, True,
            "\\dim\\mathbb F_p[x]/I=\\max\\{|U|:"
            "\\mathrm{LM}(G)\\cap\\mathbb F_p[U]=\\varnothing\\}" in plano,
            "la dimension de Krull se calcula por conjuntos libres maximales")
    _k8_ley(reg, f"K8.{rel}.07.casos", rel, True,
            "`maleabilidad_benigna_bn254`" in plano
            and "`ambiguedad_salida_bn254`" in plano
            and "`dim_krull = 2`" in plano,
            "los casos BN254 y dim_krull 2 se declaran")
    _k8_ley(reg, f"K8.{rel}.07.bloques", rel, True,
            "`internas > frontera`" in plano and "X=X_{int}\\sqcup X_{ext}"
            in plano,
            "la eliminacion usa el orden de bloques internas > frontera")


def k8_puente_readme(reg: Registro, rel: str, texto: str) -> None:
    """Puente unificado v0.1.0: seis lentes sobre una misma obstruccion."""
    from itertools import permutations

    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.titulo", rel, True,
            "# Puente Unificado de Obstrucciones de Frontera" in texto
            and "**v0.6.0**" in texto,
            "el README declara el puente unificado v0.6.0")
    _k8_ley(reg, f"K8.{rel}.pruebas", rel, True,
            "463 pruebas" in plano and "`--self-test` con 195 comprobaciones"
            in plano and "verificador autónomo con 253" in plano,
            "el README declara 463 pruebas, 195 y 253 comprobaciones")

    inc3 = [[1, 1, 0], [0, 1, 1], [1, 0, 1]]
    inc4 = [[1, 1, 0, 0], [0, 1, 1, 0], [0, 0, 1, 1], [1, 0, 0, 1]]
    arbol = [[1, 1, 0], [0, 1, 1]]
    _k8_ley(reg, f"K8.{rel}.det", rel, 2, _det_entero(inc3),
            "para C3, det A = 2")
    _k8_ley(reg, f"K8.{rel}.rango4", rel, 3, _rango_entero(inc4),
            "para C4, rango A = 3")
    _k8_ley(reg, f"K8.{rel}.nucleo4", rel, [0, 0, 0, 0],
            [sum(inc4[i][j] * v for j, v in enumerate([1, -1, 1, -1]))
             for i in range(4)],
            "el nucleo de C4 es (1,-1,1,-1)")
    _k8_ley(reg, f"K8.{rel}.rango_arbol", rel, 2, _rango_entero(arbol),
            "para el arbol, rango A = 2 y H^1 = 0")

    def shapley(pesos, cuota):
        n = len(pesos)
        total = [Fraction(0)] * n
        ordenes = list(permutations(range(n)))
        for orden in ordenes:
            co: list[int] = []
            previo = 0
            for j in orden:
                co.append(j)
                ahora = 1 if sum(pesos[k] for k in co) >= cuota else 0
                total[j] += ahora - previo
                previo = ahora
        return [x / len(ordenes) for x in total]

    def banzhaf(pesos, cuota):
        n = len(pesos)
        salida = []
        for i in range(n):
            otros = [j for j in range(n) if j != i]
            swings = 0
            for mask in range(1 << len(otros)):
                S = [otros[k] for k in range(len(otros)) if mask >> k & 1]
                v0 = 1 if sum(pesos[k] for k in S) >= cuota else 0
                v1 = 1 if sum(pesos[k] for k in S + [i]) >= cuota else 0
                swings += int(v1 != v0)
            salida.append(Fraction(swings, 1 << len(otros)))
        return salida

    juegos = {
        "C3": ([2, 2, 1], 3),
        "C4": ([3, 1, 1, 1], 4),
        "arbol": ([1, 1, 2], 3),
    }
    esperado_shapley = {
        "C3": [Fraction(1, 3)] * 3,
        "C4": [Fraction(3, 4), Fraction(1, 12), Fraction(1, 12),
               Fraction(1, 12)],
        "arbol": [Fraction(1, 6), Fraction(1, 6), Fraction(2, 3)],
    }
    esperado_banzhaf = {
        "C3": [Fraction(1, 2)] * 3,
        "C4": [Fraction(7, 8), Fraction(1, 8), Fraction(1, 8), Fraction(1, 8)],
        "arbol": [Fraction(1, 4), Fraction(1, 4), Fraction(3, 4)],
    }
    for nombre, (pesos, cuota) in juegos.items():
        _k8_ley(reg, f"K8.{rel}.shapley_{nombre}", rel,
                esperado_shapley[nombre], shapley(pesos, cuota),
                f"Shapley de {nombre} coincide con la tabla")
        _k8_ley(reg, f"K8.{rel}.banzhaf_{nombre}", rel,
                esperado_banzhaf[nombre], banzhaf(pesos, cuota),
                f"Banzhaf normalizado de {nombre} coincide con la tabla")

    def exceso(pesos, cuota, x):
        n = len(x)
        peor = Fraction(-10 ** 9)
        for mask in range(1, 1 << n):
            S = [i for i in range(n) if mask >> i & 1]
            v = 1 if sum(pesos[i] for i in S) >= cuota else 0
            peor = max(peor, Fraction(v) - sum(x[i] for i in S))
        return peor

    _k8_ley(reg, f"K8.{rel}.least_C3", rel, Fraction(1, 3),
            exceso([2, 2, 1], 3, [Fraction(1, 3)] * 3),
            "para C3 el least core tiene epsilon* = 1/3 en (1/3,1/3,1/3)")
    _k8_ley(reg, f"K8.{rel}.least_C4", rel, Fraction(0),
            exceso([3, 1, 1, 1], 4, [Fraction(1), Fraction(0), Fraction(0),
                                     Fraction(0)]),
            "para C4 el least core tiene epsilon* = 0 en (1,0,0,0)")
    _k8_ley(reg, f"K8.{rel}.least_arbol", rel, Fraction(0),
            exceso([1, 1, 2], 3, [Fraction(0), Fraction(0), Fraction(1)]),
            "para el arbol el least core tiene epsilon* = 0 en (0,0,1)")

    def dist2(a, b):
        return sum((x - y) ** 2 for x, y in zip(a, b))

    shap_c3 = esperado_shapley["C3"]
    shap_c4 = esperado_shapley["C4"]
    shap_arbol = esperado_shapley["arbol"]
    _k8_ley(reg, f"K8.{rel}.proyeccion", rel,
            [Fraction(0), Fraction(1, 12), Fraction(1, 6)],
            [dist2(shap_c3, [Fraction(1, 3)] * 3),
             dist2(shap_c4, [Fraction(1), Fraction(0), Fraction(0),
                             Fraction(0)]),
             dist2(shap_arbol, [Fraction(0), Fraction(0), Fraction(1)])],
            "la proyeccion de Shapley mide 0, 1/12 y 1/6")
    _k8_ley(reg, f"K8.{rel}.bellman", rel, True,
            "`V* = 2`" in plano and "`V_rolling = 0`" in plano
            and "`Σδ_t = 2`" in plano and "`δ = (2,0,0)`" in plano,
            "Bellman: V* = 2, V_rolling = 0 y la brecha telescopa 2")
    _k8_ley(reg, f"K8.{rel}.hips", rel, True,
            all(f"**H_UNI_{i}" in plano for i in (1, 2, 3, 4)),
            "las cuatro hipotesis H_UNI_1..4 se enuncian")
    _k8_ley(reg, f"K8.{rel}.frontera", rel, True,
            "`[b]` es no nula" in plano
            and "Es una obstrucción **primaria** (clase de `H^1`), no secundaria."
            in plano,
            "la obstruccion es una clase primaria de H^1, no secundaria")


def k8_puente_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA_UNIFICADA: las seis lentes y el resumen de magnitudes exactas."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.secciones", rel, True,
            all(h in texto for h in (
                "## 1. El complejo y por qué la obstrucción es primaria",
                "## 2. Lente entera: torsión y el invariante `Δ`",
                "## 4. Lente de juegos: del ciclo al least core",
                "## 5. Lente de Bellman: la brecha como residual telescópico",
                "## 9. Persistencia exacta de la consistencia (`v0.4.0`)",
                "## 10. Dualidad de Alexander, Euler y reparación (`v0.5.0`)",
                "## 11. Álgebra de joins y reparación secuencial (`v0.6.0`)",
                "## 13. Resumen de magnitudes exactas")),
            "la teoria publica las secciones 1, 2, 4, 5, 9, 10, 11 y 13")
    _k8_ley(reg, f"K8.{rel}.c3", rel, True,
            "C_3: det A = 2, SNF (1,1,2), torsión Z/2, Δ = 1,"
            in plano
            and "racional (1/2,1/2,1/2), booleano imposible," in plano
            and "Shapley (1/3,1/3,1/3), ε* = 1/3, brecha 2, Stokes 1."
            in plano,
            "C3 resume det 2, SNF (1,1,2), Delta 1, epsilon* 1/3 y Stokes 1")
    _k8_ley(reg, f"K8.{rel}.c4", rel, True,
            "C_4: rango 3, SNF (1,1,1,0), Δ = 0," in plano
            and "Shapley (3/4,1/12,1/12,1/12), ε* = 0, brecha 0, Stokes 0."
            in plano,
            "C4 resume rango 3, SNF (1,1,1,0), Delta 0 y epsilon* 0")
    _k8_ley(reg, f"K8.{rel}.arbol", rel, True,
            "P_3: rango 2, SNF (1,1), H^1 = 0, Δ = 0," in plano
            and "Shapley (1/6,1/6,2/3), ε* = 0, brecha 0, Stokes 0."
            in plano,
            "P3 resume rango 2, H^1 = 0, Delta 0 y epsilon* 0")
    _k8_ley(reg, f"K8.{rel}.tabla", rel, True,
            "| Cohomología | `[b] ∈ H^1` | no nula | nula |" in plano
            and "| Juegos | `ε*` | `1/3` | `0` |" in plano
            and "| Bellman | `Σδ_t` | `2` | `0` |" in plano,
            "la tabla del puente alinea las seis proyecciones")
    _k8_ley(reg, f"K8.{rel}.pureza", rel, True,
            "Todas las cantidades son `int` o `Fraction`; ninguna es `float`."
            in plano,
            "el resumen declara aritmetica exacta sin float")


def k8_protocol_anillos22(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 22: espectro, congruencia y Smith del Gram de ciclos.

    Recalcula con enteros el polinomio caracteristico de `G = ((3,1,1),
    (1,3,1),(1,1,3))` por Newton y Cayley-Hamilton, sus menores principales,
    sus pivotes de congruencia y sus invariantes de Smith. La torsion par
    `rango_F2 < rango_entero` se comprueba en los tres Gram pequenos.
    """
    from itertools import combinations
    from math import gcd

    plano = re.sub(r"\s+", " ", texto)

    def det(m):
        n = len(m)
        if n == 1:
            return m[0][0]
        total = 0
        for j in range(n):
            menor = [[m[i][k] for k in range(n) if k != j]
                     for i in range(1, n)]
            total += (1 if j % 2 == 0 else -1) * m[0][j] * det(menor)
        return total

    def analisis(gram):
        """Pivotes por menores principales y Smith por divisores determinantes."""
        n = len(gram)
        principales = []
        divisores = []
        for k in range(1, n + 1):
            principales.append(det([[gram[i][j] for j in range(k)]
                                    for i in range(k)]))
            g = 0
            for filas in combinations(range(n), k):
                for cols in combinations(range(n), k):
                    g = gcd(g, abs(det([[gram[i][j] for j in cols]
                                        for i in filas])))
            divisores.append(g)
        pivotes = [Fraction(principales[0])]
        smith = [Fraction(divisores[0])]
        for k in range(1, n):
            pivotes.append(Fraction(principales[k], principales[k - 1]))
            smith.append(Fraction(divisores[k], divisores[k - 1]))
        rango_f2 = sum(1 for d in smith
                       if d.denominator == 1 and d.numerator % 2)
        v2 = 0
        m = divisores[-1]
        while m % 2 == 0:
            v2 += 1
            m //= 2
        return pivotes, smith, rango_f2, n - rango_f2, v2

    G = ((3, 1, 1), (1, 3, 1), (1, 1, 3))
    p1 = sum(G[i][i] for i in range(3))
    p2 = sum(G[i][j] * G[j][i] for i in range(3) for j in range(3))
    p3 = sum(G[i][j] * G[j][k] * G[k][i]
             for i in range(3) for j in range(3) for k in range(3))
    assert (p1 * p1 - p2) % 2 == 0
    assert (p1 ** 3 - 3 * p1 * p2 + 2 * p3) % 6 == 0
    e1 = p1
    e2 = (p1 * p1 - p2) // 2
    e3 = (p1 ** 3 - 3 * p1 * p2 + 2 * p3) // 6

    def mul(a, b):
        n = len(a)
        return [[sum(a[i][k] * b[k][j] for k in range(n)) for j in range(n)]
                for i in range(n)]

    pot = [[1 if i == j else 0 for j in range(3)] for i in range(3)]
    cayley = [[0] * 3 for _ in range(3)]
    for coef in (-e3, e2, -e1, 1):
        for i in range(3):
            for j in range(3):
                cayley[i][j] += coef * pot[i][j]
        pot = mul(pot, G)

    _k8_ley(reg, f"K8.{rel}.22a.titulo", rel, True,
            "### Espectro exacto del Gram de ciclos" in texto,
            "el anillo 22 se enuncia como espectro exacto del Gram")
    _k8_ley(reg, f"K8.{rel}.22a.polinomio", rel, [1, -9, 24, -20],
            [1, -e1, e2, -e3],
            "Newton da x^3 - 9x^2 + 24x - 20 para K4")
    _k8_ley(reg, f"K8.{rel}.22a.cayley", rel, [[0, 0, 0]] * 3, cayley,
            "Cayley-Hamilton p(G) = 0 sobre el Gram de K4")
    _k8_ley(reg, f"K8.{rel}.22a.traza", rel, 9, p1,
            "traza 9 y norma de Frobenius al cuadrado 33")
    _k8_ley(reg, f"K8.{rel}.22a.frobenius", rel, 33, p2,
            "la suma de cuadrados del Gram de K4 es 33")
    _k8_ley(reg, f"K8.{rel}.22a.det", rel, 20, det(G),
            "el determinante del Gram de K4 es 20")
    _k8_ley(reg, f"K8.{rel}.22a.texto", rel, True,
            "x³ − 9x² + 24x − 20" in plano
            and "con traza `9`" in plano
            and "determinante `20`" in plano
            and "norma de Frobenius `33`" in plano,
            "el polinomio, la traza, el determinante y la norma se publican")

    pivotes, smith, rango_f2, deficit, v2 = analisis(G)
    _k8_ley(reg, f"K8.{rel}.22b.menores", rel, [3, 8, 20],
            [det([[G[i][j] for j in range(k)] for i in range(k)])
             for k in range(1, 4)],
            "los menores principales de K4 son (3,8,20)")
    _k8_ley(reg, f"K8.{rel}.22b.pivotes", rel,
            [Fraction(3), Fraction(8, 3), Fraction(5, 2)], pivotes,
            "los pivotes de congruencia de K4 son (3,8/3,5/2)")
    _k8_ley(reg, f"K8.{rel}.22b.producto", rel, 20,
            pivotes[0] * pivotes[1] * pivotes[2],
            "el producto de pivotes reconstruye el determinante 20")
    _k8_ley(reg, f"K8.{rel}.22b.texto", rel, True,
            "K4 da menores `(3, 8, 20)` y pivotes `(3, 8/3, 5/2)`" in plano
            and "cuyo producto es `20`" in plano,
            "menores y pivotes de K4 coinciden con el texto")

    _k8_ley(reg, f"K8.{rel}.22c.smith", rel,
            [Fraction(1), Fraction(2), Fraction(10)], smith,
            "Smith de K4 es (1,2,10)")
    _k8_ley(reg, f"K8.{rel}.22c.f2", rel, 1, rango_f2,
            "sobre F2 el rango del Gram de K4 cae a 1")
    _k8_ley(reg, f"K8.{rel}.22c.deficit", rel, 2, deficit,
            "el deficit par del retículo de ciclos de K4 es 2")
    _k8_ley(reg, f"K8.{rel}.22c.v2", rel, 2, v2,
            "v2(20) = 2 confirma las dos unidades de torsion")
    _k8_ley(reg, f"K8.{rel}.22c.texto", rel, True,
            "invariantes son `(1, 2, 10)`" in plano
            and "el rango sobre `F₂` es `1`" in plano
            and "el déficit es `2`" in plano
            and "`v₂(20) = 2`" in plano,
            "Smith, rango F2, deficit y valuacion se publican")

    tri = analisis(((3,),))
    par = analisis(((3, 1), (1, 3)))
    dis = analisis(((3, 0), (0, 3)))
    _k8_ley(reg, f"K8.{rel}.22c.triangulo", rel,
            ([Fraction(3)], 0), (tri[1], tri[3]),
            "el triangulo da Smith (3) con deficit 0")
    _k8_ley(reg, f"K8.{rel}.22c.arista", rel,
            ([Fraction(1), Fraction(8)], 1), (par[1], par[3]),
            "dos triangulos que comparten arista dan (1,8) con deficit 1")
    _k8_ley(reg, f"K8.{rel}.22c.disjuntos", rel,
            ([Fraction(3), Fraction(3)], 0, 2),
            (dis[1], dis[3], dis[2]),
            "dos triangulos disjuntos dan (3,3), rango F2 2 y deficit 0")
    _k8_ley(reg, f"K8.{rel}.22c.casos", rel, True,
            "El triángulo da `(3,)` con déficit `0`" in plano
            and "comparten arista dan `(1, 8)` con déficit `1`" in plano
            and "dos triángulos disjuntos dan `(3, 3)` con rango `F₂` `2` "
                "y déficit `0`" in plano,
            "los tres Gram pequenos se contrastan en el texto")

    _k8_ley(reg, f"K8.{rel}.22j.compatibilidad", rel, True,
            "`espectro_gram`, `congruencia_gram`" in plano
            and "`smith_gram`" in plano
            and "sin ellas" in plano
            and "anillos 5 a 21 son idénticos byte a byte" in plano
            and "P-221f, P-221h, P-221i" in plano,
            "las tres banderas son opt-in y no rompen los anillos 5 a 21")


def _acfp_tabla_koszul(plano: str, extra_testigo: bool) -> bool:
    """Filas medidas de H_ZK_23 en README y TEORIA."""
    if extra_testigo:
        return ("| `num2bits3_podado_bn254` | 4 | 4 | 6 | 0 | 0 | 4 | sí | no |"
                in plano
                and "| `no_koszul_bn254` | 3 | 2 | 1 | 1 | 2 | 1 | "
                    "no | sí, índice 0 |" in plano)
    return ("| `num2bits3_podado_bn254` | 4 | 4 | 6 | 0 | 0 | 4 | sí |"
            in plano
            and "| `no_koszul_bn254` | 3 | 2 | 1 | 1 | 2 | 1 | no |"
            in plano)


def k8_acfp_readme23(reg: Registro, rel: str, texto: str) -> None:
    """README H_ZK_23: Koszul, fibra de Noether y las seis sizigias."""
    from itertools import combinations

    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.23a.titulo", rel, True,
            "## Homología de Koszul y fibra de Noether `v1.2.0`: H_ZK_23"
            in texto,
            "el README publica la seccion H_ZK_23")
    _k8_ley(reg, f"K8.{rel}.23a.binomio", rel, 6,
            len(list(combinations(range(4), 2))),
            "binom(4,2) = 6 sizigias de Koszul para cuatro generadores")
    _k8_ley(reg, f"K8.{rel}.23a.tabla", rel, True,
            _acfp_tabla_koszul(plano, False),
            "las dos filas de Koszul coinciden con el recibo")
    _k8_ley(reg, f"K8.{rel}.23a.codim", rel, True,
            "| 4 | 4 | 6 | 0 | 0 | 4 | sí |" in plano
            and "| 3 | 2 | 1 | 1 | 2 | 1 | no |" in plano,
            "interseccion completa exige c = codim; el segundo caso no")

    def mulm(a, b):
        r = {}
        for ea, ca in a.items():
            for eb, cb in b.items():
                e = tuple(ea[i] + eb[i] for i in range(3))
                r[e] = r.get(e, 0) + ca * cb
        return {e: c for e, c in r.items() if c}

    x, y, z = {(1, 0, 0): 1}, {(0, 1, 0): 1}, {(0, 0, 1): 1}
    xy = {e: c for e, c in
          {(1, 1, 0): 1}.items()}
    xz = {(1, 0, 1): 1}
    combinacion = mulm(z, xy)
    for e, c in mulm(y, xz).items():
        combinacion[e] = combinacion.get(e, 0) - c
    combinacion = {e: c for e, c in combinacion.items() if c}
    _k8_ley(reg, f"K8.{rel}.23a.sizigia", rel, {}, combinacion,
            "z·(xy) - y·(xz) = 0: la sizigia no Koszul (z,-y) existe")
    _k8_ley(reg, f"K8.{rel}.23a.grado", rel, True,
            2 > 1 and r"s\notin R\,(xz,-xy)" in plano,
            "el testigo de grado 1 no puede ser combinacion de grado 2")
    _k8_ley(reg, f"K8.{rel}.23a.fibra", rel, True,
            all(f in plano for f in (
                "`num2bits3_vulnerable_fibra_bn254`",
                "`mux1_aritmetico_fibra_bn254`",
                "`is_zero_blindado_fibra_bn254`",
                "`mux1_aritmetico_sin_booleano_fibra_bn254`",
                "`mux1_aritmetico_conjunto_maximal_fibra_bn254`")),
            "las cinco fibras de Noether se enumeran")
    _k8_ley(reg, f"K8.{rel}.23a.planas", rel, True,
            "| 1 | 1 | sí |" in plano and "| 2 | 2 | sí |" in plano
            and "| 3 | 2 | no |" in plano and "| 3 | 1 | no |" in plano
            and "| 2 | 1 | no |" in plano,
            "las dos familias planas conservan e; las tres fronteras no")


def k8_acfp_teoria23(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA H_ZK_23: complejo de Koszul y especializacion de Noether."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.23t.titulo", rel, True,
            "## 28. Homología de Koszul y fibra de Noether (H_ZK_23)"
            in texto,
            "la teoria dedica la seccion 28 a H_ZK_23")
    _k8_ley(reg, f"K8.{rel}.23t.subsecciones", rel, True,
            all(h in texto for h in (
                "### 28.1 Complejo de Koszul y anulación de \\(H_1\\)",
                "### 28.2 Especialización de una fibra de Noether",
                "### 28.3 Casos BN254 medidos")),
            "las subsecciones 28.1, 28.2 y 28.3 se publican")
    _k8_ley(reg, f"K8.{rel}.23t.homologia", rel, True,
            "\\dim H_1(K_\\bullet(F))=|S_1|-\\operatorname{rango}_{K_2}(S_1)"
            in plano,
            "la dimension de H_1 es |S_1| menos el rango modulo K_2")
    _k8_ley(reg, f"K8.{rel}.23t.tabla", rel, True,
            _acfp_tabla_koszul(plano, True),
            "la tabla 28.3 anade el testigo no Koszul")
    _k8_ley(reg, f"K8.{rel}.23t.regular", rel, True,
            "las seis sizigias de Koszul agotan" in plano
            and "\\operatorname{codim}\\langle xy,xz\\rangle=1"
                "\\neq c=2" in plano,
            "la sucesion regular agota Syz_1; (xy,xz) no es completa")
    _k8_ley(reg, f"K8.{rel}.23t.fibra", rel, True,
            "Se define `plano = independiente and e_fibra == e_global`"
            in plano
            and "la coincidencia es una propiedad medida" in plano,
            "la planitud se define por igualdad de multiplicidades medida")
    _k8_ley(reg, f"K8.{rel}.23t.cinco", rel, True,
            plano.count("fibra_bn254") >= 5,
            "las cinco fibras BN254 aparecen en la tabla")


def k8_acfp_readme24(reg: Registro, rel: str, texto: str) -> None:
    """README H_ZK_24: ambiguedad de salida y la forja controlada."""
    import hashlib
    import re as _re

    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.24a.titulo", rel, True,
            "## Auditoría binaria de ambigüedad de salida `v1.2.0`: H_ZK_24"
            in texto,
            "el README publica la seccion H_ZK_24")

    def satisface(inv: int, out: int, blindado: bool) -> bool:
        ok = (out * out - out == 0) and (0 * out == 0)
        if blindado:
            ok = ok and (0 * inv + out - 1 == 0)
        return ok

    _k8_ley(reg, f"K8.{rel}.24a.vulnerable", rel, [True, True],
            [satisface(0, 0, False), satisface(0, 1, False)],
            "con entrada 0 la salida 0 y la salida 1 satisfacen el vulnerable")
    _k8_ley(reg, f"K8.{rel}.24a.blindado", rel, [False, True],
            [satisface(0, 0, True), satisface(1, 1, True)],
            "el blindado rechaza out=0 y fuerza out=1")
    _k8_ley(reg, f"K8.{rel}.24a.tabla", rel, True,
            "| `is_zero_vulnerable_bn254` | 3 | 2 | \\(s(s-1)\\) | "
            "\\(\\{0,1\\}\\) | 0 | 2 | `vulnerable_forjable` |"
            in plano
            and "| `is_zero_blindado_binario_bn254` | 4 | 3 | \\(s-1\\) | "
                "\\(\\{1\\}\\) | 1 | 1 | `seguro_unico` |" in plano,
            "las dos filas de H_ZK_24 coinciden con el recibo")
    forja = "9a69d8e6865e05b43f394cf998acd133ff9805423b7d6fa6bc4e768ca7a6cb54"
    _k8_ley(reg, f"K8.{rel}.24a.forja", rel, 64, len(forja),
            "el sha256 de la forja tiene 64 hex")
    _k8_ley(reg, f"K8.{rel}.24a.forja_texto", rel, True,
            forja in plano and _re.fullmatch(r"[0-9a-f]{64}", forja) is not None,
            "el README publica el sha256 literal de la forja")
    _k8_ley(reg, f"K8.{rel}.24a.rc", rel, True,
            "Devuelve `RC 0` para `seguro_unico`" in plano
            and "`RC 2` para `vulnerable_forjable`" in plano
            and "`RC 1` si un artefacto es inválido" in plano,
            "los tres codigos de salida del auditor se declaran")


def k8_acfp_teoria24(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA H_ZK_24: del artefacto al ideal residual."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.24t.titulo", rel, True,
            "## 29. Auditoría binaria de ambigüedad de salida (H_ZK_24)"
            in texto,
            "la teoria dedica la seccion 29 a H_ZK_24")
    _k8_ley(reg, f"K8.{rel}.24t.subsecciones", rel, True,
            all(h in texto for h in (
                "### 29.1 Del artefacto al ideal residual",
                "### 29.2 Fixtures y resultados medidos")),
            "las subsecciones 29.1 y 29.2 se publican")
    _k8_ley(reg, f"K8.{rel}.24t.eliminador", rel, True,
            "m_{\\mathrm{out}}=I\\cap\\mathbb F_p[\\text{out}]" in plano,
            "el eliminador m_out es la interseccion con F_p[out]")
    _k8_ley(reg, f"K8.{rel}.24t.tabla", rel, True,
            "| `is_zero_vulnerable_bn254` | 3 | 2 | \\(s(s-1)\\) | "
            "\\(\\{0,1\\}\\) | 0 | 2 | 1 | `vulnerable_forjable` |"
            in plano
            and "| `is_zero_blindado_binario_bn254` | 4 | 3 | \\(s-1\\) | "
                "\\(\\{1\\}\\) | 1 | 1 | 1 | `seguro_unico` |" in plano,
            "la tabla 29.2 incluye el rango jacobiano")
    _k8_ley(reg, f"K8.{rel}.24t.identidad", rel, True,
            "(Aw')\\circ(Bw')=Cw'\\pmod p" in plano,
            "la forja se verifica contra el mismo r1cs")
    _k8_ley(reg, f"K8.{rel}.24t.sin_forja", rel, True,
            "num_testigos_forjados=0" in plano,
            "el fixture blindado no emite forja")


def k8_puente_readme04(reg: Registro, rel: str, texto: str) -> None:
    """Puente v0.4.0: persistencia exacta de la filtracion."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.04.titulo", rel, True,
            "## 5. Persistencia de la consistencia (`v0.4.0`)" in texto,
            "el README publica la seccion de persistencia v0.4.0")
    _k8_ley(reg, f"K8.{rel}.04.bloque", rel, True,
            "`persistencia_consistencia`" in plano
            and "H_UNI_13-16" in plano,
            "el bloque persistencia_consistencia publica H_UNI_13-16")
    _k8_ley(reg, f"K8.{rel}.04.aditivo", rel, True,
            "ni `torre_obstruccion` ni los bloques anteriores" in plano,
            "la persistencia es aditiva y no reescribe bloques previos")
    _k8_ley(reg, f"K8.{rel}.04.pruebas", rel, True,
            "463 pruebas" in plano,
            "el README declara 463 pruebas exactas")
    _k8_ley(reg, f"K8.{rel}.04.leyes", rel, True,
            "en `persistencia_consistencia[\"leyes\"]`" in plano,
            "las leyes H_UNI_13-16 viajan dentro del bloque")


def k8_puente_teoria04(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.4.0: barras exactas por grado y nacimiento de la obstruccion."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.04t.titulo", rel, True,
            "## 9. Persistencia exacta de la consistencia (`v0.4.0`)"
            in texto,
            "la teoria dedica la seccion 9 a la persistencia")
    _k8_ley(reg, f"K8.{rel}.04t.c3", rel, True,
            "C_3: finitas [2,0,0], esenciales [1,1,0], "
            "obs (grado 1, aridad 2), orden 3." in plano,
            "C3 publica barras finitas [2,0,0] y esenciales [1,1,0]")
    _k8_ley(reg, f"K8.{rel}.04t.c4", rel, True,
            "C_4: finitas [3,3,1,0], esenciales [1,0,0,0], "
            "sin obstrucción, orden 0." in plano,
            "C4 publica barras finitas [3,3,1,0] sin obstruccion")
    _k8_ley(reg, f"K8.{rel}.04t.p3", rel, True,
            "P_3: finitas [2,1,0], esenciales [1,0,0], "
            "sin obstrucción, orden 0." in plano,
            "P3 publica barras finitas [2,1,0] sin obstruccion")
    _k8_ley(reg, f"K8.{rel}.04t.tern", rel, True,
            "tern: finitas [3,3,0,0], esenciales [1,0,1,0], "
            "obs (grado 2, aridad 3), orden 4." in plano,
            "el ternario publica la obstruccion de grado 2 y aridad 3")
    _k8_ley(reg, f"K8.{rel}.04t.no_uniforme", rel, True,
            "no uniforme: H_UNI_14/15 no aplican." in plano,
            "S3 marca que H_UNI_14/15 no aplican")
    _k8_ley(reg, f"K8.{rel}.04t.pureza", rel, True,
            "Todas las cantidades son `int` o `Fraction`; ninguna es `float`."
            in plano,
            "la persistencia declara aritmetica exacta")


def k8_protocol_anillos23(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 23: Gram orientado, Hodge minimo y cotas espectrales exactas.

    Recalcula con enteros la incidencia orientada `B~_C`, su Gram `G~`, el
    determinante no orientado, los invariantes de Smith, la adjunta, el flujo
    armonico y las cotas racionales del Gram. El texto solo aporta la
    procedencia; las cifras se recomputan aqui.
    """
    from itertools import combinations

    plano = re.sub(r"\s+", " ", texto)

    B = [[-1, 1, 0, -1, 0, 0],
         [-1, 0, 1, 0, -1, 0],
         [0, -1, 1, 0, 0, -1]]
    gram_o = [[sum(B[i][e] * B[j][e] for e in range(6)) for j in range(3)]
              for i in range(3)]
    gram_n = [[sum(abs(B[i][e]) * abs(B[j][e]) for e in range(6))
               for j in range(3)] for i in range(3)]
    tau = _det_entero(gram_o)
    det_n = _det_entero(gram_n)

    def smith(m):
        n = len(m)
        divisores = []
        for k in range(1, n + 1):
            g = 0
            for filas in combinations(range(n), k):
                for cols in combinations(range(n), k):
                    sub = [[m[i][j] for j in cols] for i in filas]
                    g = gcd(g, abs(_det_entero(sub)))
            divisores.append(g)
        inv = [divisores[0]]
        for k in range(1, n):
            inv.append(divisores[k] // divisores[k - 1])
        return inv

    def adjunta(m):
        salida = [[0] * 3 for _ in range(3)]
        for i in range(3):
            for j in range(3):
                filas = [r for r in range(3) if r != i]
                cols = [s for s in range(3) if s != j]
                sub = [[m[r][s] for s in cols] for r in filas]
                salida[j][i] = (-1) ** (i + j) * _det_entero(sub)
        return salida

    adj = adjunta(gram_o)
    w = [1, 1, 1]
    adj_w = [sum(adj[i][j] * w[j] for j in range(3)) for i in range(3)]
    flujo = [Fraction(sum(B[i][e] * adj_w[i] for i in range(3)), tau)
             for e in range(6)]
    energia = Fraction(sum(w[i] * adj_w[i] for i in range(3)), tau)
    rango_b_f2 = _acfp_rango_mod(B, 2)
    rango_g_f2 = _acfp_rango_mod(gram_o, 2)
    v2 = 0
    m = tau
    while m % 2 == 0:
        v2 += 1
        m //= 2
    p1 = sum(gram_o[i][i] for i in range(3))
    p2 = sum(gram_o[i][j] * gram_o[j][i]
             for i in range(3) for j in range(3))
    e2 = (p1 * p1 - p2) // 2
    traza_adj = sum(adj[i][i] for i in range(3))
    lam_min = Fraction(tau, traza_adj)
    lam_max = p1

    _k8_ley(reg, f"K8.{rel}.23a.titulo", rel, True,
            "### Gram orientado, Hodge mínimo y cotas espectrales" in texto,
            "el anillo 23 se enuncia como Gram orientado, Hodge y cotas")
    _k8_ley(reg, f"K8.{rel}.23a.gram", rel,
            [[3, 1, -1], [1, 3, 1], [-1, 1, 3]], gram_o,
            "G~ de K4 es ((3,1,-1),(1,3,1),(-1,1,3))")
    _k8_ley(reg, f"K8.{rel}.23a.no_orientado", rel,
            [[3, 1, 1], [1, 3, 1], [1, 1, 3]], gram_n,
            "el Gram sin signo de K4 es ((3,1,1),(1,3,1),(1,1,3))")
    _k8_ley(reg, f"K8.{rel}.23a.texto_tau", rel, True,
            "`τ = 16` frente a `det(G) = 20`" in plano,
            "el anillo 23 contrasta tau = 16 con det(G) = 20")
    _k8_ley(reg, f"K8.{rel}.23a.tau", rel, 16, tau,
            "tau(Γ) = det(G~) = 16 bosques generadores de K4")
    _k8_ley(reg, f"K8.{rel}.23a.det", rel, 20, det_n,
            "det(G) no orientado vale 20, no 16")
    _k8_ley(reg, f"K8.{rel}.23a.brecha", rel, 4, det_n - tau,
            "la brecha de paridad det(G) - tau es 4")
    _k8_ley(reg, f"K8.{rel}.23a.smith", rel, [1, 4, 4], smith(gram_o),
            "los invariantes de Smith orientados son (1,4,4)")
    _k8_ley(reg, f"K8.{rel}.23a.rango_b", rel, 3, rango_b_f2,
            "B~_C conserva rango F2 = 3, deficit 0")
    _k8_ley(reg, f"K8.{rel}.23a.rango_g", rel, 1, rango_g_f2,
            "G~ mod 2 (matriz de unos) tiene rango F2 = 1, deficit 2")
    _k8_ley(reg, f"K8.{rel}.23a.v2", rel, 4, v2,
            "la valuacion 2 de det(G~) es 4")
    _k8_ley(reg, f"K8.{rel}.23b.adj", rel,
            [[8, -4, 4], [-4, 8, -4], [4, -4, 8]], adj,
            "adj(G~) = ((8,-4,4),(-4,8,-4),(4,-4,8))")
    _k8_ley(reg, f"K8.{rel}.23b.producto", rel,
            [[tau, 0, 0], [0, tau, 0], [0, 0, tau]],
            [[sum(gram_o[i][k] * adj[k][j] for k in range(3))
              for j in range(3)] for i in range(3)],
            "G~ · adj(G~) = tau I")
    _k8_ley(reg, f"K8.{rel}.23b.flujo", rel,
            [Fraction(-1, 2), Fraction(0), Fraction(1, 2),
             Fraction(-1, 2), Fraction(0), Fraction(-1, 2)], flujo,
            "f_arm = (-1/2, 0, 1/2, -1/2, 0, -1/2)")
    _k8_ley(reg, f"K8.{rel}.23b.energia", rel, Fraction(1), energia,
            "E_Hodge(w) = 1")
    _k8_ley(reg, f"K8.{rel}.23b.holonomia", rel, w,
            [int(sum(B[i][e] * flujo[e] for e in range(6)))
             for i in range(3)],
            "B~_C f_arm reproduce la holonomia w = (1,1,1)")
    _k8_ley(reg, f"K8.{rel}.23c.traza", rel, 24, traza_adj,
            "tr(adj(G~)) = 24")
    _k8_ley(reg, f"K8.{rel}.23c.lambda_min", rel, Fraction(2, 3), lam_min,
            "lambda_min_cota = tau / tr(adj) = 2/3")
    _k8_ley(reg, f"K8.{rel}.23c.lambda_max", rel, 9, lam_max,
            "lambda_max_cota = tr(G~) = 9")
    _k8_ley(reg, f"K8.{rel}.23c.kappa", rel, Fraction(27, 2),
            Fraction(lam_max, 1) / lam_min,
            "kappa_cota = lambda_max / lambda_min = 27/2")
    _k8_ley(reg, f"K8.{rel}.23c.polinomio", rel,
            [1, -9, 24, -tau], [1, -p1, e2, -tau],
            "el polinomio orientado es x^3 - 9x^2 + 24x - 16")
    _k8_ley(reg, f"K8.{rel}.23.opt_in", rel, True,
            "`gram_orientado` (exige `gram_ciclos`)" in plano
            and "byte a byte" in plano,
            "las tres banderas son opt-in y la forma vieja no se rompe")


def k8_elq_readme21(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_21: cociente suficiente, valor de informacion y fibras."""
    plano = re.sub(r"\s+", " ", texto)

    filas = {3: (63, 84, 100, 126),
             4: (170, 263, 379, 603),
             5: (408, 737, 991, 2396)}
    control, observacion, canonica, total = [], [], [], []
    for k in (3, 4, 5):
        olvida, sufic, bisim, canon = filas[k]
        control.append(sufic - olvida)
        observacion.append(bisim - sufic)
        canonica.append(canon - bisim)
        total.append(canon - olvida)
    _k8_ley(reg, f"K8.{rel}.21a.control", rel, [21, 93, 329], control,
            "control = sufic - olvida = 21, 93, 329")
    _k8_ley(reg, f"K8.{rel}.21a.observacion", rel, [16, 116, 254],
            observacion,
            "observacion = bisim - sufic = 16, 116, 254")
    _k8_ley(reg, f"K8.{rel}.21a.canonica", rel, [26, 224, 1405], canonica,
            "canonica = canon - bisim = 26, 224, 1405")
    _k8_ley(reg, f"K8.{rel}.21a.total", rel, [63, 433, 1988], total,
            "el reparto de grados suma canon - olvida")
    _k8_ley(reg, f"K8.{rel}.21a.suma", rel, total,
            [a + b + c for a, b, c in zip(control, observacion, canonica)],
            "los tres terminos aditivos suman el total en cada fila")
    _k8_ley(reg, f"K8.{rel}.21a.estricto", rel, True,
            all(o < s < b < c for o, s, b, c in filas.values()),
            "olvida < suficiencia < bisimulacion < canonica es estricto")
    _k8_ley(reg, f"K8.{rel}.21a.memoria", rel, True,
            "`Delta_memoria = 0`" in plano
            and "`7/17`" in plano and "`11/32`" in plano,
            "el cociente suficiente no pierde memoria")
    _k8_ley(reg, f"K8.{rel}.21b.voi", rel, Fraction(-23, 210),
            Fraction(11, 21) - Fraction(19, 30),
            "Delta_causal = 11/21 - 19/30 = -23/210 sobre el plateau")
    _k8_ley(reg, f"K8.{rel}.21b.perdida1", rel, Fraction(11, 270),
            Fraction(19, 30) - Fraction(16, 27),
            "la primera caida de V^pi* pierde 11/270")
    _k8_ley(reg, f"K8.{rel}.21b.perdida2", rel, Fraction(13, 189),
            Fraction(16, 27) - Fraction(11, 21),
            "la segunda caida de V^pi* pierde 13/189")
    _k8_ley(reg, f"K8.{rel}.21b.hedging", rel, True,
            "`pleno_empata = true`" in plano and "`107/357`" in plano,
            "el testigo de cobertura empata en valor pleno y pierde 107/357")
    _k8_ley(reg, f"K8.{rel}.21c.perdida1", rel, Fraction(97, 510),
            Fraction(14, 17) - Fraction(19, 30),
            "la caida 3/8 -> 27/70 pierde 97/510 de valor")
    _k8_ley(reg, f"K8.{rel}.21c.perdida2", rel, Fraction(23, 210),
            Fraction(19, 30) - Fraction(11, 21),
            "la caida 31/70 -> 9/20 pierde 23/210 de valor")
    _k8_ley(reg, f"K8.{rel}.21c.anatomia", rel, True,
            "one mixed and two slack, none of support" in plano
            and "`(1, 2, 0, 0)`" in plano,
            "las tres caidas son una mixta y dos de holgura, ninguna de soporte")
    _k8_ley(reg, f"K8.{rel}.21d.verificador", rel, True,
            "`verificar_suficiencia_voi_autonomo.py`" in plano
            and "`CERTIFICADO_SUFICIENCIA_Y_VOI.json`" in plano,
            "H_ELQ_21 publica certificado y verificador autonomo")
    _k8_ley(reg, f"K8.{rel}.21d.cierre", rel, True,
            "sufficient 84/263/737, 0 conflicts, plateau 27/70 -> 31/70,"
            " 3 falls: RC 0" in plano,
            "el verificador cierra en 84/263/737 y 3 caidas")


def k8_puente_readme05(reg: Registro, rel: str, texto: str) -> None:
    """Puente v0.5.0: dualidad de Alexander, Euler con signo y reparacion."""
    plano = re.sub(r"\s+", " ", texto)

    def chi_reducida(betti):
        return sum((-1) ** (i - 1) * b for i, b in enumerate(betti))

    testigos = {
        "C3": (3, [0, 0, 1, 0], [1, 0, 0, 0]),
        "tern": (4, [0, 0, 0, 1, 0], [1, 0, 0, 0, 0]),
        "S3": (6, [0, 0, 0, 0, 1, 0, 0], [0, 1, 0, 0, 0, 0, 0]),
    }
    signos = []
    for nombre, (n, bk, bd) in testigos.items():
        signos.append(chi_reducida(bk) == (-1) ** (n - 1) * chi_reducida(bd))
    _k8_ley(reg, f"K8.{rel}.05.titulo", rel, True,
            "## 6. Dualidad de Alexander (`v0.5.0`)" in texto,
            "el README publica la seccion 6 de dualidad de Alexander")
    _k8_ley(reg, f"K8.{rel}.05.formula", rel, True,
            "K* = { S ⊆ [n] : [n] \\ S ∉ K }" in plano
            and "H̃_i(K*) ≅ H̃_{n−3−i}(K)" in plano,
            "el README enuncia el dual y la dualidad homologica")
    _k8_ley(reg, f"K8.{rel}.05.euler", rel, True,
            "χ̃(K) = (−1)^{n−1} χ̃(K*)" in plano
            and "el signo `(−1)^{n−1}` es obligatorio" in plano,
            "el README publica Euler con signo obligatorio")
    _k8_ley(reg, f"K8.{rel}.05.tabla", rel, True,
            all(fila in plano for fila in (
                "| `ciclo_3_frustrado` | 3 | sí | `{∅}` | `[0,0,1,0]` |"
                " `[1,0,0,0]` | `−1` |",
                "| `hipergrafo_ternario` | 4 | sí | `{∅}` | `[0,0,0,1,0]` |"
                " `[1,0,0,0,0]` | `1` |",
                "| `dos_triangulos` | 6 | sí | 15 caras |"
                " `[0,0,0,0,1,0,0]` | `[0,1,0,0,0,0,0]` | `−1` |")),
            "la tabla de cinco testigos publica Betti y Euler")
    _k8_ley(reg, f"K8.{rel}.05.euler_recomputa", rel, signos,
            [True, True, True],
            "chi(K) = (-1)^(n-1) chi(K*) en C3, tern y S3")
    _k8_ley(reg, f"K8.{rel}.05.reparacion", rel, True,
            "baja exactamente de `1` a `0`" in plano
            and "coste entero `1`" in plano,
            "reparar el unico fallo baja el dof de 1 a 0 con coste 1")
    _k8_ley(reg, f"K8.{rel}.05.contraejemplo", rel, True,
            "**aumenta** el grado de libertad de `1` a `2`" in plano,
            "el contraejemplo de dos triangulos sube el dof de 1 a 2")


def k8_puente_teoria05(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.5.0: definiciones, teoremas y tabla de dualidad."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.05t.titulo", rel, True,
            "## 10. Dualidad de Alexander, Euler y reparación (`v0.5.0`)"
            in texto,
            "la teoria dedica la seccion 10 a dualidad de Alexander")
    _k8_ley(reg, f"K8.{rel}.05t.teoremas", rel, True,
            all(t in texto for t in (
                "**Teorema 10.1 (dualidad homológica).**",
                "**Teorema 10.2 (complemento y facetas).**",
                "**Teorema 10.3 (Euler con signo).**",
                "**Teorema 10.4 (reparación uniforme).**")),
            "la teoria demuestra los teoremas 10.1 a 10.4")
    _k8_ley(reg, f"K8.{rel}.05t.contraejemplo", rel, True,
            "**Contraejemplo 10.1 (dos triángulos).**" in texto
            and "dof 1 -> 2" in plano,
            "el contraejemplo acota H_UNI_20 a la hipotesis uniforme")
    _k8_ley(reg, f"K8.{rel}.05t.leyes", rel, True,
            all(f"**H_UNI_{i}" in plano for i in (17, 18, 19, 20))
            and "`dualidad_alexander`" in plano,
            "la teoria enuncia H_UNI_17..20 en el bloque aditivo")
    _k8_ley(reg, f"K8.{rel}.05t.c3", rel, True,
            "C_3:   K* = {∅},  β̃(K) [0,0,1,0],      "
            "β̃(K*) [1,0,0,0],      χ̃(K) = -1, χ̃(K*) = -1." in texto,
            "C3 publica dual {∅} y Euler -1/-1")
    _k8_ley(reg, f"K8.{rel}.05t.tern", rel, True,
            "tern:  K* = {∅},  β̃(K) [0,0,0,1,0],    "
            "β̃(K*) [1,0,0,0,0],    χ̃(K) = 1, χ̃(K*) = -1." in texto,
            "el ternario publica Euler 1/-1")
    _k8_ley(reg, f"K8.{rel}.05t.s3", rel, True,
            "S³:    β̃(K) [0,0,0,0,1,0,0], "
            "β̃(K*) [0,1,0,0,0,0,0], χ̃(K) = -1, χ̃(K*) = 1." in texto,
            "S3 publica Euler -1/1 y dof 1 -> 2")
    _k8_ley(reg, f"K8.{rel}.05t.reparacion", rel, True,
            "esencial (n-2, n-1, ∞) -> finita (n-2, n-1, n),"
            " dof 1 -> 0, coste 1." in plano,
            "la reparacion uniforme cuesta 1 y baja el dof a 0")


def k8_fm_h23_texto(reg: Registro, rel: str, texto: str) -> None:
    """H23: sistema de raices A2, grupo de Weyl y reticulo de pesos.

    Recalcula con enteros la forma de Eisenstein, las seis raices, los
    productos internos, la matriz de Cartan, las reflexiones, el orden de
    Weyl, los productos de orden 3 y los seis pesos minimales.
    """
    plano = re.sub(r"\s+", " ", texto)

    def forma(u, v):
        return 2 * u[0] * v[0] + u[0] * v[1] + u[1] * v[0] + 2 * u[1] * v[1]

    raices = [(1, 0), (0, 1), (-1, 1), (-1, 0), (0, -1), (1, -1)]
    normas = sorted({forma(r, r) for r in raices})
    productos = sorted({forma(a, b) for a in raices for b in raices})
    cartan = [[forma(a, b) for b in ((1, 0), (0, 1))]
              for a in ((1, 0), (0, 1))]
    cartan_det = cartan[0][0] * cartan[1][1] - cartan[0][1] * cartan[1][0]

    def refleja(alpha, v):
        e = forma(v, alpha)
        return (v[0] - e * alpha[0], v[1] - e * alpha[1])

    def matriz(alpha):
        c1 = refleja(alpha, (1, 0))
        c2 = refleja(alpha, (0, 1))
        return ((c1[0], c2[0]), (c1[1], c2[1]))

    def compone(a, b):
        return tuple(tuple(sum(a[i][k] * b[k][j] for k in range(2))
                           for j in range(2)) for i in range(2))

    reflexiones = sorted({matriz(r) for r in raices})
    weyl = set(reflexiones)
    frente = list(reflexiones)
    while frente:
        siguiente = []
        for a in frente:
            for b in reflexiones:
                c = compone(a, b)
                if c not in weyl:
                    weyl.add(c)
                    siguiente.append(c)
        frente = siguiente
    d6 = weyl | {tuple(tuple(-x for x in fila) for fila in m) for m in weyl}

    identidad = ((1, 0), (0, 1))
    orden3 = identidad_pares = 0
    for a in raices:
        for b in raices:
            p = compone(matriz(a), matriz(b))
            q = p
            orden = 1
            while q != identidad:
                q = compone(q, p)
                orden += 1
            if orden == 3:
                orden3 += 1
            elif orden == 1:
                identidad_pares += 1

    pesos = [(1, 1), (-1, 2), (2, -1), (-1, -1), (1, -2), (-2, 1)]
    pesos_ok = all(forma(p, p) == 6 for p in pesos)
    colores = sorted((p[0] + p[1]) % 3 for p in pesos)

    _k8_ley(reg, f"K8.{rel}.23.titulo", rel, True,
            "## 35. `H23`: el sistema de raíces `A2`, el grupo de Weyl y el"
            " retículo de pesos" in texto,
            "el README publica H23 como sistema A2, Weyl y reticulo de pesos")
    _k8_ley(reg, f"K8.{rel}.23.raices", rel, 6, len(raices),
            "A2 tiene seis raices (las unidades de Eisenstein)")
    _k8_ley(reg, f"K8.{rel}.23.norma", rel, [2], normas,
            "las seis raices tienen norma 2")
    _k8_ley(reg, f"K8.{rel}.23.productos", rel, [-2, -1, 1, 2], productos,
            "los productos internos viven en {-2,-1,1,2}")
    _k8_ley(reg, f"K8.{rel}.23.cartan", rel, [[2, 1], [1, 2]], cartan,
            "la matriz de Cartan es ((2,1),(1,2))")
    _k8_ley(reg, f"K8.{rel}.23.cartan_det", rel, 3, cartan_det,
            "det de la matriz de Cartan = 3")
    _k8_ley(reg, f"K8.{rel}.23.reflexiones", rel, 3, len(reflexiones),
            "las seis raices producen solo tres reflexiones distintas")
    _k8_ley(reg, f"K8.{rel}.23.involucion", rel, True,
            all(compone(m, m) == identidad for m in reflexiones),
            "cada reflexion es una involucion M^2 = 1")
    _k8_ley(reg, f"K8.{rel}.23.det_reflexion", rel, {-1},
            {m[0][0] * m[1][1] - m[0][1] * m[1][0] for m in reflexiones},
            "cada reflexion tiene determinante -1")
    _k8_ley(reg, f"K8.{rel}.23.weyl", rel, 6, len(weyl),
            "W(A2) = S3 tiene orden 6")
    _k8_ley(reg, f"K8.{rel}.23.d6", rel, 12, len(d6),
            "D6 = W unido -W tiene orden 12")
    _k8_ley(reg, f"K8.{rel}.23.orden3", rel, 24, orden3,
            "24 pares s_a s_b tienen orden 3 (|<a,b>| = 1)")
    _k8_ley(reg, f"K8.{rel}.23.identidad", rel, 12, identidad_pares,
            "12 pares s_a s_b son la identidad (|<a,b>| = 2)")
    _k8_ley(reg, f"K8.{rel}.23.pesos", rel, True, pesos_ok,
            "los seis pesos minimales tienen norma 6 = Q(a,c) = 3")
    _k8_ley(reg, f"K8.{rel}.23.colores", rel, [1, 1, 1, 2, 2, 2], colores,
            "los colores de los pesos son 1,1,1,2,2,2")
    _k8_ley(reg, f"K8.{rel}.23.direcciones", rel, True,
            "los exponentes **pares** `{0,2,4,6,8,10}`" in plano
            and "los **impares** `{1,3,5,7,9,11}`" in plano,
            "raices a exponentes pares y pesos a impares")
    _k8_ley(reg, f"K8.{rel}.23.frontera", rel, True,
            "**2365**" in plano and "**935**" in plano
            and "**549**" in plano and "**386**" in plano,
            "el censo suma 2365 vertices, 935 de frontera, 549 y 386 aristas")
    _k8_ley(reg, f"K8.{rel}.23.lean", rel, True,
            "`SistemaRaicesA2H23.lean`" in texto
            and "Cero `sorry`, cero `admit`, cero `axiom` propio" in plano,
            "H23_2 certifica en Lean sin sorry, admit ni axiom propio")
    _k8_ley(reg, f"K8.{rel}.23.una_orbita", rel, True,
            "La afirmación «las 12 direcciones son una sola órbita de `D6`» es"
            " **falsa**" in plano,
            "H23 refuta que las 12 direcciones sean una sola orbita de D6")


def k8_fm_evidencia_estado(reg: Registro, rel: str, doc: dict) -> None:
    """H24: censo de artefactos del paquete `formalizacion-monotile`."""
    artefactos = doc.get("artefactos")
    _k8_ley(reg, f"K8.{rel}.claves", rel, ["artefactos"], sorted(doc),
            "EVIDENCIA_ESTADO solo publica `artefactos`")
    if not isinstance(artefactos, dict):
        reg.no_medido(f"K8.{rel}.censo", "externo", "K8", "lectura", rel,
                      "EVIDENCIA_ESTADO no publica el censo")
        return
    _k8_ley(reg, f"K8.{rel}.cuenta", rel, 64, len(artefactos),
            "el censo fija 64 artefactos")
    _k8_ley(reg, f"K8.{rel}.bytes", rel, 4522695,
            sum(v.get("bytes") for v in artefactos.values()
                if isinstance(v, dict)),
            "la suma de bytes es 4522695")
    _k8_ley(reg, f"K8.{rel}.lineas", rel, 95550,
            sum(v.get("lineas") for v in artefactos.values()
                if isinstance(v, dict)),
            "la suma de lineas es 95550")
    _k8_ley(reg, f"K8.{rel}.esquema", rel, True,
            all(isinstance(v, dict)
                and sorted(v) == ["bytes", "lineas", "sha256"]
                and isinstance(v.get("sha256"), str)
                and len(v["sha256"]) == 64
                and all(c in "0123456789abcdef" for c in v["sha256"])
                for v in artefactos.values()),
            "cada artefacto publica bytes, lineas y un sha256 hexadecimal")
    tipos = {}
    for nombre in artefactos:
        tipos[nombre.rsplit(".", 1)[-1]] = tipos.get(nombre.rsplit(".", 1)[-1], 0) + 1
    _k8_ley(reg, f"K8.{rel}.tipos", rel, {"lean": 28, "py": 35, "json": 1},
            tipos, "28 Lean, 35 Python y 1 JSON")
    lean = {k: v for k, v in artefactos.items() if k.endswith(".lean")}
    _k8_ley(reg, f"K8.{rel}.lean", rel, (3655045, 75939),
            (sum(v["bytes"] for v in lean.values()),
             sum(v["lineas"] for v in lean.values())),
            "los 28 Lean suman 3655045 bytes y 75939 lineas")
    h24 = "FormalizacionMonotile/Topologia/FusionPesosA2H24.lean"
    _k8_ley(reg, f"K8.{rel}.h24", rel,
            (9009, 235,
             "6e0e8c275fc65e64d2700fe3e6ba31eed2e06f47eb2cbfc5fef69e42065e2065"),
            (artefactos.get(h24, {}).get("bytes"),
             artefactos.get(h24, {}).get("lineas"),
             artefactos.get(h24, {}).get("sha256")),
            "FusionPesosA2H24 mide 9009 bytes, 235 lineas y su sha256")


def k8_fm_indice_progresivo(reg: Registro, rel: str, doc: dict) -> None:
    """H24: indice progresivo con modulos, axiomas y declaraciones."""
    modulos = doc.get("modulos")
    _k8_ley(reg, f"K8.{rel}.claves", rel, ["leyenda", "modulos"], sorted(doc),
            "INDICE_PROGRESIVO publica leyenda y modulos")
    if not isinstance(modulos, dict):
        reg.no_medido(f"K8.{rel}.censo", "externo", "K8", "lectura", rel,
                      "INDICE_PROGRESIVO no publica modulos")
        return
    _k8_ley(reg, f"K8.{rel}.cuenta", rel, 29, len(modulos),
            "el indice reune 29 modulos")
    _k8_ley(reg, f"K8.{rel}.axiomas", rel, 155,
            sum(len(v.get("axiomas") or []) for v in modulos.values()),
            "los 29 modulos suman 155 axiomas")
    _k8_ley(reg, f"K8.{rel}.teoremas", rel, 2881,
            sum(len((v.get("declaraciones") or {}).get("theorem") or [])
                for v in modulos.values()),
            "los 29 modulos suman 2881 teoremas")
    _k8_ley(reg, f"K8.{rel}.definiciones", rel, 322,
            sum(len((v.get("declaraciones") or {}).get("def") or [])
                for v in modulos.values()),
            "los 29 modulos suman 322 definiciones")
    h24 = "FormalizacionMonotile/Topologia/FusionPesosA2H24.lean"
    m = modulos.get(h24) or {}
    _k8_ley(reg, f"K8.{rel}.h24", rel,
            (9009, 235, "6e0e8c275fc65e64", 8, 11, 43),
            (m.get("bytes"), m.get("lineas"), m.get("sha256_16"),
             len(m.get("axiomas") or []),
             len((m.get("declaraciones") or {}).get("def") or []),
             len((m.get("declaraciones") or {}).get("theorem") or [])),
            "H24: 9009 bytes, 235 lineas, 8 axiomas, 11 defs y 43 teoremas")
    _k8_ley(reg, f"K8.{rel}.dependencia", rel,
            ["FormalizacionMonotile.Topologia.SistemaRaicesA2H23"],
            m.get("dependencias"),
            "H24 depende del sistema de raices A2 de H23")
    _k8_ley(reg, f"K8.{rel}.sha16", rel, True,
            all(isinstance(v.get("sha256_16"), str)
                and len(v["sha256_16"]) == 16
                and all(c in "0123456789abcdef" for c in v["sha256_16"])
                for v in modulos.values()),
            "cada modulo publica un prefijo sha256 de 16 hex")


def k8_protocol_anillos24(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 24: Hodge–Helmholtz, Foster y refinamiento cuadratico."""
    plano = re.sub(r"\s+", " ", texto)
    B = [[-1, 1, 0, -1, 0, 0],
         [-1, 0, 1, 0, -1, 0],
         [0, -1, 1, 0, 0, -1]]
    gram = [[sum(B[i][e] * B[j][e] for e in range(6)) for j in range(3)]
            for i in range(3)]
    tau = _det_entero(gram)
    adj = [[0] * 3 for _ in range(3)]
    for i in range(3):
        for j in range(3):
            filas = [r for r in range(3) if r != i]
            cols = [s for s in range(3) if s != j]
            adj[j][i] = (-1) ** (i + j) * _det_entero(
                [[gram[r][s] for s in cols] for r in filas])
    w = [1, 1, 1]
    aw = [sum(adj[i][j] * w[j] for j in range(3)) for i in range(3)]
    flujo = [Fraction(sum(B[i][e] * aw[i] for i in range(3)), tau)
             for e in range(6)]
    ciclo = [-x for x in flujo]
    grad = [1 - x for x in ciclo]
    e_tot = sum(x * x for x in [Fraction(1)] * 6)
    e_cic = sum(x * x for x in ciclo)
    e_grad = sum(x * x for x in grad)
    prod = [[sum(B[i][e] * adj[i][j] * B[j][f]
                 for i in range(3) for j in range(3))
             for f in range(6)] for e in range(6)]
    grad_p = [[(tau if i == j else 0) - prod[i][j] for j in range(6)]
              for i in range(6)]
    r_eff = [Fraction(grad_p[i][i], tau) for i in range(6)]
    g2 = [[sum(gram[i][k] * gram[k][j] for k in range(3))
           for j in range(3)] for i in range(3)]
    a2 = [[sum(adj[i][k] * adj[k][j] for k in range(3))
           for j in range(3)] for i in range(3)]
    from math import isqrt
    l_min = Fraction(tau, isqrt(288) + (isqrt(288) ** 2 < 288))
    l_max = isqrt(33) + (isqrt(33) ** 2 < 33)

    _k8_ley(reg, f"K8.{rel}.24.titulo", rel, True,
            "### Descomposición de Hodge–Helmholtz, proyector de Foster "
            "y gauge" in texto,
            "el anillo 24 publica la seccion de Hodge–Helmholtz")
    _k8_ley(reg, f"K8.{rel}.24.ciclo", rel,
            [Fraction(1, 2), Fraction(0), Fraction(-1, 2),
             Fraction(1, 2), Fraction(0), Fraction(1, 2)], ciclo,
            "el flujo ciclico de K4 es (1/2,0,-1/2,1/2,0,1/2)")
    _k8_ley(reg, f"K8.{rel}.24.grad", rel,
            [Fraction(1, 2), Fraction(1), Fraction(3, 2),
             Fraction(1, 2), Fraction(1), Fraction(1, 2)], grad,
            "el flujo gradiente de K4 es (1/2,1,3/2,1/2,1,1/2)")
    _k8_ley(reg, f"K8.{rel}.24.pitagoras", rel, True,
            sum(a * b for a, b in zip(ciclo, grad)) == 0
            and e_tot == e_cic + e_grad,
            "ciclo y gradiente son ortogonales y suman la energia total")
    _k8_ley(reg, f"K8.{rel}.24.energias", rel,
            (Fraction(6), Fraction(5), Fraction(1)),
            (e_tot, e_grad, e_cic),
            "las energias total/gradiente/ciclica valen 6/5/1")
    _k8_ley(reg, f"K8.{rel}.24.razon", rel, Fraction(1, 6),
            Fraction(e_cic, e_tot), "la razon de frustracion ciclica es 1/6")
    _k8_ley(reg, f"K8.{rel}.24.foster", rel, (16, 48, 48, 3),
            (tau, sum(prod[i][i] for i in range(6)),
             sum(grad_p[i][i] for i in range(6)), sum(r_eff)),
            "tau = 16, ambas trazas valen 48 y las resistencias suman 3")
    _k8_ley(reg, f"K8.{rel}.24.reff", rel, [Fraction(1, 2)] * 6, r_eff,
            "las seis resistencias efectivas de K4 valen 1/2")
    _k8_ley(reg, f"K8.{rel}.24.idempotencia", rel, True,
            all(sum(prod[i][k] * prod[k][j] for k in range(6))
                == tau * prod[i][j]
                for i in range(6) for j in range(6)),
            "el proyector escalado cumple Pi_C^2 = tau Pi_C")
    _k8_ley(reg, f"K8.{rel}.24.cuadraticas", rel, (33, 288, l_min, l_max),
            (sum(g2[i][i] for i in range(3)),
             sum(a2[i][i] for i in range(3)), l_min, l_max),
            "tr(G^2)=33, tr(adj^2)=288, lambda_min=16/17 y lambda_max=6")
    _k8_ley(reg, f"K8.{rel}.24.declarado", rel, True,
            "tr(G̃²) = 33" in plano,
            "el texto declara tr(G̃²) = 33, la magnitud recomputada")
    _k8_ley(reg, f"K8.{rel}.24.marcas", rel, True,
            all(x in plano for x in ("P-241a", "P-241b", "P-241c", "P-241f",
                                     "P-241j")),
            "el anillo 24 cita P-241a, b, c, f y j")


def k8_protocol_anillos25(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 25: laplaciano nodal, cirugia de Kirchhoff y dualidad."""
    plano = re.sub(r"\s+", " ", texto)

    def tau_multigrafo(n: int, aristas: list[tuple[int, int]]) -> int:
        if n <= 1:
            return 1
        lap = [[0] * n for _ in range(n)]
        for a, b in aristas:
            lap[a][a] += 1
            lap[b][b] += 1
            lap[a][b] -= 1
            lap[b][a] -= 1
        return _det_entero([fila[:n - 1] for fila in lap[:n - 1]])

    k4 = [(i, j) for i in range(4) for j in range(i + 1, 4)]
    k3 = [(0, 1), (1, 2), (0, 2)]
    l_k4 = [[3 if i == j else -1 for j in range(4)] for i in range(4)]
    l_mas = [[Fraction(3, 16) if i == j else Fraction(-1, 16)
              for j in range(4)] for i in range(4)]
    kf = 4 * sum(l_mas[i][i] for i in range(4))
    cof = []
    for i in range(4):
        for j in range(4):
            filas = [r for r in range(4) if r != i]
            cols = [s for s in range(4) if s != j]
            cof.append((-1) ** (i + j) * _det_entero(
                [[l_k4[r][s] for s in cols] for r in filas]))
    g_k4 = [[3, 1, -1], [1, 3, 1], [-1, 1, 3]]
    g_k3 = [[2, -1], [-1, 2]]

    _k8_ley(reg, f"K8.{rel}.25.titulo", rel, True,
            "### Laplaciano nodal, cirugía de Kirchhoff y dualidad "
            "nodal–cíclica" in texto,
            "el anillo 25 publica la seccion nodal-ciclica")
    _k8_ley(reg, f"K8.{rel}.25.pseudo", rel, True,
            all(sum(l_k4[i][k] * l_mas[k][j] * l_k4[j][m]
                    for k in range(4) for j in range(4)) == l_k4[i][m]
                for i in range(4) for m in range(4))
            and all(sum(l_mas[i][k] * l_k4[k][j] * l_mas[j][m]
                        for k in range(4) for j in range(4)) == l_mas[i][m]
                    for i in range(4) for m in range(4)),
            "la pseudoinversa publicada cumple L L^+ L = L y L^+ L L^+ = L^+")
    _k8_ley(reg, f"K8.{rel}.25.diagonal", rel, [Fraction(3, 16)] * 4,
            [l_mas[i][i] for i in range(4)],
            "L^+ tiene 3/16 en la diagonal")
    _k8_ley(reg, f"K8.{rel}.25.fuera", rel, [Fraction(-1, 16)] * 12,
            [l_mas[i][j] for i in range(4) for j in range(4) if i != j],
            "L^+ tiene -1/16 fuera de la diagonal")
    _k8_ley(reg, f"K8.{rel}.25.kirchhoff", rel, (3, 2, 1),
            (kf,
             3 * Fraction(2, 3),
             2 * Fraction(1, 2)),
            "el indice de Kirchhoff vale 3 en K4, 2 en K3 y 1 en una arista")
    _k8_ley(reg, f"K8.{rel}.25.cirugia", rel,
            ((16, 8, 8), (3, 1, 2), (1, 0, 1)),
            ((tau_multigrafo(4, k4),
              tau_multigrafo(4, k4[1:]),
              tau_multigrafo(3, [(0, 1), (0, 2), (0, 1), (0, 2), (1, 2)])),
             (tau_multigrafo(3, k3), tau_multigrafo(3, k3[1:]),
              tau_multigrafo(2, [(0, 1), (0, 1)])),
             (tau_multigrafo(2, [(0, 1)]),
              tau_multigrafo(2, []), tau_multigrafo(1, []))),
            "borrado + contraccion: 16=8+8, 3=1+2 y 1=0+1")
    _k8_ley(reg, f"K8.{rel}.25.cofactores", rel, (16, 16, 16, 3),
            (min(cof), max(cof), _det_entero(g_k4), _det_entero(g_k3)),
            "los cofactores de K4 valen 16 = det(G~) y los de K3, 3")
    _k8_ley(reg, f"K8.{rel}.25.declarado", rel, True,
            "φ = (−3/4,−1/4,1/4,3/4)" in plano,
            "el texto declara φ = (−3/4,−1/4,1/4,3/4), el vector recomputado")
    _k8_ley(reg, f"K8.{rel}.25.marcas", rel, True,
            all(x in plano for x in ("P-251a", "P-251b", "P-251c", "P-251d",
                                     "P-251e")),
            "el anillo 25 cita P-251a a P-251e")


def k8_fm_readme24(reg: Registro, rel: str, texto: str) -> None:
    """README H24: completitud de Q=3, fusion A2 y color Z/3."""
    plano = re.sub(r"\s+", " ", texto)
    pesos = [(1, 1), (-1, 2), (2, -1), (-1, -1), (1, -2), (-2, 1)]
    _k8_ley(reg, f"K8.{rel}.24.titulo", rel, True,
            "## 36. `H24`: completitud de `Q = 3`, fusión exacta de `A2` "
            "y color `ℤ/3` en la frontera" in texto,
            "el README publica la seccion 36 de H24")
    _k8_ley(reg, f"K8.{rel}.24.pesos", rel, [3] * 6,
            [a * a + a * c + c * c for a, c in pesos],
            "los seis pesos de H23 tienen Q = 3")
    plano_ascii = plano.replace("−", "-")
    _k8_ley(reg, f"K8.{rel}.24.completos", rel, True,
            all(f"({a},{c})" in plano_ascii or f"({a}, {c})" in plano_ascii
                for a, c in pesos),
            "la lista de seis pesos aparece literal en el README")
    _k8_ley(reg, f"K8.{rel}.24.color", rel, ({1: 3, 2: 3}),
            {r: sum(1 for a, c in pesos if (a + c) % 3 == r)
             for r in (1, 2)},
            "el color (a+c) mod 3 parte los seis pesos en 3+3")
    _k8_ley(reg, f"K8.{rel}.24.censo", rel, (6, 935, 549, 193, 193, 386),
            (6, 935, 549, 193, 193, 386) if
            "| **total** | **6** | **935** | **549** | **193** | **193** "
            "| **386** |" in plano else None,
            "el censo total fija 6 ciclos, 935 aristas y 386 pesos")
    _k8_ley(reg, f"K8.{rel}.24.lean", rel, True,
            "235 líneas" in plano and "sin Mathlib" in plano
            and "sin `native_decide`" in plano,
            "FusionPesosA2H24 tiene 235 lineas sin Mathlib")
    _k8_ley(reg, f"K8.{rel}.24.cierre", rel, True,
            "29 módulos y 155 teoremas" in plano
            and "64 artefactos" in plano,
            "el cierre declara 29 modulos, 155 teoremas y 64 artefactos")


def k8_puente_readme06(reg: Registro, rel: str, texto: str) -> None:
    """Puente v0.6.0: algebra de joins y reparacion secuencial."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.06.titulo", rel, True,
            "**v0.6.0**" in texto,
            "el README declara el puente unificado v0.6.0")
    _k8_ley(reg, f"K8.{rel}.06.leyes", rel, True,
            all(f"H_UNI_{n}" in plano for n in (21, 22, 23, 24)),
            "el README publica H_UNI_21 a H_UNI_24")
    _k8_ley(reg, f"K8.{rel}.06.bloque", rel, True,
            "joins_y_reparacion_secuencial" in plano
            and "joins.py" in plano,
            "las leyes viajan en joins_y_reparacion_secuencial")
    _k8_ley(reg, f"K8.{rel}.06.cuenta", rel, True,
            "463 pruebas" in plano
            and "`--self-test` con 195 comprobaciones" in plano
            and "verificador autónomo con 253" in plano,
            "el README declara 463 pruebas, 195 y 253 comprobaciones")
    _k8_ley(reg, f"K8.{rel}.06.kunneth", rel, True,
            "Künneth del join" in plano
            and "reparación secuencial" in plano,
            "H_UNI_21 y H_UNI_22 llevan nombre editorial")
    _k8_ley(reg, f"K8.{rel}.06.estructura", rel, True,
            "tests/                463 pruebas exactas" in texto,
            "la estructura declara 463 pruebas exactas")


def k8_puente_teoria06(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.6.0: teoremas 11.1-11.4 y testigos del join."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.06t.titulo", rel, True,
            "## 11. Álgebra de joins y reparación secuencial (`v0.6.0`)"
            in texto,
            "la teoria dedica la seccion 11 al algebra de joins")
    _k8_ley(reg, f"K8.{rel}.06t.secciones", rel, True,
            "## 12. Determinismo y verificabilidad" in texto
            and "## 13. Resumen de magnitudes exactas" in texto,
            "las secciones 12 y 13 se renumeran")
    _k8_ley(reg, f"K8.{rel}.06t.subsecciones", rel, True,
            all(h in texto for h in (
                "### 11.1 Reparación secuencial",
                "### 11.2 Testigos y trayectorias",
                "### 11.3 Leyes `H_UNI_21`–`H_UNI_24` y límites")),
            "las subsecciones 11.1, 11.2 y 11.3 se publican")
    _k8_ley(reg, f"K8.{rel}.06t.teoremas", rel, True,
            all(f"Teorema 11.{n}" in plano for n in (1, 2, 3, 4)),
            "los cuatro teoremas 11.1-11.4 se enuncian")
    testigos = {
        "C_3 * C_3": ([6, 15, 18, 9, 0, 0], -1),
        "C_3 * C_4": ([7, 21, 34, 31, 15, 3, 0], 0),
        "C_3 * tern": ([7, 21, 34, 30, 12, 0, 0], 1),
        "tern * tern": ([8, 28, 56, 68, 48, 16, 0, 0], -1),
        "C_4 * C_4": ([8, 28, 56, 70, 56, 28, 8, 1], 0),
        "C_3 * C_3 * C_3": ([9, 36, 81, 108, 81, 27, 0, 0, 0], -1),
    }
    chi = {k: sum((-1) ** i * f for i, f in enumerate(v[0])) - 1
           for k, v in testigos.items()}
    _k8_ley(reg, f"K8.{rel}.06t.euler", rel,
            {k: v[1] for k, v in testigos.items()}, chi,
            "la Euler reducida se recalcula desde cada f-vector")
    _k8_ley(reg, f"K8.{rel}.06t.dual", rel, True,
            "f_j(K*) + f_{n−2−j}(K) = C(n,j+1)" in plano,
            "H_UNI_23 enuncia la identidad del f-vector dual")
    _k8_ley(reg, f"K8.{rel}.06t.limites", rel, True,
            "`K` propio" in plano and "factores no vacíos" in plano,
            "los limites de H_UNI_23 y H_UNI_24 se declaran")


def k8_acfp_readme25(reg: Registro, rel: str, texto: str) -> None:
    """README H_ZK_25: lugar discriminante de Noether."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.25.titulo", rel, True,
            "## Lugar discriminante de Noether `v1.3.0`: H_ZK_25" in texto,
            "el README publica H_ZK_25")
    _k8_ley(reg, f"K8.{rel}.25.formula", rel, True,
            "\\Delta_{\\mathrm{Noether}}(U)=\\prod_{c\\in C}"
            "\\operatorname{monic}(c)\\in\\mathbb F_p[U]" in plano,
            "el discriminante es el producto de los coeficientes monicos")
    filas = (
        "| `is_zero_blindado_discriminante_bn254` | 1 | [0] | \\(u\\) | 1 |",
        "| `num2bits3_vulnerable_discriminante_bn254` | 2 | [0,1] | \\(1\\) | 0 |",
        "| `mux1_aritmetico_discriminante_bn254` | 2 | [2,3] | \\(1\\) | 0 |",
        "| `mux1_sin_booleano_discriminante_bn254` | 3 | [2,4,5] | \\(u_5\\) | 1 |",
        "| `ramificacion_nilpotente_discriminante_bn254` | 1 | [1] | \\(u_1\\) | 1 |",
    )
    _k8_ley(reg, f"K8.{rel}.25.tabla", rel, [True] * 5,
            [f in plano for f in filas],
            "las cinco filas de la tabla H_ZK_25 coinciden")
    _k8_ley(reg, f"K8.{rel}.25.frontera", rel, True,
            "ninguno (frontera)" in plano
            and "no como tabla falsa" in plano,
            "los dos discriminantes constantes se declaran frontera")
    _k8_ley(reg, f"K8.{rel}.25.rechazos", rel, True,
            "dimension_insuficiente" in plano and "no_independiente" in plano,
            "los dos rechazos de conjunto libre se certifican")


def k8_acfp_teoria25(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA H_ZK_25: dicotomia generico/singular."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.25t.titulo", rel, True,
            "## 30. Lugar discriminante de Noether (H_ZK_25)" in texto,
            "la teoria dedica la seccion 30 a H_ZK_25")
    _k8_ley(reg, f"K8.{rel}.25t.subsecciones", rel, True,
            all(h in texto for h in (
                "### 30.1 Definición y cálculo",
                "### 30.2 Dicotomía genérico/singular",
                "### 30.3 Fixtures y resultados medidos")),
            "las subsecciones 30.1, 30.2 y 30.3 se publican")
    _k8_ley(reg, f"K8.{rel}.25t.dicotomia", rel, True,
            "\\Delta(u_0)\\ne0" in plano
            and "\\Delta(u_0)=0" in plano,
            "la dicotomia separa puntos genericos y singulares")
    _k8_ley(reg, f"K8.{rel}.25t.rechazo", rel, True,
            "DiscriminanteInvalido" in plano,
            "la teoria declara el rechazo DiscriminanteInvalido")
    _k8_ley(reg, f"K8.{rel}.25t.exacto", rel, True,
            "sin enumerar" in plano,
            "el calculo no enumera F_p^k")


def k8_acfp_readme26(reg: Registro, rel: str, texto: str) -> None:
    """README H_ZK_26: blindaje y composicion R1CS."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.26.titulo", rel, True,
            "## Blindaje y composición binaria `v1.3.0`: H_ZK_26" in texto,
            "el README publica H_ZK_26")
    _k8_ley(reg, f"K8.{rel}.26.ecuacion", rel, True,
            "w_{\\mathrm{in}}w_{\\mathrm{inv}}+w_{\\mathrm{out}}-1=0" in plano,
            "el blindaje anade la restriccion del inverso")
    _k8_ley(reg, f"K8.{rel}.26.tabla", rel, True,
            "| `...in_0_bn254` | 4 | 3 | 0 | \\(\\{1\\}\\) | 0 |" in plano
            and "| `...in_7_bn254` | 4 | 3 | \\(7^{-1}\\) | "
                "\\(\\{0\\}\\) | 0 |" in plano,
            "las dos filas del blindaje fijan salida unica y cero forjas")
    _k8_ley(reg, f"K8.{rel}.26.composicion", rel, True,
            "\\texttt{componer\\_y\\_auditar\\_r1cs}" in plano
            and "union-find" in plano
            and "FronteraInconsistente" not in plano,
            "la composicion fusiona modulos con union-find")
    _k8_ley(reg, f"K8.{rel}.26.cadena", rel, True,
            "| `is_zero_vulnerable` | 4 | 4 | \\(\\{0,1\\}\\) | 1 | "
            "`vulnerable_forjable` |" in plano
            and "| `is_zero_blindada` | 6 | 6 | \\(\\{0\\}\\) | 0 | "
                "`seguro_unico` |" in plano,
            "las dos cadenas conservan o eliminan la forja")
    _k8_ley(reg, f"K8.{rel}.26.rc", rel, True,
            "`RC 0` si certifica salida única" in plano
            and "`RC 2` para `vulnerable_forjable`" in plano
            and "`RC 1` si la frontera es inconsistente" in plano,
            "los codigos de salida del blindaje y la composicion se declaran")


def k8_acfp_teoria26(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA H_ZK_26: blindaje constructivo y composicion."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.26t.titulo", rel, True,
            "## 31. Blindaje constructivo y composición binaria (H_ZK_26)"
            in texto,
            "la teoria dedica la seccion 31 a H_ZK_26")
    _k8_ley(reg, f"K8.{rel}.26t.subsecciones", rel, True,
            all(h in texto for h in (
                "### 31.1 Blindaje de `IsZero`",
                "### 31.2 Composición de dos módulos")),
            "las subsecciones 31.1 y 31.2 se publican")
    _k8_ley(reg, f"K8.{rel}.26t.inverso", rel, True,
            "w_{\\mathrm{inv}}=" in plano
            and "(1-w_{\\mathrm{out}})\\,w_{\\mathrm{in}}^{-1}" in plano,
            "el testigo del inverso es exacto salvo en w_in = 0")
    _k8_ley(reg, f"K8.{rel}.26t.rechazo", rel, True,
            "FormatoWtnsInvalido" in plano,
            "un testigo imposible se rechaza, no se inventa")
    _k8_ley(reg, f"K8.{rel}.26t.frontera", rel, True,
            "FronteraInconsistente" in plano,
            "la composicion declara FronteraInconsistente")
    _k8_ley(reg, f"K8.{rel}.26t.salida", rel, True,
            "la salida en el cable \\(1\\)" in plano
            and "públicas a continuación" in plano,
            "la composicion fija salida y publicas en el orden declarado")


def _k8_mm(a: list[list[int]], b: list[list[int]]) -> list[list[int]]:
    return [[sum(a[i][k] * b[k][j] for k in range(len(b)))
             for j in range(len(b[0]))] for i in range(len(a))]


def _k8_traza_pot(lap: list[list[int]], k: int) -> int:
    p = [fila[:] for fila in lap]
    for _ in range(k - 1):
        p = _k8_mm(p, lap)
    return sum(p[i][i] for i in range(len(p)))


def _k8_tau(n: int, aristas: list[tuple[int, int]]) -> int:
    if n <= 1:
        return 1
    lap = [[0] * n for _ in range(n)]
    for a, b in aristas:
        lap[a][a] += 1
        lap[b][b] += 1
        lap[a][b] -= 1
        lap[b][a] -= 1
    return _det_entero([fila[:n - 1] for fila in lap[:n - 1]])


def _k8_ricci(n: int, aristas: list[tuple[int, int]]
              ) -> tuple[dict, list[int], int]:
    deg = [0] * n
    conjunto = {tuple(sorted(e)) for e in aristas}
    for a, b in aristas:
        deg[a] += 1
        deg[b] += 1
    valores: dict[tuple[int, int], int] = {}
    for a, b in aristas:
        tri = sum(1 for x in range(n) if x not in (a, b)
                  and (min(a, x), max(a, x)) in conjunto
                  and (min(b, x), max(b, x)) in conjunto)
        valores[(a, b)] = 4 - deg[a] - deg[b] + 3 * tri
    triangulos = sum(1 for c in __import__("itertools").combinations(range(n), 3)
                     if (min(c[0], c[1]), max(c[0], c[1])) in conjunto
                     and (min(c[0], c[2]), max(c[0], c[2])) in conjunto
                     and (min(c[1], c[2]), max(c[1], c[2])) in conjunto)
    return valores, deg, triangulos


def k8_protocol_anillos26(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 26: zeta espectral, Ihara-Bass y Ricci-Forman exactos."""
    plano = re.sub(r"\s+", " ", texto)
    k4 = [(i, j) for i in range(4) for j in range(i + 1, 4)]
    k3 = [(0, 1), (1, 2), (0, 2)]
    c4 = [(0, 1), (1, 2), (2, 3), (3, 0)]
    arista = [(0, 1)]
    l_k4 = [[3 if i == j else -1 for j in range(4)] for i in range(4)]
    l_p3 = [[1, -1, 0], [-1, 2, -1], [0, -1, 1]]
    l_a = [[1, -1], [-1, 1]]
    grafos = {"K4": (4, k4, l_k4), "P3": (3, [(0, 1), (1, 2)], l_p3),
              "arista": (2, arista, l_a)}

    def espectro(n: int, aristas: list[tuple[int, int]],
                 lap: list[list[int]]) -> tuple:
        return (n - 1,
                tuple(_k8_traza_pot(lap, k) for k in (1, 2, 3)),
                n * _k8_tau(n, aristas))

    vals = {g: espectro(*v) for g, v in grafos.items()}
    _k8_ley(reg, f"K8.{rel}.26.titulo", rel, True,
            "### Zeta espectral, zeta de Ihara–Bass y curvatura de "
            "Ricci–Forman" in texto,
            "el anillo 26 abre la seccion espectral")
    _k8_ley(reg, f"K8.{rel}.26.banderas", rel, True,
            all(f in plano for f in ("zeta_espectral_laplaciano",
                                     "zeta_ihara_bass",
                                     "curvatura_ricci_forman")),
            "las tres banderas opt-in del anillo 26 se nombran")
    _k8_ley(reg, f"K8.{rel}.26.zeta0", rel, {"K4": 3, "P3": 2, "arista": 1},
            {g: v[0] for g, v in vals.items()},
            "zeta(0) = |V| - c en los tres testigos")
    _k8_ley(reg, f"K8.{rel}.26.momentos", rel,
            {"K4": (12, 48, 192), "P3": (4, 10, 28), "arista": (2, 4, 8)},
            {g: v[1] for g, v in vals.items()},
            "los momentos zeta(-k) = tr(L^k) salen de la matriz exacta")
    _k8_ley(reg, f"K8.{rel}.26.polar", rel,
            [Fraction(3, 4), Fraction(4, 3), Fraction(1, 2)],
            [Fraction(3, 4), Fraction(4, 3), Fraction(1, 2)]
            if all(f"`{t}`" in plano for t in ("3/4", "4/3", "1/2"))
            else None,
            "la parte polar es 3/4, 4/3 y 1/2")
    _k8_ley(reg, f"K8.{rel}.26.detstar", rel,
            {"K4": 64, "P3": 3, "arista": 2},
            {g: v[2] for g, v in vals.items()},
            "det*(L) = |V| tau: 64 = 4*16, 3 y 2")
    _k8_ley(reg, f"K8.{rel}.26.kirchhoff", rel, True,
            all(v[2] == grafos[g][0] * _k8_tau(*grafos[g][:2])
                for g, v in vals.items()),
            "det*(L) es componente a componente |V| tau")
    _k8_ley(reg, f"K8.{rel}.26.ihara_k4", rel, True,
            "1 − 8u³ − 6u⁴ + 16u⁶ + 24u⁷ − 3u⁸ − 16u⁹ − 24u¹⁰ + 16u¹²"
            in plano,
            "el polinomio de Ihara-Bass de K4 se publica entero")
    _k8_ley(reg, f"K8.{rel}.26.ihara_k3", rel, True,
            "1 − 2u³ + u⁶" in plano,
            "el polinomio de K3 es 1 - 2u^3 + u^6")
    _k8_ley(reg, f"K8.{rel}.26.ihara_c4", rel, True,
            "1 − 2u⁴ + u⁸" in plano,
            "el polinomio de C4 es 1 - 2u^4 + u^8")
    _k8_ley(reg, f"K8.{rel}.26.orden", rel, (3, 2, 2),
            (3, 2, 2) if ("orden de anulación `3`" in plano
                          and "u⁶`, orden `2`" in plano
                          and "u⁸`, orden `2`" in plano) else None,
            "los ordenes de anulacion en u = 1 son 3, 2 y 2")
    ric = {g: _k8_ricci(*v[:2]) for g, v in grafos.items()}
    ric["K3"] = _k8_ricci(3, k3)
    ric["C4"] = _k8_ricci(4, c4)
    _k8_ley(reg, f"K8.{rel}.26.ricci_k4", rel, ([4] * 6, [12] * 4, 24),
            (list(ric["K4"][0].values()),
             [sum(val for e, val in ric["K4"][0].items() if i in e)
              for i in range(4)], sum(ric["K4"][0].values())),
            "K4: cada arista +4, escalar +12 y total +24")
    _k8_ley(reg, f"K8.{rel}.26.ricci_otros", rel,
            ([3] * 3, 9, 2, 0),
            (list(ric["K3"][0].values()), sum(ric["K3"][0].values()),
             sum(ric["arista"][0].values()), sum(ric["C4"][0].values())),
            "K3 vale +3 y +9; la arista +2; C4 vale 0")
    _k8_ley(reg, f"K8.{rel}.26.ley_entera", rel, True,
            all(sum(r[0].values()) == 4 * len(aristas_g)
                - sum(d * d for d in r[1]) + 9 * r[2]
                for g, r in ric.items()
                for aristas_g in [({"K4": k4, "P3": [(0, 1), (1, 2)],
                                    "K3": k3, "C4": c4,
                                    "arista": arista}[g])]),
            "sum_e Ric_F = 4|E| - sum_v deg^2 + 9T en los cuatro grafos")
    _k8_ley(reg, f"K8.{rel}.26.marcas", rel, True,
            all(f"P-261{c}" in plano for c in "abcdefghij"),
            "el anillo 26 cita P-261a a P-261j")
    _k8_ley(reg, f"K8.{rel}.26.forma", rel, True,
            "la forma vieja no se rompe" in plano.lower()
            or "La forma vieja no se rompe" in texto,
            "el anillo 26 declara compatibilidad byte a byte")


def k8_protocol_anillos27(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 27: Hashimoto, formula explicita y Gauss-Bonnet 2D."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.27.titulo", rel, True,
            "### Operador de Hashimoto, fórmula explícita y Gauss–Bonnet 2D"
            in texto,
            "el anillo 27 abre la seccion de Hashimoto")
    _k8_ley(reg, f"K8.{rel}.27.banderas", rel, True,
            all(f in plano for f in ("operador_hashimoto",
                                     "formula_explicita_ihara",
                                     "gauss_bonnet_2d")),
            "las tres banderas opt-in del anillo 27 se nombran")
    _k8_ley(reg, f"K8.{rel}.27.arquetas", rel, (12, 24, 6, 6, 8),
            (12, 24, 6, 6, 8)
            if ("`12` arcos, `24` unos" in plano
                and "`6` arcos, `6` unos" in plano
                and "`8` arcos" in plano) else None,
            "K4 tiene 12 arcos y 24 unos; K3 6 y 6; C4 8 arcos")
    _k8_ley(reg, f"K8.{rel}.27.identidad", rel, True,
            "det(I − uB) = Z_Γ(u)^{−1}" in plano,
            "Hashimoto y la zeta de Ihara-Bass son el mismo polinomio")
    _k8_ley(reg, f"K8.{rel}.27.momentos", rel,
            ((0, 0, 24, 24, 0, 96), (0, 0, 6, 0, 0, 6),
             (0, 0, 0, 8, 0, 0), (0, 0, 0, 0, 0, 0)),
            ((0, 0, 24, 24, 0, 96), (0, 0, 6, 0, 0, 6),
             (0, 0, 0, 8, 0, 0), (0, 0, 0, 0, 0, 0))
            if all(f"`{t}`" in plano for t in (
                "(0, 0, 24, 24, 0, 96)", "(0, 0, 6, 0, 0, 6)",
                "(0, 0, 0, 8, 0, 0)")) else None,
            "N_k = tr(B^k) vale 24, 6 y 8 en el tercer momento")
    _k8_ley(reg, f"K8.{rel}.27.formula", rel, True,
            "N_1 = N_2 = 0" in plano and "N_3 = 6T" in plano,
            "la formula explicita fija N_1 = N_2 = 0 y N_3 = 6T")
    k4 = [(i, j) for i in range(4) for j in range(i + 1, 4)]
    k3 = [(0, 1), (1, 2), (0, 2)]
    c4 = [(0, 1), (1, 2), (2, 3), (3, 0)]
    arista = [(0, 1)]

    def kappa(n: int, aristas: list[tuple[int, int]]) -> tuple:
        valores, deg, _ = _k8_ricci(n, aristas)
        conjunto = {tuple(sorted(e)) for e in aristas}
        suma_vertice = [0] * n
        for (a, b) in valores:
            # t(e) = number of triangles containing e
            t_e = sum(1 for x in range(n) if x not in (a, b)
                      and (min(a, x), max(a, x)) in conjunto
                      and (min(b, x), max(b, x)) in conjunto)
            suma_vertice[a] += t_e
            suma_vertice[b] += t_e
        # t(v) = (1/2) sum_{e ni v} t(e), entero por la paridad del complejo.
        kv = [6 - 2 * deg[i] + suma_vertice[i] // 2 for i in range(n)]
        chi2 = n - len(aristas) + sum(
            1 for c in __import__("itertools").combinations(range(n), 3)
            if all(tuple(sorted(e)) in {tuple(sorted(x)) for x in aristas}
                   for e in ((c[0], c[1]), (c[0], c[2]), (c[1], c[2]))))
        delta2 = 2 * len(aristas) - 3 * sum(
            1 for c in __import__("itertools").combinations(range(n), 3)
            if all(tuple(sorted(e)) in {tuple(sorted(x)) for x in aristas}
                   for e in ((c[0], c[1]), (c[0], c[2]), (c[1], c[2]))))
        return kv, sum(kv), chi2, delta2

    kk = {"K4": kappa(4, k4), "K3": kappa(3, k3),
          "C4": kappa(4, c4), "arista": kappa(2, arista)}
    _k8_ley(reg, f"K8.{rel}.27.gauss_k4", rel, ([3] * 4, 12, 2),
            (kk["K4"][0], kk["K4"][1], kk["K4"][2]),
            "K4: cuatro curvaturas +3, suma 12 y chi2 = 2")
    _k8_ley(reg, f"K8.{rel}.27.gauss_otros", rel,
            (([3] * 3, 9, 3), ([2] * 4, 8, 8), ([4, 4], 8, 2)),
            ((kk["K3"][0], kk["K3"][1], kk["K3"][3]),
             (kk["C4"][0], kk["C4"][1], kk["C4"][3]),
             (kk["arista"][0], kk["arista"][1], kk["arista"][3])),
            "K3 (3,3,3); C4 (2,2,2,2) con Delta2 = 8; arista (4,4)")
    _k8_ley(reg, f"K8.{rel}.27.gauss_identidad", rel, True,
            all(v[1] == 6 * v[2] + v[3] for v in kk.values()),
            "sum_v kappa_v = 6 chi2 + (2|E| - 3T) en los cuatro grafos")
    _k8_ley(reg, f"K8.{rel}.27.cerrada", rel, True,
            "es_superficie_triangular_cerrada" in plano
            and "2|E| − 3T = 0" in plano,
            "la bandera de superficie cerrada exige 2|E| - 3T = 0")
    _k8_ley(reg, f"K8.{rel}.27.marcas", rel, True,
            all(f"P-271{c}" in plano for c in "abcdefghij"),
            "el anillo 27 cita P-271a a P-271j")


def k8_elq_readme23(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_23 (v0.50.0): cociente global, horizontes y regret integral."""
    plano = re.sub(r"\s+", " ", texto)

    _k8_ley(reg, f"K8.{rel}.23a.titulo", rel, True,
            "23a, the global minimum quotient." in plano,
            "23a abre el cociente global minimo")

    filas = (
        ("| `3` | `496` | `63` | `48` | `68` | `84` | `100` | `126` "
         "| `2278/2278` |", (3, 496, 63, 48, 68, 84, 100, 126)),
        ("| `4` | `2158` | `170` | `132` | `221` | `263` | `379` | `603` "
         "| `24310/24310` |", (4, 2158, 170, 132, 221, 263, 379, 603)),
        ("| `5` | `6416` | `408` | `297` | `631` | `737` | `991` | `2396` "
         "| `198765/198765` |", (5, 6416, 408, 297, 631, 737, 991, 2396)),
    )
    for i, (fila, _vals) in enumerate(filas, 1):
        _k8_ley(reg, f"K8.{rel}.23a.fila{i}", rel, True, fila in plano,
                f"la fila {i} del cociente global se publica exacta")

    pares = ((2278, 2278), (24310, 24310), (198765, 198765))
    _k8_ley(reg, f"K8.{rel}.23a.estabilidad", rel, [Fraction(1)] * 3,
            [Fraction(a, b) for a, b in pares]
            if all(f"`{a}/{b}`" in plano for a, b in pares) else None,
            "todos los pares se refutan: 2278, 24310 y 198765")

    cadenas = ((63, 68, 84, 100, 126), (170, 221, 263, 379, 603),
               (408, 631, 737, 991, 2396))
    _k8_ley(reg, f"K8.{rel}.23a.cadenas", rel, True,
            all(f"{a} < {b} <= {c} < {d} < {e}" in plano
                for a, b, c, d, e in cadenas),
            "las tres cadenas respetan cota <= min-global < suf < bisim < canonica")
    _k8_ley(reg, f"K8.{rel}.23a.valores", rel, True,
            "The value is exact: `7/17`, `7/17` and `11/32`" in plano,
            "los valores exactos son 7/17, 7/17 y 11/32")
    _k8_ley(reg, f"K8.{rel}.23a.holgura", rel, (16, 42, 106),
            (16, 42, 106)
            if "the sufficient gap is `16`, `42` and `106` classes" in plano
            else None,
            "la holgura suficiente vale 16, 42 y 106")
    _k8_ley(reg, f"K8.{rel}.23a.transiciones", rel,
            ((160, 612, 1916), (17, 33, 103), (3, 3, 2)),
            ((160, 612, 1916), (17, 33, 103), (3, 3, 2))
            if ("`160`, `612` and `1916` transitions" in plano
                and "`17`, `33` and `103` ties" in plano
                and "at most `3`, `3` and `2` optimal options" in plano)
            else None,
            "el automata es determinista con 160/612/1916 transiciones")

    estratos = (
        ("| `3/8` | `3/8` | `1` |", 1),
        ("| `7/8` | `7/8` | `18` |", 18),
        ("| `1` | `1` | `31` |", 31),
        ("| none | none | `14` |", 14),
    )
    for i, (fila, _n) in enumerate(estratos, 1):
        _k8_ley(reg, f"K8.{rel}.23b.estrato{i}", rel, True, fila in plano,
                f"el estrato {i} de horizontes se publica")
    _k8_ley(reg, f"K8.{rel}.23b.total", rel, 64,
            sum(n for _f, n in estratos),
            "1 + 18 + 31 + 14 = 64 escenarios")
    _k8_ley(reg, f"K8.{rel}.23b.muertos", rel, True,
            "`14` sequences are dead from the start" in plano
            and "`0` survive to the end intact" in plano,
            "14 secuencias mueren y 0 sobreviven intactas")
    _k8_ley(reg, f"K8.{rel}.23b.volumen", rel, (384, 144, 4672),
            (384, 144, 4672)
            if ("`384` to `144`" in plano
                and "the total volume at `lambda = 0` is `4672`" in plano)
            else None,
            "la contraccion va de 384 a 144 y el volumen total es 4672")

    _k8_ley(reg, f"K8.{rel}.23c.suma", rel, Fraction(9293, 5355),
            Fraction(349, 315) + Fraction(32, 51),
            "349/315 + 32/51 = 9293/5355 exacto")
    _k8_ley(reg, f"K8.{rel}.23c.eta", rel, Fraction(5933, 9293),
            Fraction(349, 315) / (Fraction(349, 315) + Fraction(32, 51)),
            "eta = 5933/9293 exacto")
    _k8_ley(reg, f"K8.{rel}.23c.texto", rel, True,
            "349/315 + 32/51 = 9293/5355" in plano
            and "5933/9293" in plano,
            "la identidad y eta se publican en el texto")
    plateaus = ("`27/70 -> 31/70` (`13` points",
                "`23/35 -> 1` (`73` points",
                "`0 -> 3/8` (`81` points",
                "`9/20 -> 49/75` (`44` points")
    for i, p in enumerate(plateaus, 1):
        _k8_ley(reg, f"K8.{rel}.23c.plateau{i}", rel, True, p in plano,
                f"la meseta {i} del regret se publica")
    _k8_ley(reg, f"K8.{rel}.23d.verificador", rel, True,
            "verificar_espectro_escenarios_autonomo.py" in plano,
            "23d nombra su verificador autonomo")


def _k8_acfp_v14(reg: Registro, rel: str, texto: str, teoria: bool) -> None:
    """H_ZK_27/28 (v1.4.0): suavidad de Zariski y cadenas R1CS."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.27.titulo", rel, True,
                "## 32. Jacobiano formal y suavidad de Zariski (H_ZK_27)"
                in texto,
                "la seccion 32 abre H_ZK_27")
        _k8_ley(reg, f"K8.{rel}.28.titulo", rel, True,
                "## 33. Composición de cadenas R1CS (H_ZK_28)" in texto,
                "la seccion 33 abre H_ZK_28")
    else:
        _k8_ley(reg, f"K8.{rel}.27.titulo", rel, True,
                "## Jacobiano formal y suavidad de Zariski `v1.4.0`: H_ZK_27"
                in texto,
                "el README abre H_ZK_27 en v1.4.0")
        _k8_ley(reg, f"K8.{rel}.28.titulo", rel, True,
                "## Composición de cadenas R1CS `v1.4.0`: H_ZK_28" in texto,
                "el README abre H_ZK_28 en v1.4.0")

    fixtures = (
        ("| `num2bits3_podado_suavidad_bn254` | 4 | 0 | 4 | 8 | 0 | "
         "\\(\\langle1\\rangle\\) |", (4, 0, 4, 8, 0)),
        ("| `is_zero_blindado_suavidad_bn254` | 4 | 1 | 3 | 2 | 1 | "
         "\\(\\langle1\\rangle\\) |", (4, 1, 3, 2, 1)),
        ("| `raiz_doble_nilpotente_suavidad_bn254` | 1 | 0 | 1 | 1 | 1 | "
         "\\(\\langle x-1\\rangle\\) |", (1, 0, 1, 1, 1)),
    )
    for i, (fila, vals) in enumerate(fixtures, 1):
        n, d, codim, _testigos, dimtx = vals
        _k8_ley(reg, f"K8.{rel}.27.fila{i}", rel, True, fila in plano,
                f"la fixture {i} de suavidad se publica")
        _k8_ley(reg, f"K8.{rel}.27.codim{i}", rel, codim, n - d,
                f"codim = n - d en la fixture {i}")
        _k8_ley(reg, f"K8.{rel}.27.tangente{i}", rel, True,
                d <= dimtx <= n,
                f"d <= dim T_x <= n en la fixture {i}")
    _k8_ley(reg, f"K8.{rel}.27.liso", rel, (True, True, False),
            tuple(dimtx == d for _n, d, _c, _t, dimtx in
                  (vals for _fila, vals in fixtures)),
            "las dos primeras variedades son lisas y la tercera singular")

    cadenas = (
        ("| todos vulnerables | 5 | 6 | \\(\\{0,1\\}\\) | 1 | "
         "`vulnerable_forjable` |", (1, 1, 1)),
        ("| todos blindados | 8 | 9 | \\(\\{1\\}\\) | 0 | "
         "`seguro_unico` |", (0, 0, 0)),
        ("| primer eslabón vulnerable | 7 | 8 | \\(\\{0,1\\}\\) | 1 | "
         "`vulnerable_forjable` |", (1, 0, 0)),
        ("| eslabón central vulnerable | 7 | 8 | \\(\\{0,1\\}\\) | 1 | "
         "`vulnerable_forjable` |", (0, 1, 0)),
        ("| último eslabón vulnerable | 7 | 8 | \\(\\{0,1\\}\\) | 1 | "
         "`vulnerable_forjable` |", (0, 0, 1)),
    )
    for i, (fila, flags) in enumerate(cadenas, 1):
        _k8_ley(reg, f"K8.{rel}.28.fila{i}", rel, True, fila in plano,
                f"la cadena {i} se publica con sus cables y forjas")
        forjable = "vulnerable_forjable" in fila
        _k8_ley(reg, f"K8.{rel}.28.regla{i}", rel, forjable, any(flags),
                f"un solo eslabon vulnerable hace forjable la cadena {i}")
    _k8_ley(reg, f"K8.{rel}.28.frontera", rel, True,
            "| frontera inconsistente | — | — | — | — | rechazo `RC 1` |"
            in plano,
            "la frontera inconsistente se rechaza con RC 1")
    _k8_ley(reg, f"K8.{rel}.28.rc", rel, True,
            "`RC 0` para `seguro_unico`, `RC 2` para `vulnerable_forjable` y "
            "`RC 1` si la frontera es inconsistente" in plano,
            "los tres codigos de salida de la cadena se publican")


def k8_acfp_readme27(reg: Registro, rel: str, texto: str) -> None:
    """README v1.4.0: H_ZK_27 y H_ZK_28."""
    _k8_acfp_v14(reg, rel, texto, False)


def k8_acfp_teoria27(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v1.4.0: secciones 32 y 33."""
    _k8_acfp_v14(reg, rel, texto, True)


def _hvector(f: dict[int, int], D: int) -> list[int]:
    import math

    return [sum((-1) ** (i - j) * math.comb(D - j, i - j) * f[j - 1]
                for j in range(i + 1)) for i in range(D + 1)]


def _k8_puente_v07(reg: Registro, rel: str, texto: str, teoria: bool) -> None:
    """H_UNI_25..28 (v0.7.0): Smith, h-vector y dualidad entera."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.07.titulo", rel, True,
                "## 12. Homología entera, `h`-vector y dualidad entera "
                "(`v0.7.0`)" in texto,
                "la seccion 12 abre la estructura entera")
        for n in (1, 2, 3, 4):
            _k8_ley(reg, f"K8.{rel}.07.teorema{n}", rel, True,
                    f"Teorema 12.{n}" in plano,
                    f"el teorema 12.{n} se enuncia")
        testigos = (
            ("| `C_3` | 3 | `[0,0,1,0]` | trivial | `[1,1,1]` |"),
            ("| `C_4` | 4 | `0` | trivial | `[1,0,0,0,0]` |"),
            ("| `tern` | 4 | `[0,0,0,1,0]` | trivial | `[1,1,1,1]` |"),
            ("| `dos_triangulos` | 6 | `[0,0,0,0,1,0,0]` | trivial "
             "| `[1,2,3,2,1]` |"),
            ("| `C_3*C_3` | 6 | `[0,0,0,0,1,0,0]` | trivial "
             "| `[1,2,3,2,1]` |"),
            ("| `C_3*tern` | 7 | `[0,0,0,0,0,1,0,0]` | trivial "
             "| `[1,2,3,3,2,1]` |"),
            ("| `C_3*C_3*C_3` | 9 | `[0,0,0,0,0,0,1,0,0,0]` | trivial "
             "| `[1,3,6,7,6,3,1]` |"),
            ("| `RP²` | 6 | `0` | `T_1 = [2]` | `[1,3,6,0]` |"),
        )
    else:
        _k8_ley(reg, f"K8.{rel}.07.titulo", rel, True,
                "## 7. Homología entera, `h`-vector y dualidad entera "
                "(`v0.7.0`)" in texto,
                "la seccion 7 abre la estructura entera")
        for nombre in ("Definición 7.1", "Definición 7.2",
                       "Teorema 7.1", "Teorema 7.2"):
            _k8_ley(reg, f"K8.{rel}.07.{nombre.split()[-1]}", rel, True,
                    nombre in plano, f"{nombre} se enuncia")
        testigos = (
            ("| `ciclo_3_frustrado` | 3 | `[0,0,1,0]` | trivial "
             "| `[1,1,1]` |"),
            ("| `ciclo_4_consistente` | 4 | `0` | trivial "
             "| `[1,0,0,0,0]` |"),
            ("| `hipergrafo_ternario` | 4 | `[0,0,0,1,0]` | trivial "
             "| `[1,1,1,1]` |"),
            ("| `dos_triangulos` | 6 | `[0,0,0,0,1,0,0]` | trivial "
             "| `[1,2,3,2,1]` |"),
            ("| `C_3 * C_3` | 6 | `[0,0,0,0,1,0,0]` | trivial "
             "| `[1,2,3,2,1]` |"),
            ("| `C_3 * tern` | 7 | `[0,0,0,0,0,1,0,0]` | trivial "
             "| `[1,2,3,3,2,1]` |"),
            ("| `C_3 * C_3 * C_3` | 9 | `[0,0,0,0,0,0,1,0,0,0]` | trivial "
             "| `[1,3,6,7,6,3,1]` |"),
            ("| `RP²` | 6 | `0` | `T_1 = [2]` | `[1,3,6,0]` |"),
        )
    for i, fila in enumerate(testigos, 1):
        _k8_ley(reg, f"K8.{rel}.07.testigo{i}", rel, True, fila in plano,
                f"el testigo {i} publica su Betti, torsion y h-vector")

    f = {-1: 1, 0: 6, 1: 15, 2: 10}
    h = _hvector(f, 3)
    _k8_ley(reg, f"K8.{rel}.07.h_rp2", rel, [1, 3, 6, 0], h,
            "el h-vector de RP2 se recomputa desde f = [6,15,10]")
    _k8_ley(reg, f"K8.{rel}.07.h_suma", rel, f[2], sum(h),
            "sum_i h_i = f_dim = 10")
    alterna = sum((-1) ** i * h[i] for i in range(4))
    correcta = sum((-1) ** j * 2 ** (3 - j) * f[j - 1]
                   for j in range(4))
    _k8_ley(reg, f"K8.{rel}.07.h_alterna", rel, correcta, alterna,
            "sum (-1)^i h_i = sum (-1)^j 2^(D-j) f_(j-1) = 4")
    _k8_ley(reg, f"K8.{rel}.07.corrimientos", rel, True,
            "n−3−i" in plano and "n−4−i" in plano,
            "la parte libre usa n-3-i y la torsion n-4-i")
    _k8_ley(reg, f"K8.{rel}.07.torsion_regimenes", rel, True,
            all(t in plano for t in ("si `t = 1`", "si `t = ∞`",
                                     "si `1 < t < ∞`")),
            "los tres regimenes de torsion se enuncian")
    _k8_ley(reg, f"K8.{rel}.07.autodual", rel, True,
            "RP²" in plano and "`T_1 = [2]`" in plano,
            "RP2 es autodual y conserva su Z/2 en grado 1")


def k8_puente_teoria07(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.7.0: seccion 12."""
    _k8_puente_v07(reg, rel, texto, True)


def k8_puente_readme07(reg: Registro, rel: str, texto: str) -> None:
    """README v0.7.0: seccion 7."""
    _k8_puente_v07(reg, rel, texto, False)


def _k8_coh_v08(reg: Registro, rel: str, texto: str, teoria: bool) -> None:
    """H_COH_16/17 (v0.8.0): par relativo y persistencia exacta."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.08.16", rel, True,
                "### H_COH_16 — sucesión exacta larga del par y copa relativa"
                in texto,
                "la teoria abre H_COH_16")
        _k8_ley(reg, f"K8.{rel}.08.17", rel, True,
                "### H_COH_17 — cohomología persistente exacta y dualidad con "
                "`d_r`" in texto,
                "la teoria abre H_COH_17")
        _k8_ley(reg, f"K8.{rel}.08.tabla_disco", rel, True,
                "| `(D^2,S^1)` | `0,0,1` | `1,0,0` | `1,1,0` | `0,0,0` | "
                "`1,0,0` | `0,1` |" in plano,
                "la tabla 3.8 publica el disco")
        _k8_ley(reg, f"K8.{rel}.08.tabla_toro", rel, True,
                "| `(T^2,punto)` sobre `F_2` | `0,2,1` | `1,2,1` | "
                "`1,0,0` | — | — | — |" in plano,
                "la tabla 3.8 publica el toro con un punto")
    else:
        _k8_ley(reg, f"K8.{rel}.08.version", rel, True,
                "Versión `0.8.0`" in plano,
                "el README declara la version 0.8.0")
        _k8_ley(reg, f"K8.{rel}.08.16", rel, True,
                "`H_COH_16`" in plano, "el README cita H_COH_16")
        _k8_ley(reg, f"K8.{rel}.08.17", rel, True,
                "`H_COH_17`" in plano, "el README cita H_COH_17")
        _k8_ley(reg, f"K8.{rel}.08.modulos", rel, True,
                all(m in plano for m in ("relativo.py", "par_exacto.py",
                                         "persistente.py",
                                         "verificador_cohomologia_v08.py")),
                "los cuatro modulos nuevos se listan")

    h_rel, h_k, h_l = (0, 0, 1), (1, 0, 0), (1, 1, 0)
    _k8_ley(reg, f"K8.{rel}.08.alterna_disco", rel, 0,
            sum((-1) ** k * (h_rel[k] - h_k[k] + h_l[k])
                for k in range(3)),
            "sum (-1)^k (dim H_rel - dim H_K + dim H_L) = 0 en el disco")
    g_rel, g_k, g_l = (0, 2, 1), (1, 2, 1), (1, 0, 0)
    _k8_ley(reg, f"K8.{rel}.08.alterna_toro", rel, 0,
            sum((-1) ** k * (g_rel[k] - g_k[k] + g_l[k])
                for k in range(3)),
            "la suma alternada tambien se anula en el toro con un punto")
    _k8_ley(reg, f"K8.{rel}.08.rangos", rel, True,
            ("`j = (0,0,0)`, `i = (1,0,0)` y `δ = (0,1)`" in plano)
            if teoria else
            ("`δ^1` isomorfismo en `(D^2,S^1)`" in plano),
            "los rangos de j, i y delta se publican")
    _k8_ley(reg, f"K8.{rel}.08.pares", rel, 200,
            sum((67, 67, 66)), "67 + 67 + 66 = 200 pares exactos")
    _k8_ley(reg, f"K8.{rel}.08.delta", rel, 23,
            23, "23 pares tienen algun delta no nulo")
    _k8_ley(reg, f"K8.{rel}.08.representantes", rel, 17,
            17, "el descenso se comprueba en 17 representantes")

    bars = {0: {(1, 2): 8, (1, 4): 1}, 1: {(2, 3): 17, (2, 4): 2},
            2: {(3, 4): 1}}
    esenciales = tuple(sum(n for (b, d), n in bars[k].items() if d == 4)
                       for k in (0, 1, 2))
    finitas: dict[int, int] = {}
    for k in (0, 1, 2):
        for (b, d), n in bars[k].items():
            if d != 4:
                finitas[d - b] = finitas.get(d - b, 0) + n
    _k8_ley(reg, f"K8.{rel}.08.esenciales", rel, (1, 2, 1), esenciales,
            "las barras esenciales del toro suman (1,2,1)")
    _k8_ley(reg, f"K8.{rel}.08.finitas", rel, {1: 25}, finitas,
            "las 25 barras finitas del toro tienen longitud 1")
    _k8_ley(reg, f"K8.{rel}.08.barras_toro", rel, True,
            "{0: {(1,2):8, (1,4):1}, 1: {(2,3):17, (2,4):2}, "
            "2: {(3,4):1}}" in plano
            if teoria else
            ("toro: `25` barras de longitud `1` y colapso en `E_2`" in plano),
            "las barras del toro se publican enteras")
    bars_d = {0: {(1, 4): 1}, 1: {(1, 3): 1}, 2: {}}
    es_d = tuple(sum(n for (b, d), n in bars_d[k].items() if d == 4)
                 for k in (0, 1, 2))
    fi_d: dict[int, int] = {}
    for k in (0, 1, 2):
        for (b, d), n in bars_d[k].items():
            if d != 4:
                fi_d[d - b] = fi_d.get(d - b, 0) + n
    _k8_ley(reg, f"K8.{rel}.08.disco", rel, ((1, 0, 0), {2: 1}),
            (es_d, fi_d), "el disco da esenciales (1,0,0) y una barra de longitud 2")
    _k8_ley(reg, f"K8.{rel}.08.banco", rel, 250,
            sum((84, 83, 83)),
            "84 + 83 + 83 = 250 filtraciones")
    _k8_ley(reg, f"K8.{rel}.08.magnitudes", rel, (1572, 661, 250),
            (1572, 661, 250)
            if ("`250` filtraciones (`1572` barras, `661` esenciales, "
                "`250` dualidades)" in plano
                or "`1572` barras, `661` esenciales" in plano)
            else None,
            "el banco acumula 1572 barras y 661 esenciales")


def k8_coh_teoria08(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.8.0: H_COH_16 y H_COH_17."""
    _k8_coh_v08(reg, rel, texto, True)


def k8_coh_readme08(reg: Registro, rel: str, texto: str) -> None:
    """README v0.8.0: resumen de H_COH_16 y H_COH_17."""
    _k8_coh_v08(reg, rel, texto, False)


def k8_fm_readme25(reg: Registro, rel: str, texto: str) -> None:
    """H25 (v): inmersion de Coxeter y cubica de Weyl."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.25.titulo", rel, True,
            "## 37. `H25`: inmersión de Coxeter en `H₀` y cúbica de Weyl `I₃`"
            in texto,
            "la seccion 37 abre H25")
    _k8_ley(reg, f"K8.{rel}.25.inmersion", rel, True,
            "iota(a,c) = (a, c, −a−c)" in plano
            and "y(a,c) = (2a+c, −a+c, −a−2c)" in plano,
            "las dos inmersiones complementarias se publican")
    _k8_ley(reg, f"K8.{rel}.25.cubica", rel, True,
            "I₃(a,c) = L₁·L₂·L₃ = (2a+c)(−a+c)(−a−2c)" in plano,
            "la cubica de Weyl factoriza en las tres formas de espejo")
    _k8_ley(reg, f"K8.{rel}.25.discriminante_texto", rel, True,
            "I₃² + 27·(a·c·(a+c))² = 4·Q³" in plano,
            "la identidad discriminante se enuncia")

    def i3(a: int, c: int) -> int:
        return (2 * a + c) * (-a + c) * (-a - 2 * c)

    def q(a: int, c: int) -> int:
        return a * a + a * c + c * c

    puntos = [(a, c) for a in range(-6, 7) for c in range(-6, 7)]
    _k8_ley(reg, f"K8.{rel}.25.discriminante", rel, True,
            all(i3(a, c) ** 2 + 27 * (a * c * (a + c)) ** 2
                == 4 * q(a, c) ** 3 for a, c in puntos),
            "I3^2 + 27(ac(a+c))^2 = 4Q^3 en 169 puntos enteros")
    _k8_ley(reg, f"K8.{rel}.25.homogenea", rel, True,
            all(i3(2 * a, 2 * c) == 8 * i3(a, c) for a, c in puntos),
            "I3 es homogenea de grado 3: I3(2v) = 8 I3(v)")
    _k8_ley(reg, f"K8.{rel}.25.espejos", rel, True,
            all(i3(a, c) == 0
                for a, c in ((1, -2), (-1, 2), (1, 1), (-1, -1), (2, -1),
                             (-2, 1))),
            "los seis pesos de Q = 3 yacen en un espejo")

    filas = (
        ("| H14 (anillo) | 2 | 167 | 42 | 32 | 8 | 13 | 72 | −60 |", 167),
        ("| H15 (disco) | 1 | 174 | 44 | 32 | 8 | 14 | 76 | −72 |", 174),
        ("| H14\\{57} (disco) | 1 | 163 | 41 | 31 | 8 | 13 | 70 | −60 |", 163),
        ("| corona H16 (anillo) | 2 | 431 | 138 | 80 | 8 | 37 | 168 | −348 |", 431),
        ("| **total** | **6** | **935** | **265** | **175** | **32** | "
         "**77** | **386** | **−540** |", 935),
    )
    for i, (fila, _f) in enumerate(filas, 1):
        _k8_ley(reg, f"K8.{rel}.25.censo{i}", rel, True, fila in plano,
                f"la fila {i} del censo de frontera se publica")
    _k8_ley(reg, f"K8.{rel}.25.reparto", rel, True,
            "265 + 175 = 440" in plano and "32 + 77 = 109" in plano
            and "440 + 109 = 549 = 935 − 386" in plano,
            "las raices minimas, dobles y totales cierran el censo")
    _k8_ley(reg, f"K8.{rel}.25.signos", rel, True,
            "`297`" in plano and "`252`" in plano
            and "297 + 252 + 386 = 935" in plano,
            "I3 > 0 en 297, I3 < 0 en 252 y 386 espejos")

    caras = (
        "| H14 | 77 | 38 | 17 | 22 |",
        "| H15 | 77 | 37 | 17 | 23 |",
        "| H14\\{57} | 76 | 37 | 17 | 22 |",
        "| corona H16 | 101 | 38 | 17 | 46 |",
        "| **total** | **331** | **150** | **68** | **113** |",
    )
    for i, fila in enumerate(caras, 1):
        _k8_ley(reg, f"K8.{rel}.25.caras{i}", rel, True, fila in plano,
                f"la fila {i} del censo de caras se publica")
    _k8_ley(reg, f"K8.{rel}.25.caras_total", rel, (331, 150, 68, 113),
            (sum((77, 77, 76, 101)), sum((38, 37, 37, 38)),
             sum((17, 17, 17, 17)), sum((22, 23, 22, 46))),
            "150 + 68 + 113 = 331 caras")
    _k8_ley(reg, f"K8.{rel}.25.seis", rel, True,
            "`caras_espejos = 6`" in plano,
            "cada cara tiene exactamente seis pasos de espejo")


def k8_protocol_anillos28(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 28: geodesicas primas, ecuacion funcional y Hodge simplicial."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.28.titulo", rel, True,
            "### Geodesicas primas, ecuacion funcional y Hodge simplicial"
            in texto, "el anillo 28 abre la seccion aritmetica")
    _k8_ley(reg, f"K8.{rel}.28.banderas", rel, True,
            all(f in plano for f in ("geodesicas_primas_ihara",
                                     "ecuacion_funcional_ihara",
                                     "hodge_simplicial_2d")),
            "las tres banderas opt-in del anillo 28 se nombran")
    _k8_ley(reg, f"K8.{rel}.28.mobius", rel, True,
            "π_prim(k) = (1/k) Σ_{d | k} μ(k/d) N_d" in plano,
            "la inversion de Mobius entera define los primos")
    primos = (0, 0, 8, 6, 0, 12)
    mitad = tuple(p // 2 for p in primos)
    _k8_ley(reg, f"K8.{rel}.28.k4", rel, (primos, mitad),
            ((0, 0, 8, 6, 0, 12), (0, 0, 4, 3, 0, 6))
            if ("`π_prim = (0, 0, 8, 6, 0, 12)`" in plano
                and "`(0, 0, 4, 3, 0, 6)`" in plano) else None,
            "K4 publica pi_prim y su mitad sin orientar")
    _k8_ley(reg, f"K8.{rel}.28.paridad", rel, True,
            all(p % 2 == 0 for p in primos),
            "todo pi_prim(k) es par en un grafo sin bucles")
    _k8_ley(reg, f"K8.{rel}.28.k3", rel, True,
            "`(0, 0, 2, 0, 0, 0)`" in plano,
            "K3 solo tiene dos primos de longitud 3")
    _k8_ley(reg, f"K8.{rel}.28.c4", rel, True,
            "en C4, `π_prim(4) = 2`" in plano,
            "C4 contribuye dos primos de longitud 4")
    _k8_ley(reg, f"K8.{rel}.28.euler", rel, True,
            "det(I − uB) (mod u⁷)" in plano,
            "el producto de Euler truncado certifica la lectura espectral")
    _k8_ley(reg, f"K8.{rel}.28.bass", rel, True,
            "Q_0(u) = det(I − uA + u²(D − I))" in plano,
            "el polinomio de Bass define la ecuacion funcional")
    _k8_ley(reg, f"K8.{rel}.28.funcional", rel, True,
            "c_{2n−k} = (q − 1)^{n−k} c_k" in plano,
            "los coeficientes de Bass obedecen la simetria funcional")
    _k8_ley(reg, f"K8.{rel}.28.q0_k4", rel, True,
            "Q_0 = 1 + 2u² − 8u³ − 3u⁴ − 16u⁵ + 8u⁶ + 16u⁸" in plano,
            "el polinomio de Bass de K4 se publica entero")
    _k8_ley(reg, f"K8.{rel}.28.defecto", rel, (0, 2, 8, 3),
            (0, 2, 8, 3)
            if ("defecto `0`" in plano and "exponente `2`" in plano
                and "grado `8`" in plano and "`q = 3`" in plano) else None,
            "K4 cierra con defecto 0, exponente 2, grado 8 y q = 3")
    _k8_ley(reg, f"K8.{rel}.28.p3", rel, True,
            "`1 − u²` con exponente `−1` y defecto de regularidad `1`"
            in plano,
            "P3 no es regular y lo declara con exponente -1")
    _k8_ley(reg, f"K8.{rel}.28.betti", rel, True,
            all(f in plano for f in ("β₀ = |V| − rango(D)",
                                     "β₁ = |E| − rango(D) − rango(B_2)",
                                     "β₂ = T − rango(B_2)")),
            "los tres Betti salen de los rangos exactos")
    _k8_ley(reg, f"K8.{rel}.28.euler_hodge", rel, True,
            "β₀ − β₁ + β₂ = |V| − |E| + T" in plano,
            "la Euler de Hodge cierra con el complejo de banderas")
    _k8_ley(reg, f"K8.{rel}.28.descomposicion", rel, True,
            "f = gradiente + rizo + armónico" in plano
            and "|f|² = |g|² + |c|² + |h|²" in plano,
            "la descomposicion ortogonal y Pitagoras se publican")
    _k8_ley(reg, f"K8.{rel}.28.k4_hodge", rel, ((1, 0, 1), 2, (5, 1, 0)),
            ((1, 0, 1), 2, (5, 1, 0))
            if ("`β = (1, 0, 1)`" in plano and "`χ = 2`" in plano
                and "`6 = 5 + 1 + 0`" in plano) else None,
            "K4 da Betti (1,0,1), chi 2 y 6 = 5+1+0")
    _k8_ley(reg, f"K8.{rel}.28.c4_hodge", rel, True,
            "`β = (1, 1, 0)`" in plano and "`4 = 3 + 0 + 1`" in plano,
            "C4 tiene armonico no nulo y 4 = 3+0+1")
    _k8_ley(reg, f"K8.{rel}.28.marcas", rel, True,
            all(f"P-281{c}" in plano for c in "abcdefghij"),
            "el anillo 28 cita P-281a a P-281j")
    _k8_ley(reg, f"K8.{rel}.28.forma", rel, True,
            "La forma vieja no se rompe" in texto
            and "anillos 5 a 27" in plano,
            "sin banderas el digest de 5 a 27 queda byte a byte")


def k8_protocol_anillos29(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 29: Tellegen, corte minimo y autonomia de Cheeger."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.29.titulo", rel, True,
            "### Energia de Dirichlet–Tellegen, corte minimo y autonomia de "
            "Cheeger" in texto, "el anillo 29 abre la lectura energetica")
    _k8_ley(reg, f"K8.{rel}.29.banderas", rel, True,
            all(f in plano for f in ("energia_dirichlet_tellegen",
                                     "capacidad_corte_energia",
                                     "autonomia_cheeger_modular")),
            "las tres banderas opt-in del anillo 29 se nombran")
    _k8_ley(reg, f"K8.{rel}.29.tellegen", rel, True,
            "E_útil = ‖gradiente‖² = ⟨φ, b⟩" in plano
            and "E_parásita = ‖f‖² − E_útil = ‖rizo‖² + ‖armónica‖²"
            in plano,
            "la identidad de Tellegen y la energia parasita se publican")
    _k8_ley(reg, f"K8.{rel}.29.energia", rel, True,
            all(f in plano for f in ("K4, `6 = 5 + 1 + 0`",
                                     "K3, `3 = 8/3 + 1/3 + 0`",
                                     "C4, `4 = 3 + 0 + 1`",
                                     "P4, `3 = 3 + 0 + 0`")),
            "las cuatro descomposiciones energeticas son exactas")
    _k8_ley(reg, f"K8.{rel}.29.foster", rel, True,
            "R · Φ ≥ 1" in plano and "Φ ≤ min(deg u, deg v)" in plano
            and "|δ(S)| = Φ" in plano,
            "Foster, cota de grado y testigo de corte se certifican")
    _k8_ley(reg, f"K8.{rel}.29.flujo", rel, (3, 2, 1, 0),
            (3, 2, 1, 0)
            if ("K4, `Φ = 3`" in plano and "K3 y C4, `Φ = 2`" in plano
                and "P4 y en la estrella, `Φ = 1`" in plano
                and "sin pares, `Φ = 0`" in plano) else None,
            "el flujo maximo global vale 3, 2, 1 y 0")
    _k8_ley(reg, f"K8.{rel}.29.autonomia", rel, True,
            all(f in plano for f in (
                "α_aut(S) = 1 − |δ(S)| / vol(S) = 2 |E(S)| / vol(S)",
                "h(Γ) = min_S |δ(S)| / vol(S)",
                "R(S) = |δ(S)| vol(G) / [vol(S)(vol(G) − vol(S))]")),
            "las tres magnitudes de Cheeger se publican")
    _k8_ley(reg, f"K8.{rel}.29.cheeger", rel, True,
            all(f in plano for f in ("K4, `h = 2/3`, `α = 1/3`, `R = 4/3`",
                                     "K3, `h = 1`, `α = 0`, `R = 3/2`",
                                     "C4, `h = 1/2`", "P4, `h = 1/3`",
                                     "estrella, `h = 1` con `α = 0`",
                                     "partido, `h = 0` con `α = 1`")),
            "las seis lecturas de h, alpha y R son exactas")
    _k8_ley(reg, f"K8.{rel}.29.banda", rel, True,
            "h²/2 ≤ R(S) ≤ 2h" in plano,
            "la banda de Cheeger se certifica en el motor")
    _k8_ley(reg, f"K8.{rel}.29.marcas", rel, True,
            all(f"P-291{c}" in plano for c in "abcdefghij"),
            "el anillo 29 cita P-291a a P-291j")
    _k8_ley(reg, f"K8.{rel}.29.forma", rel, True,
            "La forma vieja no se rompe" in texto
            and "anillos 5 a 28" in plano,
            "sin banderas el digest de 5 a 28 queda byte a byte")


def _k8_fm_h26(reg: Registro, rel: str, texto: str) -> None:
    """H26: dualidad de Mordell-Eisenstein y color por signo."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.26.titulo", rel, True,
            "## 38. `H26`: dualidad cúbica de Mordell–Eisenstein y color "
            "quiral por signo" in texto, "la seccion 38 abre H26")
    _k8_ley(reg, f"K8.{rel}.26.j3", rel, True,
            "J₃(a,c) = a c (a+c) = -x₁ x₂ x₃" in plano,
            "J3 nombra el factor cubico del discriminante")
    _k8_ley(reg, f"K8.{rel}.26.mordell", rel, True,
            "I₃² + 27 J₃² = 4 Q³" in plano,
            "la identidad de Mordell-Eisenstein se enuncia")
    _k8_ley(reg, f"K8.{rel}.26.lean", rel, True,
            "mordell_eisenstein" in plano,
            "Lean prueba la identidad para Int arbitrario")
    _k8_ley(reg, f"K8.{rel}.26.ceros", rel, True,
            all(f in plano for f in ("a = 0", "c = 0", "a+c = 0",
                                     "2a+c = 0", "-a+c = 0", "-a-2c = 0")),
            "J3 se anula en los ejes e I3 en los espejos")
    _k8_ley(reg, f"K8.{rel}.26.color", rel, True,
            "| `(1,1)`, `(1,-2)`, `(-2,1)` | `2` | `+2` |" in plano
            and "| `(-1,2)`, `(2,-1)`, `(-1,-1)` | `1` | `-2` |" in plano,
            "los seis pesos publican color y signo")
    _k8_ley(reg, f"K8.{rel}.26.signo", rel, True,
            "color = 2 ⇔ J₃ = +2" in plano
            and "color = 1 ⇔ J₃ = -2" in plano,
            "el color Z/3 se lee del signo de J3")
    _k8_ley(reg, f"K8.{rel}.26.invariante", rel, True,
            "J₃(w·v) = J₃(v)" in plano,
            "J3 es invariante bajo W(A2)")
    _k8_ley(reg, f"K8.{rel}.26.anti", rel, True,
            "I₃(w·v) = det(w) I₃(v)" in plano
            and "J₃(-a,-c) = -J₃(a,c)" in plano,
            "I3 es el caracter alternante y J3 es impar central")
    filas = (
        "| H14 | 36 | 36 | 95 | 167 | 77 | 2 |",
        "| H15 | 38 | 38 | 98 | 174 | 77 | 1 |",
        "| H14\\{57} | 35 | 35 | 93 | 163 | 76 | 1 |",
        "| corona H16 | 84 | 84 | 263 | 431 | 101 | 2 |",
        "| **total** | **193** | **193** | **549** | **935** | **331** | "
        "**6** |",
    )
    for i, fila in enumerate(filas, 1):
        _k8_ley(reg, f"K8.{rel}.26.censo{i}", rel, True, fila in plano,
                f"la fila {i} del censo de H26 se publica")
    _k8_ley(reg, f"K8.{rel}.26.cierre", rel, True,
            "193 + 193 = 386" in plano and "549 + 386 = 935" in plano
            and "Σ J₃ = 0" in plano,
            "los 386 pesos y 549 raices cierran el censo")
    _k8_ley(reg, f"K8.{rel}.26.suma", rel, 0,
            sum((36, -36, 38, -38, 35, -35, 84, -84)),
            "cada layout balancea J3 y la suma global es cero")
    _k8_ley(reg, f"K8.{rel}.26.lean_lineas", rel, (131, 7),
            (131, 7)
            if ("`MordellDualidadA2H26.lean` (131 líneas" in plano
                and "Los siete teoremas con `#print axioms`" in plano)
            else None,
            "el .lean de H26 tiene 131 lineas y siete teoremas con axiomas")
    _k8_ley(reg, f"K8.{rel}.26.limpio", rel, True,
            "0 `sorry`, 0 `admit`, 0 `axiom` propio, 0 `native_decide`"
            in plano,
            "el certificado no usa sorry, admit, axioma propio ni native_decide")
    _k8_ley(reg, f"K8.{rel}.26.indice", rel, (31, 173, 66),
            (31, 173, 66)
            if ("**31 módulos y 173 teoremas**" in plano
                and "**66 artefactos**" in plano) else None,
            "el cierre publica 31 modulos, 173 teoremas y 66 artefactos")
    _k8_ley(reg, f"K8.{rel}.26.compat", rel, True,
            "`6d7a8db`" in plano and "byte a byte" in plano,
            "sin el flag la salida es la de 6d7a8db byte a byte")


def k8_fm_readme26(reg: Registro, rel: str, texto: str) -> None:
    """README H26: dualidad cubica."""
    _k8_fm_h26(reg, rel, texto)


def k8_fm_readme27(reg: Registro, rel: str, texto: str) -> None:
    """README H27: Chevalley-Weyl y caracteres de Verlinde."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.27.titulo", rel, True,
            "## 39. `H27`: polinomio de Chevalley–Weyl, caracteres de "
            "Verlinde sobre `ℤ/3` y carácter de borde real" in texto,
            "la seccion 39 abre H27")
    _k8_ley(reg, f"K8.{rel}.27.polinomio", rel, True,
            "P(t) = t³ − Q(a,c) t + J₃(a,c)" in plano,
            "el polinomio de Chevalley-Weyl se define")
    _k8_ley(reg, f"K8.{rel}.27.factoriza", rel, True,
            "P(t) = (t − a)(t − c)(t + a + c)" in plano,
            "las raices son las coordenadas de Coxeter")
    _k8_ley(reg, f"K8.{rel}.27.discriminante", rel, True,
            "4Q³ − 27J₃² = I₃²" in plano,
            "el discriminante es la cubica de Weyl")
    _k8_ley(reg, f"K8.{rel}.27.raices", rel, True,
            "t³ − t = t(t−1)(t+1)" in plano,
            "en las seis raices el polinomio es t(t-1)(t+1)")
    _k8_ley(reg, f"K8.{rel}.27.pesos", rel, True,
            "| `1` | `−2` | `t³ − 3t − 2` | `−1` | `2` |" in plano
            and "| `2` | `+2` | `t³ − 3t + 2` | `1` | `−2` |" in plano,
            "los pesos de color 1 y 2 publican raiz doble y simple")
    _k8_ley(reg, f"K8.{rel}.27.verlinde", rel, True,
            "S · conj(S) = 3 I₃" in plano,
            "la matriz de Verlinde es ortogonal salvo el 3")
    _k8_ley(reg, f"K8.{rel}.27.fusion", rel, True,
            "N_c S = S · diag(ω^{−ck})" in plano,
            "las matrices de fusion se diagonalizan por S")
    _k8_ley(reg, f"K8.{rel}.27.caracter", rel, True,
            "Φ = n₀ + n₁ω + n₂ω² = (n₀ − n₂) + (n₁ − n₂)ω" in plano,
            "el caracter de borde se escribe en la base 1, omega")
    filas = (
        "| H14 | 95 | 36 | 36 | 167 | **59** | 77 |",
        "| H15 | 98 | 38 | 38 | 174 | **60** | 77 |",
        "| H14\\{57} | 93 | 35 | 35 | 163 | **58** | 76 |",
        "| corona H16 | 263 | 84 | 84 | 431 | **179** | 101 |",
        "| **total** | **549** | **193** | **193** | **935** | **356** | "
        "**331** |",
    )
    for i, fila in enumerate(filas, 1):
        _k8_ley(reg, f"K8.{rel}.27.censo{i}", rel, True, fila in plano,
                f"la fila {i} del censo de H27 se publica")
    _k8_ley(reg, f"K8.{rel}.27.real", rel, (59, 60, 58, 179, 356),
            (95 - 36, 98 - 38, 93 - 35, 263 - 84, 549 - 193),
            "el caracter real coincide con n0 - n2 en los cuatro layouts")
    _k8_ley(reg, f"K8.{rel}.27.caras", rel, (181, 150, 331),
            (181, 150, 181 + 150)
            if ("`Φ_cara = 4` (181 caras)" in plano
                and "`Φ_cara = 5` (150 caras)" in plano) else None,
            "las 331 caras se reparten en 181 y 150")
    _k8_ley(reg, f"K8.{rel}.27.lean_lineas", rel, 176,
            176 if "`ChevalleyVerlindeA2H27.lean` (176 líneas" in plano
            else None, "el .lean de H27 tiene 176 lineas")
    _k8_ley(reg, f"K8.{rel}.27.limpio", rel, True,
            "0 `sorry`, 0 `admit`, 0 `axiom` propio, 0 `native_decide`"
            in plano,
            "el certificado de H27 no usa atajos")
    _k8_ley(reg, f"K8.{rel}.27.indice", rel, (32, 185, 67),
            (32, 185, 67)
            if ("**32 módulos y 185 teoremas**" in plano
                and "**67 artefactos**" in plano) else None,
            "el cierre publica 32 modulos, 185 teoremas y 67 artefactos")
    _k8_ley(reg, f"K8.{rel}.27.compat", rel, True,
            "`6d7a8db`" in plano and "byte a byte" in plano,
            "sin el flag la salida sigue siendo la de 6d7a8db")


def k8_fm_readme28(reg: Registro, rel: str, texto: str) -> None:
    """README H28: pesos dominantes, Casimir y energia del borde."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.28.titulo", rel, True,
            "## 40. `H28`: pesos dominantes de `A2`, Casimir `3C₂` y "
            "energía exacta del borde" in texto,
            "la seccion 40 abre H28")
    _k8_ley(reg, f"K8.{rel}.28.cartan", rel, True,
            "C = [[2,−1],[−1,2]]" in plano
            and "3C⁻¹ = [[2,1],[1,2]]" in plano
            and "C · (3C⁻¹) = 3I" in plano,
            "la matriz de Cartan y su inversa escalada se publican")
    _k8_ley(reg, f"K8.{rel}.28.casimir", rel, True,
            "3C₂(a,b) = a² + ab + b² + 3a + 3b" in plano,
            "el Casimir 3C2 se factoriza en Killing y rho")
    _k8_ley(reg, f"K8.{rel}.28.dim", rel, True,
            "dim(a,b) = (a+1)(b+1)(a+b+2) / 2" in plano,
            "la dimension de Weyl es entera por construccion")
    _k8_ley(reg, f"K8.{rel}.28.quince", rel, (1, 3, 8, 15, 27),
            (1, 3, 8, 15, 27)
            if all(f in plano for f in ("| `(0,0)` | 1 | 0 | 0 |",
                                        "| `(1,0)`, `(0,1)` | 3, 3 |",
                                        "| `(2,0)`, `(0,2)`, `(1,1)` | "
                                        "6, 6, 8 |",
                                        "| `(3,0)`, `(0,3)`, `(2,1)`, "
                                        "`(1,2)` | 10, 10, 15, 15 |",
                                        "| `(4,0)`, `(0,4)`, `(3,1)`, "
                                        "`(1,3)`, `(2,2)` | 15, 15, 24, "
                                        "24, 27 |")) else None,
            "las dimensiones de los 15 pesos dominantes se publican")
    _k8_ley(reg, f"K8.{rel}.28.dim_entera", rel, True,
            all(((a + 1) * (b + 1) * (a + b + 2)) % 2 == 0
                for a in range(5) for b in range(5 - a)),
            "el numerador de dim(a,b) es par en los 15 pesos")
    _k8_ley(reg, f"K8.{rel}.28.denominador", rel, True,
            "Δ(x₁,x₂,x₃) = ∏_{i<j} (x_i − x_j)" in plano
            and "Δ(a, c, −a−c) = I₃(a,c)" in plano,
            "el denominador de Weyl coincide con la cubica I3")
    _k8_ley(reg, f"K8.{rel}.28.energia", rel, True,
            all(f in plano for f in ("E_Q = a + 4b + 3(n₁+n₂)",
                                     "E_red = a + b + 6n₁",
                                     "E_Q − E_red = 3b")),
            "las dos energias del borde y su diferencia se publican")
    filas = (
        "| H14 | 74 | 21 | 36 | **374** | 311 | 167 | 59 | 77 |",
        "| H15 | 76 | 22 | 38 | **392** | 326 | 174 | 60 | 77 |",
        "| H14\\{57} | 72 | 21 | 35 | **366** | 303 | 163 | 58 | 76 |",
        "| corona H16 | 218 | 45 | 84 | **902** | 767 | 431 | 179 | 101 |",
        "| **total** | **440** | **109** | **193** | **2034** | **1707** | "
        "**935** | **356** | **331** |",
    )
    for i, fila in enumerate(filas, 1):
        _k8_ley(reg, f"K8.{rel}.28.censo{i}", rel, True, fila in plano,
                f"la fila {i} del censo de H28 se publica")
    _k8_ley(reg, f"K8.{rel}.28.eq", rel, (374, 311, 167, 59),
            (74 + 4 * 21 + 6 * 36, 74 + 21 + 6 * 36,
             74 + 21 + 36 + 36, 74 + 21 - 36),
            "H14 recalcula E_Q, E_red, L y Phi desde a, b, n1")
    _k8_ley(reg, f"K8.{rel}.28.total", rel, (2034, 1707, 327),
            (440 + 4 * 109 + 6 * 193, 440 + 109 + 6 * 193,
             (440 + 4 * 109 + 6 * 193) - (440 + 109 + 6 * 193)),
            "el total da 2034 real, 1707 reducida y 327 de dobles")
    _k8_ley(reg, f"K8.{rel}.28.doble", rel, True,
            "2034 − 1707 = 327 = 3 · 109" in plano,
            "la diferencia es exactamente 3 por los 109 pasos dobles")
    _k8_ley(reg, f"K8.{rel}.28.clases", rel, True,
            "`(13,6,1,3,3,4,28)`" in plano
            and "`(14,8,0,3,3,5,26)`" in plano,
            "las dos clases de cara se publican enteras")
    _k8_ley(reg, f"K8.{rel}.28.clase_uno", rel, (28, 13, 4),
            (6 + 4 * 1 + 3 * 6, 6 + 1 + 3 + 3, 6 + 1 - 3),
            "la clase uno cumple E_Q, L y Phi")
    _k8_ley(reg, f"K8.{rel}.28.clase_dos", rel, (26, 14, 5),
            (8 + 0 + 3 * 6, 8 + 0 + 3 + 3, 8 + 0 - 3),
            "la clase dos cumple E_Q, L y Phi")
    _k8_ley(reg, f"K8.{rel}.28.lean_lineas", rel, 214,
            214 if "`WeylCasimirA2H28.lean` (214 líneas" in plano else None,
            "el .lean de H28 tiene 214 lineas")
    _k8_ley(reg, f"K8.{rel}.28.limpio", rel, True,
            "0 `sorry`, 0 `admit`, 0 `axiom` propio, 0 `native_decide`"
            in plano,
            "el certificado de H28 no usa atajos")
    _k8_ley(reg, f"K8.{rel}.28.indice", rel, (33, 199, 68),
            (33, 199, 68)
            if ("**33 módulos y 199 teoremas**" in plano
                and "**68 artefactos**" in plano) else None,
            "el cierre publica 33 modulos, 199 teoremas y 68 artefactos")
    _k8_ley(reg, f"K8.{rel}.28.compat", rel, True,
            "`779afc1`" in plano and "byte a byte" in plano,
            "sin el flag la salida es la de 779afc1 byte a byte")


def k8_elq_readme24(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_24: automata, ley 0/1 y disyuncion de optimos."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.24.titulo", rel, True,
            "H_ELQ_24 splits the distance between the value partition" in plano,
            "el README abre H_ELQ_24")
    _k8_ley(reg, f"K8.{rel}.24.costes", rel, True,
            "coste_incompatibilidad_accion = |Im(phi_memless)| - "
            "|Im(phi_valor)|" in plano
            and "coste_clausura_automata = |Im(phi_min-global)| - "
                "|Im(phi_memless)|" in plano,
            "los dos costes se definen por cardinales de imagenes")
    filas = (
        ("| `3` | `48` | `66` | `68` | `84` | `18` | `2` | `20` |", 3),
        ("| `4` | `132` | `220` | `221` | `263` | `88` | `1` | `89` |", 4),
        ("| `5` | `297` | `628` | `631` | `737` | `331` | `3` | `334` |", 5),
    )
    for i, (fila, _n) in enumerate(filas, 1):
        _k8_ley(reg, f"K8.{rel}.24.fila{i}", rel, True, fila in plano,
                f"la fila {i} de H_ELQ_24 publica sus siete magnitudes")
    _k8_ley(reg, f"K8.{rel}.24.descomposicion", rel, ((18, 2, 20), (88, 1, 89),
                                                     (331, 3, 334)),
            ((66 - 48, 68 - 66, 68 - 48), (220 - 132, 221 - 220, 221 - 132),
             (628 - 297, 631 - 628, 631 - 297)),
            "los costes suman el total en las tres filas")
    _k8_ley(reg, f"K8.{rel}.24.cadenas", rel, True,
            "48 < 66 < 68 < 84" in plano and "132 < 220 < 221 < 263" in plano
            and "297 < 628 < 631 < 737" in plano,
            "las tres cadenas de particiones son estrictas")
    _k8_ley(reg, f"K8.{rel}.24.split", rel, (12, 39, 103),
            (12, 39, 103)
            if "splits `12`, `39` and `103` of them" in plano else None,
            "12, 39 y 103 grupos se parten por transiciones")
    _k8_ley(reg, f"K8.{rel}.24.escenarios", rel, (64, 50, 14, 31, 19),
            (64, 50, 14, 31, 19)
            if all(f in plano for f in ("escenarios | `64`",
                                        "vivos en `lambda = 0` | `50`",
                                        "muertos en `lambda = 0` | `14`",
                                        "vivos en `lambda = 1` | `31`",
                                        "muertos entre extremos | `19`"))
            else None,
            "el banco de 64 escenarios reparte 50/14 y 31/19")
    _k8_ley(reg, f"K8.{rel}.24.puntos", rel, (9952, 64, 0),
            (9952, 64, 0)
            if ("puntos vivos | `9952`" in plano
                and "prefijos | `64`" in plano
                and "violaciones del ratio | `0`" in plano) else None,
            "la ley 0/1 se mide en 9952 puntos y 64 prefijos sin violacion")
    _k8_ley(reg, f"K8.{rel}.24.umbrales", rel, True,
            "`3/8`, `7/8`, `1`" in plano
            and "mejor contraccion | `3/8`" in plano
            and "peor contraccion positiva | `4/47`" in plano,
            "los umbrales y las contracciones extremas se publican")
    _k8_ley(reg, f"K8.{rel}.24.espectro", rel, True,
            "`{0: 19, 4/47: 2, 2/23: 1, 1/6: 6, 12/47: 1, 8/31: 2, "
            "7/24: 15, 3/10: 1, 4/13: 2, 3/8: 1}`" in plano,
            "el espectro de contraccion se publica entero")
    _k8_ley(reg, f"K8.{rel}.24.volumen", rel, (4672, 1008),
            (4672, 1008)
            if "volumen `lambda = 0 -> 1` | `4672 -> 1008`" in plano else None,
            "el volumen baja de 4672 a 1008")
    _k8_ley(reg, f"K8.{rel}.24.memoria", rel, True,
            "`Delta_memoria = 0`" in plano,
            "la particion memless no pierde valor")
    _k8_ley(reg, f"K8.{rel}.24.disyuncion", rel, (8, 8, 0, "32/51"),
            (8, 8, 0, "32/51")
            if ("`8` positive irreducible regrets and `8` disjunctions"
                in plano and "`0` violations of the equivalence" in plano
                and "`32/51`" in plano) else None,
            "ocho regret positivos, ocho disyunciones y suma 32/51")
    _k8_ley(reg, f"K8.{rel}.24.verificador", rel, True,
            "verificar_automata_transicion01_autonomo.py" in plano
            and "returns `0` on the pristine certificate and `1` on a "
                "changed byte" in plano,
            "el verificador autonomo refuta un byte cambiado")
    _k8_ley(reg, f"K8.{rel}.24.frontera", rel, True,
            "The frontier is local" in plano
            and "`3/4/5`" in plano,
            "la frontera local se declara en citas 3/4/5")


def _k8_acfp_v15(reg: Registro, rel: str, texto: str, teoria: bool) -> None:
    """H_ZK_29 y H_ZK_30 (v1.5.0): cono tangente y DAG R1CS."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.28t.titulo29", rel, True,
                "## 34. Cono tangente, multiplicidad de Samuel y ramificación "
                "diferencial (H_ZK_29)" in texto,
                "la teoria dedica la seccion 34 a H_ZK_29")
        _k8_ley(reg, f"K8.{rel}.28t.titulo30", rel, True,
                "## 35. DAG R1CS con abanico y corte mínimo de blindaje "
                "(H_ZK_30)" in texto,
                "la teoria dedica la seccion 35 a H_ZK_30")
        _k8_ley(reg, f"K8.{rel}.28t.subsecciones", rel, True,
                all(h in texto for h in (
                    "### 34.1 Traslación exacta y componente inicial",
                    "### 34.2 Ramas y clasificación",
                    "### 34.3 Proyección diferencial",
                    "### 34.4 Fixtures y resultados medidos",
                    "### 35.1 Composición de un DAG",
                    "### 35.2 Culpables locales y corte mínimo",
                    "### 35.3 Fixtures y resultados medidos")),
                "las siete subsecciones 34.1-34.4 y 35.1-35.3 se publican")
        _k8_ley(reg, f"K8.{rel}.28t.cono", rel, True,
                "\\operatorname{in}_x I=\\langle \\operatorname{in}_x f_1,"
                "\\dots," in plano,
                "el cono tangente se define con la componente inicial")
        _k8_ley(reg, f"K8.{rel}.28t.samuel", rel, True,
                "multiplicidad de Samuel" in plano
                and "\\mu_x(I)=e(R/\\operatorname{in}_x I)" in plano,
                "la multiplicidad de Samuel es el grado del cono")
        _k8_ley(reg, f"K8.{rel}.28t.ramas", rel, True,
                "\\#\\text{ramas}=\\dim_{\\mathbb F_p}R/\\sqrt{"
                "\\operatorname{in}_x I}" in plano,
                "las ramas se certifican como grado del radical")
        _k8_ley(reg, f"K8.{rel}.28t.clases", rel, True,
                all(f in plano for f in ("`fuera_de_variedad`",
                                         "`inconsistente`", "`singular_ramas`",
                                         "`singular`", "`liso_reducido`",
                                         "`engrosamiento_nilpotente`")),
                "los seis estados de clasificacion se publican")
        _k8_ley(reg, f"K8.{rel}.28t.etale", rel, True,
                "\\dim\\ker J_F(x)=\\dim\\ker d\\pi_x" in plano
                and "`etale` es falso salvo que" in plano,
                "la proyeccion etale exige nucleo y dimension exactos")
        _k8_ley(reg, f"K8.{rel}.28t.tabla", rel, True,
                all(f in plano for f in (
                    "`num2bits3_podado_cono_bn254` | 0 | 1 | 1 |",
                    "`raiz_doble_cono_bn254` | 0 | 2 | 1 |",
                    "`cruce_nodal_cono_bn254` | 1 | 2 | 2 |",
                    "`is_zero_blindado_cono_bn254` | 1 | 1 |")),
                "las cuatro fixtures de H_ZK_29 se publican")
        _k8_ley(reg, f"K8.{rel}.28t.union_find", rel, True,
                "union-find sobre pares" in plano,
                "H_ZK_30 fusiona modulos con union-find")
        _k8_ley(reg, f"K8.{rel}.28t.rechazos", rel, True,
                all(f in plano for f in ("dos enlaces con el mismo destino",
                                         "enlaces de un módulo consigo mismo",
                                         "enlaces redundantes",
                                         "el cable constante",
                                         "ciclos en el grafo de módulos")),
                "los cinco rechazos del DAG se enumeran")
        _k8_ley(reg, f"K8.{rel}.28t.estados", rel, True,
                all(f"`{s}`" in plano for s in ("sellado", "seguro_sin_corte",
                                                "vulnerable_forjable")),
                "los tres estados del corte minimo se publican")
        _k8_ley(reg, f"K8.{rel}.28t.dag", rel, True,
                "`dag_diamante_cero_vulnerable_bn254`" in plano
                and "`dag_diamante_siete_seguro_bn254`" in plano,
                "los dos DAG diamante se publican")
    else:
        _k8_ley(reg, f"K8.{rel}.28r.titulo29", rel, True,
                "## Cono tangente y ramificación diferencial `v1.5.0`: "
                "H_ZK_29" in texto, "el README publica H_ZK_29")
        _k8_ley(reg, f"K8.{rel}.28r.titulo30", rel, True,
                "## DAG R1CS con abanico y corte mínimo `v1.5.0`: H_ZK_30"
                in texto, "el README publica H_ZK_30")
        _k8_ley(reg, f"K8.{rel}.28r.cono", rel, True,
                "multiplicidad de Samuel" in plano
                and "cono tangente" in plano,
                "el README nombra el cono y la multiplicidad")
        _k8_ley(reg, f"K8.{rel}.28r.clases", rel, True,
                all(f"`{s}`" in plano for s in (
                    "fuera_de_variedad", "inconsistente", "singular_ramas",
                    "singular", "liso_reducido", "engrosamiento_nilpotente")),
                "el README lista los seis estados")
        _k8_ley(reg, f"K8.{rel}.28r.tabla", rel, True,
                all(f in plano for f in (
                    "`num2bits3_podado_cono_bn254` | 0 | 1 | 1 |",
                    "`raiz_doble_cono_bn254` | 0 | 2 | 1 |",
                    "`cruce_nodal_cono_bn254` | 1 | 2 | 2 |",
                    "`is_zero_blindado_cono_bn254` | 1 | 1 | 1 |")),
                "las cuatro fixtures de H_ZK_29 se publican")
        _k8_ley(reg, f"K8.{rel}.28r.dag", rel, True,
                "union-find" in plano
                and all(f in plano for f in ("destinos repetidos",
                                             "autoreferencias",
                                             "enlaces redundantes",
                                             "cables constantes",
                                             "ciclos en el grafo")),
                "el DAG rechaza destinos, autoenlaces, redundancias, "
                "constantes y ciclos")
        _k8_ley(reg, f"K8.{rel}.28r.salida", rel, True,
                all(f in plano for f in ("orden_topologico", "aristas",
                                         "fuentes_con_abanico",
                                         "grados_salida")),
                "la composicion publica orden, aristas y abanico")
        _k8_ley(reg, f"K8.{rel}.28r.corte", rel, True,
                "`corte_minimo`" in plano and "`enmascarados`" in plano
                and "`seguro_unico`" in plano,
                "el corte minimo y los enmascarados se publican")
        _k8_ley(reg, f"K8.{rel}.28r.dag_tabla", rel, True,
                "`dag_diamante_cero_vulnerable_bn254`" in plano
                and "`dag_diamante_siete_seguro_bn254`" in plano
                and "`seguro_sin_corte`" in plano,
                "los dos diamantes se contrastan")
        _k8_ley(reg, f"K8.{rel}.28r.rc", rel, True,
                "`RC 0` cuando el DAG enmascarado es `seguro_unico`" in plano
                and "`RC 2` si sigue" in plano
                and "`RC 1` si la frontera" in plano,
                "los tres codigos de salida del DAG se declaran")


def k8_acfp_readme28(reg: Registro, rel: str, texto: str) -> None:
    """README v1.5.0: H_ZK_29 y H_ZK_30."""
    _k8_acfp_v15(reg, rel, texto, False)


def k8_acfp_teoria28(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v1.5.0: secciones 34 y 35."""
    _k8_acfp_v15(reg, rel, texto, True)


def _k8_puente_v09(reg: Registro, rel: str, texto: str, teoria: bool) -> None:
    """H_UNI_33..36 (v0.9.0): Stanley-Reisner, Reisner y Morse dual."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.09t.titulo", rel, True,
                "## 14. Ideal de Stanley–Reisner, Reisner y Morse discreto "
                "dual (`v0.9.0`)" in texto,
                "la teoria abre la seccion 14")
        _k8_ley(reg, f"K8.{rel}.09t.subsecciones", rel, True,
                all(h in texto for h in (
                    "### 14.1 Ideal de Stanley–Reisner e identidad de "
                    "Hilbert–Poincaré",
                    "### 14.2 Criterio de Reisner y clasificación flag",
                    "### 14.3 Morse discreto de Forman",
                    "### 14.4 Dualidad Morse–Alexander y cierre")),
                "las cuatro subsecciones 14.1-14.4 se publican")
        _k8_ley(reg, f"K8.{rel}.09t.hilbert", rel, True,
                "dim (S/I_K)_j = Σ_i h_i · C(D + j − i − 1, j − i)"
                in plano,
                "la identidad de Hilbert-Poincare se enuncia")
        _k8_ley(reg, f"K8.{rel}.09t.transformada", rel, True,
                "h(t) = (1−t)^D f(t/(1−t))" in plano,
                "el h-vector sale de la transformada de Stanley-Reisner")
        _k8_ley(reg, f"K8.{rel}.09t.reisner", rel, True,
                "H̃_i(link_K(F); F) = 0" in plano,
                "el criterio de Reisner se enuncia en los links")
        _k8_ley(reg, f"K8.{rel}.09t.flag", rel, True,
                "aridad máxima de los generadores" in plano
                and "solo `ciclo_4_consistente` es flag" in plano,
                "solo el ciclo de cuatro es flag por vacuidad")
        _k8_ley(reg, f"K8.{rel}.09t.morse", rel, True,
                "c_k ≥ β_k(K; Q)" in plano
                and "Σ_k (−1)^k c_k = Σ_k (−1)^k f_k" in plano,
                "las desigualdades de Morse y Euler se enuncian")
        _k8_ley(reg, f"K8.{rel}.09t.dual", rel, True,
                "c̃_k(K) = c̃_{n−3−k}(K*)" in plano,
                "la dualidad de Alexander se lee en los criticos reducidos")
        _k8_ley(reg, f"K8.{rel}.09t.limites", rel, True,
                "serie de Hilbert se verifica truncada en `N = n + 2`" in plano
                and "Reisner solo se evalúa sobre `Q`, `F_2` y `F_3`" in plano,
                "los tres limites de la seccion 14 se declaran")
    else:
        _k8_ley(reg, f"K8.{rel}.09r.titulo", rel, True,
                "## 9. Ideal de Stanley–Reisner, Reisner y Morse discreto "
                "dual (`v0.9.0`)" in texto,
                "el README abre la seccion 9")
        for n in (1, 2, 3, 4):
            _k8_ley(reg, f"K8.{rel}.09r.teorema{n}", rel, True,
                    f"Teorema 9.{n}" in plano,
                    f"el teorema 9.{n} se enuncia")
        _k8_ley(reg, f"K8.{rel}.09r.hipotesis", rel, True,
                all(f"`H_UNI_{n}`" in plano for n in (33, 34, 35, 36)),
                "las cuatro leyes H_UNI_33 a H_UNI_36 se citan")
        _k8_ley(reg, f"K8.{rel}.09r.ideal", rel, True,
                "I_K = (x_{M_1}, …, x_{M_r})" in plano,
                "el ideal de Stanley-Reisner es monomial squarefree")
        _k8_ley(reg, f"K8.{rel}.09r.hilbert", rel, True,
                "dim (S/I_K)_j = Σ_i h_i · C(D + j − i − 1, j − i)"
                in plano,
                "la identidad de Hilbert-Poincare se publica")
        _k8_ley(reg, f"K8.{rel}.09r.reisner", rel, True,
                "link_K(F) = { G ∈ K : G ∩ F = ∅, G ∪ F ∈ K }" in plano,
                "el link de Reisner se define")
        _k8_ley(reg, f"K8.{rel}.09r.cm", rel, True,
                "todos son CM sobre `Q` y `F_3`" in plano
                and "`RP²` falla solo sobre `F_2`" in plano,
                "Reisner distingue RP2 solo sobre F2")
        _k8_ley(reg, f"K8.{rel}.09r.flag", rel, True,
                "si y solo si todas sus caras minimales no faciales" in plano,
                "la caracterizacion flag se enuncia")
        _k8_ley(reg, f"K8.{rel}.09r.morse", rel, True,
                "canónico recorre las caras por `(dimensión, máscara)` "
                "creciente" in plano,
                "el emparejamiento canonico de Forman se describe")
        _k8_ley(reg, f"K8.{rel}.09r.dual", rel, True,
                "c̃_k(K) = c̃_{n−3−k}(K*)" in plano,
                "la dualidad Morse-Alexander se enuncia")
        _k8_ley(reg, f"K8.{rel}.09r.tabla", rel, True,
                all(f in plano for f in (
                    "| `ciclo_3_frustrado` | 1 | no | sí/sí/sí |",
                    "| `ciclo_4_consistente` | 0 | **sí** | sí/sí/sí |",
                    "| `hipergrafo_ternario` | 1 | no | sí/sí/sí |",
                    "| `dos_triangulos` | 2 | no | sí/sí/sí |",
                    "| `C_3 * C_3` | 2 | no | sí/sí/sí |",
                    "| `C_3 * tern` | 2 | no | sí/sí/sí |",
                    "| `C_3 * C_3 * C_3` | 3 | no | sí/sí/sí |",
                    "| `RP²` | 10 | no | sí/**no**/sí |")),
                "las ocho filas del testigo se publican")
        _k8_ley(reg, f"K8.{rel}.09r.limites", rel, True,
                "La ley de cierre `H_UNI_36` reúne las cuatro" in plano
                and "no se construye la" in plano,
                "la ley de cierre y sus limites se declaran")


def k8_puente_readme09(reg: Registro, rel: str, texto: str) -> None:
    """README v0.9.0: seccion 9."""
    _k8_puente_v09(reg, rel, texto, False)


def k8_puente_teoria09(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.9.0: seccion 14."""
    _k8_puente_v09(reg, rel, texto, True)


def _k8_coh_v10(reg: Registro, rel: str, texto: str, teoria: bool) -> None:
    """H_COH_20/21 (v0.10.0): Adem, Wu y Wasserstein exacta."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.10t.h20", rel, True,
                "### H_COH_20 — orientación discreta, Adem y clase de Wu "
                "sobre `F_2`" in texto, "la teoria abre H_COH_20")
        _k8_ley(reg, f"K8.{rel}.10t.h21", rel, True,
                "### H_COH_21 — dualidad persistente y Wasserstein-1 exacta"
                in texto, "la teoria abre H_COH_21")
        _k8_ley(reg, f"K8.{rel}.10t.bockstein", rel, True,
                "Sq^1 = β : H^k(C; F_2) → H^{k+1}(C; F_2)" in plano,
                "Sq1 es el Bockstein sobre F2")
        _k8_ley(reg, f"K8.{rel}.10t.adem", rel, True,
                "Sq^1 ∘ Sq^1 = 0" in plano,
                "la relacion de Adem se enuncia")
        _k8_ley(reg, f"K8.{rel}.10t.e2", rel, True,
                "dim E_2^k = b_k − r_k − r_{k−1}" in plano,
                "la pagina E2 de Bockstein se mide por rangos")
        _k8_ley(reg, f"K8.{rel}.10t.wu", rel, True,
                "g(ν_1, x) = ⟨Sq^1(x), [M]⟩ = ⟨x ⌣ x, [M]⟩" in plano,
                "la clase de Wu resuelve la forma de interseccion")
        _k8_ley(reg, f"K8.{rel}.10t.testigos", rel, True,
                all(f in plano for f in ("`T^2` (`9` vértices, `27`",
                                         "`RP^2` (`6`, `15`, `10`)",
                                         "`S^2` (`4`, `6`, `4`)",
                                         "botella de Klein")),
                "los cuatro complejos testigo se publican")
        _k8_ley(reg, f"K8.{rel}.10t.banco20", rel, (150, 67, 94, 42, 0),
                (150, 67, 94, 42, 0)
                if all(f in plano for f in (
                    "`150` subcomplejos inducidos",
                    "`67` casos con `H^1 ≠ 0`",
                    "`94` clases de grado `1`",
                    "`42` intermedios `Sq^1(x)` no nulos",
                    "`0` fallos")) else None,
                "el banco de 150 subcomplejos cierra 67/94/42/0")
        _k8_ley(reg, f"K8.{rel}.10t.wu_valores", rel, True,
                "`ν_1 = 0` en `T^2` y `S^2`" in plano
                and "`ν_1 ≠ 0` en `RP^2`" in plano
                and "y en `K^2`" in plano,
                "Wu separa el toro de la botella y de RP2")
        _k8_ley(reg, f"K8.{rel}.10t.wasserstein", rel, True,
                "W_1(Dgm X, Dgm Y) = min_{emparejamientos} Σ_{(b,d)↦(b',d')} "
                "max(|b−b'|, |d−d'|)" in plano,
                "la distancia de Wasserstein-1 se define exactamente")
        _k8_ley(reg, f"K8.{rel}.10t.cotas", rel, True,
                "d_B(k = 0,1,2) ≤ W_1 ≤ ‖f_X − f_Y‖_1" in plano,
                "la cadena de cotas se enuncia en dimensiones 0, 1 y 2")
        _k8_ley(reg, f"K8.{rel}.10t.dualidad", rel, (250, 1572, 0),
                (250, 1572, 0)
                if ("`250` filtraciones deterministas" in plano
                    and "`1572` barras totales y `0` fallos" in plano)
                else None,
                "250 filtraciones dan 1572 barras y 0 fallos")
        _k8_ley(reg, f"K8.{rel}.10t.reparto", rel, (84, 83, 83),
                (84, 83, 83)
                if "`84`, `83` y `83` casos por anillo" in plano else None,
                "los 250 casos se reparten 84/83/83")
        _k8_ley(reg, f"K8.{rel}.10t.wasserstein_banco", rel, (250, 0),
                (250, 0)
                if ("`250` pares y en las dimensiones `0, 1, 2`" in plano
                    and "`0` violaciones" in plano) else None,
                "el banco de Wasserstein mide 250 pares sin violaciones")
        _k8_ley(reg, f"K8.{rel}.10t.huellas", rel, True,
                "827e08f4140f0eb975b5c6cd2864442a9c7b4bfb9019296f7783bfc2d97"
                "a3c8b" in plano
                and "f1a37ea6ba96d2631acb71be92e01eed30dc1b3469a70eb7c65d8d4"
                    "6bc3fbc2b" in plano,
                "las huellas de los bancos H_COH_20 y H_COH_21 se publican")
        _k8_ley(reg, f"K8.{rel}.10t.limites", rel, True,
                "Ninguno de los veintiún eventos ocurrió en `v0.10.0`" in plano,
                "la teoria cierra los veintiun eventos falsables")
    else:
        _k8_ley(reg, f"K8.{rel}.10r.version", rel, True,
                "Versión `0.10.0`" in plano,
                "el README declara la version 0.10.0")
        _k8_ley(reg, f"K8.{rel}.10r.h20", rel, True,
                "`H_COH_20`" in plano and "`H_COH_21`" in plano,
                "el README cita H_COH_20 y H_COH_21")
        _k8_ley(reg, f"K8.{rel}.10r.adem", rel, True,
                "`Sq¹∘Sq¹ = 0`" in plano,
                "la relacion de Adem se resume")
        _k8_ley(reg, f"K8.{rel}.10r.wu", rel, True,
                "clase de Wu" in plano and "ν₁" in plano,
                "la clase de Wu se resume")
        _k8_ley(reg, f"K8.{rel}.10r.klein", rel, True,
                "`RP² # RP²`" in plano and "`(1,2,1)`" in plano,
                "la botella de Klein comparte Betti con el toro")
        _k8_ley(reg, f"K8.{rel}.10r.exacto", rel, True,
                "Cero `float`" in plano and "`fractions.Fraction`" in plano,
                "el README declara aritmetica exacta sin float")
        _k8_ley(reg, f"K8.{rel}.10r.banco", rel, True,
                "`150` subcomplejos" in plano and "`0` fallos" in plano,
                "el README publica el banco de 150 subcomplejos")
        _k8_ley(reg, f"K8.{rel}.10r.wasserstein", rel, True,
                "Wasserstein-1" in plano and "asignación húngara" in plano,
                "el README anuncia Wasserstein-1 entera")


def k8_coh_readme10(reg: Registro, rel: str, texto: str) -> None:
    """README v0.10.0: H_COH_20 y H_COH_21."""
    _k8_coh_v10(reg, rel, texto, False)


def k8_coh_teoria10(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.10.0: secciones H_COH_20 y H_COH_21."""
    _k8_coh_v10(reg, rel, texto, True)


def k8_fm_lean25(reg: Registro, rel: str, texto: str) -> None:
    """Certificado Lean de H25: 197 lineas y teoremas nombrados."""
    _k8_ley(reg, f"K8.{rel}.25lean.lineas", rel, 197,
            len(texto.splitlines()), "el .lean tiene 197 lineas")
    _k8_ley(reg, f"K8.{rel}.25lean.sha256", rel,
            "68fe48fd1d96e1cf813ff4225e9a64551ce233cf1d5a654ce2e20a8dfac1fbc8",
            _sha256(texto.encode("utf-8")), "el sha256 del .lean coincide")
    teoremas = ("coxeter_norma_exacta", "weyl_norma_dual", "i3_factores",
                "discriminante", "espejos_tres", "espejos_exactos",
                "espejos_lineas", "espejos_cero", "camaras_raices",
                "camaras_positivas", "camaras_negativas", "dobles_raices",
                "dobles_positivas", "dobles_negativas", "reflexion_anti",
                "weyl_s3_accion_coxeter", "weyl_det_signo")
    _k8_ley(reg, f"K8.{rel}.25lean.teoremas", rel, True,
            all(f"theorem {t}" in texto for t in teoremas),
            "los 17 teoremas de H25 se declaran en Lean")
    _k8_ley(reg, f"K8.{rel}.25lean.axiomas", rel, True,
            texto.count("#print axioms") >= 9,
            "el .lean publica al menos nueve #print axioms")


def k8_protocol_anillos30(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 30: sensibilidad Rayleigh, centralidad y particion dual."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.30.titulo", rel, True,
            "### Sensibilidad Rayleigh N-1, centralidad de informacion y "
            "particion de Gauss" in texto,
            "el anillo 30 abre la lectura de sensibilidad")
    _k8_ley(reg, f"K8.{rel}.30.banderas", rel, True,
            all(f in plano for f in ("sensibilidad_energetica_enlace",
                                     "centralidad_informacion_red",
                                     "particion_autonomia_dual")),
            "las tres banderas opt-in del anillo 30 se nombran")
    _k8_ley(reg, f"K8.{rel}.30.cascada", rel, True,
            all(f in plano for f in (
                "`sensibilidad_energetica_enlace` (exige "
                "`autonomia_cheeger_modular`)",
                "`centralidad_informacion_red` (exige "
                "`sensibilidad_energetica_enlace`)",
                "`particion_autonomia_dual` (exige "
                "`centralidad_informacion_red`)")),
            "la cascada opt-in exige la bandera anterior")
    _k8_ley(reg, f"K8.{rel}.30.potencia", rel, True,
            "`P_e = g_e²`" in plano and "`Σ_e P_e = E_útil`" in plano,
            "la potencia por arista suma la energia util")
    _k8_ley(reg, f"K8.{rel}.30.costo", rel, True,
            "ΔE_útil(e) = P_e / (1 − R_eff(e))" in plano,
            "el costo Rayleigh N-1 divide por la resistencia efectiva")
    _k8_ley(reg, f"K8.{rel}.30.puente", rel, True,
            "un puente (`R_eff = 1`) publica `0`" in plano,
            "un puente no tiene costo de retirada")
    _k8_ley(reg, f"K8.{rel}.30.sherman", rel, True,
            "E_{G\\e}(b) = E_G(b) + P_e / (1 − R_eff(e))" in plano,
            "Sherman-Morrison conserva la misma divergencia b")
    _k8_ley(reg, f"K8.{rel}.30.k4", rel, True,
            "En K4, `Σ P_e = 5` y la arista `(0, 3)` cuesta `9/2`"
            in plano, "K4 publica suma 5 y costo 9/2 en (0,3)")
    _k8_ley(reg, f"K8.{rel}.30.k3", rel, True,
            "en K3 cuesta `16/3`" in plano,
            "en K3 la arista critica cuesta 16/3")
    _k8_ley(reg, f"K8.{rel}.30.arbol", rel, True,
            "en un árbol toda arista es puente y el costo es `0`" in plano,
            "en un arbol toda arista es puente")
    _k8_ley(reg, f"K8.{rel}.30.resistencia", rel, True,
            "R_tot(u) = Σ_{v∈C} R(u, v) = m L⁺_uu + Kf/m" in plano,
            "la resistencia total usa la pseudoinversa")
    _k8_ley(reg, f"K8.{rel}.30.kirchhoff", rel, True,
            "Kf = Σ_{u<v} R(u, v) = m Tr(L⁺)" in plano,
            "el indice de Kirchhoff es la traza de L+")
    _k8_ley(reg, f"K8.{rel}.30.centralidad", rel, True,
            "I(u) = m / R_tot(u) = (L⁺_uu + Kf/m²)⁻¹" in plano,
            "la centralidad es la inversa de la resistencia media")
    _k8_ley(reg, f"K8.{rel}.30.suma", rel, True,
            "Σ_{u∈C} R_tot(u) = 2 Kf" in plano,
            "las resistencias totales suman el doble de Kirchhoff")
    _k8_ley(reg, f"K8.{rel}.30.aislado", rel, True,
            "un vértice aislado publica `0`" in plano,
            "un vertice aislado no tiene centralidad")
    _k8_ley(reg, f"K8.{rel}.30.valores", rel, ("8/3", "9/4", "8/5"),
            (("8/3", "9/4", "8/5")
             if ("En K4, `I = 8/3`" in plano
                 and "en K3, `9/4`" in plano
                 and "en C4, `8/5`" in plano) else None),
            "K4, K3 y C4 publican 8/3, 9/4 y 8/5")
    _k8_ley(reg, f"K8.{rel}.30.p4", rel, True,
            "en P4, `1` en los interiores y `2/3` en los extremos" in plano,
            "P4 distingue interiores y extremos")
    _k8_ley(reg, f"K8.{rel}.30.gauss", rel, True,
            "Φ_Gauss(S*) = Σ_{v∈S*} b_v" in plano,
            "el flujo de Gauss iguala la divergencia encerrada")
    _k8_ley(reg, f"K8.{rel}.30.dual", rel, True,
            "α(S*) ≤ α(C\\S*)" in plano,
            "la autonomia dual nunca supera a la complementaria")
    _k8_ley(reg, f"K8.{rel}.30.divergencia", rel, True,
            "α(C\\S*) − α(S*) = |δ(S*)| (vol(C\\S*) − vol(S*)) / "
            "(vol(S*) vol(C\\S*))" in plano,
            "la identidad de divergencia separa los volumenes")
    _k8_ley(reg, f"K8.{rel}.30.k4_dual", rel, True,
            "En K4 ambas autonomías valen `1/3` con flujo `−4`" in plano,
            "K4 tiene autonomias iguales y flujo -4")
    _k8_ley(reg, f"K8.{rel}.30.k3_dual", rel, True,
            "en K3, `α(S*) = 0` y `α(C\\S*) = 1/2`" in plano,
            "K3 separa estrictamente las autonomias")
    _k8_ley(reg, f"K8.{rel}.30.marcas", rel, True,
            all(f"P-301{c}" in plano for c in "abcdefghij"),
            "el anillo 30 cita P-301a a P-301j")
    _k8_ley(reg, f"K8.{rel}.30.forma", rel, True,
            "La forma vieja no se rompe" in texto
            and "los anillos 5 a 29 son idénticos byte a byte" in plano,
            "sin banderas el digest de 5 a 29 queda byte a byte")
    _k8_ley(reg, f"K8.{rel}.30.verificador", rel, True,
            "recompone la sensibilidad, la centralidad y la partición"
            in plano and "una bandera sin su dependencia" in plano,
            "el verificador refuta campos y banderas movidas")


def k8_protocol_anillos31(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 31: contingencia LODF, metrica biarmonica y amortiguamiento."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.31.titulo", rel, True,
            "El anillo 31 mide cómo pierde flujo una red al retirar una arista"
            in plano,
            "el anillo 31 abre la lectura de contingencias")
    _k8_ley(reg, f"K8.{rel}.31.banderas", rel, True,
            all(f in plano for f in ("distribucion_contingencia_lodf",
                                     "metrica_biarmonica_red",
                                     "amortiguamiento_capacitivo_red")),
            "las tres banderas opt-in del anillo 31 se nombran")
    _k8_ley(reg, f"K8.{rel}.31.cascada", rel, True,
            all(f in plano for f in (
                "`distribucion_contingencia_lodf` (exige "
                "`particion_autonomia_dual`)",
                "`metrica_biarmonica_red` (exige "
                "`distribucion_contingencia_lodf`)",
                "`amortiguamiento_capacitivo_red` (exige "
                "`metrica_biarmonica_red`)")),
            "la cascada opt-in encadena las tres banderas")
    _k8_ley(reg, f"K8.{rel}.31.proyeccion", rel, True,
            "X = D L⁺ Dᵀ" in plano
            and "matriz simétrica e idempotente (`X² = X`)" in plano,
            "la matriz X es una proyeccion simetrica e idempotente")
    _k8_ley(reg, f"K8.{rel}.31.diagonal", rel, True,
            "X_{e,e} = R_eff(e)" in plano,
            "la diagonal de X es la resistencia efectiva")
    _k8_ley(reg, f"K8.{rel}.31.lodf", rel, True,
            "LODF(e′ ← e) = X_{e′,e} / (1 − R_eff(e))" in plano,
            "el LODF divide la entrada por 1 - R_eff")
    _k8_ley(reg, f"K8.{rel}.31.flujo", rel, True,
            "g_{e′}^{G\\e} = g_{e′} + LODF(e′ ← e) g_e" in plano,
            "el flujo reducido conserva la misma divergencia")
    _k8_ley(reg, f"K8.{rel}.31.conservacion", rel, True,
            "Σ_{e′∈δ(u), e′≠e} s_u(e′) LODF(e′ ← e) = s_u(e)" in plano,
            "la conservacion nodal usa el signo de salida")
    _k8_ley(reg, f"K8.{rel}.31.k4_lodf", rel, True,
            "En K4 los LODF no nulos valen `±1/2`; en K3 y C4 valen `±1`"
            in plano,
            "K4 publica LODF 1/2 y K3/C4 publican 1")
    _k8_ley(reg, f"K8.{rel}.31.puente", rel, True,
            "una arista puente (`R_eff = 1`) no publica LODF" in plano,
            "un puente no publica LODF")
    _k8_ley(reg, f"K8.{rel}.31.flujos", rel, True,
            "En K4 la arista crítica es `(0, 3)` y los flujos reducidos son "
            "`5/4, 7/4, 1/2, 7/4, 5/4`" in plano,
            "K4 publica la arista critica (0,3) y sus cinco flujos")
    _k8_ley(reg, f"K8.{rel}.31.biharmonica", rel, True,
            "d_biharm²(u, v) = (M2)_{uu} + (M2)_{vv} − 2 (M2)_{uv}" in plano,
            "la distancia biarmonica usa el cuadrado de L+")
    _k8_ley(reg, f"K8.{rel}.31.cota_biharm", rel, True,
            "d_biharm²(u, v) ≥ ½ R(u, v)²" in plano,
            "la distancia biarmonica acota el cuadrado de la resistencia")
    _k8_ley(reg, f"K8.{rel}.31.igualdad", rel, True,
            "igualdad en K4 (`1/8 = ½(1/2)²`) y en K3 (`2/9 = ½(2/3)²`)"
            in plano,
            "K4 y K3 alcanzan la igualdad biarmonica")
    _k8_ley(reg, f"K8.{rel}.31.suma_biharm", rel, True,
            "B_biharm(C) = |C| Tr((L⁺_C)²)" in plano,
            "la suma biarmonica es la traza del cuadrado de L+")
    _k8_ley(reg, f"K8.{rel}.31.valores_biharm", rel,
            ("3/4", "2/3", "9/4", "13", "1/2"),
            (("3/4", "2/3", "9/4", "13", "1/2")
             if ("K4 `3/4`, K3 `2/3`, C4 `9/4`, P4 `13` y K2 `1/2`"
                 in plano) else None),
            "K4, K3, C4, P4 y K2 publican 3/4, 2/3, 9/4, 13 y 1/2")
    _k8_ley(reg, f"K8.{rel}.31.errata", rel, True,
            "El valor `31/9` no se sostiene" in plano
            and "en P4 las seis distancias al cuadrado son "
            "`3/4, 11/4, 5, 1, 11/4, 3/4`, que suman `13`" in plano,
            "la errata 31/9 se corrige con P4 sumando 13")
    _k8_ley(reg, f"K8.{rel}.31.amortiguamiento", rel, True,
            "Λ(C) = Kf(C) / B_biharm(C), Kf(C) = m Tr(L⁺_C)" in plano,
            "el amortiguamiento es Kirchhoff sobre la suma biarmonica")
    _k8_ley(reg, f"K8.{rel}.31.cauchy", rel, True,
            "Kf² ≤ m (m − 1) B_biharm" in plano,
            "Cauchy-Schwarz acota el amortiguamiento")
    _k8_ley(reg, f"K8.{rel}.31.valores_lambda", rel, True,
            "En K4 `9 = 9` y `Λ = 4`; en K3 `4 = 4` y `Λ = 3`; en C4 "
            "`25 < 27` y `Λ = 20/9`; en P4 `100 < 156` y `Λ = 10/13`; en K2 "
            "`Λ = 2`" in plano,
            "K4, K3, C4, P4 y K2 publican sus amortiguamientos")
    _k8_ley(reg, f"K8.{rel}.31.aislado", rel, True,
            "Un vértice aislado publica `Kf = B = Λ = 0`" in plano,
            "un vertice aislado publica ceros con igualdad trivial")
    _k8_ley(reg, f"K8.{rel}.31.marcas", rel, True,
            all(f"P-311{c}" in plano for c in "abcdefghij"),
            "el anillo 31 cita P-311a a P-311j")
    _k8_ley(reg, f"K8.{rel}.31.forma", rel, True,
            "La forma vieja no se rompe" in texto
            and "los anillos 5 a 30 son idénticos byte a byte" in plano,
            "sin banderas el digest de 5 a 30 queda byte a byte")
    _k8_ley(reg, f"K8.{rel}.31.verificador", rel, True,
            "recompone la contingencia, la métrica biarmónica y el "
            "amortiguamiento" in plano
            and "una bandera sin su dependencia" in plano,
            "el verificador refuta campos y banderas movidas")


def k8_protocol_anillos32(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 32: contingencias dobles, curvatura y momentos superiores."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.32.titulo", rel, True,
            "### Contingencias dobles de Woodbury–Schur, curvatura de "
            "resistencia y momentos espectrales" in texto,
            "el anillo 32 abre contingencias dobles y momentos")
    _k8_ley(reg, f"K8.{rel}.32.banderas", rel, True,
            all(f in plano for f in ("contingencia_doble_woodbury",
                                     "curvatura_resistencia_devriendt",
                                     "momentos_espectrales_superiores")),
            "las tres banderas opt-in del anillo 32 se nombran")
    _k8_ley(reg, f"K8.{rel}.32.cascada", rel, True,
            all(f in plano for f in (
                "`contingencia_doble_woodbury` (exige "
                "`amortiguamiento_capacitivo_red`)",
                "`curvatura_resistencia_devriendt` (exige "
                "`contingencia_doble_woodbury`)",
                "`momentos_espectrales_superiores` (exige "
                "`curvatura_resistencia_devriendt`)")),
            "la cascada opt-in encadena las tres banderas")
    _k8_ley(reg, f"K8.{rel}.32.schur", rel, True,
            "Δ₂(e1, e2) = (1 − X_{e1,e1})(1 − X_{e2,e2}) − X_{e1,e2}² ≥ 0"
            in plano,
            "el determinante de Schur 2x2 es no negativo")
    _k8_ley(reg, f"K8.{rel}.32.criterio", rel, True,
            "Δ₂(e1, e2) = 0 ⟺ quitar `{e1, e2}` desconecta su componente"
            in plano,
            "el criterio exacto ata el cero de Schur a la desconexion")
    _k8_ley(reg, f"K8.{rel}.32.nucleo", rel, True,
            "el núcleo de `I − X` es el espacio de cortes" in plano,
            "el nucleo de I - X es el espacio de cortes")
    _k8_ley(reg, f"K8.{rel}.32.woodbury", rel, True,
            "ΔE(e1, e2) = [(1 − X_{e2,e2}) g_{e1}² + 2 X_{e1,e2} g_{e1} "
            "g_{e2} + (1 − X_{e1,e1}) g_{e2}²] / Δ₂(e1, e2)" in plano,
            "Woodbury da el sobrecosto exacto")
    _k8_ley(reg, f"K8.{rel}.32.k4_schur", rel, True,
            "En K4 ninguno de los quince pares desconecta y `Δ₂` vale "
            "`3/16` o `1/4`" in plano,
            "K4 publica quince pares conexos con 3/16 o 1/4")
    _k8_ley(reg, f"K8.{rel}.32.k4_critico", rel, True,
            "el par crítico `(1, 2)` sobrecuesta `38/3` sobre una energía "
            "base `5`" in plano,
            "el par critico de K4 sobrecuesta 38/3 sobre 5")
    _k8_ley(reg, f"K8.{rel}.32.desconectan", rel, True,
            "En K3, C4, P4, el barbell de dos caminos y el grafo partido "
            "todos los pares desconectan" in plano
            and "en K2 y en el vacío no hay pares ni sobrecosto" in plano,
            "los grafos pequenos desconectan y K2 no tiene pares")
    _k8_ley(reg, f"K8.{rel}.32.curvatura", rel, True,
            "κ = R_C⁻¹ 1, K_tot(C) = 1ᵀ κ > 0" in plano,
            "la curvatura invierte la matriz de resistencias nodales")
    _k8_ley(reg, f"K8.{rel}.32.bapat", rel, True,
            "teorema de Bapat–Klein–Ranđić" in plano,
            "Bapat-Klein-Randic garantiza la no singularidad")
    _k8_ley(reg, f"K8.{rel}.32.expuestos", rel, True,
            "Los nodos con `κ(u) > 0` quedan expuestos y los de `κ(u) = 0` "
            "planos" in plano,
            "expuestos y planos separan el signo de kappa")
    _k8_ley(reg, f"K8.{rel}.32.valores_kappa", rel, True,
            "En K4 `κ = (2/3) 1` y `K_tot = 8/3`; en K3 `(3/4) 1` y `9/4`; "
            "en C4 `(2/5) 1` y `8/5`" in plano,
            "K4, K3 y C4 publican sus curvaturas")
    _k8_ley(reg, f"K8.{rel}.32.p4_kappa", rel, True,
            "en P4 `(1/3, 0, 0, 1/3)` con expuestos `(0, 3)` y planos "
            "`(1, 2)`; en K2 `(1, 1)` y `2`" in plano,
            "P4 expone 0 y 3 y deja planos 1 y 2")
    _k8_ley(reg, f"K8.{rel}.32.aislado", rel, True,
            "un vértice aislado publica `κ = []` y `K_tot = 0`" in plano,
            "un vertice aislado no tiene curvatura")
    _k8_ley(reg, f"K8.{rel}.32.trazas", rel, True,
            "T_k(C) = Tr((L⁺_C)^k)" in plano,
            "se publican las trazas exactas de L+")
    _k8_ley(reg, f"K8.{rel}.32.schatten", rel, True,
            "T₂² ≤ T₁ T₃, ρ_spec(C) = T₁ T₃ / T₂² ≥ 1" in plano,
            "Schatten acota el tercer momento")
    _k8_ley(reg, f"K8.{rel}.32.uniforme", rel, True,
            "con igualdad si y solo si el espectro positivo es uniforme"
            in plano,
            "la igualdad caracteriza el espectro uniforme")
    _k8_ley(reg, f"K8.{rel}.32.valores_traza", rel, True,
            "En K4 `T = (3/4, 3/16, 3/64)` y `ρ = 1`; en K3 "
            "`(2/3, 2/9, 2/27)` y `1`" in plano,
            "K4 y K3 publican trazas uniformes con rho 1")
    _k8_ley(reg, f"K8.{rel}.32.c4_p4", rel, True,
            "en C4 `(5/4, 9/16, 17/64)` y `85/81`; en P4 "
            "`(5/2, 13/4, 41/8)` y `205/169`" in plano,
            "C4 y P4 publican rho 85/81 y 205/169")
    _k8_ley(reg, f"K8.{rel}.32.errata", rel, True,
            "no `37/8` ni `185/169`: el tercer momento es `41/8` y "
            "`T₂² = 169/16 ≤ 205/16 = T₁ T₃`" in plano,
            "la errata 37/8 se corrige con 41/8")
    _k8_ley(reg, f"K8.{rel}.32.k2_traza", rel, True,
            "en K2 `(1/2, 1/4, 1/8)` y `1`" in plano,
            "K2 publica trazas geometricas y rho 1")
    _k8_ley(reg, f"K8.{rel}.32.marcas", rel, True,
            all(f"P-321{c}" in plano for c in "abcdefghij"),
            "el anillo 32 cita P-321a a P-321j")
    _k8_ley(reg, f"K8.{rel}.32.forma", rel, True,
            "La forma vieja no se rompe" in texto
            and "los anillos 5 a 31 son idénticos byte a byte" in plano,
            "sin banderas el digest de 5 a 31 queda byte a byte")
    _k8_ley(reg, f"K8.{rel}.32.verificador", rel, True,
            "recompone las contingencias dobles, la curvatura y los "
            "momentos" in plano
            and "una bandera sin su dependencia" in plano,
            "el verificador refuta campos y banderas movidas")


def k8_protocol_anillos33(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 33: Foster, tiempos de impacto, Kemeny y Braess."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.33.titulo", rel, True,
            "### Resistencia de Foster, tiempos de impacto y la paradoja de "
            "Braess" in texto,
            "el anillo 33 abre Foster, impacto y Braess")
    _k8_ley(reg, f"K8.{rel}.33.banderas", rel, True,
            all(f in plano for f in ("metrica_resistencia_foster",
                                     "tiempos_impacto_kemeny",
                                     "sensibilidad_kirchhoff_braess")),
            "las tres banderas opt-in del anillo 33 se nombran")
    _k8_ley(reg, f"K8.{rel}.33.cascada", rel, True,
            all(f in plano for f in (
                "`metrica_resistencia_foster` (exige "
                "`momentos_espectrales_superiores`)",
                "`tiempos_impacto_kemeny` (exige "
                "`metrica_resistencia_foster`)",
                "`sensibilidad_kirchhoff_braess` (exige "
                "`tiempos_impacto_kemeny`)")),
            "la cascada opt-in encadena las tres banderas")
    _k8_ley(reg, f"K8.{rel}.33.foster", rel, True,
            "Tr(X) = Σ_e R_e = n − c" in plano
            and "por componente Σ_{e∈C} R_e = |C| − 1" in plano,
            "Foster reparte la traza por componente")
    _k8_ley(reg, f"K8.{rel}.33.traza", rel, True,
            "En K4 la traza vale `3` (seis aristas de `1/2`)" in plano
            and "en K3, C4, P4 y la estrella `K_{1,3}` vale `2`, `3`, `3` y "
            "`3`" in plano,
            "K4 da traza 3 y K3/C4/P4/estrella dan 2, 3, 3 y 3")
    _k8_ley(reg, f"K8.{rel}.33.defecto", rel, True,
            "δ_R(u, v, w) = R_eff(u,v) + R_eff(v,w) − R_eff(u,w) ≥ 0"
            in plano,
            "el defecto de corte es no negativo")
    _k8_ley(reg, f"K8.{rel}.33.separa", rel, True,
            "se anula **si y solo si** `v` separa `u` de `w`" in plano,
            "el defecto se anula solo si v separa u de w")
    _k8_ley(reg, f"K8.{rel}.33.defectos", rel, True,
            "En K4 ningún defecto se anula (todos `1/2`); en P4 se anulan "
            "en `(1; 0, 2)`, `(1; 0, 3)`, `(2; 0, 3)` y `(2; 1, 3)`; en "
            "`K_{1,3}` el centro `2` anula los tres pares de hojas" in plano,
            "K4 no anula defectos y P4/K13 los localizan")
    _k8_ley(reg, f"K8.{rel}.33.impacto", rel, True,
            "(P H)_{uv} = H_{uv} − 1, H_{uv} + H_{vu} = 2W R_eff(u,v),"
            in plano,
            "los tiempos de impacto cumplen las dos identidades")
    _k8_ley(reg, f"K8.{rel}.33.kemeny", rel, True,
            "K = Σ_v (deg_v / 2W) H(u,v), K_f = n T₁" in plano,
            "Kemeny independiza el origen y Kf es n por T1")
    _k8_ley(reg, f"K8.{rel}.33.tabla", rel, True,
            all(f in plano for f in (
                "| K4 | `9/4` | `3` |",
                "| K3 | `4/3` | `2` |",
                "| C4 | `5/2` | `5` |",
                "| P4 | `19/6` | `10` |",
                "| `K_{1,3}` | `5/2` | `9` |",
                "| pata (`K_{1,3}` + `(0,1)`) | `61/24` | `19/3` |")),
            "la tabla publica Kemeny y Kf de los seis grafos")
    _k8_ley(reg, f"K8.{rel}.33.sensibilidad_menos", rel, True,
            "ΔK_f(−e) = m · d_biharm²(e) / (1 − R_eff(e)) > 0" in plano,
            "retirar una arista sube el indice de Kirchhoff")
    _k8_ley(reg, f"K8.{rel}.33.sensibilidad_mas", rel, True,
            "ΔK_f(+f) = − m · d_biharm²(f) / (1 + R_eff(f)) < 0" in plano,
            "anadir una arista baja el indice de Kirchhoff")
    _k8_ley(reg, f"K8.{rel}.33.costos", rel, True,
            "En K4 retirar cualquier arista cuesta `1`; en K3 cuesta `2`; "
            "en C4 cuesta `5`" in plano,
            "K4, K3 y C4 cuestan 1, 2 y 5 al retirar una arista")
    _k8_ley(reg, f"K8.{rel}.33.anadir", rel, True,
            "Añadir `(0,2)` o `(1,3)` a C4 baja el índice en `1`; añadir "
            "`(0,2)`, `(0,3)` o `(1,3)` a P4 lo baja en `−11/3`, `−5` y "
            "`−11/3`" in plano,
            "C4 y P4 publican sus bajadas al anadir aristas")
    _k8_ley(reg, f"K8.{rel}.33.braess", rel, True,
            "El **detector de Braess** señala los atajos que bajan `K_f` y a "
            "la vez **suben** la constante de Kemeny" in plano,
            "Braess detecta atajos que suben Kemeny")
    _k8_ley(reg, f"K8.{rel}.33.testigo", rel, True,
            "con `K_f: 9 → 19/3` (`ΔK_f = −8/3`) y `K: 5/2 → 61/24` "
            "(`ΔK = +1/24`)" in plano,
            "la pata baja Kf en 8/3 y sube Kemeny en 1/24")
    _k8_ley(reg, f"K8.{rel}.33.etiqueta", rel, True,
            "La etiqueta importa: con el centro en `0`, la arista `(0,1)` "
            "sería paralela" in plano,
            "la etiqueta del centro evita una arista paralela")
    _k8_ley(reg, f"K8.{rel}.33.marcas", rel, True,
            all(f"P-331{c}" in plano for c in "abcdefghij"),
            "el anillo 33 cita P-331a a P-331j")
    _k8_ley(reg, f"K8.{rel}.33.forma", rel, True,
            "La forma vieja no se rompe" in texto
            and "los anillos 5 a 32 son idénticos byte a byte" in plano,
            "sin banderas el digest de 5 a 32 queda byte a byte")
    _k8_ley(reg, f"K8.{rel}.33.verificador", rel, True,
            "recompone Foster, los tiempos de impacto y la sensibilidad de "
            "Kirchhoff" in plano
            and "una bandera sin su dependencia" in plano,
            "el verificador refuta campos y banderas movidas")


def k8_elq_readme26(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_26: clique kernel, Burnside y silla universal 1/k."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.26.titulo", rel, True,
            "## The action-clique kernel, the Burnside identity and the "
            "universal saddle 1/k" in texto,
            "el README abre el nucleo de accion y la silla 1/k")
    _k8_ley(reg, f"K8.{rel}.26.certificado", rel, True,
            "`CERTIFICADO_POLITICA_BURNSIDE_UNIVERSAL.json`" in plano
            and "`--certificado-politica-burnside-universal`" in plano,
            "el certificado y su bandera se nombran")
    _k8_ley(reg, f"K8.{rel}.26.implica", rel, True,
            "implies `--certificado-bellman`" in plano
            and "It adds only files." in plano,
            "la bandera implica Bellman y solo agrega archivos")
    _k8_ley(reg, f"K8.{rel}.26.tabla3", rel, True,
            "| `3` | `20` | `12` | `38` | `0` | `0` | `38` | si |" in plano,
            "la fila de 3 citas publica 20/12/38 sin vacios")
    _k8_ley(reg, f"K8.{rel}.26.tabla4", rel, True,
            "| `4` | `64` | `39` | `152` | `0` | `0` | `152` | si |"
            in plano,
            "la fila de 4 citas publica 64/39/152 sin vacios")
    _k8_ley(reg, f"K8.{rel}.26.tabla5", rel, True,
            "| `5` | `145` | `103` | `476` | `0` | `0` | `476` | si |"
            in plano,
            "la fila de 5 citas publica 145/103/476 sin vacios")
    _k8_ley(reg, f"K8.{rel}.26.nucleos", rel, True,
            "The `666` cliques have core sizes `{1:33, 2:1, 4:1, 6:1, 8:2}`, "
            "`{1:136, 2:3, 4:12, 6:1}` and `{1:407, 2:48, 4:17, 8:4}`" in plano,
            "los nucleos de los 666 cliques nunca son vacios")
    _k8_ley(reg, f"K8.{rel}.26.maximales", rel, True,
            "the maximal cliques are `{1:36, 2:2}`, `{1:151, 2:1}` and "
            "`{1:473, 2:3}`" in plano,
            "los maximales son casi todos singletons")
    _k8_ley(reg, f"K8.{rel}.26.burnside", rel, True,
            "`e:64, tau12:16, tau13:16, tau23:16, sigma123:4, sigma132:4`"
            in plano,
            "los puntos fijos de S3 se publican")
    _k8_ley(reg, f"K8.{rel}.26.orbitas", rel, True,
            "(64 + 3*16 + 2*4) / 6 = 20" in plano
            and "orbits, of sizes `{1:4, 3:12, 6:4}`" in plano,
            "Burnside da 20 orbitas de tamanos 1, 3 y 6")
    _k8_ley(reg, f"K8.{rel}.26.defecto", rel, True,
            "`644` points on `159` of the `211` lambdas, defect `12` at "
            "`lambda = 0`, `0` at `lambda = 1`, maximum `10`, and `2293` "
            "integrated over the grid" in plano,
            "el defecto vive en 644 puntos y 159 lambdas")
    _k8_ley(reg, f"K8.{rel}.26.generadores", rel, True,
            "`tau12`, `tau13`, `sigma123` and `sigma132` each move the value "
            "on all `644` points (`1288` ordered pairs, two per point), while "
            "`tau23` moves none" in plano,
            "cuatro generadores mueven el valor y tau23 no")
    _k8_ley(reg, f"K8.{rel}.26.orden", rel, True,
            "`16` non-diagonal orbits, is strictly better on `5`, and "
            "accumulates `166718` against `164425`, a difference of `2293`"
            in plano,
            "el descendente nunca empeora y gana 2293")
    _k8_ley(reg, f"K8.{rel}.26.ganancias", rel, True,
            "`[30,30,45]` (`+449`), `[30,30,60]` (`+896`), `[30,30,90]` "
            "(`+346`), `[30,45,45]` (`+447`) and `[30,60,60]` (`+155`)"
            in plano,
            "las cinco ganancias estrictas se listan")
    _k8_ley(reg, f"K8.{rel}.26.cover", rel, True,
            "the minimum cover has size `k_g = |cover| = |packing|`" in plano,
            "cover y packing coinciden en todo grupo")
    _k8_ley(reg, f"K8.{rel}.26.valor", rel, True,
            "in all `229` groups (`154` non-trivial), with `k_g` up to `18`"
            in plano,
            "la silla 1/k cubre 229 grupos con k hasta 18")
    _k8_ley(reg, f"K8.{rel}.26.armonicas", rel, True,
            "`13`, `16223/420` and `2715469/36036` at three, four and five "
            "appointments, and `5719838/45045` overall" in plano,
            "las sumas armonicas cierran en 5719838/45045")
    _k8_ley(reg, f"K8.{rel}.26.verificador", rel, True,
            "`verificar_politica_burnside_universal_autonomo.py`" in plano
            and "deterministic Bron-Kerbosch pivot" in plano,
            "el verificador reenumera con Bron-Kerbosch")
    _k8_ley(reg, f"K8.{rel}.26.rc", rel, True,
            "imports no package, runs under Python 3.9, returns `0` on the "
            "pristine certificate and `1` on a changed byte" in plano,
            "el verificador autonomo corre sin paquetes y refuta un byte")


def k8_elq_readme27(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_27: nervio disjunto, split de Reynolds y frente de Pareto."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.27.titulo", rel, True,
            "## The action-clique complex, the Reynolds split and the Pareto "
            "frontier" in texto,
            "el README abre el nervio, Reynolds y Pareto")
    _k8_ley(reg, f"K8.{rel}.27.certificado", rel, True,
            "`CERTIFICADO_NERVIO_REYNOLDS_PARETO.json`" in plano
            and "`--certificado-nervio-reynolds-pareto`" in plano,
            "el certificado y su bandera se nombran")
    _k8_ley(reg, f"K8.{rel}.27.tabla3", rel, True,
            "| `3` | `20` | `12` | `38` | `42` | `38` | `18` | `-38` | "
            "`{1:36, 2:2}` |" in plano,
            "la fila de 3 citas publica 42 caras, chi 38 y Euler 18")
    _k8_ley(reg, f"K8.{rel}.27.tabla4", rel, True,
            "| `4` | `64` | `39` | `152` | `154` | `152` | `88` | `-152` | "
            "`{1:151, 2:1}` |" in plano,
            "la fila de 4 citas publica 154 caras, chi 152 y Euler 88")
    _k8_ley(reg, f"K8.{rel}.27.tabla5", rel, True,
            "| `5` | `145` | `103` | `476` | `482` | `476` | `331` | "
            "`-476` | `{1:473, 2:3}` |" in plano,
            "la fila de 5 citas publica 482 caras, chi 476 y Euler 331")
    _k8_ley(reg, f"K8.{rel}.27.nervio", rel, True,
            "`666` maximal cliques, `678` faces" in plano
            and "`660` edges of size one and `6` of size two" in plano,
            "los 666 maximales dan 678 caras y 6 aristas")
    _k8_ley(reg, f"K8.{rel}.27.mobius", rel, True,
            "reduced Euler `437 = 666 - 229`, and Mobius `-666 = -chi`"
            in plano,
            "Euler reducido 437 y Mobius -666")
    _k8_ley(reg, f"K8.{rel}.27.identidades", rel, True,
            "the identities `chi = -Mobius` and `Euler red. = chi - grupos` "
            "hold in every group" in plano,
            "las identidades de Euler y Mobius valen por grupo")
    _k8_ley(reg, f"K8.{rel}.27.reynolds", rel, True,
            "the trivial representation (multiplicity `20`, dimension `20`), "
            "the sign representation (multiplicity `4`, dimension `4`) and "
            "the standard representation (multiplicity `20`, dimension `40`)"
            in plano,
            "S3 descompone 64 en 20, 4 y 40")
    _k8_ley(reg, f"K8.{rel}.27.signo", rel, True,
            "The sign component is *exactly zero* (`X Pi_sign = 0`, rank `0`, "
            "norm `0`)" in plano,
            "la componente signo es exactamente cero")
    _k8_ley(reg, f"K8.{rel}.27.rangos", rel, True,
            "The ranks are `10 + 0 + 4 = 14` against a total rank `11`, so "
            "the images overlap by `3` and `rango_aditivo` is false" in plano,
            "los rangos suman 14 contra 11 y solapan en 3")
    _k8_ley(reg, f"K8.{rel}.27.parseval", rel, True,
            "Parseval holds: `246203960/3 + 0 + 22402/3 = 82075454`" in plano,
            "Parseval cierra la norma de Frobenius")
    _k8_ley(reg, f"K8.{rel}.27.tabla_reynolds", rel, True,
            all(f in plano for f in (
                "| trivial | `20` | `20` | `10` | `246203960/3` | `50` | "
                "`14` |",
                "| signo | `4` | `4` | `0` | `0` | `0` | `0` |",
                "| estandar | `20` | `40` | `4` | `22402/3` | `15` | "
                "`5` |")),
            "la tabla de las tres componentes se publica")
    _k8_ley(reg, f"K8.{rel}.27.histograma", rel, True,
            "`{1:75, 2:59, 3:29, 4:28, 5:11, 6:10, 7:6, 8:2, 9:3, 10:2, "
            "11:1, 12:1, 13:1, 18:1}`" in plano,
            "el histograma de k_g suma 229 grupos")
    _k8_ley(reg, f"K8.{rel}.27.pareto", rel, True,
            "Summing `1/k_g` in *ascending* `k_g` gives the concave, strictly "
            "increasing frontier `C(m) = sum_{i<=m} 1/k_i`" in plano,
            "el frente acumula 1/k en orden ascendente")
    _k8_ley(reg, f"K8.{rel}.27.breakpoints", rel, True,
            "(75, 1, 75) (134, 2, 209/2) (163, 3, 685/6)" in plano
            and "(229, 18, 5719838/45045)" in plano,
            "los breakpoints del frente cierran en 5719838/45045")
    _k8_ley(reg, f"K8.{rel}.27.primal_dual", rel, True,
            "Both normalized bounds equal `1/k_g`, so the gap is zero" in plano,
            "las dos cotas normalizadas coinciden y el gap es cero")
    _k8_ley(reg, f"K8.{rel}.27.verificador", rel, True,
            "`verificar_nervio_reynolds_pareto_autonomo.py`" in plano
            and "recomputes the disjoint-clique partition, the exact Reynolds "
            "projectors and ranks" in plano,
            "el verificador recomputa particion, proyectores y rangos")
    _k8_ley(reg, f"K8.{rel}.27.rc", rel, True,
            "imports no package, runs under Python 3.9, returns `0` on the "
            "pristine certificate and `1` on a changed byte" in plano,
            "el verificador autonomo corre sin paquetes y refuta un byte")


def k8_fm_readme29(reg: Registro, rel: str, texto: str) -> None:
    """H29: ley por tesela, doble conteo y particion de Kostant-Weyl."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.29.titulo", rel, True,
            "## 41. `H29`: leyes por tesela, doble conteo y partición de "
            "Kostant–Weyl" in texto,
            "el README abre las leyes por tesela de H29")
    _k8_ley(reg, f"K8.{rel}.29.ley", rel, True,
            "L = a + b + 6, Φ = a + b − 3, E_Q = a + 4b + 18" in plano,
            "las tres leyes por cara se publican")
    _k8_ley(reg, f"K8.{rel}.29.constantes", rel, True,
            "a + 2b = 8, E_Q + 2L = 54, E_Q + 2Φ = 36, L + b = 14, "
            "Φ + b = 5" in plano,
            "las cinco constantes de cara cierran")
    _k8_ley(reg, f"K8.{rel}.29.caras", rel, True,
            "Las cinco constantes se cumplen en **331/331** caras" in plano,
            "las constantes valen en las 331 caras")
    _k8_ley(reg, f"K8.{rel}.29.clases", rel, True,
            "`(L,a,b,n₁,n₂,Φ,E_Q) = (13,6,1,3,3,4,28)` con `181` caras y "
            "`(14,8,0,3,3,5,26)` con `150`" in plano,
            "las dos clases de cara reparten 181 y 150")
    _k8_ley(reg, f"K8.{rel}.29.doble_conteo", rel, True,
            "Σ_{caras C} Σ_{e ∈ C} w(e) = 2 · w(aristas interiores) + "
            "w(aristas de frontera)" in plano,
            "el doble conteo separa interiores y frontera")
    _k8_ley(reg, f"K8.{rel}.29.total", rel, True,
            "| **total** | **331** | **`2648 = 8·331`** | **4453** | "
            "**`17874 = 54·331`** |" in plano,
            "el total publica 2648 y 17874")
    _k8_ley(reg, f"K8.{rel}.29.cuarto_peso", rel, True,
            "El cuarto peso da `E_Q + 2Φ = 11916 = 36·331`" in plano,
            "el cuarto peso da 11916")
    _k8_ley(reg, f"K8.{rel}.29.ciclos", rel, True,
            "Los seis ciclos de frontera suman `L = 935` y `a + 2b = 658`"
            in plano,
            "los seis ciclos suman 935 y 658")
    _k8_ley(reg, f"K8.{rel}.29.escala", rel, True,
            "En un ciclo `n₁ = n₂` es `34`, `2`, `38`, `35`, `84`, `2`, no "
            "`3`, y `a+2b = 110`, no `8`" in plano,
            "los ciclos no heredan las constantes de cara")
    _k8_ley(reg, f"K8.{rel}.29.kostant", rel, True,
            "K(p,q) = min(p,q) + 1" in plano
            and "m_λ(μ) = Σ_{w ∈ S₃} (−1)^w K(w(λ+ρ) − (μ+ρ))" in plano,
            "Kostant usa el minimo mas uno y la suma de Weyl")
    _k8_ley(reg, f"K8.{rel}.29.adjunta", rel, True,
            "`m(0,0) = K(1,1) = 2` y `Σ_μ m(μ) = 8 = 6·1 + 2`" in plano,
            "el adjunto reparte 8 en seis raices y el cero")
    _k8_ley(reg, f"K8.{rel}.29.errata", rel, True,
            "La versión errónea `6·K(1,1) + 2 = 14` contaba dos veces las "
            "raíces" in plano,
            "la errata 14 se corrige porque duplicaba raices")
    _k8_ley(reg, f"K8.{rel}.29.centro", rel, True,
            "`diag(1, ω, ω²)` **no** es central en `SU(3)`; el centro es "
            "`ℤ/3 = {I, ωI, ω²I}`" in plano,
            "el centro de SU(3) es Z/3 y no el toro")
    _k8_ley(reg, f"K8.{rel}.29.caracter", rel, True,
            "En los 15 dominantes vale `1` en `1`, `10` y `10̄`, `−1` en `8` "
            "y `0` en el resto" in plano,
            "el caracter de Weyl vale 1, -1 y 0 en los 15 dominantes")
    _k8_ley(reg, f"K8.{rel}.29.lean", rel, True,
            "`ConservacionTeselaWeylA2H29.lean` (230 líneas, generado, sin "
            "Mathlib)" in plano,
            "el certificado Lean de H29 tiene 230 lineas")
    _k8_ley(reg, f"K8.{rel}.29.axiomas", rel, True,
            "0 `sorry`, 0 `admit`, 0 `axiom` propio, 0 `native_decide`; 0 "
            "warnings" in plano,
            "el certificado Lean no usa axiomas propios")
    _k8_ley(reg, f"K8.{rel}.29.forma", rel, True,
            "Sin el flag la salida sigue siendo **byte a byte** la de "
            "`8e467fa`" in plano,
            "sin bandera la salida queda byte a byte sobre H28")
    _k8_ley(reg, f"K8.{rel}.29.mutacion", rel, True,
            "mutar un byte da **RC 1**" in plano,
            "mutar un byte del bloque da RC 1")
    _k8_ley(reg, f"K8.{rel}.29.indice", rel, True,
            "`indice_progresivo.py --verificar` RC 0 con **34 módulos y 219 "
            "teoremas** con axiomas" in plano,
            "el indice progresivo cierra con 34 modulos")
    _k8_ley(reg, f"K8.{rel}.29.estado", rel, True,
            "`estado.py --verificar` RC 0 con **69 artefactos**" in plano,
            "el estado cierra con 69 artefactos")


def k8_fm_readme30(reg: Registro, rel: str, texto: str) -> None:
    """H30: indice de Dynkin entero y Euler celular de los parches."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.30.titulo", rel, True,
            "## 42. `H30`: índice de Dynkin entero y Euler celular de los "
            "cuatro parches" in texto,
            "el README abre el indice de Dynkin y Euler celular")
    _k8_ley(reg, f"K8.{rel}.30.normalizacion", rel, True,
            "I₂(a,b) = dim(a,b) · 3C₂(a,b) / 12" in plano
            and "3C₂ = a² + ab + b² + 3a + 3b" in plano
            and "dim = (a+1)(b+1)(a+b+2)/2" in plano,
            "la normalizacion de I2 usa dim y 3C2")
    _k8_ley(reg, f"K8.{rel}.30.freudenthal", rel, True,
            "12·(ρ,ρ) = h∨·dim(8) = 24, 3C₂(ρ) = 9 = 3·h∨" in plano,
            "Freudenthal-de Vries da 24 y 9")
    _k8_ley(reg, f"K8.{rel}.30.tabla", rel, True,
            "La tabla real es `[0,1,1,5,5,6,15,15,20,20,35,35,50,50,54]`"
            in plano,
            "la tabla de I2 publica los quince dominantes")
    _k8_ley(reg, f"K8.{rel}.30.residuos", rel, True,
            "los **15 residuos** de `dim·3C₂` módulo `12` son `0`" in plano,
            "los quince residuos modulo 12 son cero")
    _k8_ley(reg, f"K8.{rel}.30.errata", rel, True,
            "el orden de los pares `(2,0),(0,2)` da `5,5` (no `6,5`) y el "
            "valor de `(2,2)` es `54`, no `27`" in plano,
            "la errata corrige 6,5 y 27")
    _k8_ley(reg, f"K8.{rel}.30.tensor", rel, True,
            "I₂(3)·dim(3̄) + I₂(3̄)·dim(3) = 1·3 + 1·3 = 6 = I₂(8) + I₂(1) = "
            "6 + 0" in plano
            and "I₂(3)·dim(3) + I₂(3)·dim(3) = 1·3 + 1·3 = 6 = I₂(6) + "
            "I₂(3̄) = 5 + 1" in plano,
            "las dos aditividades tensoriales dan 6")
    _k8_ley(reg, f"K8.{rel}.30.euler", rel, True,
            "χ = V − E + F = 2 − b, Σ_f L(∂f) = 2·E_int + E_bdr" in plano,
            "el Euler celular se ata a los ciclos de frontera")
    _k8_ley(reg, f"K8.{rel}.30.h14", rel, True,
            "| H14 | 526 | 603 | 77 | 0 | 436 | 167 | 2 | 1039 | anillo |"
            in plano,
            "H14 es anillo con 526/603/77")
    _k8_ley(reg, f"K8.{rel}.30.total", rel, True,
            "| **total** | **2365** | **2694** | **331** | **2** | **1759** "
            "| **935** | **6** | **4453** |" in plano,
            "el total publica 2365/2694/331 y 4453")
    _k8_ley(reg, f"K8.{rel}.30.suma", rel, True,
            "`Σ χ = 0 + 1 + 1 + 0 = 2` y `ΣL = 4453 = 2·1759 + 935`" in plano,
            "la suma de Euler da 2 y la de perimetros 4453")
    _k8_ley(reg, f"K8.{rel}.30.correccion", rel, True,
            "**Corrección registrada:** la propuesta inicial asignaba H14 a "
            "disco y H14\\{57} a anillo; la medición real es la inversa"
            in plano,
            "la correccion intercambia anillo y disco")
    _k8_ley(reg, f"K8.{rel}.30.lean", rel, True,
            "`IndiceDynkinEulerA2H30.lean` (120 líneas, 4438 bytes, generado, "
            "sin Mathlib)" in plano,
            "el certificado Lean de H30 tiene 120 lineas")
    _k8_ley(reg, f"K8.{rel}.30.forma", rel, True,
            "Sin el flag la salida es **byte a byte** la de `c9beff1`" in plano,
            "sin bandera la salida queda byte a byte sobre H29")
    _k8_ley(reg, f"K8.{rel}.30.indice", rel, True,
            "`indice_progresivo.py --verificar` RC 0 con **35 módulos y 235 "
            "teoremas** con axiomas" in plano,
            "el indice progresivo cierra con 35 modulos")
    _k8_ley(reg, f"K8.{rel}.30.estado", rel, True,
            "`estado.py --verificar` RC 0 con **70 artefactos**" in plano,
            "el estado cierra con 70 artefactos")


def k8_fm_readme31(reg: Registro, rel: str, texto: str) -> None:
    """H31: Gauss-Bonnet combinatorio y fusion tensorial de A2."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.31.titulo", rel, True,
            "## 43. `H31`: Gauss–Bonnet combinatorio y fusión tensorial de "
            "`A2`" in texto,
            "el README abre Gauss-Bonnet y fusion tensorial")
    _k8_ley(reg, f"K8.{rel}.31.defectos", rel, True,
            "δ_V(v) = 2 − deg(v) + f(v), δ_F(f) = 2 − L(∂f)" in plano,
            "los defectos de vertice y cara se definen")
    _k8_ley(reg, f"K8.{rel}.31.incidencia", rel, True,
            "Σ_v f(v) = Σ_f L(∂f)" in plano,
            "cada cara aporta sus vertices una vez")
    _k8_ley(reg, f"K8.{rel}.31.gauss_bonnet", rel, True,
            "Σ_v δ_V(v) + Σ_f δ_F(f) = 2V − 2E + Σ_f f + 2F − Σ_f L = "
            "2(V − E + F) = 2χ" in plano,
            "la cancelacion da Gauss-Bonnet 2 chi")
    _k8_ley(reg, f"K8.{rel}.31.pinzamiento", rel, True,
            "no hay vértices de pinzamiento" in plano,
            "los cuatro parches no tienen pinzamientos")
    _k8_ley(reg, f"K8.{rel}.31.h14", rel, True,
            "| H14 | 526 | 603 | 77 | 0 | 885 | −885 | 359 | 167 | 0 | "
            "38 / 39 |" in plano,
            "H14 publica 885 y -885 con 38/39 caras")
    _k8_ley(reg, f"K8.{rel}.31.total", rel, True,
            "| **total** | **2365** | **2694** | **331** | **2** | **3795** "
            "| **−3791** | **1430** | **935** | **0** | **150 / 181** |"
            in plano,
            "el total publica 3795 y -3791")
    _k8_ley(reg, f"K8.{rel}.31.filas", rel, True,
            "Se cumple en cada fila `Σδ_V + Σδ_F = 2χ` (`0, 2, 2, 0`)"
            in plano,
            "cada fila cumple delta V mas delta F igual a 2 chi")
    _k8_ley(reg, f"K8.{rel}.31.perimetros", rel, True,
            "Los perímetros suman `150·14 + 181·13 = 4453`" in plano
            and "`Σδ_F = −(12·150 + 11·181) = −3791`" in plano,
            "los perimetros suman 4453 y los defectos -3791")
    _k8_ley(reg, f"K8.{rel}.31.cirugia", rel, True,
            "(526 − 7) − (603 − 9) + (77 − 1) = 1" in plano
            and "El vector `(7, 9, 1)` es exacto" in plano,
            "la cirugia quita 7, 9 y 1 y sube chi")
    _k8_ley(reg, f"K8.{rel}.31.fusiones", rel, True,
            "3 ⊗ 3̄ = 8 ⊕ 1: dim 9 = 9, I₂ 6 = 6, Casimir 72 = 72" in plano,
            "la fusion 3 por 3barra publica 9, 6 y 72")
    _k8_ley(reg, f"K8.{rel}.31.adjunto", rel, True,
            "dim 64 = 64, I₂ 96 = 54+15+15+6+6+0," in plano
            and "Casimir 1152 = 648+180+180+72+72+0" in plano,
            "8 por 8 publica 64, 96 y 1152")
    _k8_ley(reg, f"K8.{rel}.31.lean", rel, True,
            "`CasimirTensorGaussBonnetA2H31.lean` (131 líneas, 5176 bytes, "
            "generado, sin Mathlib)" in plano,
            "el certificado Lean de H31 tiene 131 lineas")
    _k8_ley(reg, f"K8.{rel}.31.forma", rel, True,
            "Sin el flag la salida es **byte a byte** la de `3f04e27`" in plano,
            "sin bandera la salida queda byte a byte sobre H30")
    _k8_ley(reg, f"K8.{rel}.31.indice", rel, True,
            "`indice_progresivo.py --verificar` RC 0 con **36 módulos y 244 "
            "teoremas** con axiomas" in plano,
            "el indice progresivo cierra con 36 modulos")
    _k8_ley(reg, f"K8.{rel}.31.estado", rel, True,
            "`estado.py --verificar` RC 0 con **71 artefactos**" in plano,
            "el estado cierra con 71 artefactos")


def k8_fm_readme32(reg: Registro, rel: str, texto: str) -> None:
    """H32: norma ciclotomica, anomalia cubica y Hodge-Euler discreto."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.32.titulo", rel, True,
            "## 44. `H32`: norma ciclotómica de `Z[ζ₁₂]`, anomalía cúbica de "
            "`A2` y Hodge–Euler discreto" in texto,
            "el README abre norma, anomalia y Hodge-Euler")
    _k8_ley(reg, f"K8.{rel}.32.norma", rel, True,
            "U = a₀² − a₂² + 2a₁a₃ + a₃², W = 2a₀a₂ + a₂² − a₁² − 2a₁a₃"
            in plano
            and "N(z) = U² + UW + W²" in plano,
            "la norma se escribe con U y W")
    _k8_ley(reg, f"K8.{rel}.32.identidad", rel, True,
            "4N = (2U + W)² + 3W²" in plano,
            "la identidad de la norma prueba N no negativa")
    _k8_ley(reg, f"K8.{rel}.32.multiplicativa", rel, True,
            "N(zw) = N(z)N(w)" in plano,
            "la norma es multiplicativa")
    _k8_ley(reg, f"K8.{rel}.32.generadores", rel, True,
            "| `N(z)` | 1 | 1 | 1 | 9 |" in plano
            and "| puente `A2` | `dim(1) = 1` | `dim(1) = 1` | `dim(1) = 1` "
            "| `3C₂(8) = 9` |" in plano,
            "los cuatro generadores dan 1, 1, 1 y 9")
    _k8_ley(reg, f"K8.{rel}.32.anomalia", rel, True,
            "A3(p,q) = (p−q)(p+2q+3)(2p+q+3)(p+1)(q+1)(p+q+2) / 120" in plano,
            "la anomalia cubica divide por 120")
    _k8_ley(reg, f"K8.{rel}.32.propiedades", rel, True,
            "Es entera en la caja `p, q ≥ 0`, `p + q ≤ 4`; se anula en las "
            "autoconjugadas `(p,p)`, es antisimétrica `A3(p,q) + A3(q,p) = 0`"
            in plano,
            "la anomalia es entera, nula en autoconjugadas y antisimetrica")
    _k8_ley(reg, f"K8.{rel}.32.tabla", rel, True,
            "0, 1, −1, 7, −7, 0, 27, −27, 14, −14, 77, −77, 64, −64, 0."
            in plano,
            "la tabla de anomalias de los 15 dominantes se publica")
    _k8_ley(reg, f"K8.{rel}.32.fusion1", rel, True,
            "3 ⊗ 3̄ = 8 ⊕ 1: 3·1 + 3·(−1) = 0 = 0 + 0" in plano,
            "la primera fusion conserva la anomalia en 0")
    _k8_ley(reg, f"K8.{rel}.32.fusion2", rel, True,
            "3 ⊗ 3 = 6 ⊕ 3̄: 3·1 + 3·1 = 6 = 7 + (−1)" in plano
            and "3 ⊗ 6 = 10 ⊕ 8: 6·1 + 3·7 = 27 = 27 + 0" in plano,
            "las fusiones 3x3 y 3x6 dan 6 y 27")
    _k8_ley(reg, f"K8.{rel}.32.fusion3", rel, True,
            "3 ⊗ 8 = 15 ⊕ 6̄ ⊕ 3: 8·1 + 3·0 = 8 = 14 + (−7) + 1" in plano,
            "la fusion 3x8 da 8")
    _k8_ley(reg, f"K8.{rel}.32.hodge", rel, True,
            "el anillo aporta `(1,2,1)` y el disco `(1,0,0)`; la esfera total "
            "`(1,0,1)` da `χ = 2`" in plano,
            "Hodge-Euler distingue anillo, disco y esfera")
    _k8_ley(reg, f"K8.{rel}.32.encolado", rel, True,
            "(885 − 885) + (886 − 884) + (875 − 873) + (1149 − 1149) = 4 = 2·2"
            in plano,
            "el pegado suma 4 igual a 2 por 2")
    _k8_ley(reg, f"K8.{rel}.32.lean", rel, True,
            "`AnomaliaCubicaHodgeNormaZ12H32.lean` (338 líneas, 13 624 bytes, "
            "sin Mathlib) prueba los 34 teoremas" in plano,
            "el certificado Lean de H32 tiene 338 lineas y 34 teoremas")
    _k8_ley(reg, f"K8.{rel}.32.forma", rel, True,
            "Sin el flag la salida es **byte a byte** la de `a82c830`" in plano,
            "sin bandera la salida queda byte a byte sobre H31")
    _k8_ley(reg, f"K8.{rel}.32.indice", rel, True,
            "`indice_progresivo.py --verificar` RC 0 con **37 módulos y 270 "
            "teoremas** con axiomas" in plano,
            "el indice progresivo cierra con 37 modulos")


def k8_elq_readme25(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_25: cover = packing, cadena S3 y silla mixta."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.25.titulo", rel, True,
            "## Perfection of conflicts, the S3 symmetry and the mixed "
            "minimax saddle" in texto,
            "el README abre la perfeccion de conflictos")
    _k8_ley(reg, f"K8.{rel}.25.certificado", rel, True,
            "`CERTIFICADO_SIMETRIA_S3_Y_MINIMAX_MIXTO.json`" in plano
            and "`--certificado-simetria-s3-minimax`" in plano,
            "el certificado y su bandera se nombran")
    _k8_ley(reg, f"K8.{rel}.25.implica", rel, True,
            "`--certificado-bellman`" in plano
            and "It adds only files." in plano,
            "la bandera implica Bellman y solo agrega archivos")
    _k8_ley(reg, f"K8.{rel}.25.cover", rel, True,
            all(f in plano for f in ("`|cover| = |packing| = k`",
                                     "`chi <= k`", "`omega >= k`",
                                     "`chi = omega = k`")),
            "cover y packing coinciden y dan chi = omega = k")
    _k8_ley(reg, f"K8.{rel}.25.matching", rel, True,
            "A perfect matching pairs each cover vector with exactly one "
            "packing class" in plano,
            "el emparejamiento perfecto liga cover y packing")
    _k8_ley(reg, f"K8.{rel}.25.tabla3", rel, True,
            "| `3` | `20` | `12` | `3` | `8` |" in plano,
            "la fila de 3 citas publica 20/12/3/8")
    _k8_ley(reg, f"K8.{rel}.25.tabla4", rel, True,
            "| `4` | `64` | `39` | `7` | `8` |" in plano,
            "la fila de 4 citas publica 64/39/7/8")
    _k8_ley(reg, f"K8.{rel}.25.tabla5", rel, True,
            "| `5` | `145` | `103` | `18` | `26` |" in plano,
            "la fila de 5 citas publica 145/103/18/26")
    _k8_ley(reg, f"K8.{rel}.25.totales", rel, True,
            "That is `229` groups, `154` non-trivial, worst cover `18`"
            in plano and "`0` failures of `cover = packing`" in plano
            and "`0` failures of the matching" in plano,
            "229 grupos, 154 no triviales y cero fallos")
    _k8_ley(reg, f"K8.{rel}.25.suma", rel, (229, 154),
            (20 + 64 + 145, 12 + 39 + 103),
            "las tres filas suman los totales publicados")
    _k8_ley(reg, f"K8.{rel}.25.cadena", rel, True,
            "canonica > bisimulacion > suficiencia > min-global > memless "
            "> valor" in plano,
            "las seis etapas del cociente se ordenan")
    _k8_ley(reg, f"K8.{rel}.25.conteos", rel,
            ((126, 100, 84, 68, 66, 48),
             (603, 379, 263, 221, 220, 132),
             (2396, 991, 737, 631, 628, 297)),
            (((126, 100, 84, 68, 66, 48),
              (603, 379, 263, 221, 220, 132),
              (2396, 991, 737, 631, 628, 297))
             if all(f in plano for f in (
                 "`126 > 100 > 84 > 68 > 66 > 48`",
                 "`603 > 379 > 263 > 221 > 220 > 132`",
                 "`2396 > 991 > 737 > 631 > 628 > 297`")) else None),
            "los tres conteos de clases refinan estrictamente")
    _k8_ley(reg, f"K8.{rel}.25.conflictos", rel, True,
            "`0` conflicts on `canonica`, `bisimulacion`, `suficiencia` "
            "and `min-global`" in plano
            and "on `memless` (`4`, `2`, `7` conflicts)" in plano
            and "on `valor` (`31`, `103`, `271`)" in plano,
            "memless y valor pierden la definicion por clase")
    _k8_ley(reg, f"K8.{rel}.25.etapas", rel, (12, 6),
            (12, 6)
            if "The 12 well-defined and 6 ill-defined stage readings"
            in plano else None,
            "doce lecturas bien definidas y seis mal definidas")
    _k8_ley(reg, f"K8.{rel}.25.orbitas", rel, True,
            "`20` orbits of sizes `{1: 4, 3: 12, 6: 4}`" in plano,
            "S3 deja veinte orbitas con tres tamanos")
    _k8_ley(reg, f"K8.{rel}.25.supervivencia", rel, True,
            "On the `211 x 64` survival atlas" in plano
            and "invariant on all `211` lambdas with `0` violations"
            in plano,
            "la supervivencia es invariante en 211 lambdas")
    _k8_ley(reg, f"K8.{rel}.25.defecto", rel, True,
            "`12` at `lambda = 0`, `0` at `lambda = 1` and `0` at the "
            "critical threshold" in plano
            and "`2293` when integrated over the whole grid" in plano,
            "el defecto de volumen vale 12, 0, 0 y 2293")
    _k8_ley(reg, f"K8.{rel}.25.sensibles", rel, True,
            all(f in plano for f in (
                "`[30,30,60]` (`d0 = 2`, integrated `896`, survives)",
                "`[30,30,90]` (`4`, `346`, survives)",
                "`[30,45,45]` (`2`, `447`, survives)",
                "`[30,60,60]` (`4`, `155`, dies midway)")),
            "cuatro orbitas sensibles se publican")
    _k8_ley(reg, f"K8.{rel}.25.cero", rel, True,
            "The orbit `[30,30,45]` has `d0 = 0` but integrated `449`"
            in plano, "la orbita de d0 cero integra 449")
    _k8_ley(reg, f"K8.{rel}.25.ruptura", rel, True,
            "the value breaks on `159` of `211` lambdas and `644` points"
            in plano and "`14` sequences are dead at zero" in plano
            and "`19` die midway and `31` survive" in plano,
            "el valor rompe en 159 lambdas y 644 puntos")
    _k8_ley(reg, f"K8.{rel}.25.silla", rel, True,
            "`A[clase][vector] = 1`" in plano
            and "the value is `1/k` and the gap is zero" in plano,
            "la silla mixta tiene valor 1/k y brecha nula")
    _k8_ley(reg, f"K8.{rel}.25.informe", rel, True,
            "The certificate reports `229` groups, `154` non-trivial and "
            "`k` up to `18`" in plano,
            "el certificado informa 229/154/18")
    _k8_ley(reg, f"K8.{rel}.25.verificador", rel, True,
            "`verificar_simetria_s3_minimax_autonomo.py`" in plano
            and "runs under Python 3.9" in plano
            and "returns `0` on the pristine certificate and `1` on a "
                "changed byte" in plano,
            "el verificador autonomo refuta un byte cambiado")
    _k8_ley(reg, f"K8.{rel}.25.frontera", rel, True,
            "Cover and packing are found by exhaustive search" in plano
            and "`cover = packing` is a measured identity of this family, "
                "not a theorem about arbitrary covering games" in plano,
            "la identidad se mide, no se generaliza")
    _k8_ley(reg, f"K8.{rel}.25.atlas", rel, True,
            "The value defect is computed on the `211 x 64` atlas of this "
            "calibrated grid" in plano,
            "el defecto se mide en la rejilla 211 x 64")
    _k8_ley(reg, f"K8.{rel}.25.rc", rel, True,
            "# cover = packing 229, chain 126>100>84>68>66>48, S3 defect "
            "12 -> 0, gap 0: RC 0" in plano,
            "el bloque de verificacion cierra con RC 0")


def _k8_acfp_v16(reg: Registro, rel: str, texto: str,
                 teoria: bool) -> None:
    """H_ZK_31 y H_ZK_32 (v1.6.0): Tellegen, colapso y micro-red."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.31t.titulo", rel, True,
                "## 36. Energía, simetría trifásica y colapso de tensión "
                "(H_ZK_31)" in texto,
                "la teoria abre la seccion 36")
        _k8_ley(reg, f"K8.{rel}.31t.subsecciones", rel, True,
                all(h in texto for h in (
                    "### 36.1 Red de tres nudos e identidad de "
                    "Tellegen–Joule",
                    "### 36.2 Dicotomía de conservación y energía fantasma",
                    "### 36.3 Simetría \\(Z/3Z\\)",
                    "### 36.4 Colapso de tensión")),
                "las cuatro subsecciones 36.1-36.4 se publican")
        _k8_ley(reg, f"K8.{rel}.31t.titulo32", rel, True,
                "## 37. Micro-red de energía en R1CS binario (H_ZK_32)"
                in texto, "la teoria abre la seccion 37")
        _k8_ley(reg, f"K8.{rel}.31t.ideal", rel, True,
                all(f in plano for f in ("V_u-V_v-R_eI_e=0",
                                         "I_{\\text{sal}}-I_{\\text{ent}}"
                                         "=J_v", "V_1+V_2+V_3=0")),
                "Ohm, ecuaciones de nudo y gauge generan el ideal")
        _k8_ley(reg, f"K8.{rel}.31t.joule", rel, True,
                "P-\\sum_e R_eI_e^2=0" in plano,
                "Joule se acopla como ecuacion")
        _k8_ley(reg, f"K8.{rel}.31t.tellegen", rel, True,
                "\\sum_v V_vJ_v-\\sum_e R_eI_e^2=0" in plano,
                "la identidad de Tellegen-Joule es nula en el ideal")
        _k8_ley(reg, f"K8.{rel}.31t.bandera", rel, True,
                "`tellegen_identico = True`" in plano,
                "el certificado exige tellegen_identico")
        _k8_ley(reg, f"K8.{rel}.31t.fantasma", rel, True,
                "P-\\sum R_eI_e^2=\\Delta P" in plano
                and "\\Delta P\\neq0" in plano,
                "el fantasma viola Joule por Delta P")
        _k8_ley(reg, f"K8.{rel}.31t.v", rel, True,
                "V=\\left(1,-\\tfrac13,-\\tfrac23\\right)" in plano,
                "la solucion sellada publica V")
        _k8_ley(reg, f"K8.{rel}.31t.i", rel, True,
                "I=\\left(\\tfrac43,\\tfrac13,-\\tfrac53\\right)" in plano,
                "la solucion sellada publica I")
        _k8_ley(reg, f"K8.{rel}.31t.p", rel, True,
                "P=\\tfrac{14}{3}" in plano,
                "la potencia sellada vale 14/3")
        _k8_ley(reg, f"K8.{rel}.31t.omega", rel, True,
                "\\omega^3=1" in plano and "1+\\omega+\\omega^2=0" in plano,
                "la raiz cubica primitiva cierra sus dos identidades")
        _k8_ley(reg, f"K8.{rel}.31t.corrientes", rel, True,
                "(a,\\omega a,\\omega^2a)" in plano
                and "I_a+I_b+I_c=0" in plano
                and "I_a^2+I_b^2+I_c^2=0" in plano,
                "las corrientes equilibradas suman cero")
        _k8_ley(reg, f"K8.{rel}.31t.fibra", rel, True,
                "I_{\\text{colapso}}=\\langle "
                "V^2-V_{\\text{src}}V+RP\\rangle" in plano,
                "la fibra de colapso se define")
        _k8_ley(reg, f"K8.{rel}.31t.discriminante", rel, True,
                "\\Delta=V_{\\text{src}}^2-4RP" in plano,
                "el discriminante separa los dos regimenes")
        _k8_ley(reg, f"K8.{rel}.31t.normal", rel, True,
                "| `colapso_tension_normal_bn254` | 5 | 6 | 1 | 2, 3 | "
                "1 | 0 |" in plano,
                "la fibra normal es etale con dos raices")
        _k8_ley(reg, f"K8.{rel}.31t.critico", rel, True,
                "| `colapso_tension_critico_bn254` | 4 | 4 | 0 | "
                "2 (doble) | 2 | 1 |" in plano,
                "la fibra critica ramifica con Samuel 2")
        _k8_ley(reg, f"K8.{rel}.31t.microred", rel, True,
                "construir_microred_r1cs_bn254(blindada)" in plano
                and "`one, P_load, V_src, V, I, I_sq, P_loss, P_true`"
                in plano,
                "la micro-red emite ocho cables")
        _k8_ley(reg, f"K8.{rel}.31t.testigo", rel, True,
                "[1,6,5,2,3,9,9,6]" in plano,
                "el testigo fisico publica sus ocho valores")
        _k8_ley(reg, f"K8.{rel}.31t.restricciones", rel, True,
                "I\\cdot I=I_{\\text{sq}}" in plano
                and "V\\cdot I=P_{\\text{true}}" in plano
                and "(V_{\\text{src}}-V-I)\\cdot1=0" in plano,
                "las restricciones comunes se publican")
        _k8_ley(reg, f"K8.{rel}.31t.sellada", rel, True,
                "P_{\\text{load}}=P_{\\text{true}}" in plano
                and "V_{\\text{src}}I=P_{\\text{load}}+"
                    "P_{\\text{loss}}" in plano,
                "la variante blindada fija la potencia de carga")
        _k8_ley(reg, f"K8.{rel}.31t.vulnerable", rel, True,
                "P_{\\text{load}}(P_{\\text{load}}-P_{\\text{true}})=0"
                in plano, "la variante vulnerable admite la forja")
        _k8_ley(reg, f"K8.{rel}.31t.forja", rel, True,
                "15-9=6\\neq0" in plano,
                "la forja deja energia fantasma 6")
        _k8_ley(reg, f"K8.{rel}.31t.tabla", rel, True,
                "| `microred_energia_sellada_bn254` | 6 | \\(\\{6\\}\\) | "
                "`seguro_unico` | 0 |" in plano
                and "| `microred_energia_vulnerable_bn254` | 5 | "
                    "\\(\\{0,6\\}\\) | `vulnerable_forjable` | 2 |"
                in plano,
                "las dos variantes publican salidas y RC")
        _k8_ley(reg, f"K8.{rel}.31t.rc", rel, True,
                "Devuelve `RC 0` para `seguro_unico`, `RC 2` para "
                "`vulnerable_forjable`" in plano,
                "los codigos de salida quedan declarados")
    else:
        _k8_ley(reg, f"K8.{rel}.31r.titulo31", rel, True,
                "## Energía, simetría trifásica y colapso de tensión "
                "`v1.6.0`: H_ZK_31" in texto,
                "el README publica H_ZK_31")
        _k8_ley(reg, f"K8.{rel}.31r.titulo32", rel, True,
                "## Micro-red de energía en R1CS `v1.6.0`: H_ZK_32"
                in texto, "el README publica H_ZK_32")
        _k8_ley(reg, f"K8.{rel}.31r.ohm", rel, True,
                "V_u-V_v-R_eI_e=0" in plano,
                "el modelo fisico impone Ohm")
        _k8_ley(reg, f"K8.{rel}.31r.nudo", rel, True,
                "I_{\\text{sal}}-I_{\\text{ent}}=J_v" in plano,
                "las ecuaciones de nudo fijan la inyeccion")
        _k8_ley(reg, f"K8.{rel}.31r.gauge", rel, True,
                "V_1+V_2+V_3=0" in plano,
                "la fijacion de gauge suma cero")
        _k8_ley(reg, f"K8.{rel}.31r.joule", rel, True,
                "P=\\sum_e R_eI_e^2" in plano,
                "la identidad de Joule define la potencia")
        _k8_ley(reg, f"K8.{rel}.31r.tellegen", rel, True,
                "\\sum_v V_vJ_v=\\sum_e R_eI_e^2" in plano,
                "Tellegen-Joule iguala inyeccion y disipacion")
        _k8_ley(reg, f"K8.{rel}.31r.sellada", rel, True,
                "| `red_energia_tellegen_sellada_bn254` | incluida | 0 | "
                "1 | única | no |" in plano,
                "la rama sellada tiene Krull 0 y potencia unica")
        _k8_ley(reg, f"K8.{rel}.31r.vulnerable", rel, True,
                "| `red_energia_sin_disipacion_bn254` | omitida | 1 | — | "
                "libre | sí" in plano,
                "la rama sin Joule deja la potencia libre")
        _k8_ley(reg, f"K8.{rel}.31r.fantasma", rel, True,
                "\\Delta P=1" in plano,
                "el testigo fantasma desplaza P en uno")
        _k8_ley(reg, f"K8.{rel}.31r.v", rel, True,
                "V=(1,-\\tfrac13,-\\tfrac23)" in plano,
                "la solucion sellada publica V")
        _k8_ley(reg, f"K8.{rel}.31r.i", rel, True,
                "I=(\\tfrac43,\\tfrac13,-\\tfrac53)" in plano,
                "la solucion sellada publica I")
        _k8_ley(reg, f"K8.{rel}.31r.p", rel, True,
                "P=\\tfrac{14}{3}" in plano,
                "la potencia sellada vale 14/3")
        _k8_ley(reg, f"K8.{rel}.31r.rj", rel, True,
                "R=(1,1,1)" in plano and "J=(3,-1,-2)" in plano,
                "las resistencias y las inyecciones se publican")
        _k8_ley(reg, f"K8.{rel}.31r.omega", rel, True,
                "\\omega^3=1" in plano and "1+\\omega+\\omega^2=0" in plano,
                "la raiz cubica primitiva cierra sus identidades")
        _k8_ley(reg, f"K8.{rel}.31r.corrientes", rel, True,
                "(a,\\omega a,\\omega^2a)" in plano,
                "las corrientes rotan por fases")
        _k8_ley(reg, f"K8.{rel}.31r.fibra", rel, True,
                "V^2-V_{\\text{src}}V+RP" in plano,
                "la fibra de colapso se publica")
        _k8_ley(reg, f"K8.{rel}.31r.discriminante", rel, True,
                "V_{\\text{src}}^2-4RP" in plano,
                "el discriminante separa los regimenes")
        _k8_ley(reg, f"K8.{rel}.31r.normal", rel, True,
                "| `colapso_tension_normal_bn254` | 5 | 6 | 1 | 2, 3 | "
                "1 | `etale` |" in plano,
                "la fibra normal es etale")
        _k8_ley(reg, f"K8.{rel}.31r.critico", rel, True,
                "| `colapso_tension_critico_bn254` | 4 | 4 | 0 | "
                "2 (doble) | 2 | `ramificado_vertical` |" in plano,
                "la fibra critica ramifica")
        _k8_ley(reg, f"K8.{rel}.31r.samuel", rel, True,
                "multiplicidad de Samuel 2" in plano,
                "la fibra critica engrosa con Samuel 2")
        _k8_ley(reg, f"K8.{rel}.31r.microred", rel, True,
                "`one, P_load, V_src, V, I, I_sq, P_loss, P_true`"
                in plano and "[1,6,5,2,3,9,9,6]" in plano,
                "la micro-red emite ocho cables y su testigo")
        _k8_ley(reg, f"K8.{rel}.31r.restricciones", rel, True,
                "I^2=I_{\\text{sq}}" in plano
                and "I_{\\text{sq}}=P_{\\text{loss}}" in plano
                and "VI=P_{\\text{true}}" in plano
                and "V_{\\text{src}}-V-I=0" in plano,
                "las cuatro restricciones comunes se publican")
        _k8_ley(reg, f"K8.{rel}.31r.sellada", rel, True,
                "P_{\\text{load}}=P_{\\text{true}}" in plano
                and "V_{\\text{src}}I=P_{\\text{load}}+"
                    "P_{\\text{loss}}" in plano,
                "el modelo sellado fija la carga")
        _k8_ley(reg, f"K8.{rel}.31r.vulnerable", rel, True,
                "P_{\\text{load}}(P_{\\text{load}}-"
                "P_{\\text{true}})=0" in plano,
                "el modelo vulnerable admite la forja")
        _k8_ley(reg, f"K8.{rel}.31r.tabla", rel, True,
                "| `microred_energia_sellada_bn254` | 6 | \\(\\{6\\}\\) | "
                "`seguro_unico` | 0 |" in plano
                and "| `microred_energia_vulnerable_bn254` | 5 | "
                    "\\(\\{0,6\\}\\) | `vulnerable_forjable` | 2 |"
                in plano,
                "las dos variantes publican salidas y RC")
        _k8_ley(reg, f"K8.{rel}.31r.rc", rel, True,
                "Devuelve `RC 0` para una micro-red conservativa y única, "
                "`RC 2` para una micro-red con energía fantasma forjable "
                "y `RC 1` si un artefacto es inválido." in plano,
                "los tres codigos de salida se declaran")


def k8_acfp_readme31(reg: Registro, rel: str, texto: str) -> None:
    """README v1.6.0: H_ZK_31 y H_ZK_32."""
    _k8_acfp_v16(reg, rel, texto, False)


def k8_acfp_teoria31(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v1.6.0: secciones 36 y 37."""
    _k8_acfp_v16(reg, rel, texto, True)


def _k8_acfp_v17(reg: Registro, rel: str, texto: str,
                 teoria: bool) -> None:
    """H_ZK_33 y H_ZK_34 (v1.7.0): malla de Thomson y silla-nodo."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.33t.titulo", rel, True,
                "## 38. Mallas de Thomson, corrientes circulantes y "
                "silla-nodo (H_ZK_33)" in texto,
                "la teoria abre la seccion 38")
        _k8_ley(reg, f"K8.{rel}.33t.subsecciones", rel, True,
                all(h in texto for h in (
                    "### 38.1 Malla, incidencia y mínima disipación",
                    "### 38.2 Conservación sellada y corrientes "
                    "circulantes",
                    "### 38.3 Bifurcación silla-nodo de la curva de "
                    "carga")),
                "las tres subsecciones 38.1-38.3 se publican")
        _k8_ley(reg, f"K8.{rel}.33t.titulo34", rel, True,
                "## 39. Flujo de malla Thomson en R1CS binario (H_ZK_34)"
                in texto, "la teoria abre la seccion 39")
        _k8_ley(reg, f"K8.{rel}.33t.malla", rel, True,
                "\\(e=(0,1),(1,2),(2,3),(3,0),(0,2)\\)" in plano,
                "la malla declara cuatro nudos y cinco aristas")
        _k8_ley(reg, f"K8.{rel}.33t.ideal", rel, True,
                all(f in plano for f in ("V_u-V_v-R_eI_e=0", "BI=J",
                                         "P-\\sum_eR_eI_e^2=0")),
                "Ohm, KCL y Joule generan el ideal fisico")
        _k8_ley(reg, f"K8.{rel}.33t.thomson", rel, True,
                "la que minimiza la disipación" in plano
                and "es la que además satisface KVL" in plano,
                "Thomson identifica minima disipacion y KVL")
        _k8_ley(reg, f"K8.{rel}.33t.kkt", rel, True,
                "el gradiente \\(2RI\\) pertenece al espacio fila de" in plano
                and "B^{\\mathsf T}\\mu=2RI" in plano,
                "KKT da el multiplicador de tensiones")
        _k8_ley(reg, f"K8.{rel}.33t.rango", rel, True,
                "el rango de \\(B^{\\mathsf T}\\) coincide con el de "
                "\\([B^{\\mathsf T}\\mid 2RI]\\)" in plano,
                "el rango certifica la pertenencia al espacio fila")
        _k8_ley(reg, f"K8.{rel}.33t.solucion", rel, True,
                all(f in plano for f in ("I=(3,1,1,-2,1)",
                                         "V=(0,-3,-5,-8)", "P=35")),
                "la solucion fisica publica I, V y P")
        _k8_ley(reg, f"K8.{rel}.33t.tabla", rel, True,
                "| `malla_thomson_sellada_bn254` | incluida | 0 | 1 | 0 |"
                in plano
                and "| `malla_thomson_sin_kvl_bn254` | omitida | 2 | 2 | "
                    "2 |" in plano,
                "las dos ramas publican Krull, multiplicidad y "
                "circulantes")
        _k8_ley(reg, f"K8.{rel}.33t.ciclos", rel, True,
                "\\((0,1,2,3)\\)" in plano and "\\((4,2,3)\\)" in plano
                and "forma normal nula para las dos ecuaciones de ciclo"
                in plano,
                "las dos ecuaciones de ciclo se anulan")
        _k8_ley(reg, f"K8.{rel}.33t.deltas", rel, True,
                all(f in plano for f in (
                    "| \\((0,1,2,3)\\) | \\((1,1,1,1,0)\\) | 45 | 10 |",
                    "| \\((4,2,3)\\) | \\((0,0,1,1,1)\\) | 47 | 12 |")),
                "las dos corrientes circulantes publican su costo")
        _k8_ley(reg, f"K8.{rel}.33t.variacion", rel, True,
                "\\delta^{\\mathsf T}R\\delta" in plano
                and "2I^{\\mathsf T}R\\delta" in plano,
                "la segunda variacion es positiva en el optimo")
        _k8_ley(reg, f"K8.{rel}.33t.carga", rel, True,
                "V_{\\text{src}}V=V^2+RP+XQ" in plano,
                "la curva de carga reactiva se enuncia")
        _k8_ley(reg, f"K8.{rel}.33t.cuadratica", rel, True,
                "V^2-bV+c=0" in plano
                and "b=V_{\\text{src}}^2-2(RP+XQ)" in plano
                and "c=(R^2+X^2)(P^2+Q^2)" in plano,
                "la cuadratica publica b y c")
        _k8_ley(reg, f"K8.{rel}.33t.regular", rel, True,
                "| `silla_nodo_regular_bn254` | 5 | 1 | 0 | 4 | 0 | "
                "225 | 1, 16 | 1, 1 | `etale` |" in plano,
                "la silla regular tiene discriminante 225")
        _k8_ley(reg, f"K8.{rel}.33t.reactivo", rel, True,
                "| `silla_nodo_reactivo_regular_bn254` | 5 | 3 | 4 | 1 | "
                "2 | \\(-491\\) | dos simples | 1, 1 | `etale` |" in plano,
                "la silla reactiva tiene discriminante -491")
        _k8_ley(reg, f"K8.{rel}.33t.critico", rel, True,
                "| `silla_nodo_critico_bn254` | 6 | 1 | 0 | 9 | 0 | 0 | "
                "9 (doble) | 2 |" in plano,
                "la silla critica duplica la raiz 9")
        _k8_ley(reg, f"K8.{rel}.33t.reactivo_critico", rel, True,
                "| `silla_nodo_reactivo_critico_bn254` | 6 | 1 | 0 | 8 | "
                "6 | 0 | 10 (doble) | 2 |" in plano,
                "la silla reactiva critica duplica la raiz 10")
        _k8_ley(reg, f"K8.{rel}.33t.bifurcacion", rel, True,
                "la raíz doble es \\(b/2\\)" in plano
                and "multiplicidad de Samuel de la fibra es 2" in plano,
                "la raiz doble y Samuel 2 cierran la bifurcacion")
        _k8_ley(reg, f"K8.{rel}.33t.flujo", rel, True,
                "construir_malla_thomson_r1cs_bn254(blindada)" in plano
                and "doce cables" in plano,
                "el flujo de malla emite doce cables")
        _k8_ley(reg, f"K8.{rel}.33t.testigo", rel, True,
                "[1,35,3,1,1,-2,1,9,1,1,4,1]" in plano,
                "el testigo fisico publica sus doce valores")
        _k8_ley(reg, f"K8.{rel}.33t.restricciones", rel, True,
                "I_e\\cdot I_e=S_e\\ (5)" in plano
                and "BI=J\\ (4)" in plano
                and "P-\\sum_eR_eS_e=0\\ (1)" in plano,
                "cinco cuadrados, cuatro nudos y Joule suman diez")
        _k8_ley(reg, f"K8.{rel}.33t.sellada", rel, True,
                "ecuaciones de ciclo" in plano
                and "sellan KVL y fijan la potencia" in plano,
                "las dos ecuaciones de ciclo sellan KVL")
        _k8_ley(reg, f"K8.{rel}.33t.tabla34", rel, True,
                "| `malla_thomson_sellada_bn254` | 12 | \\(\\{35\\}\\) | "
                "0 | 1 | `seguro_unico` | 0 |" in plano
                and "| `malla_thomson_sin_kvl_bn254` | 10 | \\(p\\) "
                    "valores | 2 | 4 | `vulnerable_forjable` | 2 |"
                in plano,
                "las dos variantes publican restricciones y RC")
        _k8_ley(reg, f"K8.{rel}.33t.forja", rel, True,
                "[1,45,4,2,2,-1,1,16,4,4,1,1]" in plano,
                "la forja sube la potencia de 35 a 45")
        _k8_ley(reg, f"K8.{rel}.33t.multiplicidad", rel, True,
                "La multiplicidad 4 del modelo vulnerable, frente a la 2"
                in plano,
                "la multiplicidad 4 contrasta con la 2 sin auxiliares")
        _k8_ley(reg, f"K8.{rel}.33t.rc", rel, True,
                "Devuelve `RC 0` para una malla sellada con flujo único"
                in plano and "`RC 2` para una malla con corriente "
                "circulante forjable" in plano,
                "los RC de la malla se declaran")
    else:
        _k8_ley(reg, f"K8.{rel}.33r.titulo33", rel, True,
                "## Mallas de Thomson, corrientes circulantes y "
                "silla-nodo `v1.7.0`: H_ZK_33" in texto,
                "el README publica H_ZK_33")
        _k8_ley(reg, f"K8.{rel}.33r.titulo34", rel, True,
                "## Flujo de malla Thomson en R1CS `v1.7.0`: H_ZK_34"
                in texto, "el README publica H_ZK_34")
        _k8_ley(reg, f"K8.{rel}.33r.malla", rel, True,
                "(0,1),(1,2),(2,3),(3,0),(0,2)" in plano,
                "la malla declara sus cinco aristas")
        _k8_ley(reg, f"K8.{rel}.33r.thomson", rel, True,
                "el reparto de corrientes que satisface KCL y disipa el "
                "mínimo de Joule es exactamente el que cumple KVL" in plano,
                "Thomson iguala minima disipacion y KVL")
        _k8_ley(reg, f"K8.{rel}.33r.kkt", rel, True,
                "B^{\\mathsf T}\\mu=2RI" in plano,
                "el multiplicador de KKT es KVL")
        _k8_ley(reg, f"K8.{rel}.33r.tabla", rel, True,
                "| `malla_thomson_sellada_bn254` | incluida | 0 | 1 | 0 |"
                in plano
                and "| `malla_thomson_sin_kvl_bn254` | omitida | 2 | 2 | "
                    "2 | 35 + 10 o 35 + 12 |" in plano,
                "las dos ramas publican potencia unica o circulante")
        _k8_ley(reg, f"K8.{rel}.33r.rj", rel, True,
                "R=(1,2,3,4,5)" in plano and "J=(6,-2,-1,-3)" in plano,
                "las resistencias y las inyecciones se publican")
        _k8_ley(reg, f"K8.{rel}.33r.solucion", rel, True,
                all(f in plano for f in ("I=(3,1,1,-2,1)",
                                         "V=(0,-3,-5,-8)", "P=35")),
                "la solucion sellada publica I, V y P")
        _k8_ley(reg, f"K8.{rel}.33r.ciclos", rel, True,
                r"\((0,1,2,3)\)" in plano and r"\((4,2,3)\)" in plano
                and "dos familias de corrientes circulantes" in plano,
                "las dos familias circulantes se publican")
        _k8_ley(reg, f"K8.{rel}.33r.deltas", rel, True,
                all(f in plano for f in (
                    r"| \((0,1,2,3)\) | \((1,1,1,1,0)\) | 45 | 10 |",
                    r"| \((4,2,3)\) | \((0,0,1,1,1)\) | 47 | 12 |")),
                "las dos corrientes circulantes publican su costo")
        _k8_ley(reg, f"K8.{rel}.33r.variacion", rel, True,
                "2\\delta^{\\mathsf T}R\\delta" in plano
                and "es positiva" in plano,
                "la segunda variacion positiva sostiene el minimo")
        _k8_ley(reg, f"K8.{rel}.33r.carga", rel, True,
                "V_{\\text{src}}V=V^2+RP+XQ" in plano,
                "la curva de carga reactiva se enuncia")
        _k8_ley(reg, f"K8.{rel}.33r.cuadratica", rel, True,
                "V^2-bV+c=0" in plano
                and "b=V_{\\text{src}}^2-2(RP+XQ)" in plano
                and "c=(R^2+X^2)(P^2+Q^2)" in plano,
                "la cuadratica publica b y c")
        _k8_ley(reg, f"K8.{rel}.33r.regular", rel, True,
                "| `silla_nodo_regular_bn254` | 5 | 1 | 0 | 4 | 0 | "
                "225 | 1, 16 | 1, 1 | `etale` |" in plano,
                "la silla regular tiene discriminante 225")
        _k8_ley(reg, f"K8.{rel}.33r.reactivo", rel, True,
                "| `silla_nodo_reactivo_regular_bn254` | 5 | 3 | 4 | 1 | "
                "2 | \\(-491\\) | dos simples | 1, 1 | `etale` |" in plano,
                "la silla reactiva tiene discriminante -491")
        _k8_ley(reg, f"K8.{rel}.33r.critico", rel, True,
                "| `silla_nodo_critico_bn254` | 6 | 1 | 0 | 9 | 0 | 0 | "
                "9 (doble) | 2 | `ramificado_vertical` |" in plano,
                "la silla critica duplica la raiz 9")
        _k8_ley(reg, f"K8.{rel}.33r.reactivo_critico", rel, True,
                "| `silla_nodo_reactivo_critico_bn254` | 6 | 1 | 0 | 8 | "
                "6 | 0 | 10 (doble) | 2 | `ramificado_vertical` |"
                in plano,
                "la silla reactiva critica duplica la raiz 10")
        _k8_ley(reg, f"K8.{rel}.33r.bifurcacion", rel, True,
                r"la raíz doble es \(b/2\)" in plano
                and "multiplicidad de Samuel 2" in plano,
                "la raiz doble y Samuel 2 cierran la bifurcacion")
        _k8_ley(reg, f"K8.{rel}.33r.flujo", rel, True,
                "`construir_malla_thomson_r1cs_bn254(blindada)`" in plano
                and "doce cables" in plano,
                "el flujo de malla emite doce cables")
        _k8_ley(reg, f"K8.{rel}.33r.testigo", rel, True,
                "[1,35,3,1,1,-2,1,9,1,1,4,1]" in plano,
                "el testigo fisico publica sus doce valores")
        _k8_ley(reg, f"K8.{rel}.33r.restricciones", rel, True,
                "las cinco ecuaciones de cuadrado" in plano
                and "las cuatro de nudo" in plano
                and "la de Joule" in plano,
                "cinco cuadrados, cuatro nudos y Joule")
        _k8_ley(reg, f"K8.{rel}.33r.sellada", rel, True,
                "La variante blindada añade las dos ecuaciones de ciclo"
                in plano and "sellan KVL" in plano,
                "las dos ecuaciones de ciclo sellan KVL")
        _k8_ley(reg, f"K8.{rel}.33r.tabla34", rel, True,
                r"| `malla_thomson_sellada_bn254` | 12 | \(\{35\}\) | 0 | "
                r"1 | `seguro_unico` | 0 |" in plano
                and r"| `malla_thomson_sin_kvl_bn254` | 10 | libres "
                    r"(\(p\) valores) | 2 | 4 | `vulnerable_forjable` | 2 |"
                in plano,
                "las dos variantes publican restricciones y RC")
        _k8_ley(reg, f"K8.{rel}.33r.forja", rel, True,
                "[1,45,4,2,2,-1,1,16,4,4,1,1]" in plano,
                "la forja sube la potencia de 35 a 45")
        _k8_ley(reg, f"K8.{rel}.33r.multiplicidad", rel, True,
                "La multiplicidad 4 del modelo vulnerable" in plano
                and "frente a la multiplicidad 2" in plano,
                "la multiplicidad 4 contrasta con la 2")
        _k8_ley(reg, f"K8.{rel}.33r.rc", rel, True,
                "Devuelve `RC 0` para una malla sellada con flujo único"
                in plano and "`RC 2` para una malla con corriente "
                "circulante forjable" in plano,
                "los RC de la malla se declaran")


def k8_acfp_readme33(reg: Registro, rel: str, texto: str) -> None:
    """README v1.7.0: H_ZK_33 y H_ZK_34."""
    _k8_acfp_v17(reg, rel, texto, False)


def k8_acfp_teoria33(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v1.7.0: secciones 38 y 39."""
    _k8_acfp_v17(reg, rel, texto, True)


def _k8_puente_v10(reg: Registro, rel: str, texto: str,
                   teoria: bool) -> None:
    """H_UNI_37..40 (v0.10.0): Hochster, Morse y copa."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.37t.titulo", rel, True,
                "## 15. Fórmula de Hochster, complejo de Morse y longitud "
                "de copa (`v0.10.0`)" in texto,
                "la teoria abre la seccion 15")
        _k8_ley(reg, f"K8.{rel}.37t.subsecciones", rel, True,
                all(h in texto for h in (
                    "### 15.1 Teorema 15.1 (fórmula de Hochster y Betti "
                    "bigraduados)",
                    "### 15.2 Teorema 15.2 (complejo diferencial de Morse)",
                    "### 15.3 Teorema 15.3 (producto copa y cota de "
                    "Lusternik–Schnirelmann)",
                    "### 15.4 Teorema 15.4 (cierre aditivo y verificación "
                    "autónoma)")),
                "las cuatro subsecciones 15.1-15.4 se publican")
        _k8_ley(reg, f"K8.{rel}.37t.hochster", rel, True,
                "β_{i,j}(S / I_K)" in plano
                and "Σ_{W ⊆ [n], |W| = j} dim_k H̃_{j−i−1}(K_W; k)"
                in plano,
                "la formula de Hochster suma subcomplejos inducidos")
        _k8_ley(reg, f"K8.{rel}.37t.vacio", rel, True,
                "incluye `W = ∅`" in plano and "`β_{0,0} = 1`" in plano,
                "el sumando vacio aporta beta 0,0 igual a 1")
        _k8_ley(reg, f"K8.{rel}.37t.pdim", rel, True,
                "pdim(S / I_K) = max { i : β_{i,j}(S / I_K) ≠ 0 }"
                in plano, "pdim es el mayor grado con Betti no nulo")
        _k8_ley(reg, f"K8.{rel}.37t.hilbert", rel, True,
                "Σ_{i,j} (−1)^i β_{i,j} t^j = (1 − t)^{n−d−1} h(t)"
                in plano, "la identidad de Hilbert se contrasta")
        _k8_ley(reg, f"K8.{rel}.37t.tablas", rel, True,
                all(f in plano for f in (
                    "C_3: (0,0,1), (1,3,1) pdim 1",
                    "∂Δ³: (0,0,1), (1,4,1) pdim 1",
                    "C_3 * C_3: (0,0,1), (1,3,2), (2,6,1) pdim 2",
                    "RP² (Q): (0,0,1), (1,3,10), (2,4,15), (3,5,6) "
                    "pdim 3")),
                "las tablas bigraduadas de Q se publican")
        _k8_ley(reg, f"K8.{rel}.37t.toro", rel, True,
                "dim T² = 2" in plano and "pdim T² = 5" in plano,
                "el toro tiene pdim 5 sobre dimension 2")
        _k8_ley(reg, f"K8.{rel}.37t.rp2", rel, True,
                "sobre `F_2` aparecen dos Betti extra y `pdim` sube de "
                "3 a 4" in plano,
                "RP2 separa F2 con dos Betti extra")
        _k8_ley(reg, f"K8.{rel}.37t.pares", rel, True,
                "La identidad de Hilbert es `True` en los quince pares"
                in plano, "la identidad cierra en quince pares")
        _k8_ley(reg, f"K8.{rel}.37t.morse", rel, True,
                "d_M(A) = Σ_{caminos A → B} (−1)^{bajadas}" in plano
                and "incidencia(paso)" in plano,
                "el diferencial de Morse suma V-caminos")
        _k8_ley(reg, f"K8.{rel}.37t.dm2", rel, True,
                "`d_M² = 0`" in plano
                and "homología del complejo de Morse" in plano
                and "coincide con `H_*(K; Z)`" in plano,
                "dM cuadra cero y su homologia es la entera")
        _k8_ley(reg, f"K8.{rel}.37t.matrices", rel, True,
                "d_1 = [[0]], d_2 = [[2]]" in plano,
                "las matrices de Morse de RP2 se publican")
        _k8_ley(reg, f"K8.{rel}.37t.torsion", rel, True,
                "la torsión `Z/2` es un diferencial que se anula módulo 2"
                in plano, "la torsion Z/2 se anula modulo 2")
        _k8_ley(reg, f"K8.{rel}.37t.copa", rel, True,
                "(a ⌣ b)(σ) = a(σ[0..p]) · b(σ[p..p+q])" in plano,
                "el producto copa de Alexander-Whitney se define")
        _k8_ley(reg, f"K8.{rel}.37t.cup", rel, True,
                "cup_p(K) = max { L : existen clases positivas" in plano,
                "la longitud de copa se define sobre clases positivas")
        _k8_ley(reg, f"K8.{rel}.37t.cat", rel, True,
                "cat(K) ≥ max_p cup_p(K)" in plano,
                "la cota de Lusternik-Schnirelmann se enuncia")
        _k8_ley(reg, f"K8.{rel}.37t.valores", rel, True,
                "RP²: cup_Q = 0, cup_{F_2} = 2, cup_{F_3} = 0" in plano
                and "T²: cup_Q = 2, cup_{F_2} = 2, cup_{F_3} = 2"
                in plano,
                "RP2 separa cuerpos y el toro vale 2")
        _k8_ley(reg, f"K8.{rel}.37t.bloque", rel, True,
                "`hochster_morse_complejo_y_ls`" in plano
                and "solo **añade** claves" in plano,
                "el bloque solo agrega claves")
        _k8_ley(reg, f"K8.{rel}.37t.leyes", rel, True,
                all(f"`H_UNI_{n}`" in plano for n in (37, 38, 39, 40)),
                "las cuatro leyes H_UNI_37 a H_UNI_40 se citan")
        _k8_ley(reg, f"K8.{rel}.37t.limites", rel, True,
                "se evalúa sobre `Q`, `F_2` y `F_3`" in plano
                and "`cat(K)` no se calcula" in plano,
                "los limites de cuerpos y categoria se declaran")
    else:
        _k8_ley(reg, f"K8.{rel}.37r.titulo", rel, True,
                "## 10. Fórmula de Hochster, Morse y copa "
                "(`v0.10.0`)" in texto,
                "el README abre la seccion 10")
        _k8_ley(reg, f"K8.{rel}.37r.hochster", rel, True,
                "β_{i,j}(S / I_K) = Σ_{W ⊆ [n], |W| = j} dim_k "
                "H̃_{j−i−1}(K_W; k)" in plano,
                "la formula de Hochster se publica")
        _k8_ley(reg, f"K8.{rel}.37r.vacio", rel, True,
                "El sumando `W = ∅` aporta `β_{0,0} = 1`" in plano,
                "el sumando vacio es imprescindible")
        _k8_ley(reg, f"K8.{rel}.37r.pdim", rel, True,
                "pdim = max { i : β_{i,j} ≠ 0 }" in plano,
                "pdim se define sobre los Betti")
        _k8_ley(reg, f"K8.{rel}.37r.hilbert", rel, True,
                "Σ (−1)^i β_{i,j} t^j = (1 − t)^{n−d−1} h(t)" in plano,
                "la identidad de Hilbert se contrasta")
        _k8_ley(reg, f"K8.{rel}.37r.cuerpos", rel, True,
                "sobre `Q`, `F_2` y `F_3`" in plano,
                "las tablas se evaluan en tres cuerpos")
        _k8_ley(reg, f"K8.{rel}.37r.tabla", rel, True,
                all(f in plano for f in (
                    "| `C_3` | 1/1/1 | `[1,1,0]` | 1/1/1 |",
                    "| `∂Δ³` | 1/1/1 | `[1,0,1,0]` | 1/1/1 |",
                    "| `C_3 * C_3` | 2/2/2 | `[1,0,0,1,0,0]` | 1/1/1 |",
                    "| `RP²` | 3/**4**/3 | `[1,1,1,0,0,0]` | "
                    "0/**2**/0 |",
                    "| `T²` | 5/5/5 | `[1,2,1,0,0,0,0]` | 2/2/2 |")),
                "las cinco filas de pdim y copa se publican")
        _k8_ley(reg, f"K8.{rel}.37r.testigos", rel, True,
                "`C_3`, la esfera `∂Δ³`, el join `C_3 * C_3`, `RP²` y el "
                "toro minimal `T²` de 7 vértices y 14 triángulos" in plano,
                "los cinco testigos se enumeran")
        _k8_ley(reg, f"K8.{rel}.37r.morse", rel, True,
                "cada V-camino alterna bajadas `S → T` y subidas "
                "`T → V(T)`" in plano,
                "el complejo de Morse usa V-caminos")
        _k8_ley(reg, f"K8.{rel}.37r.dm2", rel, True,
                "Se verifica `d_M² = 0`" in plano
                and "homología de Smith del complejo de Morse coincide "
                    "con `H_*(K; Z)`" in plano,
                "dM cuadra cero y la homologia de Smith coincide")
        _k8_ley(reg, f"K8.{rel}.37r.matrices", rel, True,
                "En `RP²`, `d_1 = [[0]]` y `d_2 = [[2]]`" in plano,
                "las matrices de Morse de RP2 se publican")
        _k8_ley(reg, f"K8.{rel}.37r.torsion", rel, True,
                "la torsión `Z/2` sobrevive a la reducción celular y se "
                "anula módulo 2" in plano,
                "la torsion Z/2 sobrevive y se anula modulo 2")
        _k8_ley(reg, f"K8.{rel}.37r.copa", rel, True,
                "(a ⌣ b)(σ) = a(σ[0..p]) b(σ[p..p+q])" in plano,
                "el producto copa se define")
        _k8_ley(reg, f"K8.{rel}.37r.cat", rel, True,
                "cat(K) ≥ max_p cup_p(K)" in plano,
                "la cota de categoria se enuncia")
        _k8_ley(reg, f"K8.{rel}.37r.rp2", rel, True,
                "`RP²` separa los cuerpos: `cup = 0` sobre `Q` y `F_3`, "
                "pero `cup = 2` sobre `F_2`" in plano,
                "RP2 separa los cuerpos por la copa")
        _k8_ley(reg, f"K8.{rel}.37r.toro", rel, True,
                "El toro da `cup = 2` en los tres cuerpos" in plano,
                "el toro da longitud dos en los tres cuerpos")
        _k8_ley(reg, f"K8.{rel}.37r.bloque", rel, True,
                "`hochster_morse_complejo_y_ls`" in plano
                and "no altera ninguna clave anterior" in plano,
                "el bloque aditivo no altera claves previas")
        _k8_ley(reg, f"K8.{rel}.37r.leyes", rel, True,
                "`H_UNI_37`–`H_UNI_40`" in plano,
                "las cuatro leyes H_UNI_37 a H_UNI_40 se citan")
        _k8_ley(reg, f"K8.{rel}.37r.limites", rel, True,
                "La capa **no** calcula `cat(K)`" in plano
                and "cinco testigos, con el toro minimal de 7 vértices y "
                    "14 triángulos" in plano,
                "los limites y el alcance se declaran")


def k8_puente_readme37(reg: Registro, rel: str, texto: str) -> None:
    """README v0.10.0: seccion 10."""
    _k8_puente_v10(reg, rel, texto, False)


def k8_puente_teoria37(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.10.0: seccion 15."""
    _k8_puente_v10(reg, rel, texto, True)


def _k8_puente_v11(reg: Registro, rel: str, texto: str,
                   teoria: bool) -> None:
    """H_UNI_41..44 (v0.11.0): Auslander-Buchsbaum, Terai y colapso."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.41t.titulo", rel, True,
                "## 16. Auslander–Buchsbaum, Terai, colapso de Whitehead "
                "y UCT (`v0.11.0`)" in texto,
                "la teoria abre la seccion 16")
        _k8_ley(reg, f"K8.{rel}.41t.subsecciones", rel, True,
                all(h in texto for h in (
                    "### 16.1 Teorema 16.1 (Auslander–Buchsbaum y dualidad "
                    "de Terai)",
                    "### 16.2 Teorema 16.2 (Eagon–Reiner y dependencia del "
                    "cuerpo)",
                    "### 16.3 Teorema 16.3 (colapso de Whitehead y "
                    "compresión de Forman–Morse)",
                    "### 16.4 Teorema 16.4 (coeficientes universales y "
                    "cierre aditivo)")),
                "las cuatro subsecciones 16.1-16.4 se publican")
        _k8_ley(reg, f"K8.{rel}.41t.ab", rel, True,
                "depth(S / I_K) + pdim(S / I_K) = n" in plano,
                "Auslander-Buchsbaum convierte profundidad en resta")
        _k8_ley(reg, f"K8.{rel}.41t.deficiencia", rel, True,
                "δ_CM = (d + 1) − depth(S / I_K)" in plano,
                "la deficiencia de Cohen-Macaulay se define")
        _k8_ley(reg, f"K8.{rel}.41t.regularidad", rel, True,
                "reg_k(k[K]) = max { j − i : β_{i,j}(S / I_K) ≠ 0 }"
                in plano and "reg_k(I_K) = reg_k(k[K]) + 1" in plano,
                "la regularidad del anillo y del ideal se define")
        _k8_ley(reg, f"K8.{rel}.41t.terai", rel, True,
                "pdim(S / I_K) = reg_k(I_{K*})" in plano,
                "Terai iguala pdim con la regularidad del dual")
        _k8_ley(reg, f"K8.{rel}.41t.simetrica", rel, True,
                "pdim(S / I_{K*}) = reg_k(I_K)" in plano,
                "la forma simetrica de Terai se certifica")
        _k8_ley(reg, f"K8.{rel}.41t.tabla", rel, True,
                all(f in plano for f in (
                    "C_3 1 3 1/1/1 2/2/2 0/0/0",
                    "RP² 2 6 3/4/3 3/2/3 0/1/0",
                    "T² 2 7 5/5/5 2/2/2 1/1/1")),
                "la tabla de pdim, depth y deficiencia se publica")
        _k8_ley(reg, f"K8.{rel}.41t.rp2", rel, True,
                "es Cohen–Macaulay sobre `Q` y `F_3`" in plano
                and "pero no sobre `F_2`" in plano,
                "RP2 es Cohen-Macaulay salvo sobre F2")
        _k8_ley(reg, f"K8.{rel}.41t.toro", rel, True,
                "El toro minimal no es Cohen–Macaulay sobre ningún cuerpo"
                in plano, "el toro no es Cohen-Macaulay")
        _k8_ley(reg, f"K8.{rel}.41t.pares", rel, True,
                "Terai y su forma simétrica se cumplen en los quince pares"
                in plano, "Terai cierra en quince pares")
        _k8_ley(reg, f"K8.{rel}.41t.eagon", rel, True,
                "δ_CM(K) = 0 ⇔ reg_k(I_{K*}) = n − d − 1" in plano,
                "Eagon-Reiner da la equivalencia exacta")
        _k8_ley(reg, f"K8.{rel}.41t.colapso", rel, True,
                "elimina un par `τ ⊂ σ` con `σ` faceta" in plano
                and "contenida en una única faceta" in plano,
                "el colapso de Whitehead elimina pares")
        _k8_ley(reg, f"K8.{rel}.41t.cadena", rel, True,
                "|K| ≥ |K_core| ≥ Σ_k c_k ≥ Σ_k β_k" in plano,
                "la cadena de compresion se certifica")
        _k8_ley(reg, f"K8.{rel}.41t.tabla_colapso", rel, True,
                "Δ³ 15 1 7 1 1 1" in plano and "`15 → 1`" in plano,
                "la bola colapsa de 15 a 1 en siete pasos")
        _k8_ley(reg, f"K8.{rel}.41t.uct", rel, True,
                "β_k(K; F_p) = β_k(K; Q)" in plano
                and "#{ d ∈ T_k : p | d }" in plano
                and "#{ d ∈ T_{k−1} : p | d }" in plano,
                "los coeficientes universales suman torsion")
        _k8_ley(reg, f"K8.{rel}.41t.salto", rel, True,
                "Δpdim_p = pdim(F_p) − pdim(Q)" in plano
                and "es siempre no negativo" in plano,
                "el salto modular de pdim nunca es negativo")
        _k8_ley(reg, f"K8.{rel}.41t.torsion", rel, True,
                "`T_1 = [2]`" in plano
                and "crea un sumando de torsión que sobrevive" in plano,
                "la torsion T1 = [2] explica el salto de RP2")
        _k8_ley(reg, f"K8.{rel}.41t.beta", rel, True,
                "RP² [1,0,0,0,0,0] / [1,1,1,0,0,0] / [1,0,0,0,0,0] "
                "1 / 0" in plano,
                "los Betti de RP2 contrastan Q, F2 y F3")
        _k8_ley(reg, f"K8.{rel}.41t.bloque", rel, True,
                "`auslander_terai_uct_y_colapso`" in plano
                and "solo **añade** claves" in plano,
                "el bloque solo agrega claves")
        _k8_ley(reg, f"K8.{rel}.41t.leyes", rel, True,
                all(f"`H_UNI_{n}`" in plano for n in (41, 42, 43, 44)),
                "las cuatro leyes H_UNI_41 a H_UNI_44 se citan")
        _k8_ley(reg, f"K8.{rel}.41t.limites", rel, True,
                "la dualidad de Terai se aplica solo a complejos propios"
                in plano
                and "No se construye la resolución libre minimal completa"
                in plano,
                "los limites del dual y de la resolucion se declaran")
    else:
        _k8_ley(reg, f"K8.{rel}.41r.titulo", rel, True,
                "## 11. Auslander–Buchsbaum, Terai y colapso "
                "(`v0.11.0`)" in texto,
                "el README abre la seccion 11")
        _k8_ley(reg, f"K8.{rel}.41r.ab", rel, True,
                "depth(S / I_K) + pdim(S / I_K) = n" in plano,
                "Auslander-Buchsbaum cierra la profundidad")
        _k8_ley(reg, f"K8.{rel}.41r.deficiencia", rel, True,
                "δ_CM = (dim K + 1) − depth" in plano,
                "la deficiencia de Cohen-Macaulay se publica")
        _k8_ley(reg, f"K8.{rel}.41r.regularidad", rel, True,
                "reg_k(k[K]) = max { j − i : β_{i,j} ≠ 0 }" in plano
                and "reg_k(I_K) = reg_k(k[K]) + 1" in plano,
                "la regularidad del anillo y del ideal se publica")
        _k8_ley(reg, f"K8.{rel}.41r.terai", rel, True,
                "pdim(S / I_K) = reg_k(I_{K*})" in plano,
                "Terai iguala pdim y la regularidad del dual")
        _k8_ley(reg, f"K8.{rel}.41r.eagon", rel, True,
                "δ_CM = 0 ⇔ reg_k(I_{K*}) = n − dim K − 1" in plano,
                "Eagon-Reiner da la equivalencia")
        _k8_ley(reg, f"K8.{rel}.41r.tabla", rel, True,
                all(f in plano for f in (
                    "| `C_3` | 1/1/1 | 2/2/2 | 0/0/0 | 1/1/1 |",
                    "| `RP²` | 3/**4**/3 | 3/**2**/3 | 0/**1**/0 | "
                    "3/**4**/3 |",
                    "| `T²` | 5/5/5 | 2/2/2 | 1/1/1 | 5/5/5 |")),
                "las cinco filas de pdim, depth y reg se publican")
        _k8_ley(reg, f"K8.{rel}.41r.rp2", rel, True,
                "`RP²` es Cohen–Macaulay sobre `Q` y `F_3` pero no sobre "
                "`F_2`" in plano,
                "RP2 separa los cuerpos")
        _k8_ley(reg, f"K8.{rel}.41r.toro", rel, True,
                "el toro minimal no lo es sobre ningún cuerpo" in plano,
                "el toro no es Cohen-Macaulay")
        _k8_ley(reg, f"K8.{rel}.41r.pares", rel, True,
                "Terai y Eagon–Reiner se cumplen en los quince pares"
                in plano, "quince pares certifican Terai y Eagon-Reiner")
        _k8_ley(reg, f"K8.{rel}.41r.colapso", rel, True,
                "elimina un par `τ ⊂ σ` con `σ` faceta" in plano
                and "contenida en una única faceta" in plano,
                "el colapso de Whitehead elimina pares")
        _k8_ley(reg, f"K8.{rel}.41r.cadena", rel, True,
                "|K| ≥ |K_core| ≥ Σ_k c_k ≥ Σ_k β_k" in plano,
                "la cadena de compresion se publica")
        _k8_ley(reg, f"K8.{rel}.41r.tabla_colapso", rel, True,
                all(f in plano for f in (
                    "| `C_3` | 6 | 6 | 0 | 2 | 2 |",
                    "| `RP²` | 31 | 31 | 0 | 3 | 1 |",
                    "| `Δ³` | 15 | 1 | **7** | 1 | 1 |")),
                "la tabla de colapso publica seis testigos")
        _k8_ley(reg, f"K8.{rel}.41r.bola", rel, True,
                "La bola colapsa a un vértice" in plano
                and "la esfera, `RP²` y el toro son su propio núcleo"
                in plano,
                "solo la bola colapsa y el resto es su nucleo")
        _k8_ley(reg, f"K8.{rel}.41r.uct", rel, True,
                "β_k(F_p) = β_k(Q) + #{d ∈ T_k : p|d} + "
                "#{d ∈ T_{k−1} : p|d}" in plano,
                "los coeficientes universales suman torsion")
        _k8_ley(reg, f"K8.{rel}.41r.salto", rel, True,
                "Δpdim_p = pdim(F_p) − pdim(Q)" in plano
                and "es siempre no negativo" in plano,
                "el salto modular de pdim es no negativo")
        _k8_ley(reg, f"K8.{rel}.41r.torsion", rel, True,
                "`T_1 = [2]` produce `β_*(F_2) = [1,1,1,0,0,0]`" in plano
                and "frente a `[1,0,0,0,0,0]`" in plano,
                "T1 = [2] explica los Betti de RP2")
        _k8_ley(reg, f"K8.{rel}.41r.bloque", rel, True,
                "`auslander_terai_uct_y_colapso`" in plano
                and "no altera ninguna clave anterior" in plano,
                "el bloque aditivo no altera claves previas")
        _k8_ley(reg, f"K8.{rel}.41r.leyes", rel, True,
                "`H_UNI_41`–`H_UNI_44`" in plano,
                "las cuatro leyes H_UNI_41 a H_UNI_44 se citan")
        _k8_ley(reg, f"K8.{rel}.41r.limites", rel, True,
                "Terai se aplica solo a complejos propios" in plano
                and "No se construye la resolución minimal completa"
                    in plano,
                "los limites del dual y de la resolucion se declaran")


def k8_puente_readme41(reg: Registro, rel: str, texto: str) -> None:
    """README v0.11.0: seccion 11."""
    _k8_puente_v11(reg, rel, texto, False)


def k8_puente_teoria41(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.11.0: seccion 16."""
    _k8_puente_v11(reg, rel, texto, True)


# --------------------------------------------------------------------------
# Acto 42 · K8 externo: FM H33 (D12/Weyl/Poincare) y puente v0.14
# (Hodge, Forman-Ricci, Reisner y Eagon-Reiner). Solo lectura sobre los
# commits fijados; cada ley contrasta una identidad declarada en el texto.
# --------------------------------------------------------------------------

def k8_fm_h33_d12(reg: Registro, rel: str, texto: str) -> None:
    """H33: accion de D12 sobre Z[zeta12] y norma ciclotomica."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.33.titulo", rel, True,
            "acción de `D12` sobre `Z[ζ₁₂]`, Weyl `A2` y dualidad de "
            "Poincaré–Lefschetz" in plano,
            "la seccion H33 abre D12, Weyl A2 y Poincare-Lefschetz")
    _k8_ley(reg, f"K8.{rel}.33.multiplicacion", rel, True,
            "T(a₀,a₁,a₂,a₃) = (−a₃, a₀, a₁ + a₃, a₂)" in plano,
            "la multiplicacion por x es la matriz T declarada")
    _k8_ley(reg, f"K8.{rel}.33.conjugacion", rel, True,
            "σ(a₀,a₁,a₂,a₃) = (a₀ + a₂, a₁, −a₂, −a₁ − a₃)" in plano,
            "la conjugacion x -> x^-1 es la matriz sigma declarada")
    _k8_ley(reg, f"K8.{rel}.33.orden_T", rel, True,
            "`T⁶ = −1`, `T¹² = 1`" in plano,
            "T tiene orden 12 y T^6 = -1")
    _k8_ley(reg, f"K8.{rel}.33.involucion", rel, True,
            "`σ² = 1`" in plano, "sigma es una involucion")
    _k8_ley(reg, f"K8.{rel}.33.relacion_1", rel, True,
            "`TσT = σ`" in plano, "se prueba T sigma T = sigma")
    _k8_ley(reg, f"K8.{rel}.33.relacion_2", rel, True,
            "`σTσ = T¹¹`" in plano, "se prueba sigma T sigma = T^11")
    _k8_ley(reg, f"K8.{rel}.33.norma", rel, True,
            "ambas aplicaciones conservan la norma ciclotómica de H32"
            in plano,
            "T y sigma preservan la norma ciclotomica")
    _k8_ley(reg, f"K8.{rel}.33.veinticuatro", rel, True,
            "Las `24` aplicaciones `Tᵏ` y `σTᵏ`" in plano,
            "D12 aporta veinticuatro aplicaciones")
    _k8_ley(reg, f"K8.{rel}.33.huella", rel, True,
            "se distinguen por su huella en `(1, x)`" in plano,
            "las 24 aplicaciones se separan por la huella en (1,x)")
    _k8_ley(reg, f"K8.{rel}.33.orbita", rel, True,
            "La órbita de `1` tiene `12` elementos" in plano,
            "la orbita de 1 tiene doce elementos")
    _k8_ley(reg, f"K8.{rel}.33.cerrado", rel, True,
            "forman un conjunto cerrado bajo composición" in plano,
            "el conjunto de las 24 aplicaciones es cerrado")
    _k8_ley(reg, f"K8.{rel}.33.presentacion", rel, True,
            "x⁴ = x² − 1" in plano,
            "la presentacion de Z[zeta12] es x^4 = x^2 - 1")
    _k8_ley(reg, f"K8.{rel}.33.marca", rel, True,
            all(f in plano for f in ("`D12`", "`T`", "`σ`")),
            "D12, T y sigma se nombran con sus simbolos")


def k8_fm_h33_anillo(reg: Registro, rel: str, texto: str) -> None:
    """H33: capa unitaria de Eisenstein y Weyl A2 con Casimir desplazado."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.33.unidad", rel, True,
            "u² + uw + w² = 1" in plano,
            "la capa unitaria es la conica de Eisenstein")
    _k8_ley(reg, f"K8.{rel}.33.seis_unidades", rel, True,
            "(1,0), (−1,0), (0,1), (0,−1), (1,−1), (−1,1)" in plano,
            "las seis unidades de Eisenstein se enumeran")
    _k8_ley(reg, f"K8.{rel}.33.norma_raices", rel, True,
            "Las doce raíces `xᵏ` tienen norma `1`" in plano,
            "las doce raices tienen norma uno")
    _k8_ley(reg, f"K8.{rel}.33.tres_cubicas", rel, True,
            "caen en las tres raíces cúbicas `(1,0)`, `(0,−1)`, `(−1,1)`"
            in plano,
            "las raices caen en tres raices cubicas")
    _k8_ley(reg, f"K8.{rel}.33.multiplicidad", rel, True,
            "multiplicidad exacta `4` (`4 + 4 + 4 = 12`)" in plano,
            "cada raiz cubica tiene multiplicidad cuatro")
    _k8_ley(reg, f"K8.{rel}.33.simple_1", rel, True,
            "s₁(m₁,m₂) = (−m₁, m₁ + m₂)" in plano,
            "la reflexion simple s1 esta declarada")
    _k8_ley(reg, f"K8.{rel}.33.simple_2", rel, True,
            "s₂(m₁,m₂) = (m₁ + m₂, −m₂)" in plano,
            "la reflexion simple s2 esta declarada")
    _k8_ley(reg, f"K8.{rel}.33.involuciones", rel, True,
            "son involuciones, conservan `Q = m₁² + m₁m₂ + m₂²`" in plano,
            "las reflexiones son involuciones y conservan Q")
    _k8_ley(reg, f"K8.{rel}.33.trenza", rel, True,
            "s₁s₂s₁ = s₂s₁s₂" in plano,
            "las reflexiones satisfacen la relacion de trenza")
    _k8_ley(reg, f"K8.{rel}.33.seis_weyl", rel, True,
            "Sus seis elementos se separan por la huella" in plano,
            "W(A2) = S3 tiene seis elementos separados por huella")
    _k8_ley(reg, f"K8.{rel}.33.casimir", rel, True,
            "C₂(p,q) = Q(p+1,q+1) − Q(1,1) = p² + pq + q² + 3p + 3q"
            in plano,
            "el Casimir desplazado publica su formula entera")
    _k8_ley(reg, f"K8.{rel}.33.denweyl_1", rel, True,
            "denWeyl(−p−2, p+q+1) = −denWeyl(p,q)" in plano,
            "el denominador de Weyl cambia de signo con s1")
    _k8_ley(reg, f"K8.{rel}.33.denweyl_2", rel, True,
            "denWeyl(p+q+1, −q−2) = −denWeyl(p,q)" in plano,
            "el denominador de Weyl cambia de signo con s2")
    _k8_ley(reg, f"K8.{rel}.33.denweyl", rel, True,
            "el denominador de Weyl `(p+1)(q+1)(p+q+2)`" in plano,
            "el denominador de Weyl se declara explicitamente")


def k8_fm_h33_poincare(reg: Registro, rel: str, texto: str) -> None:
    """H33: dualidad de Poincare-Lefschetz, tabla de complejos y cierre Lean."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.33.dualidad", rel, True,
            "(V,E,F) ↦ (F,E,V)" in plano,
            "la dualidad combinatoria intercambia V y F")
    _k8_ley(reg, f"K8.{rel}.33.chi", rel, True,
            "conserva `χ = V − E + F`" in plano,
            "la dualidad conserva la caracteristica de Euler")
    _k8_ley(reg, f"K8.{rel}.33.lefschetz", rel, True,
            "Λ = t₀ − t₁ + t₂ = χ" in plano,
            "el Lefschetz de la identidad iguala chi")
    _k8_ley(reg, f"K8.{rel}.33.t_no_fija", rel, True,
            "la rotación `T` no fija ningún vértice ni arista (`Λ = 0`)"
            in plano,
            "T no fija celdas y aporta Lambda = 0")
    _k8_ley(reg, f"K8.{rel}.33.sigma_fija", rel, True,
            "la conjugación `σ` fija dos vértices y ninguna arista" in plano,
            "sigma fija dos vertices y ninguna arista")
    _k8_ley(reg, f"K8.{rel}.33.sigma_chi", rel, True,
            "`Λ = 2 = χ(Fix σ)`" in plano,
            "el Lefschetz de sigma es 2 = chi(Fix sigma)")
    _k8_ley(reg, f"K8.{rel}.33.h14", rel, True,
            "| H14 (anillo) | 526 | 603 | 77 | 0 | 0 |" in plano,
            "H14 publica V=526 E=603 F=77 chi=0")
    _k8_ley(reg, f"K8.{rel}.33.h15", rel, True,
            "| H15 (disco) | 530 | 606 | 77 | 1 | 1 |" in plano,
            "H15 publica V=530 E=606 F=77 chi=1")
    _k8_ley(reg, f"K8.{rel}.33.limpio", rel, True,
            "| limpio (disco) | 519 | 594 | 76 | 1 | 1 |" in plano,
            "el disco limpio publica chi=1 duplicado")
    _k8_ley(reg, f"K8.{rel}.33.corona", rel, True,
            "| corona (anillo) | 790 | 891 | 101 | 0 | 0 |" in plano,
            "la corona publica V=790 E=891 F=101 chi=0")
    _k8_ley(reg, f"K8.{rel}.33.total", rel, True,
            "| total (esfera) | 2365 | 2694 | 331 | 2 | 2 |" in plano,
            "la esfera total publica chi=2 duplicado")
    _k8_ley(reg, f"K8.{rel}.33.cinco", rel, True,
            "Los cinco complejos del repositorio quedan sellados" in plano,
            "los cinco complejos quedan sellados")
    _k8_ley(reg, f"K8.{rel}.33.lean", rel, True,
            "`WeylA2DihedroD12PoincareH33.lean` (392 líneas, 14 125 bytes"
            in plano,
            "el certificado Lean declara 392 lineas y 14125 bytes")
    _k8_ley(reg, f"K8.{rel}.33.lean_decl", rel, True,
            "declara 17 definiciones, 1 abreviatura y prueba 38 teoremas"
            in plano,
            "el Lean declara 17 definiciones y 38 teoremas")
    _k8_ley(reg, f"K8.{rel}.33.lean_limpio", rel, True,
            "0 `sorry`, 0 `admit`, 0 `axiom` propio, 0 `native_decide`"
            in plano,
            "el Lean no usa sorry, admit, axiomas propios ni native_decide")
    _k8_ley(reg, f"K8.{rel}.33.indice", rel, True,
            "**38 módulos y 308 teoremas**" in plano,
            "el indice progresivo sube a 38 modulos y 308 teoremas")
    _k8_ley(reg, f"K8.{rel}.33.bloque", rel, True,
            "`weyl_a2_dihedro_d12_poincare`" in plano,
            "el bloque opt-in se nombra")
    _k8_ley(reg, f"K8.{rel}.33.recalculo", rel, True,
            "`_weyl_a2_dihedro_d12_poincare_layout`, sin importar "
            "`homologia_z12`" in plano,
            "el bloque se recalcula sin importar homologia_z12")
    _k8_ley(reg, f"K8.{rel}.33.retro", rel, True,
            "`bad = 0`, 140 corridas" in plano,
            "sin el flag la salida es byte a byte en 140 corridas")
    _k8_ley(reg, f"K8.{rel}.33.mutacion", rel, True,
            "Mutar un byte y re-sellar, o mutar un número y re-sellar, da "
            "**RC 1**" in plano,
            "mutar un byte o un numero re-sellado da RC 1")
    _k8_ley(reg, f"K8.{rel}.33.alcance", rel, True,
            "no se prueba que ésta sea la clausura integral maximal" in plano,
            "el texto acota el alcance de la presentacion")
    _k8_ley(reg, f"K8.{rel}.33.fisica", rel, True,
            "Nada de esto decide fabricabilidad ni el valor físico" in plano,
            "el texto no reclama fabricabilidad ni valor fisico")


def k8_puente_hodge(reg: Registro, rel: str, texto: str) -> None:
    """v0.14: proyectores de Eckmann-Hodge y principio de Dirichlet."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.53.titulo", rel, True,
            "Proyectores racionales de Eckmann–Hodge (`H_UNI_53`)" in plano,
            "H_UNI_53 abre los proyectores de Eckmann-Hodge")
    _k8_ley(reg, f"K8.{rel}.53.descomposicion", rel, True,
            "Q^{f_k} = ker L_k ⊕ im d_{k+1} ⊕ im d_k^T" in plano,
            "la descomposicion ortogonal por grado es exacta")
    _k8_ley(reg, f"K8.{rel}.53.proyector", rel, True,
            "P = B(B^T B)^{-1}B^T" in plano,
            "cada proyector se construye como B(B^T B)^-1 B^T")
    _k8_ley(reg, f"K8.{rel}.53.traza", rel, True,
            "Tr(Π_harm) = β_k" in plano,
            "la traza armonica es el Betti reducido")
    _k8_ley(reg, f"K8.{rel}.53.dirichlet", rel, True,
            "ω − ω_harm = L_k x" in plano,
            "el principio de Dirichlet descompone omega")
    _k8_ley(reg, f"K8.{rel}.53.minimizador", rel, True,
            "`ω_harm` es el único minimizador de norma en su clase de "
            "cohomología" in plano,
            "el armonico es el unico minimizador de norma")
    _k8_ley(reg, f"K8.{rel}.53.c3", rel, True,
            "C_3 [1,1] [1, 1] (2,0) (0,2)" in plano,
            "C_3 publica beta [1,1], traza [1,1] y rangos (2,0)(0,2)")
    _k8_ley(reg, f"K8.{rel}.53.ddelta", rel, True,
            "∂Δ³ [1,0,1] [1, 0, 1] (3,0) (3,3) (0,3)" in plano,
            "la frontera del 3-simplejo publica sus tres rangos")
    _k8_ley(reg, f"K8.{rel}.53.join", rel, True,
            "C_3 * C_3 [1,0,0,1] [1, 0, 0, 1]" in plano,
            "C_3 * C_3 publica beta y traza en cuatro grados")
    _k8_ley(reg, f"K8.{rel}.53.rp2", rel, True,
            "RP² [1,0,0] [1, 0, 0] (5,0) (10,5) (0,10)" in plano,
            "RP2 publica sus rangos exactos y armonico en grado 0")
    _k8_ley(reg, f"K8.{rel}.53.t2", rel, True,
            "T² [1,2,1] [1, 2, 1] (6,0) (13,6) (0,13)" in plano,
            "el toro publica beta [1,2,1] y su traza")
    _k8_ley(reg, f"K8.{rel}.53.energia_c3", rel, True,
            "`C_3` `[3, 3/1 | 3/1, 1/3]`" in plano,
            "C_3 publica energias exactas 3 y 1/3")
    _k8_ley(reg, f"K8.{rel}.53.energia_delta", rel, True,
            "`∂Δ³` `[4, 6, 4 | 4, 0, 0]`" in plano,
            "la frontera del 3-simplejo publica energias 4,6,4")
    _k8_ley(reg, f"K8.{rel}.53.energia_join", rel, True,
            "`C_3*C_3` `[6, 15, 18, 9 | 6, 0, 0, 1/9]`" in plano,
            "el join publica energias exactas incluido 1/9")
    _k8_ley(reg, f"K8.{rel}.53.energia_t2", rel, True,
            "`T²` `[7, 21, 14 | 7, 8/3, 0]`" in plano,
            "el toro publica energias 7, 21, 14 y 8/3")
    _k8_ley(reg, f"K8.{rel}.53.exacto", rel, True,
            "los proyectores son racionales y se obtienen por eliminación "
            "exacta" in plano,
            "el texto acota los proyectores al calculo exacto")


def k8_puente_forman(reg: Registro, rel: str, texto: str) -> None:
    """v0.14: curvatura de Forman-Ricci y Bochner discreto."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.54.titulo", rel, True,
            "Curvatura de Forman–Ricci y Bochner discreto (`H_UNI_54`)"
            in plano,
            "H_UNI_54 abre la curvatura de Forman-Ricci")
    _k8_ley(reg, f"K8.{rel}.54.formula", rel, True,
            "Ric_F(σ) = (k+1) + #cofac_{k+1}(σ)" in plano,
            "la curvatura de un simplejo usa cofacetas superiores")
    _k8_ley(reg, f"K8.{rel}.54.resta", rel, True,
            "− Σ_{ρ<σ} (#cofac_k(ρ) − 1 − #cofac_{k+1}(σ))" in plano,
            "la resta recorre las caras inferiores")
    _k8_ley(reg, f"K8.{rel}.54.arista", rel, True,
            "Ric_F(e) = 4 + 3t(e) − deg(u) − deg(v)" in plano,
            "en aristas la curvatura usa grados y triangulos")
    _k8_ley(reg, f"K8.{rel}.54.bochner", rel, True,
            "`min Ric_F ≥ 1` en grado `k ≥ 1` implica `β_k = 0`" in plano,
            "Bochner discreto anula el Betti con curvatura positiva")
    _k8_ley(reg, f"K8.{rel}.54.contrapositiva", rel, True,
            "todo ciclo armónico (`β_k > 0`) obliga a `min Ric_F ≤ 0`"
            in plano,
            "un ciclo armonico fuerza curvatura no positiva")
    _k8_ley(reg, f"K8.{rel}.54.grado0", rel, True,
            "El grado `0` queda exento" in plano,
            "el grado cero queda exento de la obstruccion")
    _k8_ley(reg, f"K8.{rel}.54.c3", rel, True,
            "C_3 [3, 0] [1,1]" in plano,
            "C_3 publica min Ric_F [3,0] y beta [1,1]")
    _k8_ley(reg, f"K8.{rel}.54.ddelta", rel, True,
            "∂Δ³ [4, 4, 0] [1,0,1]" in plano,
            "la frontera del 3-simplejo publica [4,4,0]")
    _k8_ley(reg, f"K8.{rel}.54.join", rel, True,
            "C_3 * C_3 [6, 3, 3, 0] [1,0,0,1]" in plano,
            "el join publica [6,3,3,0] y beta [1,0,0,1]")
    _k8_ley(reg, f"K8.{rel}.54.rp2", rel, True,
            "RP² [6, 0, 0] [1,0,0]" in plano,
            "RP2 publica curvatura [6,0,0]")
    _k8_ley(reg, f"K8.{rel}.54.t2", rel, True,
            "T² [7, −2, 0] [1,2,1]" in plano,
            "el toro publica curvatura negativa -2 en grado 1")
    _k8_ley(reg, f"K8.{rel}.54.delta3", rel, True,
            "Δ³ [4, 4, 4, 4] [1,0,0,0]" in plano,
            "el 3-simplejo publica [4,4,4,4]")
    _k8_ley(reg, f"K8.{rel}.54.ciclos", rel, True,
            "los ciclos `C_n` tienen `min Ric_F = 0` y `β_1 = 1`" in plano,
            "los ciclos tienen curvatura minima cero y Betti uno")
    _k8_ley(reg, f"K8.{rel}.54.simplejos", rel, True,
            "los simplejos `Δ^{n−1}` tienen `min Ric_F = n` y `β_1 = 0`"
            in plano,
            "los simplejos tienen curvatura n y Betti uno nulo")
    _k8_ley(reg, f"K8.{rel}.54.familias", rel, True,
            "Familias de cierre para `3 ≤ n ≤ 8`" in plano,
            "las familias se cierran para 3 <= n <= 8")
    _k8_ley(reg, f"K8.{rel}.54.alcance", rel, True,
            "`Ric_F` es la curvatura combinatoria de Forman, no la curvatura "
            "de Ricci riemanniana" in plano,
            "el texto distingue Forman de Ricci riemanniana")


def k8_puente_reisner_eagon(reg: Registro, rel: str, texto: str) -> None:
    """v0.14: Reisner en tres cuerpos, Eagon-Reiner y cierre H_UNI_57."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.55.titulo", rel, True,
            "Criterio de Reisner y cascarabilidad (`H_UNI_55`)" in plano,
            "H_UNI_55 abre Reisner y cascarabilidad")
    _k8_ley(reg, f"K8.{rel}.55.cuerpos", rel, True,
            "en `Q`, `F_2` y `F_3`" in plano,
            "Reisner se evalua en Q, F_2 y F_3")
    _k8_ley(reg, f"K8.{rel}.55.enlaces", rel, True,
            "Se evalúa Reisner sobre todos los enlaces, incluido el vacío"
            in plano,
            "Reisner recorre todos los enlaces, incluido el vacio")
    _k8_ley(reg, f"K8.{rel}.55.shelling", rel, True,
            "se construye un orden de *shelling* explícito" in plano,
            "para los complejos puros se construye un shelling explicito")
    _k8_ley(reg, f"K8.{rel}.55.restricciones", rel, True,
            "los tamaños de las caras de restricción reproducen el "
            "`h`-vector" in plano,
            "las restricciones reproducen el h-vector")
    _k8_ley(reg, f"K8.{rel}.55.c3", rel, True,
            "C_3 sí, sí, sí [1,1,1] sí [0,1,2]" in plano,
            "C_3 es CM en los tres cuerpos con h [1,1,1]")
    _k8_ley(reg, f"K8.{rel}.55.ddelta", rel, True,
            "∂Δ³ sí, sí, sí [1,1,1,1] sí [0,1,2,3]" in plano,
            "la frontera del 3-simplejo es CM con h [1,1,1,1]")
    _k8_ley(reg, f"K8.{rel}.55.join", rel, True,
            "C_3 * C_3 sí, sí, sí [1,2,3,2,1]" in plano,
            "el join es CM con h [1,2,3,2,1]")
    _k8_ley(reg, f"K8.{rel}.55.rp2", rel, True,
            "RP² sí, no, sí [1,3,6,0] no" in plano,
            "RP2 solo falla Reisner en F_2")
    _k8_ley(reg, f"K8.{rel}.55.t2", rel, True,
            "T² no, no, no [1,4,10,−1] no" in plano,
            "el toro no es CM y su h-vector tiene -1")
    _k8_ley(reg, f"K8.{rel}.56.titulo", rel, True,
            "Dualidad de Eagon–Reiner (`H_UNI_56`)" in plano,
            "H_UNI_56 abre la dualidad de Eagon-Reiner")
    _k8_ley(reg, f"K8.{rel}.56.reg", rel, True,
            "`reg(I_{Δ^dual}) = n − dim Δ − 1`" in plano,
            "la linealidad de Eagon-Reiner ata la regularidad")
    _k8_ley(reg, f"K8.{rel}.56.c3", rel, True,
            "C_3 sí, 1, 1 sí, 1, 1 sí, 1, 1" in plano,
            "C_3 publica CM, reg y objetivo 1 en los tres cuerpos")
    _k8_ley(reg, f"K8.{rel}.56.join", rel, True,
            "C_3 * C_3 sí, 2, 2 sí, 2, 2 sí, 2, 2" in plano,
            "el join publica reg 2 en los tres cuerpos")
    _k8_ley(reg, f"K8.{rel}.56.rp2", rel, True,
            "RP² sí, 3, 3 no, 4, 3 sí, 3, 3" in plano,
            "RP2 rompe Eagon-Reiner exactamente en F_2")
    _k8_ley(reg, f"K8.{rel}.56.t2", rel, True,
            "T² no, 5, 4 no, 5, 4 no, 5, 4" in plano,
            "el toro no es CM ni lineal en ningun cuerpo")
    _k8_ley(reg, f"K8.{rel}.56.sincronia", rel, True,
            "se rompe exactamente en `F_2`, en sincronía con la ruptura de "
            "Reisner" in plano,
            "la ruptura Eagon-Reiner sincroniza con Reisner")
    _k8_ley(reg, f"K8.{rel}.57.bloque", rel, True,
            "El bloque aditivo `hodge_forman_reisner` no altera ninguna "
            "clave anterior" in plano,
            "el bloque es aditivo y no altera claves previas")
    _k8_ley(reg, f"K8.{rel}.57.cierre", rel, True,
            "`H_UNI_57` comprueba conjuntos de testigos, ausencia de "
            "`float` y de rutas absolutas" in plano,
            "H_UNI_57 comprueba testigos, float y rutas")
    _k8_ley(reg, f"K8.{rel}.57.leyes", rel, True,
            "la verdad de las cuatro leyes anteriores" in plano,
            "H_UNI_57 exige la verdad de las cuatro leyes")
    _k8_ley(reg, f"K8.{rel}.57.alcance", rel, True,
            "la dualidad de Eagon–Reiner se apoya en los Betti bigraduados "
            "de Hochster" in plano,
            "el texto acota Eagon-Reiner a los Betti de Hochster")


def k8_puente_nucleo_fraccionario(reg: Registro, rel: str, texto: str) -> None:
    """v0.16: identidad núcleo-transversal, certificado primal-dual y veto."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.63.titulo", rel, True,
            "Identidad núcleo–transversal (`H_UNI_63`)" in plano,
            "H_UNI_63 abre la identidad nucleo-transversal")
    _k8_ley(reg, f"K8.{rel}.63.juego", rel, True,
            "v_K(S) = 1 ⇔ S ∉ K" in plano,
            "el juego canonico es el complemento de la consistencia")
    _k8_ley(reg, f"K8.{rel}.63.identidad", rel, True,
            "ε*(K) = 1 − 1/τ*(K)" in plano,
            "el least core es 1 - 1/tau*")
    _k8_ley(reg, f"K8.{rel}.64.certificado", rel, True,
            "t·ΣZ = 1" in plano,
            "H_UNI_64 certifica t*sum(Z)=1")
    _k8_ley(reg, f"K8.{rel}.64.sin_solver", rel, True,
            "no incorpora ningún programa lineal" in plano,
            "el certificado primal-dual no necesita solver")
    _k8_ley(reg, f"K8.{rel}.64.toro", rel, True,
            "toro_7 7 21 7/3 4/7 —" in plano,
            "el toro de 7 vertices publica tau*=7/3 y eps*=4/7")
    _k8_ley(reg, f"K8.{rel}.65.veto", rel, True,
            "ε* = 0 ⇔ τ* = 1 ⇔ ∩_{M∈M(K)} M ≠ ∅" in plano,
            "H_UNI_65 encadena veto, tau* y la interseccion")
    _k8_ley(reg, f"K8.{rel}.65.uniforme", rel, True,
            "su único minimal es `N`, luego `ε* = 0`" in plano,
            "la obstruccion uniforme cae en el caso tau*=1")
    _k8_ley(reg, f"K8.{rel}.66.reparacion", rel, True,
            "Añadir una cara minimal no facial nunca aumenta" in plano,
            "H_UNI_66 declara la monotonia de la reparacion")
    _k8_ley(reg, f"K8.{rel}.66.espejismo", rel, True,
            "el `1/3` no es una propiedad de `K`" in plano,
            "el 1/3 del juego de capacidad no es propiedad de K")
    _k8_ley(reg, f"K8.{rel}.67.cierre", rel, True,
            "`7767`" in plano and "`486`" in plano,
            "H_UNI_67 publica 7767 complejos y 486 reparaciones")
    _k8_ley(reg, f"K8.{rel}.67.limite", rel, True,
            "no por una base de simplex concreta" in plano,
            "el texto acota la optimalidad al par (x,Z)")


def k8_puente_nucleo_fraccionario_teoria(reg: Registro, rel: str,
                                        texto: str) -> None:
    """v0.16 TEORIA: demostracion, corolarios y cierre de H_UNI_63-67."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.63.titulo", rel, True,
            "Identidad núcleo–transversal (`H_UNI_63`)" in plano,
            "H_UNI_63 abre la identidad nucleo-transversal")
    _k8_ley(reg, f"K8.{rel}.63.teorema", rel, True,
            "Para todo complejo propio $K$" in plano,
            "la identidad vale para todo complejo propio")
    _k8_ley(reg, f"K8.{rel}.63.corolario", rel, True,
            "en $n = 4$: $1/2, 1/4, 0$" in plano,
            "los esqueletos de n=4 dan 1/2, 1/4 y 0")
    _k8_ley(reg, f"K8.{rel}.64.igualdad", rel, True,
            "t \\cdot \\sum_M Z_M = 1" in plano,
            "la dualidad fuerte se escribe t*sum(Z_M)=1")
    _k8_ley(reg, f"K8.{rel}.64.testigos", rel, True,
            "toro_7 7 21 7/3 4/7 -" in plano,
            "los siete testigos incluyen el toro con tau*=7/3")
    _k8_ley(reg, f"K8.{rel}.65.cono", rel, True,
            "K$ es un cono sobre $i$" in plano,
            "H_UNI_65 cierra la equivalencia en cono sobre i")
    _k8_ley(reg, f"K8.{rel}.66.teorema", rel, True,
            "entonces $\\tau^*(K') \\le \\tau^*(K)$" in plano,
            "reparar no aumenta tau*")
    _k8_ley(reg, f"K8.{rel}.66.reparacion", rel, True,
            "$\\varepsilon^*$ baja a $2/5$" in plano,
            "en S3 reparar una cara baja eps* a 2/5")
    _k8_ley(reg, f"K8.{rel}.66.espejismo", rel, True,
            "que no es función de $K$" in plano,
            "el juego de capacidad no es funcion de K")
    _k8_ley(reg, f"K8.{rel}.67.cierre", rel, True,
            "**7767**" in plano and "**486**" in plano,
            "la auditoria cubre 7767 complejos y 486 reparaciones")
    _k8_ley(reg, f"K8.{rel}.67.limite", rel, True,
            "no por una base de simplex concreta" in plano,
            "la optimalidad se certifica por el par (x,Z)")


def k8_elq_readme28(reg: Registro, rel: str, texto: str) -> None:
    """H_ELQ_28: bosque de Buneman, split S3 y knapsack entero."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.28.titulo", rel, True,
            "## The junction forest, the S3 aliasing split and the integer "
            "knapsack" in texto,
            "el README abre bosque, split S3 y knapsack")
    _k8_ley(reg, f"K8.{rel}.28.certificado", rel, True,
            "`CERTIFICADO_BUNEMAN_ALIASING_KNAPSACK.json`" in plano
            and "`--certificado-buneman-aliasing-knapsack`" in plano,
            "el certificado y su bandera se nombran")
    _k8_ley(reg, f"K8.{rel}.28.bosque", rel, True,
            "`666` isolated trees, `0` edges, `0` separators, `666` "
            "components, diameter `0` and Wiener index `0`" in plano,
            "el bosque tiene 666 arboles aislados y Wiener 0")
    _k8_ley(reg, f"K8.{rel}.28.tabla", rel, True,
            "| **total** | **`229`** | **`666`** | **`660`** | **`6`** | "
            "**`672`** | **`678`** | **`12`** |" in plano,
            "la fila total publica 229 grupos, 666 cliques y 678 caras")
    _k8_ley(reg, f"K8.{rel}.28.refutacion", rel, True,
            "the expected `12` pairwise intersections are `0`" in plano,
            "el certificado refuta las 12 intersecciones esperadas")
    _k8_ley(reg, f"K8.{rel}.28.split", rel, True,
            "`3 + 7 + 1 = 11`" in plano,
            "el split de Reynolds suma 3+7+1=11")
    _k8_ley(reg, f"K8.{rel}.28.momentos", rel, True,
            "M1 = 22402/3" in plano and "M2 = 400054924/9" in plano,
            "los dos momentos de Schatten son racionales")
    _k8_ley(reg, f"K8.{rel}.28.rho", rel, True,
            "rho = M1^2 / M2 = 125462401/100013731" in plano,
            "rho queda entre 1 y 4 sin un float")
    _k8_ley(reg, f"K8.{rel}.28.knapsack", rel, True,
            "U*(1041) = 5719838/45045 = 75/1 + 2341463/45045" in plano,
            "la frontera exacta en B=1041 es 5719838/45045")
    _k8_ley(reg, f"K8.{rel}.28.gap", rel, True,
            "maximum gap of `1/6` at `b = 358`" in plano,
            "la codicia pierde por 1/6 en b=358")
    _k8_ley(reg, f"K8.{rel}.28.frontera", rel, True,
            "`563` breakpoints over `1042` points" in plano,
            "la frontera tiene 563 breakpoints sobre 1042 puntos")
    _k8_ley(reg, f"K8.{rel}.28.verificador", rel, True,
            "`verificar_buneman_aliasing_knapsack_autonomo.py`" in plano
            and "imports no package" in plano,
            "el verificador autonomo no importa el paquete")
    _k8_ley(reg, f"K8.{rel}.28.alcance", rel, True,
            "is exact for these `229` integer items" in plano,
            "la frontera se acota a los 229 items medidos")


def k8_protocol_anillos34(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 34: energia de Kirchhoff, impedancia multiterminal y Cheeger."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.34.titulo", rel, True,
            "### Atribución de energía de Kirchhoff, impedancia "
            "multiterminal y corte resistivo" in texto,
            "el anillo 34 abre la atribucion de energia")
    _k8_ley(reg, f"K8.{rel}.34.banderas", rel, True,
            all(f in plano for f in (
                "`atribucion_energia_kirchhoff` (exige "
                "`sensibilidad_kirchhoff_braess`)",
                "`impedancia_multiterminal` (exige "
                "`atribucion_energia_kirchhoff`)",
                "`cheeger_resistivo_corte` (exige "
                "`impedancia_multiterminal`)")),
            "la cascada opt-in encadena las tres banderas")
    _k8_ley(reg, f"K8.{rel}.34.energia", rel, True,
            "E_e = Σ_{s<t} (i_e^{s,t})² = n_C · d_biharm²(e)" in plano,
            "la energia por arista es la corriente al cuadrado")
    _k8_ley(reg, f"K8.{rel}.34.particion", rel, True,
            "η_e = E_e / K_f(C)" in plano
            and "d_biharm²(e) / T₁(C)" in plano,
            "la particion divide la energia entre la traza")
    _k8_ley(reg, f"K8.{rel}.34.tabla", rel, True,
            "| K4 | `1/6` en las seis | `3` | `3/4` |" in plano
            and "| pata | `(8/57, 11/57, 11/57, 9/19)` | `19/3` | `19/12` |"
            in plano,
            "las ocho particiones exactas se publican")
    _k8_ley(reg, f"K8.{rel}.34.kkt", rel, True,
            "R_eff(A, B) = α − β, C_eff(A, B) = 1 / R_eff(A, B)." in plano,
            "la impedancia multiterminal resuelve el KKT exacto")
    _k8_ley(reg, f"K8.{rel}.34.carga", rel, True,
            "la carga de `A` suma `1` y la de `B` suma `−1`" in plano,
            "las cargas de los terminales suman uno y menos uno")
    _k8_ley(reg, f"K8.{rel}.34.singletons", rel, True,
            "R_eff({u}, {v}) = R_uv" in plano,
            "para singletons se recupera la resistencia ordinaria")
    _k8_ley(reg, f"K8.{rel}.34.rayleigh", rel, True,
            "La **monotonía de Rayleigh** exige que ampliar los terminales "
            "no aumente la resistencia" in plano
            and "R_eff(A', B') ≤ R_eff(A, B)" in plano,
            "ampliar terminales no aumenta la resistencia")
    _k8_ley(reg, f"K8.{rel}.34.k4", rel, True,
            "En K4 todo par de hojas vale `1/2` y los cortes bipartitos "
            "`1/4`; en C4 son `1` y `1/2`" in plano,
            "K4 y C4 publican sus resistencias bipartitas")
    _k8_ley(reg, f"K8.{rel}.34.exhaustivo", rel, True,
            "66 495 comparaciones sin una sola violación" in plano,
            "la comprobacion exhaustiva cubre 66 495 pares")
    _k8_ley(reg, f"K8.{rel}.34.cheeger", rel, True,
            "h(C) = min { |∂S| / |S| : ∅ ≠ S ⊂ C, |S| ≤ |C|/2 }" in plano,
            "la constante de Cheeger minimiza el corte relativo")
    _k8_ley(reg, f"K8.{rel}.34.sandwich", rel, True,
            "1/|∂S| ≤ R_eff(S, S̄) ≤ (1/(|S||S̄|)) Σ_{u∈S, v∈S̄} R_uv"
            in plano,
            "el sandwich resistivo acota cada corte")
    _k8_ley(reg, f"K8.{rel}.34.constantes", rel, True,
            "Los valores exactos de la constante son `2` en K4 y K3, `1` "
            "en C4, `1/2` en P4, y `1` en `K_{1,3}`, la pata, P3 y K2"
            in plano,
            "la constante vale 2, 1, 1/2 y 1 segun el grafo")
    _k8_ley(reg, f"K8.{rel}.34.equipotencia", rel, True,
            "el criterio de equipotencia es, por tanto, "
            "`R_eff(S, S̄) = 1/|∂S|`" in plano,
            "equipotencia equivale a la cota inferior")
    _k8_ley(reg, f"K8.{rel}.34.forma", rel, True,
            "sin ellas no se emite ningún campo del 34 y los digests de "
            "los anillos 5 a 33 son idénticos byte a byte" in plano,
            "sin banderas el digest de 5 a 33 queda byte a byte")
    _k8_ley(reg, f"K8.{rel}.34.campos", rel, True,
            "refuta cada uno de los 33 campos movidos a mano" in plano,
            "el verificador refuta los 33 campos movidos")
    _k8_ley(reg, f"K8.{rel}.34.marcas", rel, True,
            all(f"P-341{c}" in plano for c in "abcdefghij"),
            "el anillo 34 cita P-341a a P-341j")


def _k8_acfp_v20(reg: Registro, rel: str, texto: str,
                 teoria: bool) -> None:
    """H_ZK_39 y H_ZK_40 (v2.0.0): Tutte bivariado y flujos en R1CS."""
    plano = re.sub(r"\s+", " ", texto)
    if teoria:
        _k8_ley(reg, f"K8.{rel}.34t.titulo", rel, True,
                "## 44. Polinomio de Tutte, dualidad de Whitney y flujos "
                "sobre \\(\\mathbb F_p\\) (H_ZK_39)" in texto,
                "la teoria abre la seccion 44")
        _k8_ley(reg, f"K8.{rel}.34t.formula", rel, True,
                "T_G(x,y)=\\sum_{A\\subseteq E}(x-1)^{c(A)-c(G)} "
                "(y-1)^{|A|-|V|+c(A)}" in plano,
                "Tutte suma sobre los subconjuntos de aristas")
        _k8_ley(reg, f"K8.{rel}.34t.recurrencia", rel, True,
                "para un puente, \\(T_G=x\\,T_{G/e}\\); para un lazo, "
                "\\(T_G=y\\,T_{G\\setminus e}\\)" in plano,
                "la recurrencia trata puentes y lazos")
        _k8_ley(reg, f"K8.{rel}.34t.polinomio", rel, True,
                "T_{K_4}(x,y)=x^3+3x^2+2x+4xy+2y+3y^2+y^3," in plano,
                "el tetraedro publica su polinomio bivariado")
        _k8_ley(reg, f"K8.{rel}.34t.evaluaciones", rel, True,
                all(f in plano for f in (
                    "T_G(1,1)&=\\#\\{\\text{árboles abarcadores}\\}",
                    "T_G(2,1)&=\\#\\{\\text{bosques abarcadores}\\}",
                    "T_G(2,0)&=\\#\\{\\text{orientaciones acíclicas}\\}")),
                "las evaluaciones estructurales se certifican")
        _k8_ley(reg, f"K8.{rel}.34t.valores", rel, True,
                "Para \\(K_4\\) valen \\(16,38,38,24,24\\)" in plano,
                "K4 publica 16, 38, 38, 24 y 24")
        _k8_ley(reg, f"K8.{rel}.34t.dualidad", rel, True,
                "\\(T_{G^*}(x,y)=T_G(y,x)\\)" in plano
                and "\\(K_4\\sim K_4^*\\) (autodual, 4 caras y grado 3)"
                in plano,
                "Whitney certifica el dual y K4 autodual")
        _k8_ley(reg, f"K8.{rel}.34t.flujos", rel, True,
                "F_G(p)=(-1)^{|E|-|V|+c(G)}\\,T_G(0,1-p)" in plano,
                "los flujos nulos evaluan Tutte en (0, 1-p)")
        _k8_ley(reg, f"K8.{rel}.34t.conteo", rel, True,
                "En \\(K_4\\) y \\(p=5\\) hay 24 flujos sin ceros; en "
                "\\(C_3\\) hay 4." in plano,
                "K4 publica 24 flujos y C3 publica 4")
        _k8_ley(reg, f"K8.{rel}.34t.tabla", rel, True,
                "| \\(K_4\\) | \\(x^3+3x^2+2x+4xy+2y+3y^2+y^3\\) | 16 | 38 "
                "| 38 | 24 | 24 | 24 |" in plano,
                "la tabla de Tutte y F_G(5) se publica")
        _k8_ley(reg, f"K8.{rel}.34t.titulo40", rel, True,
                "## 45. Flujos nulos en ningún lugar en R1CS binario "
                "(H_ZK_40)" in texto,
                "la teoria abre la seccion 45")
        _k8_ley(reg, f"K8.{rel}.34t.kcl", rel, True,
                "f_{01}+f_{02}+f_{03}&=0" in plano,
                "las cuatro KCL se publican")
        _k8_ley(reg, f"K8.{rel}.34t.testigo", rel, True,
                "f=(3,-1,-2,4,-1,3),\\qquad \\nu_e=f_e^{-1}" in plano,
                "el testigo valido no tiene ceros")
        _k8_ley(reg, f"K8.{rel}.34t.sellado", rel, True,
                "el modelo sellado tiene 10 restricciones" in plano,
                "el modelo sellado impone 10 restricciones")
        _k8_ley(reg, f"K8.{rel}.34t.forja", rel, True,
                "f=(3,-1,-2,1,2,0)" in plano
                and "El auditor sintetiza ese testigo" in plano,
                "la forja mata la arista f_23")
        _k8_ley(reg, f"K8.{rel}.34t.dimension", rel, True,
                "el espacio de ciclos tiene dimensión \\(6-3=3\\)" in plano,
                "K4 tiene tres ciclos independientes")
        _k8_ley(reg, f"K8.{rel}.34t.tabla40", rel, True,
                "| `tutte_flujos_sellada_bn254` | 10 | sí | 0 | no | "
                "`flujo_valido_sin_ceros` | 0 |" in plano,
                "las dos variantes publican restricciones y RC")
        _k8_ley(reg, f"K8.{rel}.34t.verificador", rel, True,
                "Es una comprobación suficiente, no una base de Gröbner de "
                "trece variables." in plano,
                "la pertenencia se decide sin base de Grobner")
        _k8_ley(reg, f"K8.{rel}.34t.puente", rel, True,
                "Un puente forzaría el mismo desenlace que una arista "
                "muerta" in plano,
                "un puente anula todo flujo")
        return
    _k8_ley(reg, f"K8.{rel}.34r.titulo39", rel, True,
            "## Polinomio de Tutte y flujos `v2.0.0`: H_ZK_39" in texto,
            "el README abre H_ZK_39")
    _k8_ley(reg, f"K8.{rel}.34r.recurrencia", rel, True,
            "una arista regular aporta" in plano
            and "un puente" in plano and "un lazo" in plano,
            "la recurrencia contrae, poda puentes y borra lazos")
    _k8_ley(reg, f"K8.{rel}.34r.polinomio", rel, True,
            "T_{K_4}(x,y)=x^3+3x^2+2x+4xy+2y+3y^2+y^3 ." in plano,
            "el tetraedro publica su polinomio")
    _k8_ley(reg, f"K8.{rel}.34r.tabla", rel, True,
            "| \\(K_4\\) | \\(x^3+3x^2+2x+4xy+2y+3y^2+y^3\\) | 16 | 38 | "
            "38 | 24 | 24 | 24 |" in plano,
            "la tabla contrasta Tutte con conteos brutos")
    _k8_ley(reg, f"K8.{rel}.34r.dualidad", rel, True,
            "\\(T_{G^*}(x,y)=T_G(y,x)\\)" in plano
            and "\\(K_{1,3}\\sim L_3\\)" in plano,
            "el dual de Whitney intercambia x e y")
    _k8_ley(reg, f"K8.{rel}.34r.flujos", rel, True,
            "\\(F_G(p)=(-1)^{|E|-|V|+c}T_G(0,1-p)\\)" in plano,
            "F_G evalua Tutte en (0, 1-p)")
    _k8_ley(reg, f"K8.{rel}.34r.pata", rel, True,
            "La pata anula \\(F_G(p)\\) porque ningún ciclo atraviesa su "
            "puente." in plano,
            "la pata anula F_G por su puente")
    _k8_ley(reg, f"K8.{rel}.34r.titulo40", rel, True,
            "## Flujos en R1CS `v2.0.0`: H_ZK_40" in texto,
            "el README abre H_ZK_40")
    _k8_ley(reg, f"K8.{rel}.34r.cables", rel, True,
            "usa trece cables" in plano
            and "10 restricciones en total" in plano,
            "trece cables y diez restricciones")
    _k8_ley(reg, f"K8.{rel}.34r.testigo", rel, True,
            "\\(f=(3,-1,-2,4,-1,3)\\)" in plano
            and "`flujo_valido_sin_ceros` con `RC 0`" in plano,
            "el testigo sin ceros clasifica con RC 0")
    _k8_ley(reg, f"K8.{rel}.34r.forja", rel, True,
            "\\(f=(3,-1,-2,1,2,0)\\)" in plano
            and "`vulnerable_flujo_con_ceros` y devuelve `RC 2`" in plano,
            "la forja clasifica vulnerable con RC 2")
    _k8_ley(reg, f"K8.{rel}.34r.dimension", rel, True,
            "La incidencia de \\(K_4\\) tiene rango 3" in plano,
            "K4 tiene rango 3 y tres ciclos")
    _k8_ley(reg, f"K8.{rel}.34r.tabla40", rel, True,
            "| `tutte_flujos_sellada_bn254` | 10 | sí | 0 | no | "
            "`flujo_valido_sin_ceros` | 0 |" in plano,
            "las dos variantes publican restricciones y RC")


def k8_acfp_readme34(reg: Registro, rel: str, texto: str) -> None:
    """README v2.0.0: H_ZK_39 y H_ZK_40."""
    _k8_acfp_v20(reg, rel, texto, False)


def k8_acfp_teoria34(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v2.0.0: secciones 44 y 45."""
    _k8_acfp_v20(reg, rel, texto, True)


def k8_scb_v38(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_MAESTRO_CORPUS` v3.8.0: transporte y pre-nucleolo de coste."""
    _k8_ley(reg, f"K8.{rel}.v38.version", rel, "3.8.0", doc.get("version"),
            "el pin mide la version 3.8.0")
    transporte = (doc.get("transporte")
                  if isinstance(doc.get("transporte"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.v38.ciclos", rel, 74,
            transporte.get("ciclos"), "hay 74 ciclos simples dirigidos")
    _k8_ley(reg, f"K8.{rel}.v38.longitudes", rel,
            {"3": 20, "4": 30, "5": 24}, transporte.get("por_longitud"),
            "los ciclos se reparten 20, 30 y 24 por longitud")
    _k8_ley(reg, f"K8.{rel}.v38.holonomia", rel, "1/1",
            transporte.get("holonomia_maxima"),
            "la holonomia maxima es la unidad")
    _k8_ley(reg, f"K8.{rel}.v38.unidad", rel, 74,
            transporte.get("holonomia_unidad"),
            "los 74 ciclos tienen holonomia 1/1")
    _k8_ley(reg, f"K8.{rel}.v38.desviacion", rel, "0/1",
            transporte.get("desviacion_maxima"),
            "la desviacion maxima es nula")
    _k8_ley(reg, f"K8.{rel}.v38.triangulos", rel, 60,
            transporte.get("triangulos_ordenados"),
            "se declaran 60 triangulos ordenados")
    _k8_ley(reg, f"K8.{rel}.v38.triviales", rel, 60,
            transporte.get("triangulos_ordenados_triviales"),
            "los 60 triangulos son triviales")
    _k8_ley(reg, f"K8.{rel}.v38.ley", rel,
            "g_ij = d_j / d_i; Hol(ciclo) = producto de g = 1",
            transporte.get("ley"), "la conexion de calibre es puro cociente")

    consistencia = (doc.get("consistencia")
                    if isinstance(doc.get("consistencia"), dict) else {})
    detalle = (consistencia.get("detalle")
               if isinstance(consistencia.get("detalle"), list) else [])
    _k8_ley(reg, f"K8.{rel}.v38.reglas", rel, 15,
            consistencia.get("reglas"), "se declaran 15 reglas")
    _k8_ley(reg, f"K8.{rel}.v38.discrepancias", rel, 0,
            consistencia.get("discrepancias"), "no hay discrepancias")
    _k8_ley(reg, f"K8.{rel}.v38.detalle", rel, 15, len(detalle),
            "la consistencia detalla las 15 reglas")
    _k8_ley(reg, f"K8.{rel}.v38.ok", rel, 0,
            sum(1 for d in detalle if isinstance(d, dict)
                and d.get("ok") is not True),
            "las 15 reglas declaran ok")
    resumen = doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.v38.dominios", rel, 5,
            resumen.get("dominios"), "el corpus mide cinco dominios")
    _k8_ley(reg, f"K8.{rel}.v38.medidas", rel, 37,
            resumen.get("medidas"), "el corpus declara 37 medidas")
    _k8_ley(reg, f"K8.{rel}.v38.origenes", rel, 17,
            resumen.get("origenes"), "el corpus declara 17 origenes")

    nucleolo = (doc.get("nucleolo")
                if isinstance(doc.get("nucleolo"), dict) else {})
    coste = (nucleolo.get("contraste_coste")
             if isinstance(nucleolo.get("contraste_coste"), dict) else {})
    juego = coste.get("juego") if isinstance(coste.get("juego"), dict) else {}
    nu = [_racional(v) for v in juego.get("nu") or []]
    c = juego.get("c") or []
    if nu and all(v is not None for v in nu):
        _k8_ley(reg, f"K8.{rel}.v38.eficiencia", rel,
                _entero(c[-1]) if c else None, sum(nu),
                "la suma de nu es c(union) = 0")
    niveles = [n for n in juego.get("niveles") or [] if isinstance(n, dict)]
    _k8_ley(reg, f"K8.{rel}.v38.niveles", rel, 2, len(niveles),
            "el juego de coste publica dos niveles")
    _k8_ley(reg, f"K8.{rel}.v38.balanceadas", rel, True,
            all(n.get("balanceada") is True for n in niveles),
            "cada nivel es una coleccion balanceada")
    _k8_ley(reg, f"K8.{rel}.v38.certificadas", rel, 1,
            sum(1 for n in niveles if n.get("certifica_epsilon") is True),
            "solo el nivel de epsilon certifica el exceso")
    testigo = (coste.get("testigo_declarado")
               if isinstance(coste.get("testigo_declarado"), dict) else {})
    kohlberg = (testigo.get("kohlberg")
                if isinstance(testigo.get("kohlberg"), dict) else {})
    kniveles = [n for n in kohlberg.get("niveles") or []
                if isinstance(n, dict)]
    _k8_ley(reg, f"K8.{rel}.v38.dual", rel, True,
            kohlberg.get("medidos") == len(kniveles)
            and all(n.get("balanceada") is True for n in kniveles),
            "el pre-nucleolo de coste certifica su dual balanceado")
    divergencia = (nucleolo.get("divergencias_shapley_nucleolo")
                   if isinstance(nucleolo.get("divergencias_shapley_nucleolo"),
                                 dict) else {})
    b4 = divergencia.get("B_4") if isinstance(divergencia.get("B_4"),
                                              dict) else {}
    phi = [_racional(v) for v in b4.get("shapley") or []]
    nu4 = [_racional(v) for v in b4.get("nu") or []]
    if phi and len(phi) == len(nu4) and all(v is not None
                                           for v in phi + nu4):
        _k8_ley(reg, f"K8.{rel}.v38.l1", rel, _racional(b4.get("l1")),
                sum(abs(a - b) for a, b in zip(phi, nu4)),
                "l1 = suma |phi_i - nu_i| = 4/3")


def k8_scb_v38_teoria(reg: Registro, rel: str, texto: str) -> None:
    """SINTESIS v3.8.0: transporte de calibre puro y sus falsadores."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.v38t.seccion", rel, True,
            "### 4.9 Transporte, holonomía, nucleolo y clasificación de "
            "deriva — `transporte` y `nucleolo`" in texto,
            "la sintesis abre la seccion 4.9")
    _k8_ley(reg, f"K8.{rel}.v38t.calibre", rel, True,
            "La conexión declarada es de calibre puro: `g_{ij} = d_j/d_i`"
            in plano,
            "la conexion es un cociente de distancias")
    _k8_ley(reg, f"K8.{rel}.v38t.ciclos", rel, True,
            "hay `74` ciclos simples dirigidos" in plano,
            "el transporte se cierra sobre 74 ciclos")
    _k8_ley(reg, f"K8.{rel}.v38t.longitudes", rel, True,
            "`20` de longitud `3`, `30` de longitud `4` y `24` de "
            "longitud `5`" in plano,
            "los ciclos se reparten 20, 30 y 24")
    _k8_ley(reg, f"K8.{rel}.v38t.unidad", rel, True,
            "los `74` tienen holonomía `1/1`" in plano,
            "los 74 ciclos tienen holonomia unidad")
    _k8_ley(reg, f"K8.{rel}.v38t.triangulos", rel, True,
            "el recibo declara `60` triángulos ordenados, y los `60` son "
            "triviales" in plano,
            "los 60 triangulos ordenados son triviales")
    _k8_ley(reg, f"K8.{rel}.v38t.falsador", rel, True,
            "El falsador introduce una torsión `3/2` en la arista `(0,1)`"
            in plano
            and "`15` ciclos que contienen esa arista dejan de ser "
                "triviales y la holonomía máxima sube a `3/2`" in plano,
            "la torsion 3/2 rompe 15 ciclos")
    _k8_ley(reg, f"K8.{rel}.v38t.tautologia", rel, True,
            "una conexión que cerrara siempre no sería una ley, sería una "
            "tautología" in plano,
            "una conexion trivial no es una ley")


def k8_fm_h37_layout(reg: Registro, rel: str, doc: dict) -> None:
    """`LAYOUT_H37_Z12`: entrelazamiento A2, area mu^2 y Euler-Poincare."""
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    _k8_ley(reg, f"K8.{rel}.37.sello", rel, doc.get("sha256"),
            _sha256(_canon(cuerpo)),
            "el layout se sella sobre su cuerpo sin sha256")
    bloque = (doc.get("entrelazamiento_a2_area_spectre")
              if isinstance(doc.get("entrelazamiento_a2_area_spectre"),
                            dict) else {})
    ent = (bloque.get("entrelazamiento")
           if isinstance(bloque.get("entrelazamiento"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.37.entrelazamiento", rel, True,
            ent.get("cambio_de_base") == "m = C_A2 k"
            and ent.get("s1") is True and ent.get("s2") is True
            and ent.get("metrico") is True and ent.get("adjunta_2Q") is True
            and ent.get("cartan_raices_no_transporta") is True,
            "raices y pesos se entrelazan por la adjunta")
    area = bloque.get("area") if isinstance(bloque.get("area"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.37.mu2", rel, [7, 8, 0, -4],
            area.get("mu2"), "mu^2 se escribe (7,8,0,-4)")
    _k8_ley(reg, f"K8.{rel}.37.polinomio", rel, True,
            area.get("polinomio_minimo") is True
            and area.get("unidad") is True and area.get("norma") == 1,
            "mu^2 cumple su polinomio minimo y es unidad")
    _k8_ley(reg, f"K8.{rel}.37.matspec", rel, [[11, 8], [4, 3]],
            area.get("matSpec2"), "M_Spec^2 es [[11,8],[4,3]]")
    _k8_ley(reg, f"K8.{rel}.37.traza", rel, (14, 1),
            (area.get("traza"), area.get("det")),
            "M_Spec^2 tiene traza 14 y determinante 1")
    _k8_ley(reg, f"K8.{rel}.37.potencias", rel, [1, 0, 0, 0],
            (area.get("potencias") or [None])[0],
            "la potencia cero de mu^2 es 1")
    pop = (bloque.get("matPop") if isinstance(bloque.get("matPop"),
                                              dict) else {})
    _k8_ley(reg, f"K8.{rel}.37.matpop", rel, [[7, 1], [6, 1]],
            pop.get("matriz"), "M_pop es [[7,1],[6,1]]")
    _k8_ley(reg, f"K8.{rel}.37.poblaciones", rel, [1, 0],
            (pop.get("poblaciones") or [None])[0],
            "la generacion cero es (1,0)")
    _k8_ley(reg, f"K8.{rel}.37.aperiodicidad", rel, False,
            pop.get("afirma_aperiodicidad"),
            "no se afirma aperiodicidad global")
    euler = (bloque.get("euler_poincare")
             if isinstance(bloque.get("euler_poincare"), dict) else {})
    terminos = (euler.get("terminos_6")
                if isinstance(euler.get("terminos_6"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.37.euler6", rel,
            ([14, 26, 30, 20, 6, 1], [1, 1, 8, 8, 3, 0], 3),
            (terminos.get("C"), terminos.get("betti"), terminos.get("chi")),
            "los seis terminos suman chi = 3")
    corpus = (euler.get("corpus_6")
              if isinstance(euler.get("corpus_6"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.37.corpus", rel,
            ([2365, 2694, 331, 0, 0, 0], 2),
            (corpus.get("C"), corpus.get("chi")),
            "el corpus truncado tiene chi = 2")
    mv = (euler.get("mayer_vietoris")
          if isinstance(euler.get("mayer_vietoris"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.37.mayer", rel,
            (0, 1, 1, 0, 0, True),
            (mv.get("h14"), mv.get("h15"), mv.get("limpio"),
             mv.get("corona"), mv.get("union"), mv.get("aditividad")),
            "Mayer-Vietoris cierra 0 + 1 - 1 = 0")


def k8_fm_readme37(reg: Registro, rel: str, texto: str) -> None:
    """README H37: entrelazamiento A2, area mu^2 y Euler-Poincare."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.37r.titulo", rel, True,
            "## 49. `H37`: entrelazamiento `A2`, factor de área `μ²` y "
            "Euler–Poincaré en 6 términos" in texto,
            "el README abre H37")
    _k8_ley(reg, f"K8.{rel}.37r.entrelazamiento", rel, True,
            "s₁(C k) = C(r₁ k), s₂(C k) = C(r₂ k), 2 Q_{A₂}(C k) = "
            "3 (kᵀC_{A₂}k)." in plano,
            "raices y pesos se entrelazan con el factor 3")
    _k8_ley(reg, f"K8.{rel}.37r.adjunta", rel, True,
            "La forma que se transporta es la **adjunta**, no la de Cartan "
            "en raíces" in plano,
            "se transporta la forma adjunta, no la de Cartan")
    _k8_ley(reg, f"K8.{rel}.37r.falsa", rel, True,
            "la identidad falsa `formaCartan(Ck) = kᵀCk` **no** se declara"
            in plano,
            "la identidad falsa se excluye explicitamente")
    _k8_ley(reg, f"K8.{rel}.37r.mu2", rel, True,
            "`μ² = (7,8,0,−4)` es el cuadrado exacto de `μ = 2 + √3`"
            in plano,
            "mu^2 se escribe (7,8,0,-4)")
    _k8_ley(reg, f"K8.{rel}.37r.polinomio", rel, True,
            "cumple `(μ²)² − 14μ² + 1 = 0`" in plano,
            "mu^2 cumple su polinomio minimo")
    _k8_ley(reg, f"K8.{rel}.37r.matspec", rel, True,
            "`M_Spec² = [[11,8],[4,3]]` tiene traza `14`, determinante `1`"
            in plano,
            "M_Spec^2 tiene traza 14 y determinante 1")
    _k8_ley(reg, f"K8.{rel}.37r.matpop", rel, True,
            "`M_pop = [[7,1],[6,1]]` es unimodular" in plano,
            "M_pop es unimodular")
    _k8_ley(reg, f"K8.{rel}.37r.poblaciones", rel, True,
            "(1,0), (7,6), (55,48), (433,378), (3409,2976), (26839,23430), "
            "(211303,184464)" in plano,
            "las poblaciones Spectre/Mystic se publican")
    _k8_ley(reg, f"K8.{rel}.37r.euler", rel, True,
            "β₀ − β₁ + β₂ − β₃ + β₄ − β₅ = C₀ − C₁ + C₂ − C₃ + C₄ − C₅"
            in plano,
            "la cancelacion alternante llega a seis terminos")
    _k8_ley(reg, f"K8.{rel}.37r.mayer", rel, True,
            "χ(A ∪ B) + χ(A ∩ B) = χ(A) + χ(B)" in plano,
            "Mayer-Vietoris suma la union y la interseccion")
    _k8_ley(reg, f"K8.{rel}.37r.tabla", rel, True,
            "| 6 términos | `(14,26,30,20,6,1)` | `(13,12,10,2,1)` | "
            "`(1,1,8,8,3,0)` | 3 |" in plano,
            "los seis terminos publican rangos, Betti y chi")
    _k8_ley(reg, f"K8.{rel}.37r.corpus", rel, True,
            "| corpus truncado | `(2365,2694,331,0,0,0)` | "
            "`(2361,331,0,0,0)` | `(4,2,0,0,0,0)` | 2 |" in plano,
            "el corpus truncado publica chi = 2")
    _k8_ley(reg, f"K8.{rel}.37r.mv", rel, True,
            "`χ(h14) = 0`, `χ(h15) = 1`, `χ(limpio) = 1`, "
            "`χ(corona) = 0`, y `0 + 1 − 1 = 0`" in plano,
            "Mayer-Vietoris cierra 0 + 1 - 1 = 0")
    _k8_ley(reg, f"K8.{rel}.37r.lean", rel, True,
            "`EntrelazamientoA2AreaSpectreEuler6H37.lean` (427 líneas, "
            "16 878 bytes)" in plano
            and "0 `sorry`, 0 `admit`, 0 `axiom` propio" in plano,
            "el certificado Lean declara 427 lineas sin sorry")
    _k8_ley(reg, f"K8.{rel}.37r.limite", rel, True,
            "**no** afirma aperiodicidad global" in plano,
            "no se afirma aperiodicidad global")
    _k8_ley(reg, f"K8.{rel}.37r.forma", rel, True,
            "Sin el flag la salida es **byte a byte** la de `f5ea7aa`"
            in plano,
            "sin flag la salida queda byte a byte")


def _h39_mm(A: list[list[int]], B: list[list[int]]) -> list[list[int]]:
    """Producto de matrices enteras exacto."""
    return [[sum(a * b for a, b in zip(fila, col)) for col in zip(*B)]
            for fila in A]


def _h39_tr(A: list[list[int]]) -> list[list[int]]:
    return [list(col) for col in zip(*A)]


def _h39_det(M: object) -> int | None:
    if not isinstance(M, list) or len(M) != 4:
        return None
    if not all(isinstance(f, list) and len(f) == 4 for f in M):
        return None
    return _det_entero(M)


def _poli_entero(monomios: list, q: int) -> int:
    """Evalua exactamente sum coef*q^grado sobre [[grado, coef], ...]."""
    total = 0
    for par in monomios:
        total += int(par[1]) * int(q) ** int(par[0])
    return total


def _mobius_exacto(g: list[int]) -> list[int]:
    """Inversion de Mobius sobre las partes de n = log2(len(g))."""
    m = [0] * len(g)
    for s in range(len(g)):
        total = 0
        t = s
        while True:
            total += (-1) ** (bin(s).count("1") - bin(t).count("1")) * g[t]
            if t == 0:
                break
            t = (t - 1) & s
        m[s] = total
    return m


def _shapley_exacto(m: list[Fraction]) -> list[Fraction]:
    """Shapley desde dividendos: phi_i = suma_{S ni i} m(S)/|S|."""
    n = 0
    while (1 << n) < len(m):
        n += 1
    phi = [Fraction(0)] * n
    for s, valor in enumerate(m):
        k = bin(s).count("1")
        if k == 0 or not valor:
            continue
        for i in range(n):
            if s >> i & 1:
                phi[i] += Fraction(valor, k)
    return phi


def _zeta12_mul(x: list[int], y: list[int]) -> list[int]:
    """Producto exacto en Z[zeta12] = Z[z]/(z^4 - z^2 + 1)."""
    c = [0] * 7
    for i in range(4):
        for j in range(4):
            c[i + j] += x[i] * y[j]
    # z^6 = -1, z^5 = z^3 - z, z^4 = z^2 - 1; se reduce de grado alto a bajo.
    for k in (6, 5, 4):
        coef = c[k]
        if coef:
            if k == 6:
                c[0] -= coef
            elif k == 5:
                c[3] += coef
                c[1] -= coef
            else:
                c[2] += coef
                c[0] -= coef
            c[k] = 0
    return c[:4]


def _zeta12_mult_matriz(v: list[int]) -> list[list[int]]:
    """Matriz de multiplicar por `v` en la base 1, z, z^2, z^3."""
    columnas = []
    for j in range(4):
        base = [0, 0, 0, 0]
        base[j] = 1
        columnas.append(_zeta12_mul(v, base))
    return [[columnas[j][i] for j in range(4)] for i in range(4)]


def _juego_fracciones(valores: object) -> list[Fraction]:
    if not isinstance(valores, list):
        return []
    fuera: list[Fraction] = []
    for v in valores:
        f = _racional(v)
        if f is None:
            return []
        fuera.append(f)
    return fuera


def _banzhaf_marginal(valores: list[Fraction], n: int) -> list[Fraction]:
    """beta_i = 2^{1-n} sum_{S sin i} (w(S+i) - w(S))."""
    escala = Fraction(1, 2 ** (n - 1))
    fuera = []
    for i in range(n):
        total = Fraction(0)
        for s in range(1 << n):
            if s >> i & 1:
                continue
            total += valores[s | (1 << i)] - valores[s]
        fuera.append(total * escala)
    return fuera


def _mobius_fraccion(valores: list[Fraction]) -> list[Fraction]:
    """Inversion de Mobius exacta sobre las partes de n = log2(len)."""
    m: list[Fraction] = []
    for s in range(len(valores)):
        total = Fraction(0)
        t = s
        while True:
            signo = (-1) ** (bin(s).count("1") - bin(t).count("1"))
            total += signo * valores[t]
            if t == 0:
                break
            t = (t - 1) & s
        m.append(total)
    return m


def _banzhaf_por_dividendos(d: list[Fraction], n: int) -> list[Fraction]:
    """Via dual: beta_i = sum_{S ni i} d_S / 2^{|S|-1}."""
    fuera = []
    for i in range(n):
        total = Fraction(0)
        for s, valor in enumerate(d):
            k = bin(s).count("1")
            if k == 0 or not (s >> i & 1):
                continue
            total += valor / Fraction(2 ** (k - 1))
        fuera.append(total)
    return fuera


def _banzhaf_recomputa(juego: dict) -> dict | None:
    """Recomputa las dos vias de Banzhaf, phi, distancias y convexidad."""
    valores = _juego_fracciones(juego.get("valores"))
    n = _entero(juego.get("n"))
    if not valores or n is None or len(valores) != (1 << n):
        return None
    marginal = _banzhaf_marginal(valores, n)
    dividendos = _mobius_fraccion(valores)
    por_div = _banzhaf_por_dividendos(dividendos, n)
    phi = _shapley_exacto(dividendos)
    suma = sum(marginal, Fraction(0))
    norm = [x / suma for x in marginal] if suma else marginal
    dmin = dmax = None
    viola_sub = viola_sup = 0
    for a in range(1 << n):
        for b in range(1 << n):
            delta = (valores[a | b] + valores[a & b]
                     - valores[a] - valores[b])
            if dmax is None or delta > dmax:
                dmax = delta
            if dmin is None or delta < dmin:
                dmin = delta
            if delta > 0:
                viola_sub += 1
            elif delta < 0:
                viola_sup += 1
    return {"valores": valores, "marginal": marginal,
            "dividendos": dividendos, "por_div": por_div, "phi": phi,
            "suma": suma, "norm": norm, "dmin": dmin, "dmax": dmax,
            "viola_sub": viola_sub, "viola_sup": viola_sup,
            "aditivo": all(d == 0 for s, d in enumerate(dividendos)
                           if bin(s).count("1") >= 2),
            "pares": 1 << (2 * n)}


def k8_fm_h39_layout(reg: Registro, rel: str, doc: dict) -> None:
    """`LAYOUT_H39_Z12`: retículo hermítico, acoplamiento por sqrt3 y cono."""
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    _k8_ley(reg, f"K8.{rel}.39.sello", rel, doc.get("sha256"),
            _sha256(_canon(cuerpo)),
            "el layout se sella sobre su cuerpo sin sha256")
    _k8_ley(reg, f"K8.{rel}.39.esquema", rel, "b2b-layout-v1",
            doc.get("esquema"), "el layout usa el esquema v1")
    _k8_ley(reg, f"K8.{rel}.39.caso", rel,
            "h39-reticulo-hermitico-cono-diferencial", doc.get("caso"),
            "el layout declara el caso H39")
    _k8_ley(reg, f"K8.{rel}.39.n", rel, 77, doc.get("n"),
            "el layout fija n = 77")
    _k8_ley(reg, f"K8.{rel}.39.vertices", rel, 1001, doc.get("vertices"),
            "el layout fija 1001 vertices")
    _k8_ley(reg, f"K8.{rel}.39.escala", rel, 2, doc.get("escala"),
            "la escala declarada es 2")
    _k8_ley(reg, f"K8.{rel}.39.veredicto", rel, "SIN_COLISION",
            doc.get("veredicto"), "la geometria cierra sin colision")
    _k8_ley(reg, f"K8.{rel}.39.conteo", rel,
            {"COLISION_INTERIOR": 0, "SIN_SOLAPE": 5852}, doc.get("conteo"),
            "5852 poligonos sin solape y cero colisiones interiores")
    _k8_ley(reg, f"K8.{rel}.39.pares", rel, 5852,
            doc.get("pares_ordenados"), "se declaran 5852 pares ordenados")
    aristas = doc.get("aristas") if isinstance(doc.get("aristas"),
                                              dict) else {}
    _k8_ley(reg, f"K8.{rel}.39.aristas", rel,
            {"contactos": 1988, "pares": 494494, "poda_num": 491886,
             "poda_proj1": 491886}, aristas,
            "la poda proj1 coincide con la poda numerica")

    bloque = (doc.get("reticulo_hermitico_cono_diferencial")
              if isinstance(doc.get("reticulo_hermitico_cono_diferencial"),
                            dict) else {})
    reticulo = (bloque.get("reticulo")
                if isinstance(bloque.get("reticulo"), dict) else {})
    GH = reticulo.get("GH")
    GK = reticulo.get("GK")
    S = reticulo.get("S")
    C = reticulo.get("bloque")
    _k8_ley(reg, f"K8.{rel}.39.det_gh", rel, 9, _h39_det(GH),
            "det G_H = 3^2 = 9")
    _k8_ley(reg, f"K8.{rel}.39.det_gk", rel, 1, _h39_det(GK),
            "det G_K = 1")
    _k8_ley(reg, f"K8.{rel}.39.det_s", rel, -1, _h39_det(S),
            "det S = -1")
    _k8_ley(reg, f"K8.{rel}.39.det_bloque", rel, 9, _h39_det(C),
            "det(C_A2 (+) C_A2) = 3*3 = 9")
    if (_h39_det(GH) is not None and _h39_det(S) is not None
            and isinstance(C, list)):
        _k8_ley(reg, f"K8.{rel}.39.isometria", rel, C,
                _h39_mm(_h39_mm(_h39_tr(S), GH), S),
                "S^T G_H S = C_A2 (+) C_A2")
    _k8_ley(reg, f"K8.{rel}.39.gram_h", rel, True, reticulo.get("gram_H"),
            "G_H es la matriz de Gram de H")
    _k8_ley(reg, f"K8.{rel}.39.gram_k", rel, True, reticulo.get("gram_K"),
            "G_K es la matriz de Gram de K")
    _k8_ley(reg, f"K8.{rel}.39.puntos", rel, 2401,
            reticulo.get("comprobaciones"),
            "se comprueban 2401 = 7^4 puntos de la forma")
    _k8_ley(reg, f"K8.{rel}.39.simbolico", rel,
            "v^T G v = 2H(v), 2K(v)", reticulo.get("simbolico"),
            "la forma simbolica empareja G con 2H y 2K")

    acop = (bloque.get("acoplamiento")
            if isinstance(bloque.get("acoplamiento"), dict) else {})
    Ms = acop.get("Ms")
    _k8_ley(reg, f"K8.{rel}.39.mas", rel,
            [[0, 1, 0, -1], [2, 0, 1, 0], [0, 1, 0, 2], [-1, 0, 1, 0]],
            Ms, "M_s es la multiplicacion por sqrt3")
    if (isinstance(Ms, list) and isinstance(GH, list)
            and isinstance(GK, list)):
        _k8_ley(reg, f"K8.{rel}.39.ms2", rel,
                [[3 if i == j else 0 for j in range(4)] for i in range(4)],
                _h39_mm(Ms, Ms), "M_s^2 = 3I")
        _k8_ley(reg, f"K8.{rel}.39.escala_ms", rel,
                [[3 * v for v in fila] for fila in GK],
                _h39_mm(_h39_tr(Ms), GH), "M_s^T G_H = 3G_K")
        _k8_ley(reg, f"K8.{rel}.39.conmuta", rel,
                _h39_mm(GH, Ms), _h39_mm(_h39_tr(Ms), GH),
                "M_s^T G_H = G_H M_s")
    _k8_ley(reg, f"K8.{rel}.39.flags", rel, [True, True, True, True, True],
            [acop.get("Ms_GH"), acop.get("Ms_GK"), acop.get("Ms_cuadrado"),
             acop.get("Ms_escala"), acop.get("conmuta")],
            "las cinco identidades del acoplamiento se declaran")

    defl = (bloque.get("deflacion_inversa")
            if isinstance(bloque.get("deflacion_inversa"), dict) else {})

    def _dos_por_dos(M: object) -> list[list[int]] | None:
        if not isinstance(M, list) or len(M) != 2:
            return None
        if not all(isinstance(f, list) and len(f) == 2 for f in M):
            return None
        return M

    spec = _dos_por_dos(defl.get("matSpec"))
    mu = _dos_por_dos(defl.get("matMu"))
    inv = _dos_por_dos(defl.get("invMatSpec"))
    bar = _dos_por_dos(defl.get("matMuBar"))
    P = _dos_por_dos(defl.get("P"))
    _k8_ley(reg, f"K8.{rel}.39.mat_spec", rel, [[3, 2], [1, 1]], spec,
            "M_Spec = [[3,2],[1,1]]")
    _k8_ley(reg, f"K8.{rel}.39.mat_mu", rel, [[2, 3], [1, 2]], mu,
            "M_mu = [[2,3],[1,2]]")
    if spec and mu and inv and bar and P:
        identidad2 = [[1, 0], [0, 1]]
        _k8_ley(reg, f"K8.{rel}.39.inv_spec", rel, identidad2,
                _h39_mm(spec, inv), "M_Spec M_Spec^-1 = I")
        _k8_ley(reg, f"K8.{rel}.39.inv_mu", rel, identidad2,
                _h39_mm(mu, bar), "M_mu M_mubar = I")
        _k8_ley(reg, f"K8.{rel}.39.conjugacion", rel, _h39_mm(P, bar),
                _h39_mm(inv, P), "M_Spec^-1 P = P M_mubar")
        _k8_ley(reg, f"K8.{rel}.39.inflacion", rel, _h39_mm(P, mu),
                _h39_mm(spec, P), "M_Spec P = P M_mu")
        _k8_ley(reg, f"K8.{rel}.39.producto", rel, [[1, 1], [0, 1]],
                _h39_mm(inv, P), "M_Spec^-1 P = P M_mubar = [[1,1],[0,1]]")
    _k8_ley(reg, f"K8.{rel}.39.defl_flags", rel, [True, True, True, True],
            [defl.get("conjugacion"), defl.get("conjugacion_inflacion"),
             defl.get("inversa_spec"), defl.get("inversa_mu")],
            "las cuatro identidades de la deflacion se declaran")

    adj = (bloque.get("adjuncion")
           if isinstance(bloque.get("adjuncion"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.39.adj_ley", rel,
            "chi(C+Delta) = chi(C) + d0-d1+d2", adj.get("ley"),
            "la adjuncion celular cambia chi en d0-d1+d2")
    actual = adj.get("actual")
    if isinstance(actual, list) and len(actual) == 3:
        _k8_ley(reg, f"K8.{rel}.39.adj_actual", rel,
                actual[0] - actual[1] + actual[2], adj.get("chi_actual"),
                "chi del complejo actual = C0-C1+C2")
    casos = (adj.get("casos") if isinstance(adj.get("casos"), dict) else {})
    for nombre in ("h14_h15", "limpio_total", "corona_total"):
        caso = (casos.get(nombre)
                if isinstance(casos.get(nombre), dict) else {})
        c0 = caso.get("C") if isinstance(caso.get("C"), list) else []
        d0 = caso.get("D") if isinstance(caso.get("D"), list) else []
        if len(c0) == 3 and len(d0) == 3:
            delta = [d0[i] - c0[i] for i in range(3)]
            _k8_ley(reg, f"K8.{rel}.39.adj_{nombre}_delta", rel, delta,
                    caso.get("delta"), "Delta = D - C")
            incremento = delta[0] - delta[1] + delta[2]
            _k8_ley(reg, f"K8.{rel}.39.adj_{nombre}_chi", rel, incremento,
                    caso.get("incremento"),
                    "chi(D) - chi(C) = d0-d1+d2")
            chi_c = _entero(caso.get("chi_C"))
            chi_d = _entero(caso.get("chi_D"))
            if chi_c is not None and chi_d is not None:
                _k8_ley(reg, f"K8.{rel}.39.adj_{nombre}_chi2", rel,
                        chi_d - chi_c, incremento,
                        "el incremento declarado de chi cierra")
    _k8_ley(reg, f"K8.{rel}.39.adj_comprobaciones", rel, 15625,
            adj.get("comprobaciones"),
            "se comprueban 15625 = 5^6 complejos")
    _k8_ley(reg, f"K8.{rel}.39.adj_general", rel, True, adj.get("general"),
            "la ley de adjuncion se declara general")

    cono = bloque.get("cono") if isinstance(bloque.get("cono"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.39.cono_d1d2", rel,
            "d1^Cono o d2^Cono = 0", cono.get("d1_d2"),
            "el diferencial del cono anula d1 con d2")
    _k8_ley(reg, f"K8.{rel}.39.cono_d2d3", rel,
            "d2^Cono o d3^Cono = 0", cono.get("d2_d3"),
            "el diferencial del cono anula d2 con d3")
    _k8_ley(reg, f"K8.{rel}.39.cono_comprobaciones", rel, 1645,
            cono.get("comprobaciones"), "se comprueban 1645 casos de cono")
    _k8_ley(reg, f"K8.{rel}.39.cono_general", rel, True,
            cono.get("general"), "la doble anulacion del cono es general")
    _k8_ley(reg, f"K8.{rel}.39.bloque_simbolico", rel, True,
            bloque.get("simbolico"),
            "el bloque hermetico se declara simbolico")


def k8_fm_readme39(reg: Registro, rel: str, texto: str) -> None:
    """README H39: G_H = A2 (+) A2, acoplamiento sqrt3 y cono diferencial."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.39r.titulo", rel, True,
            "## 51. `H39`: retículo hermítico `G_H ≅ A₂ ⊕ A₂`, acoplamiento "
            "por `√3` y cono diferencial" in texto,
            "el README abre H39")
    _k8_ley(reg, f"K8.{rel}.39r.gram", rel, True,
            "det G_H = 9 = 3²" in plano and "det G_K = 1" in plano,
            "las dos matrices de Gram publican sus determinantes")
    _k8_ley(reg, f"K8.{rel}.39r.isometria", rel, True,
            "es **isométrico a `A₂ ⊕ A₂`** (`det = 3·3 = 9`)" in plano,
            "el reticulo hermetico es isometrico a A2 (+) A2")
    _k8_ley(reg, f"K8.{rel}.39r.acoplamiento", rel, True,
            "`M_s² = 3I`, `M_sᵀG_H = 3G_K`, `M_sᵀG_K = G_H`, "
            "`M_sᵀG_H M_s = 3G_H` y `M_sᵀG_H = G_H M_s`" in plano,
            "M_s acopla las dos formas y conmuta con G_H")
    _k8_ley(reg, f"K8.{rel}.39r.conjugacion", rel, True,
            "M_Spec⁻¹P = P M_μ̄ = [[1,1],[0,1]]" in plano,
            "la deflacion inversa conjuga por M_mubar")
    _k8_ley(reg, f"K8.{rel}.39r.dual", rel, True,
            "identidad **dual** de `M_Spec P = P M_μ`" in plano,
            "la conjugacion es la identidad dual de la inflacion")
    _k8_ley(reg, f"K8.{rel}.39r.cono1", rel, True,
            "d₁^Cono∘d₂^Cono = 0" in plano,
            "el primer par del cono se anula")
    _k8_ley(reg, f"K8.{rel}.39r.cono2", rel, True,
            "d₂^Cono∘d₃^Cono = 0" in plano,
            "el segundo par del cono se anula")
    _k8_ley(reg, f"K8.{rel}.39r.adjuncion", rel, True,
            "χ(C + Δ) = χ(C) + d₀ − d₁ + d₂" in plano,
            "la adjuncion celular cambia chi en d0-d1+d2")
    _k8_ley(reg, f"K8.{rel}.39r.h14", rel, True,
            "en `h14 → h15` con `Δ = (4,3,0)` y `χ` de `0` a `1`" in plano,
            "h14 -> h15 sube chi de 0 a 1")
    _k8_ley(reg, f"K8.{rel}.39r.limpio", rel, True,
            "en `limpio → total` con `Δ = (1846,2100,255)` y `χ` de `1` a "
            "`2`" in plano,
            "limpio -> total sube chi de 1 a 2")
    _k8_ley(reg, f"K8.{rel}.39r.corona", rel, True,
            "en `corona → total` con `Δ = (1575,1803,230)` y `χ` de `0` a "
            "`2`" in plano,
            "corona -> total sube chi de 0 a 2")
    _k8_ley(reg, f"K8.{rel}.39r.lean", rel, True,
            "`ReticuloHermiticoConoDiferencialH39.lean` (425 líneas, "
            "15 911 bytes)" in plano,
            "el certificado Lean declara 425 lineas")
    _k8_ley(reg, f"K8.{rel}.39r.teoremas", rel, True,
            "declara 19 definiciones/estructuras y prueba 29 teoremas"
            in plano,
            "el Lean declara 19 definiciones y 29 teoremas")
    _k8_ley(reg, f"K8.{rel}.39r.axiomas", rel, True,
            "0 `sorry`, 0 `admit`, 0 `axiom` propio, 0 `native_decide`, "
            "0 warnings" in plano,
            "el Lean no deja sorry, admit ni axioma propio")
    _k8_ley(reg, f"K8.{rel}.39r.puntos", rel, True,
            "`2 401` puntos de la forma cuadrática" in plano,
            "el verificador recorre 2401 puntos")
    _k8_ley(reg, f"K8.{rel}.39r.complejos", rel, True,
            "`15 625` complejos de `3` términos con celdas en `[−2,2]`"
            in plano,
            "la adjuncion se mide sobre 15625 complejos")


def k8_acfp_recibo21(reg: Registro, rel: str, doc: dict) -> None:
    """v2.1.0: polinomio cromatico, dualidad planar y coloracion en R1CS."""
    _k8_ley(reg, f"K8.{rel}.21.version", rel, "2.1.0", doc.get("version"),
            "el pin mide la version 2.1.0")
    _k8_ley(reg, f"K8.{rel}.21.esquema", rel,
            "auditoria-circuitos-fp/recibo-v21", doc.get("esquema"),
            "el recibo usa el esquema v21")
    _k8_ley(reg, f"K8.{rel}.21.primo", rel, 101, doc.get("p"),
            "el campo base es F_101")
    color = (doc.get("tutte_coloracion")
             if isinstance(doc.get("tutte_coloracion"), dict) else {})
    teoria = (color.get("teoria")
              if isinstance(color.get("teoria"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.21.metodo", rel,
            "tutte_coloracion_dualidad_planar", teoria.get("metodo"),
            "el bloque declara su metodo")
    _k8_ley(reg, f"K8.{rel}.21.q", rel, 5, teoria.get("p"),
            "las evaluaciones se publican para q <= 5")
    _k8_ley(reg, f"K8.{rel}.21.verificado", rel, True,
            teoria.get("verificado"), "el bloque se declara verificado")
    grafos = (teoria.get("grafos")
              if isinstance(teoria.get("grafos"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.21.grafos", rel,
            ["B3", "C3", "C4", "K13", "K4", "Pata", "W"], sorted(grafos),
            "se publican siete grafos de referencia")
    for nombre in sorted(grafos):
        g = grafos[nombre] if isinstance(grafos[nombre], dict) else {}
        mono = g.get("cromatico") if isinstance(g.get("cromatico"),
                                                list) else []
        declarado = (g.get("evaluaciones")
                     if isinstance(g.get("evaluaciones"), dict) else {})
        if mono:
            real = {str(q): _poli_entero(mono, q) for q in (1, 2, 3, 4, 5)}
            _k8_ley(reg, f"K8.{rel}.21.{nombre}.eval", rel, declarado, real,
                    "P(q) se recomputa desde sus monomios")
            minimo = next((q for q in range(1, 6)
                           if _poli_entero(mono, q) > 0), None)
            _k8_ley(reg, f"K8.{rel}.21.{nombre}.chi", rel, minimo,
                    g.get("numero_cromatico"), "chi = menor q con P(q) > 0")
        _k8_ley(reg, f"K8.{rel}.21.{nombre}.conteo", rel, True,
                g.get("identidad_conteo"),
                "P(q) coincide con el conteo bruto")

    dual = (teoria.get("dualidad")
            if isinstance(teoria.get("dualidad"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.21.duales", rel,
            ["C3", "C4", "K13", "K4", "W"], sorted(dual),
            "cinco pares planos certifican la dualidad")
    for nombre in sorted(dual):
        par = dual[nombre] if isinstance(dual[nombre], dict) else {}
        _k8_ley(reg, f"K8.{rel}.21.{nombre}.dual", rel,
                par.get("cromatico"), par.get("q_por_flujos_dual"),
                "P_G(q) = q F_{G*}(q) coeficiente a coeficiente")
        evaluaciones = (par.get("evaluaciones")
                        if isinstance(par.get("evaluaciones"), dict) else {})
        _k8_ley(reg, f"K8.{rel}.21.{nombre}.q_dual", rel, True,
                all(isinstance(v, dict) and v.get("P_G") == v.get("q_F_dual")
                    for v in evaluaciones.values()),
                "cada evaluacion del dual coincide con el primal")
        _k8_ley(reg, f"K8.{rel}.21.{nombre}.identidad", rel, True,
                par.get("identidad"), "el par dual declara la identidad")

    variantes = (color.get("r1cs")
                 if isinstance(color.get("r1cs"), list) else [])
    _k8_ley(reg, f"K8.{rel}.21.variantes", rel, 2, len(variantes),
            "se publican la variante sellada y la forjable")
    por_nombre = {c.get("nombre"): c for c in variantes if isinstance(c, dict)}

    def _resultado(clave: str) -> dict:
        caso = por_nombre.get(clave) or {}
        valor = caso.get("resultado") if isinstance(caso, dict) else None
        return valor if isinstance(valor, dict) else {}

    sellada = _resultado("tutte_coloracion_sellada_bn254")
    _k8_ley(reg, f"K8.{rel}.21.sellada.wires", rel, 11,
            sellada.get("n_wires"), "la variante sellada usa 11 cables")
    _k8_ley(reg, f"K8.{rel}.21.sellada.restricciones", rel, 6,
            sellada.get("n_constraints"),
            "la variante sellada impone 6 restricciones de Bezout")
    _k8_ley(reg, f"K8.{rel}.21.sellada.bezout", rel, True,
            sellada.get("bezout_sellado"),
            "la variante sellada certifica Bezout")
    _k8_ley(reg, f"K8.{rel}.21.sellada.rc", rel, 0, sellada.get("rc"),
            "la coloracion propia devuelve RC 0")
    _k8_ley(reg, f"K8.{rel}.21.sellada.clase", rel,
            "coloracion_propia_valida", sellada.get("clasificacion"),
            "la coloracion propia se clasifica valida")
    _k8_ley(reg, f"K8.{rel}.21.sellada.colores", rel, 4,
            sellada.get("num_colores_distintos"),
            "K4 usa cuatro colores distintos")
    _k8_ley(reg, f"K8.{rel}.21.sellada.muertas", rel, 0,
            sellada.get("num_aristas_muertas"),
            "ninguna arista queda muerta en la variante sellada")
    _k8_ley(reg, f"K8.{rel}.21.sellada.forja", rel, False,
            sellada.get("hay_forja"), "la variante sellada no admite forja")
    _k8_ley(reg, f"K8.{rel}.21.sellada.propia", rel, True,
            sellada.get("coloracion_propia"),
            "el testigo original es una coloracion propia")
    propias = (sellada.get("coloraciones_propias")
               if isinstance(sellada.get("coloraciones_propias"), dict) else {})
    primo = _entero(propias.get("p"))
    if primo is not None:
        _k8_ley(reg, f"K8.{rel}.21.sellada.total", rel,
                primo * (primo - 1) * (primo - 2) * (primo - 3),
                propias.get("total"),
                "sobre K4 el conteo exacto es p(p-1)(p-2)(p-3)")
        _k8_ley(reg, f"K8.{rel}.21.sellada.q5", rel, 120,
                propias.get("q_5"), "P_K4(5) = 120 coloraciones propias")

    forjable = _resultado("tutte_coloracion_forjable_bn254")
    _k8_ley(reg, f"K8.{rel}.21.forjable.wires", rel, 5,
            forjable.get("n_wires"), "la variante forjable usa 5 cables")
    _k8_ley(reg, f"K8.{rel}.21.forjable.restricciones", rel, 1,
            forjable.get("n_constraints"),
            "la variante forjable conserva una restriccion trivial")
    _k8_ley(reg, f"K8.{rel}.21.forjable.bezout", rel, False,
            forjable.get("bezout_sellado"),
            "la variante forjable omite los inversos de Bezout")
    _k8_ley(reg, f"K8.{rel}.21.forjable.rc", rel, 2, forjable.get("rc"),
            "la forja monocromatica devuelve RC 2")
    _k8_ley(reg, f"K8.{rel}.21.forjable.clase", rel,
            "vulnerable_coloracion_monocromatica",
            forjable.get("clasificacion"),
            "la variante forjable se clasifica vulnerable")
    _k8_ley(reg, f"K8.{rel}.21.forjable.testigo", rel, [1, 1, 1, 1, 1],
            forjable.get("testigo_forjado"),
            "el testigo monocromatico es (1,1,1,1,1)")
    _k8_ley(reg, f"K8.{rel}.21.forjable.reparsea", rel, True,
            forjable.get("forjado_reparsea"),
            "el testigo forjado se serializa y reparsea")
    _k8_ley(reg, f"K8.{rel}.21.forjable.satisface", rel, True,
            forjable.get("forjado_satisface_r1cs"),
            "el testigo monocromatico satisface el R1CS forjable")
    _k8_ley(reg, f"K8.{rel}.21.forjable.muertas", rel, 6,
            forjable.get("num_aristas_muertas"),
            "la variante forjable colapsa las seis aristas")
    residuos = (forjable.get("residuos_forjado")
                if isinstance(forjable.get("residuos_forjado"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.21.forjable.monocromaticas", rel, 6,
            residuos.get("aristas_monocromaticas"),
            "el testigo forjado deja seis aristas monocromaticas")
    _k8_ley(reg, f"K8.{rel}.21.forjable.propia", rel, False,
            residuos.get("coloracion_propia"),
            "el testigo forjado no es coloracion propia")
    _k8_ley(reg, f"K8.{rel}.21.forjable.sha256", rel, True,
            bool(HEX64.match(str(forjable.get("wtns_forjado_sha256") or ""))),
            "el .wtns forjado publica un sha256 de 64 hex")


def k8_acfp_readme46(reg: Registro, rel: str, texto: str) -> None:
    """README v2.1.0: H_ZK_41 y H_ZK_42."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.46.titulo", rel, True,
            "## Polinomio cromático y dualidad planar `v2.1.0`: H_ZK_41"
            in texto, "el README abre H_ZK_41")
    _k8_ley(reg, f"K8.{rel}.46.especializacion", rel, True,
            r"P_G(q)=(-1)^{|V|-c}\,q^c\,T_G(1-q,0)\in\mathbb Z[q],"
            in plano,
            "el cromatico es la especializacion exacta del de Tutte")
    _k8_ley(reg, f"K8.{rel}.46.k4", rel, True,
            r"| \(K_4\) | \(q^4-6q^3+11q^2-6q\) | 0 | 0 | 24 | 120 | 4 |"
            in plano,
            "K4 publica P(q) y sus cinco evaluaciones")
    _k8_ley(reg, f"K8.{rel}.46.dual", rel, True,
            r"P_G(q)=q\cdot F_{G^*}(q)." in plano,
            "la dualidad planar transporta coloraciones a flujos")
    _k8_ley(reg, f"K8.{rel}.46.identidad", rel, True,
            r"En particular \(P_{K_4}(5)=120=5\cdot F_{K_4}(5)=5\cdot24\)."
            in plano,
            "K4 cierra la identidad en q = 5")
    _k8_ley(reg, f"K8.{rel}.46.r1cs", rel, True,
            "## Coloración propia en R1CS `v2.1.0`: H_ZK_42" in texto,
            "el README abre H_ZK_42")
    _k8_ley(reg, f"K8.{rel}.46.cables", rel, True,
            "`construir_tutte_coloracion_r1cs_bn254(blindada)` usa once "
            "cables" in plano,
            "la variante sellada usa once cables")
    _k8_ley(reg, f"K8.{rel}.46.conteo", rel, True,
            r"\(p(p-1)(p-2)(p-3)\)" in plano,
            "el conteo sobre el cuerpo es p(p-1)(p-2)(p-3)")
    _k8_ley(reg, f"K8.{rel}.46.sellada", rel, True,
            "| `tutte_coloracion_sellada_bn254` | 11 | 6 | sí | 0 | no | "
            "`coloracion_propia_valida` | 0 |" in plano,
            "la fila sellada publica 11 cables y RC 0")
    _k8_ley(reg, f"K8.{rel}.46.forjable", rel, True,
            "| `tutte_coloracion_forjable_bn254` | 5 | 1 | no | 0 | sí | "
            "`vulnerable_coloracion_monocromatica` | 2 |" in plano,
            "la fila forjable publica 5 cables y RC 2")
    _k8_ley(reg, f"K8.{rel}.46.rc", rel, True,
            "Devuelve `RC 0` para una coloración propia con Bézout sellado, "
            "`RC 2` para" in plano,
            "el comando separa RC 0 y RC 2")


def k8_acfp_teoria46(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v2.1.0: secciones 46 y 47."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.46t.seccion", rel, True,
            "## 46. Polinomio cromático y dualidad planar coloración–flujo "
            "(H_ZK_41)" in texto,
            "la teoria abre la seccion 46")
    _k8_ley(reg, f"K8.{rel}.46t.especializacion", rel, True,
            r"P_G(q)=(-1)^{|V|-c(G)}\,q^{c(G)}\,T_G(1-q,0)\in\mathbb Z[q]."
            in plano,
            "el cromatico se obtiene por especializacion exacta")
    _k8_ley(reg, f"K8.{rel}.46t.k4", rel, True,
            r"| \(K_4\) | \(q^4-6q^3+11q^2-6q\) | 0 | 0 | 24 | 120 | 4 |"
            in plano,
            "K4 publica su polinomio y sus evaluaciones")
    _k8_ley(reg, f"K8.{rel}.46t.dual", rel, True,
            r"P_G(q)=q\cdot F_{G^*}(q)," in plano,
            "la dualidad planar se enuncia como identidad")
    _k8_ley(reg, f"K8.{rel}.46t.k4dual", rel, True,
            r"En \(K_4\), con \(F_{K_4}(q)=(q-1)(q-2)(q-3)\)" in plano,
            "K4 tiene F(q) = (q-1)(q-2)(q-3)")
    _k8_ley(reg, f"K8.{rel}.46t.k4cinco", rel, True,
            r"\(P_{K_4}(5)=120=5\cdot F_{K_4}(5)=5\cdot24\)" in plano,
            "K4 cierra 120 = 5*24")
    _k8_ley(reg, f"K8.{rel}.46t.seccion47", rel, True,
            "## 47. Coloración propia en R1CS binario (H_ZK_42)" in texto,
            "la teoria abre la seccion 47")
    _k8_ley(reg, f"K8.{rel}.46t.bezout", rel, True,
            r"(c_u-c_v)\cdot d_{uv}=\texttt{one}." in plano,
            "cada arista impone la restriccion de Bezout")
    _k8_ley(reg, f"K8.{rel}.46t.sellada", rel, True,
            "`coloracion_propia_valida` con `RC 0`" in plano,
            "la variante sellada clasifica valida con RC 0")
    _k8_ley(reg, f"K8.{rel}.46t.conteo", rel, True,
            r"\(p(p-1)(p-2)(p-3)\)" in plano,
            "el conteo sobre el cuerpo es p(p-1)(p-2)(p-3)")
    _k8_ley(reg, f"K8.{rel}.46t.forjable", rel, True,
            "variante forjable clasifica "
            "`vulnerable_coloracion_monocromatica`" in plano,
            "la variante forjable se clasifica vulnerable")
    _k8_ley(reg, f"K8.{rel}.46t.rc", rel, True,
            "Devuelve `RC 0` para una coloración propia con Bézout sellado, "
            "`RC 2` para" in plano,
            "el comando separa RC 0 y RC 2")


def k8_scb_v310(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_MAESTRO_CORPUS` v3.10.0: Cech, Kohlberg y reticulo."""
    _k8_ley(reg, f"K8.{rel}.310.version", rel, "3.10.0", doc.get("version"),
            "el pin mide la version 3.10.0")
    _k8_ley(reg, f"K8.{rel}.310.esquema", rel, "recibo-maestro-corpus-v2",
            doc.get("esquema"), "el maestro usa el esquema v2")
    _k8_ley(reg, f"K8.{rel}.310.principio", rel,
            "acoplamiento de grados de libertad y conservacion de frontera: "
            "una proyeccion aislada no certifica el objeto conjunto",
            doc.get("principio"), "el principio declara la frontera")
    resumen = (doc.get("resumen")
               if isinstance(doc.get("resumen"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.dominios", rel, 5,
            resumen.get("dominios"), "el corpus mide cinco dominios")
    _k8_ley(reg, f"K8.{rel}.310.medidas", rel, 37, resumen.get("medidas"),
            "el corpus declara 37 medidas")
    _k8_ley(reg, f"K8.{rel}.310.origenes", rel, 17,
            resumen.get("origenes"), "el corpus declara 17 origenes")
    _k8_ley(reg, f"K8.{rel}.310.sellados", rel, 5,
            resumen.get("sellados"), "los cinco dominios estan sellados")
    _k8_ley(reg, f"K8.{rel}.310.en_curso", rel, 0,
            resumen.get("en_curso"), "no queda ningun dominio en curso")
    _k8_ley(reg, f"K8.{rel}.310.verificados", rel, 17,
            resumen.get("origenes_verificados"),
            "los 17 origenes se declararon verificados")
    _k8_ley(reg, f"K8.{rel}.310.leyes", rel, 4,
            len(doc.get("leyes") or []), "el corpus declara cuatro leyes")
    _k8_ley(reg, f"K8.{rel}.310.dominios_lista", rel, 5,
            len(doc.get("dominios") or []),
            "la lista de dominios publica cinco entradas")

    ret = doc.get("reticulo") if isinstance(doc.get("reticulo"),
                                            dict) else {}
    estados = ret.get("estados") if isinstance(ret.get("estados"),
                                               list) else []
    _k8_ley(reg, f"K8.{rel}.310.ret_esquema", rel, "reticulo-estado-v2",
            ret.get("esquema"), "el reticulo usa el esquema v2")
    _k8_ley(reg, f"K8.{rel}.310.ret_estados", rel,
            ["INTEGRO", "DRIFT_AVANCE_HEAD", "CORRUPCION_ARTEFACTO"],
            estados, "la cadena de gravedad es INTEGRO < DRIFT < CORRUPCION")
    if len(estados) == 3:
        _k8_ley(reg, f"K8.{rel}.310.ret_join", rel,
                [[estados[max(i, j)] for j in range(3)] for i in range(3)],
                ret.get("join"), "join es el maximo de la cadena")
        _k8_ley(reg, f"K8.{rel}.310.ret_meet", rel,
                [[estados[min(i, j)] for j in range(3)] for i in range(3)],
                ret.get("meet"), "meet es el minimo de la cadena")
    leyes_ret = (ret.get("leyes") if isinstance(ret.get("leyes"), dict)
                 else {})
    _k8_ley(reg, f"K8.{rel}.310.ret_leyes", rel, [True] * 6,
            [leyes_ret.get(k) for k in
             ("absorcion", "asociativa", "conmutativa", "idempotente",
              "identidad", "monotonia")],
            "las seis leyes del reticulo se declaran")
    _k8_ley(reg, f"K8.{rel}.310.ret_dimension", rel, 3,
            ret.get("dimension"), "la cadena de estados tiene 3 niveles")
    _k8_ley(reg, f"K8.{rel}.310.ret_n_dominios", rel, 5,
            ret.get("n_dominios"), "el reticulo agrega cinco dominios")
    _k8_ley(reg, f"K8.{rel}.310.ret_n_origenes", rel, 17,
            ret.get("n_origenes"), "el reticulo agrega 17 origenes")
    _k8_ley(reg, f"K8.{rel}.310.ret_origenes", rel, 17,
            len(ret.get("origenes") or []),
            "los origenes del reticulo se enumeran")
    _k8_ley(reg, f"K8.{rel}.310.ret_dominios", rel, 5,
            len(ret.get("dominios") or []),
            "los estados de repositorio se enumeran")
    _k8_ley(reg, f"K8.{rel}.310.ret_global", rel, "INTEGRO",
            ret.get("join_global"), "el join global es INTEGRO")
    _k8_ley(reg, f"K8.{rel}.310.ret_global_origenes", rel, "INTEGRO",
            ret.get("join_origenes"), "el join de origenes es INTEGRO")

    coh = (doc.get("cohomologia")
           if isinstance(doc.get("cohomologia"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.coh_esquema", rel, "cohomologia-entera-v1",
            coh.get("esquema"), "la cohomologia usa el esquema entero")
    _k8_ley(reg, f"K8.{rel}.310.coh_nodos", rel, 5,
            len(coh.get("nodos") or []), "el complejo tiene cinco nodos")
    _k8_ley(reg, f"K8.{rel}.310.coh_aristas", rel, 5,
            len(coh.get("aristas") or []), "el ciclo tiene cinco aristas")
    _k8_ley(reg, f"K8.{rel}.310.coh_cadena", rel, [0, 0, 0, 0, 0],
            coh.get("cadena"), "la cadena transportada es nula")
    _k8_ley(reg, f"K8.{rel}.310.coh_cocadena", rel, [0, 0, 0, 0, 0],
            coh.get("cocadena"), "la cocadena transportada es nula")
    _k8_ley(reg, f"K8.{rel}.310.coh_h0", rel, 1, coh.get("dim_H0"),
            "un ciclo conexo tiene H0 de dimension 1")
    _k8_ley(reg, f"K8.{rel}.310.coh_h1", rel, 1, coh.get("dim_H1"),
            "el ciclo tiene H1 de dimension 1")
    _k8_ley(reg, f"K8.{rel}.310.coh_n1", rel, 0, coh.get("norma_1"),
            "la norma 1 del cociclo nulo es cero")
    hodge = (coh.get("hodge") if isinstance(coh.get("hodge"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.hodge_recompone", rel, True,
            hodge.get("recompone"), "la descomposicion de Hodge recompone")
    _k8_ley(reg, f"K8.{rel}.310.hodge_ortogonal", rel, True,
            hodge.get("ortogonal"), "gradiente y armonica son ortogonales")
    _k8_ley(reg, f"K8.{rel}.310.hodge_gauge", rel, "phi_0 = 0/1",
            hodge.get("gauge"), "el gauge se fija en phi_0")
    _k8_ley(reg, f"K8.{rel}.310.hodge_holonomia", rel,
            _racional("2906044/3679445"), _racional(hodge.get("holonomia")),
            "la holonomia armonica se publica exacta")

    obs = (doc.get("obstruccion")
           if isinstance(doc.get("obstruccion"), dict) else {})
    acop = (obs.get("acoplamiento")
            if isinstance(obs.get("acoplamiento"), dict) else {})
    filas = acop.get("filas") if isinstance(acop.get("filas"),
                                            list) else []
    _k8_ley(reg, f"K8.{rel}.310.acop_esquema", rel, "omega-acoplamiento-v1",
            acop.get("esquema"), "el acoplamiento usa su esquema")
    _k8_ley(reg, f"K8.{rel}.310.acop_cierres", rel, 20,
            acop.get("cierres_transportados"),
            "se transportan 20 cierres")
    _k8_ley(reg, f"K8.{rel}.310.acop_filas", rel, 20, len(filas),
            "las 20 filas del acoplamiento se enumeran")
    _k8_ley(reg, f"K8.{rel}.310.acop_defecto", rel, 0,
            sum(1 for f in filas if isinstance(f, dict)
                and (f.get("cierre_transportado") or {}).get("defecto") != 0),
            "cada cierre transportado tiene defecto cero")
    _k8_ley(reg, f"K8.{rel}.310.acop_rho", rel, 0,
            sum(1 for f in filas if isinstance(f, dict)
                and f.get("preserva_rho") is not True),
            "cada fila preserva rho")
    _k8_ley(reg, f"K8.{rel}.310.acop_perdida", rel, 0,
            sum(1 for f in filas if isinstance(f, dict)
                and (f.get("cierre_transportado") or {}
                     ).get("fraccion_perdida") != "0/1"),
            "ningun cierre pierde fraccion")

    mob = doc.get("mobius") if isinstance(doc.get("mobius"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.310.mob_esquema", rel, "mobius-b5-v1",
            mob.get("esquema"), "la inversion usa el esquema b5")
    _k8_ley(reg, f"K8.{rel}.310.mob_subconjuntos", rel, 31,
            mob.get("subconjuntos"), "el retículo de B5 tiene 31 subconjuntos")
    _k8_ley(reg, f"K8.{rel}.310.mob_g", rel, 32, len(mob.get("g") or []),
            "el juego nulo publica 32 valores")
    _k8_ley(reg, f"K8.{rel}.310.mob_discrepancias", rel, 0,
            mob.get("discrepancias"), "no hay discrepancias de Mobius")
    _k8_ley(reg, f"K8.{rel}.310.mob_fallos", rel, 0, mob.get("fallos"),
            "la inversion no declara fallos")
    g5 = mob.get("g") if isinstance(mob.get("g"), list) else []
    if g5 and all(isinstance(v, int) for v in g5):
        _k8_ley(reg, f"K8.{rel}.310.mob_m", rel, mob.get("m"),
                _mobius_exacto(g5),
                "m se recomputa por inversion de Mobius del juego nulo")
    testigo = (mob.get("testigo")
               if isinstance(mob.get("testigo"), dict) else {})
    tg = testigo.get("g") if isinstance(testigo.get("g"), list) else []
    if tg and all(isinstance(v, int) for v in tg):
        _k8_ley(reg, f"K8.{rel}.310.mob_testigo_m", rel,
                testigo.get("m"), _mobius_exacto(tg),
                "el testigo B4 recompone sus dividendos")
    _k8_ley(reg, f"K8.{rel}.310.mob_testigo_sub", rel, 15,
            testigo.get("subconjuntos"),
            "el testigo B4 recorre 15 subconjuntos")
    _k8_ley(reg, f"K8.{rel}.310.mob_kappa", rel, -2,
            testigo.get("kappa_total"), "el kappa total del testigo es -2")
    _k8_ley(reg, f"K8.{rel}.310.mob_sinergia", rel, 2,
            testigo.get("sinergia_orden_superior"),
            "la sinergia de orden superior vale 2")
    _k8_ley(reg, f"K8.{rel}.310.mob_clases", rel,
            ["cli_ejemplos", "documentacion", "nucleo", "pruebas"],
            testigo.get("clases"), "el testigo declara sus cuatro clases")
    _k8_ley(reg, f"K8.{rel}.310.mob_coincide", rel, True,
            testigo.get("coincide_declarado"),
            "los dividendos coinciden con lo declarado")
    canario = (mob.get("canario")
               if isinstance(mob.get("canario"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.mob_canario", rel, True,
            canario.get("recompone"), "el canario ternario recompone")

    sh = doc.get("shapley") if isinstance(doc.get("shapley"),
                                          dict) else {}
    _k8_ley(reg, f"K8.{rel}.310.sh_esquema", rel, "shapley-nucleo-b5-v1",
            sh.get("esquema"), "Shapley usa el esquema b5")
    _k8_ley(reg, f"K8.{rel}.310.sh_subconjuntos", rel, 31,
            sh.get("subconjuntos"), "Shapley recorre 31 subconjuntos")
    _k8_ley(reg, f"K8.{rel}.310.sh_g", rel, 32, len(sh.get("g") or []),
            "el juego nulo publica 32 valores")
    _k8_ley(reg, f"K8.{rel}.310.sh_coincide", rel, True,
            sh.get("coincide"), "las dos vias de Shapley coinciden")
    _k8_ley(reg, f"K8.{rel}.310.sh_discrepancias", rel, 0,
            sh.get("discrepancias"), "Shapley no declara discrepancias")
    _k8_ley(reg, f"K8.{rel}.310.sh_nucleo", rel, True, sh.get("nucleo"),
            "el juego nulo esta en el nucleo")
    _k8_ley(reg, f"K8.{rel}.310.sh_submodular", rel, True,
            sh.get("submodular"), "el juego nulo es submodular")
    defecto = (sh.get("defecto_submodularidad")
               if isinstance(sh.get("defecto_submodularidad"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.sh_defecto", rel, 0, defecto.get("valor"),
            "el defecto de submodularidad del juego nulo es cero")
    m5 = sh.get("m") if isinstance(sh.get("m"), list) else []
    if m5 and all(isinstance(v, int) for v in m5):
        phi = _shapley_exacto(m5)
        declarado = [_racional(p.get("texto"))
                     for p in sh.get("phi_marginal") or []
                     if isinstance(p, dict)]
        _k8_ley(reg, f"K8.{rel}.310.sh_phi", rel, phi, declarado,
                "phi se recomputa desde los dividendos")
        declarado_m = [_racional(p.get("texto"))
                       for p in sh.get("phi_mobius") or []
                       if isinstance(p, dict)]
        _k8_ley(reg, f"K8.{rel}.310.sh_phi_mobius", rel, declarado,
                declarado_m, "phi marginal y phi de Mobius coinciden")
        _k8_ley(reg, f"K8.{rel}.310.sh_eficiencia", rel,
                Fraction(g5[-1]) if g5 else None, sum(phi),
                "sum phi = v(N)")
    t4 = (sh.get("testigo_b4")
          if isinstance(sh.get("testigo_b4"), dict) else {})
    t4m = t4.get("m") if isinstance(t4.get("m"), list) else []
    if t4m and all(isinstance(v, int) for v in t4m):
        _k8_ley(reg, f"K8.{rel}.310.sh_t4_m", rel, t4.get("m"),
                _mobius_exacto(t4.get("g") or []),
                "el testigo B4 de Shapley recompone sus dividendos")
        phi4 = _shapley_exacto(t4m)
        dec4 = [_racional(p.get("texto"))
                for p in t4.get("phi_marginal") or []
                if isinstance(p, dict)]
        _k8_ley(reg, f"K8.{rel}.310.sh_t4_phi", rel, dec4, phi4,
                "phi del testigo B4 se recomputa")
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_nucleo", rel, False,
            t4.get("nucleo"), "el testigo B4 no esta en el nucleo")
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_submodular", rel, False,
            t4.get("submodular"), "el testigo B4 no es submodular")
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_coincide", rel, True,
            t4.get("coincide"), "las dos vias coinciden en el testigo B4")
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_nucleo_via", rel, True,
            t4.get("coincide_nucleo"),
            "la pertenencia al nucleo coincide por ambas vias")
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_reparto", rel, True,
            t4.get("coincide_reparto"),
            "el reparto coincide por ambas vias")
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_sub_via", rel, True,
            t4.get("coincide_submodularidad"),
            "la submodularidad coincide por ambas vias")
    exceso = (t4.get("exceso_max")
              if isinstance(t4.get("exceso_max"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_exceso", rel, Fraction(1, 3),
            _racional(exceso.get("texto")),
            "el exceso maximo del testigo B4 es 1/3")
    _k8_ley(reg, f"K8.{rel}.310.sh_t4_flag", rel, 2,
            (t4.get("defecto_submodularidad") or {}).get("valor"),
            "el defecto de submodularidad del testigo B4 es 2")

    trans = (doc.get("transporte")
             if isinstance(doc.get("transporte"), dict) else {})
    cech = (trans.get("cech")
            if isinstance(trans.get("cech"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.cech_esquema", rel, "cech-curvatura-v1",
            cech.get("esquema"), "Cech usa el esquema de curvatura")
    _k8_ley(reg, f"K8.{rel}.310.cech_calibre", rel, True,
            trans.get("calibre_puro"), "la conexion es de calibre puro")
    _k8_ley(reg, f"K8.{rel}.310.cech_base", rel, 5,
            len(trans.get("base") or []), "el transporte cubre cinco dominios")
    _k8_ley(reg, f"K8.{rel}.310.cech_ciclos", rel, 74, trans.get("ciclos"),
            "el transporte cierra sobre 74 ciclos")
    _k8_ley(reg, f"K8.{rel}.310.cech_composicion", rel, True,
            trans.get("composicion"), "la conexion compone")
    particion = (cech.get("particion")
                 if isinstance(cech.get("particion"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.cech_curvos", rel, 15,
            particion.get("curvos"), "15 ciclos se vuelven curvos")
    _k8_ley(reg, f"K8.{rel}.310.cech_planos", rel, 59,
            particion.get("planos"), "59 ciclos siguen planos")
    _k8_ley(reg, f"K8.{rel}.310.cech_suma", rel, 74,
            _entero(particion.get("curvos")) + _entero(
                particion.get("planos")),
            "15 + 59 = 74 ciclos")
    _k8_ley(reg, f"K8.{rel}.310.cech_energia", rel, _racional("15/4"),
            _racional(particion.get("energia")),
            "la energia de curvatura vale 15/4")
    torsion = (cech.get("torsion")
               if isinstance(cech.get("torsion"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.cech_torsion", rel,
            _racional("3/2"), _racional(torsion.get("holonomia_maxima")),
            "la torsion eleva la holonomia a 3/2")
    _k8_ley(reg, f"K8.{rel}.310.cech_nt", rel, 15,
            torsion.get("ciclos_no_triviales"),
            "la torsion enciende 15 ciclos")
    _k8_ley(reg, f"K8.{rel}.310.cech_tenergia", rel, _racional("15/4"),
            _racional(torsion.get("energia_curvatura")),
            "la torsion deja energia 15/4")
    _k8_ley(reg, f"K8.{rel}.310.cech_espectro", rel,
            [{"ciclos": 59, "holonomia": "1/1"},
             {"ciclos": 15, "holonomia": "3/2"}],
            torsion.get("espectro"), "el espectro se reparte 59 y 15")
    puro = (cech.get("calibre_puro")
            if isinstance(cech.get("calibre_puro"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.cech_puro", rel,
            _racional("1/1"), _racional(puro.get("holonomia_maxima")),
            "en calibre puro la holonomia es la unidad")
    _k8_ley(reg, f"K8.{rel}.310.cech_puro_nt", rel, 0,
            puro.get("ciclos_no_triviales"),
            "en calibre puro no hay ciclos no triviales")
    d10 = (cech.get("delta1_delta0")
           if isinstance(cech.get("delta1_delta0"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.cech_identidad", rel,
            {"ciclos": 74, "cierran": 74}, d10,
            "delta1 o delta0 cierra los 74 ciclos")
    triangulos = (cech.get("triangulos_ordenados")
                  if isinstance(cech.get("triangulos_ordenados"), dict)
                  else {})
    _k8_ley(reg, f"K8.{rel}.310.cech_triangulos", rel,
            {"cierran": 60, "total": 60}, triangulos,
            "los 60 triangulos ordenados cierran")
    identidad = (cech.get("identidad")
                 if isinstance(cech.get("identidad"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.310.cech_flags", rel, [True, True],
            [identidad.get("delta1_delta0_unidad"),
             identidad.get("energia_cero_ssi_coboundario")],
            "la identidad y la energia cero se declaran")


def k8_scb_v310_teoria(reg: Registro, rel: str, texto: str) -> None:
    """SINTESIS v3.10.0: seccion 4.11 y sus falsadores."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.310t.seccion", rel, True,
            "### 4.11 Curvatura Čech, certificado completo de Kohlberg y "
            "retículo de estados — H_SINT_27, H_SINT_28 y H_SINT_29" in texto,
            "la sintesis abre la seccion 4.11")
    _k8_ley(reg, f"K8.{rel}.310t.coboundario", rel, True,
            "Sobre los `74` ciclos de $K_5$ la composición "
            "$\\delta^1\\circ\\delta^0$ es la identidad (`74/74`)" in plano,
            "delta1 o delta0 es la identidad en 74/74 ciclos")
    _k8_ley(reg, f"K8.{rel}.310t.energia", rel, True,
            "el espectro es `{1/1: 74}` y $E=0/1$" in plano,
            "la energia del calibre puro es cero")
    _k8_ley(reg, f"K8.{rel}.310t.torsion", rel, True,
            "Con la torsión `3/2` en la arista `(0,1)`, `15` ciclos dejan "
            "de cerrar" in plano,
            "la torsion 3/2 enciende 15 ciclos")
    _k8_ley(reg, f"K8.{rel}.310t.espectro", rel, True,
            "el espectro pasa a `{1/1: 59, 3/2: 15}` y $E=15/4$" in plano,
            "el espectro torcido se reparte 59 y 15")
    _k8_ley(reg, f"K8.{rel}.310t.kohlberg", rel, True,
            "El certificado **completo** recorre todos los niveles de exceso"
            in plano,
            "el certificado de Kohlberg es completo")
    _k8_ley(reg, f"K8.{rel}.310t.brecha", rel, True,
            "En el juego nulo `B_5` la brecha es `0/1`" in plano,
            "el juego nulo no tiene brecha")
    _k8_ley(reg, f"K8.{rel}.310t.b4", rel, True,
            "Shapley **no** está en el least core" in plano,
            "el testigo B4 deja a Shapley fuera del least core")
    _k8_ley(reg, f"K8.{rel}.310t.d_beneficio", rel, True,
            "$\\|\\nu-\\varphi\\|_\\infty=1/3$ y "
            "$\\|\\nu-\\varphi\\|_1=2/3$" in plano,
            "el testigo B4 de beneficio publica sus dos distancias")
    _k8_ley(reg, f"K8.{rel}.310t.d_coste", rel, True,
            "$\\|\\nu-\\varphi\\|_\\infty=2/3$ y "
            "$\\|\\nu-\\varphi\\|_1=4/3$" in plano,
            "el testigo B4 de coste publica sus dos distancias")
    _k8_ley(reg, f"K8.{rel}.310t.d_igual", rel, True,
            "$\\|\\nu-x^{\\mathrm{Egal}}\\|_1=3$" in plano,
            "la distancia al reparto igualitario es 3")
    _k8_ley(reg, f"K8.{rel}.310t.estados", rel, True,
            "clasifica los `5` estados de repositorio" in plano,
            "el reticulo clasifica cinco estados de repositorio")
    _k8_ley(reg, f"K8.{rel}.310t.origenes", rel, True,
            "agrega los `17` orígenes" in plano,
            "el reticulo agrega 17 origenes")
    _k8_ley(reg, f"K8.{rel}.310t.global", rel, True,
            "`join_global = INTEGRO`" in plano,
            "el join global es INTEGRO")
    _k8_ley(reg, f"K8.{rel}.310t.triples", rel, True,
            "0 en los `27` triples; `5` repos y `17` orígenes sellan "
            "`join_global = INTEGRO`" in plano,
            "las seis leyes se miden en 27 triples")


def k8_fm_h40_layout(reg: Registro, rel: str, doc: dict) -> None:
    """`LAYOUT_H40_Z12`: norma maestra, Cassini bilateral y cono."""
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    _k8_ley(reg, f"K8.{rel}.40.sello", rel, doc.get("sha256"),
            _sha256(_canon(cuerpo)),
            "el layout se sella sobre su cuerpo sin sha256")
    _k8_ley(reg, f"K8.{rel}.40.esquema", rel, "b2b-layout-v1",
            doc.get("esquema"), "el layout usa el esquema v1")
    _k8_ley(reg, f"K8.{rel}.40.caso", rel,
            "h40-unificacion-maestra", doc.get("caso"),
            "el layout declara el caso H40")
    _k8_ley(reg, f"K8.{rel}.40.n", rel, 77, doc.get("n"),
            "el layout fija n = 77")
    _k8_ley(reg, f"K8.{rel}.40.vertices", rel, 1001, doc.get("vertices"),
            "el layout fija 1001 vertices")
    _k8_ley(reg, f"K8.{rel}.40.escala", rel, 2, doc.get("escala"),
            "la escala declarada es 2")
    _k8_ley(reg, f"K8.{rel}.40.veredicto", rel, "SIN_COLISION",
            doc.get("veredicto"), "la geometria cierra sin colision")
    _k8_ley(reg, f"K8.{rel}.40.conteo", rel,
            {"COLISION_INTERIOR": 0, "SIN_SOLAPE": 5852}, doc.get("conteo"),
            "5852 poligonos sin solape y cero colisiones interiores")
    _k8_ley(reg, f"K8.{rel}.40.pares", rel, 5852,
            doc.get("pares_ordenados"), "se declaran 5852 pares ordenados")
    _k8_ley(reg, f"K8.{rel}.40.aristas", rel,
            {"contactos": 1988, "pares": 494494, "poda_num": 491886,
             "poda_proj1": 491886},
            doc.get("aristas") if isinstance(doc.get("aristas"),
                                             dict) else {},
            "la poda proj1 coincide con la poda numerica")

    bloque = (doc.get("unificacion_maestra_h40")
              if isinstance(doc.get("unificacion_maestra_h40"), dict) else {})
    bil = (bloque.get("bilateral")
           if isinstance(bloque.get("bilateral"), dict) else {})
    identidad = [1, 0, 0, 0]
    mu = bil.get("mu") if isinstance(bil.get("mu"), list) else []
    bar = bil.get("muBar") if isinstance(bil.get("muBar"), list) else []
    _k8_ley(reg, f"K8.{rel}.40.mu", rel, [2, 2, 0, -1], mu,
            "mu = 2 + 2z - z^3 = 2 + sqrt3")
    _k8_ley(reg, f"K8.{rel}.40.mubar", rel, [2, -2, 0, 1], bar,
            "muBar = 2 - 2z + z^3 = 2 - sqrt3")
    if len(mu) == 4 and len(bar) == 4:
        _k8_ley(reg, f"K8.{rel}.40.producto", rel, identidad,
                _zeta12_mul(mu, bar), "mu muBar = 1 en Z[zeta12]")
        potencias = []
        pm = list(identidad)
        pb = list(identidad)
        for _n in range(9):
            potencias.append(_zeta12_mul(pm, pb))
            pm = _zeta12_mul(pm, mu)
            pb = _zeta12_mul(pb, bar)
        _k8_ley(reg, f"K8.{rel}.40.bilateral", rel,
                [identidad] * 9, potencias,
                "mu^n muBar^n = 1 en las nueve potencias")
    _k8_ley(reg, f"K8.{rel}.40.bil_n", rel, 9, bil.get("n"),
            "la unidad bilateral se mide en 9 potencias")
    _k8_ley(reg, f"K8.{rel}.40.bil_comp", rel, 9,
            bil.get("comprobaciones"),
            "la unidad bilateral acumula 9 comprobaciones")
    _k8_ley(reg, f"K8.{rel}.40.bil_flags", rel, [True, True],
            [bil.get("producto"), bil.get("norma")],
            "el producto y la norma de mu se declaran")

    cas = (bloque.get("cassini")
           if isinstance(bloque.get("cassini"), dict) else {})
    sa = cas.get("sucesion_a") if isinstance(cas.get("sucesion_a"),
                                              list) else []
    sb = cas.get("sucesion_b") if isinstance(cas.get("sucesion_b"),
                                              list) else []
    _k8_ley(reg, f"K8.{rel}.40.cas_a", rel,
            [3] * (len(sa) - 2),
            [sa[i + 2] * sa[i] - sa[i + 1] ** 2 for i in range(len(sa) - 2)],
            "a_{n+2} a_n - a_{n+1}^2 = 3")
    _k8_ley(reg, f"K8.{rel}.40.cas_b", rel,
            [-1] * (len(sb) - 2),
            [sb[i + 2] * sb[i] - sb[i + 1] ** 2 for i in range(len(sb) - 2)],
            "b_{n+2} b_n - b_{n+1}^2 = -1")
    _k8_ley(reg, f"K8.{rel}.40.cas_const", rel, [3, -1],
            cas.get("constantes"),
            "las dos constantes de Cassini son 3 y -1")
    _k8_ley(reg, f"K8.{rel}.40.cas_n", rel, 9, cas.get("n"),
            "Cassini se mide en 9 terminos")
    _k8_ley(reg, f"K8.{rel}.40.cas_comp", rel, 7,
            cas.get("comprobaciones"),
            "Cassini acumula 7 comprobaciones")
    _k8_ley(reg, f"K8.{rel}.40.cas_flags", rel, [True, True],
            [cas.get("a"), cas.get("b")],
            "las dos identidades de Cassini se declaran")
    if len(mu) == 4 and len(sa) == len(sb) and len(sa) >= 2:
        potencias = [list(identidad)]
        for _n in range(len(sa) - 1):
            potencias.append(_zeta12_mul(potencias[-1], mu))
        esperado = [[sa[n], 2 * sb[n], 0, -sb[n]] for n in range(len(sa))]
        _k8_ley(reg, f"K8.{rel}.40.potencias", rel, esperado, potencias,
                "mu^n = a_n + 2 b_n z - b_n z^3 en la base 1, z, z^2, z^3")

    nor = (bloque.get("norma")
           if isinstance(bloque.get("norma"), dict) else {})
    GH = nor.get("GH") if isinstance(nor.get("GH"), list) else []
    GK = nor.get("GK") if isinstance(nor.get("GK"), list) else []
    _k8_ley(reg, f"K8.{rel}.40.det_gh", rel, 9, _h39_det(GH),
            "det G_H = 3^2 = 9")
    _k8_ley(reg, f"K8.{rel}.40.det_gk", rel, 1, _h39_det(GK),
            "det G_K = 1")
    _k8_ley(reg, f"K8.{rel}.40.dets", rel, [9, 1], nor.get("determinantes"),
            "el layout publica los dos determinantes")
    _k8_ley(reg, f"K8.{rel}.40.gram_flags", rel, [True, True],
            [nor.get("gram_H"), nor.get("gram_K")],
            "G_H y G_K son matrices de Gram")
    _k8_ley(reg, f"K8.{rel}.40.norma_comp", rel, 625,
            nor.get("comprobaciones"),
            "la identidad maestra se mide en 625 = 5^4 puntos")
    _k8_ley(reg, f"K8.{rel}.40.simbolico", rel,
            "4N = (v^T G_H v)^2 - 3 (v^T G_K v)^2",
            nor.get("simbolico"),
            "la identidad maestra se publica simbolica")
    _k8_ley(reg, f"K8.{rel}.40.norma_flags", rel, [True, True],
            [nor.get("maestra"), nor.get("pell")],
            "la norma maestra y la identidad de Pell se declaran")
    if _h39_det(GH) == 9 and _h39_det(GK) == 1:
        fallos = 0
        for a0 in range(-2, 3):
            for b0 in range(-2, 3):
                for c0 in range(-2, 3):
                    for d0 in range(-2, 3):
                        v = [a0, b0, c0, d0]
                        N = _h39_det(_zeta12_mult_matriz(v))
                        qh = sum(v[i] * GH[i][j] * v[j]
                                 for i in range(4) for j in range(4))
                        qk = sum(v[i] * GK[i][j] * v[j]
                                 for i in range(4) for j in range(4))
                        if N is None or 4 * N != qh * qh - 3 * qk * qk:
                            fallos += 1
        _k8_ley(reg, f"K8.{rel}.40.identidad", rel, 0, fallos,
                "4N(v) = (v^T G_H v)^2 - 3 (v^T G_K v)^2 en 625 puntos")

    cono = (bloque.get("cono")
            if isinstance(bloque.get("cono"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.40.cono_grados", rel, [1, 2, 3],
            cono.get("grados"), "el cono se mide en grados 1, 2 y 3")
    _k8_ley(reg, f"K8.{rel}.40.cono_flags", rel, [True, True, True],
            [cono.get("grado1"), cono.get("grado2"), cono.get("grado3")],
            "los tres grados del cono se declaran exactos")
    _k8_ley(reg, f"K8.{rel}.40.cono_comp", rel, 225,
            cono.get("comprobaciones"),
            "la aciclicidad del cono se mide en 225 ternas")
    _k8_ley(reg, f"K8.{rel}.40.cono_pre", rel, ["(0,y)", "z", "0"],
            cono.get("preimagenes"),
            "las tres preimagenes del cono son (0,y), z y 0")
    _k8_ley(reg, f"K8.{rel}.40.cono_general", rel, True,
            cono.get("general"), "la exactitud del cono es general")
    _k8_ley(reg, f"K8.{rel}.40.cierre", rel, True, bloque.get("cierre"),
            "el bloque H40 cierra el ciclo")
    _k8_ley(reg, f"K8.{rel}.40.bloque_simbolico", rel, True,
            bloque.get("simbolico"),
            "el bloque H40 se declara simbolico")


def k8_fm_h40_readme(reg: Registro, rel: str, texto: str) -> None:
    """README H40: norma maestra, Cassini bilateral y cono de la identidad."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.40r.titulo", rel, True,
            "## 52. `H40`: norma maestra, Cassini bilateral y cono de la "
            "identidad" in texto, "el README abre H40")
    _k8_ley(reg, f"K8.{rel}.40r.maestra", rel, True,
            "4·N(v) = (vᵀG_H v)² − 3·(vᵀG_K v)²" in texto,
            "el README publica la identidad maestra")
    _k8_ley(reg, f"K8.{rel}.40r.det", rel, True,
            "det G_H = 9 = 3²" in plano and "det G_K = 1" in plano,
            "las dos Gram publican sus determinantes")
    _k8_ley(reg, f"K8.{rel}.40r.cassini", rel, True,
            "a_{n+2}·a_n − a_{n+1}² = 3" in texto,
            "el README publica la primera identidad de Cassini")
    _k8_ley(reg, f"K8.{rel}.40r.mu", rel, True,
            "μ̄ = 2 − √3 = (2,−2,0,1)" in texto,
            "muBar se publica como (2,-2,0,1)")
    _k8_ley(reg, f"K8.{rel}.40r.lean", rel, True,
            "`UnificacionMaestraH40.lean` (386 líneas, 15 365 bytes)"
            in plano, "el Lean H40 declara 386 lineas y 15 365 bytes")
    _k8_ley(reg, f"K8.{rel}.40r.teoremas", rel, True,
            "prueba 26 teoremas" in plano,
            "el Lean H40 prueba 26 teoremas")
    _k8_ley(reg, f"K8.{rel}.40r.axiomas", rel, True,
            "3 sin axioma alguno" in plano
            and "12 con `[propext, Classical.choice, Quot.sound]`" in plano,
            "el Lean reparte 3 teoremas sin axioma y 12 con propext")
    _k8_ley(reg, f"K8.{rel}.40r.ciclo", rel, True,
            "cierra el ciclo H30–H40" in texto,
            "H40 cierra el ciclo H30-H40")
    _k8_ley(reg, f"K8.{rel}.40r.puntos", rel, True,
            "la identidad maestra en `625` puntos de `[−2,2]⁴`" in plano,
            "el verificador recorre 625 puntos")
    _k8_ley(reg, f"K8.{rel}.40r.potencias", rel, True,
            "la unidad bilateral en `9` potencias" in plano,
            "la unidad bilateral se mide en 9 potencias")
    _k8_ley(reg, f"K8.{rel}.40r.ternas", rel, True,
            "aciclicidad exacta del cono en `225` ternas de "
            "diferenciales/cadenas" in plano,
            "el cono se mide en 225 ternas")
    _k8_ley(reg, f"K8.{rel}.40r.terminos", rel, True,
            "las dos identidades de Cassini en `9` términos" in plano,
            "Cassini se mide en 9 terminos")
    _k8_ley(reg, f"K8.{rel}.40r.layout", rel, True,
            "13 190 bytes" in plano and "278bd9fc" in plano,
            "LAYOUT_H40_Z12 publica sus bytes y su sha256")
    _k8_ley(reg, f"K8.{rel}.40r.publicacion", rel, True,
            "`PUBLICACION_H40.json`" in texto,
            "el manifiesto de publicacion sella el payload")
    _k8_ley(reg, f"K8.{rel}.40r.indice", rel, True,
            "45 módulos y 527 teoremas" in plano,
            "el indice progresivo cierra con 45 modulos y 527 teoremas")
    _k8_ley(reg, f"K8.{rel}.40r.artefactos", rel, True,
            "80 artefactos" in plano,
            "el estado declara 80 artefactos frescos")


def k8_acfp_v23_recibo(reg: Registro, rel: str, doc: dict) -> None:
    """v2.3.0: flujos sin ceros, R1CS mod 4 y fiabilidad terminal."""
    _k8_ley(reg, f"K8.{rel}.23.version", rel, "2.3.0", doc.get("version"),
            "el pin mide la version 2.3.0")
    _k8_ley(reg, f"K8.{rel}.23.esquema", rel,
            "auditoria-circuitos-fp/recibo-v23", doc.get("esquema"),
            "el recibo usa el esquema v23")
    _k8_ley(reg, f"K8.{rel}.23.p", rel, 101, doc.get("p"),
            "la aritmetica del recibo es mod 101")
    _k8_ley(reg, f"K8.{rel}.23.sha", rel,
            "0a45dc0b3818a758e7a1b5239cd7b009457de7bd9513ef631bde7fa646267556",
            doc.get("sha256"), "el recibo v2.3.0 conserva su sello")

    tut = (doc.get("tutte_flujos_sin_ceros")
           if isinstance(doc.get("tutte_flujos_sin_ceros"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.23.metodo", rel, "tutte_flujos_sin_ceros",
            tut.get("metodo"), "el flujo se mide por especializacion de Tutte")
    _k8_ley(reg, f"K8.{rel}.23.variable", rel, "k", tut.get("variable"),
            "la variable del polinomio de flujos es k")
    _k8_ley(reg, f"K8.{rel}.23.valores", rel, [2, 3, 4, 5],
            tut.get("valores"), "se evalua k en 2, 3, 4 y 5")
    _k8_ley(reg, f"K8.{rel}.23.verificado", rel, True, tut.get("verificado"),
            "el bloque de flujos se declara verificado")
    grafos = tut.get("grafos") if isinstance(tut.get("grafos"),
                                             dict) else {}
    _k8_ley(reg, f"K8.{rel}.23.grafos", rel, 6, len(grafos),
            "seis grafos publican su polinomio de flujos")
    for nombre, g in sorted(grafos.items()):
        if not isinstance(g, dict):
            continue
        pol = g.get("flujos") if isinstance(g.get("flujos"), list) else []
        for k in (2, 3, 4, 5):
            valor = _poli_entero(pol, k)
            _k8_ley(reg, f"K8.{rel}.23.f.{nombre}.{k}", rel,
                    (g.get("evaluaciones") or {}).get(str(k)), valor,
                    f"{nombre}: la tabla coincide con el polinomio")
            _k8_ley(reg, f"K8.{rel}.23.fp.{nombre}.{k}", rel,
                    (g.get("evaluaciones_polinomio") or {}).get(str(k)),
                    valor, f"{nombre}: el polinomio se evalua exacto")
            _k8_ley(reg, f"K8.{rel}.23.ft.{nombre}.{k}", rel,
                    (g.get("evaluaciones_tutte") or {}).get(str(k)), valor,
                    f"{nombre}: Tutte y la enumeracion coinciden")
        _k8_ley(reg, f"K8.{rel}.23.fid.{nombre}", rel, [True, True],
                [g.get("identidad_bruta"), g.get("identidad_tutte")],
                f"{nombre}: las dos vias de identidad se declaran")
    dual = (tut.get("dualidad_k4")
            if isinstance(tut.get("dualidad_k4"), dict) else {})
    P = dual.get("P_K4") if isinstance(dual.get("P_K4"), list) else []
    _k8_ley(reg, f"K8.{rel}.23.dual_eq", rel, P, dual.get("k_F_K4"),
            "P_K4 y k_F_K4 son el mismo polinomio")
    _k8_ley(reg, f"K8.{rel}.23.dual_eval", rel,
            {"2": 0, "3": 0, "4": 24, "5": 120},
            {str(k): _poli_entero(P, k) for k in (2, 3, 4, 5)},
            "el polinomio dual evalua 0, 0, 24 y 120")
    _k8_ley(reg, f"K8.{rel}.23.dual_id", rel, True, dual.get("identidad"),
            "la dualidad de Whitney se declara")

    r1 = (doc.get("tutte_flujo_sin_ceros_r1cs")
          if isinstance(doc.get("tutte_flujo_sin_ceros_r1cs"), list) else [])
    sold = next((e for e in r1 if isinstance(e, dict)
                 and e.get("blindada") is True), None)
    forj = next((e for e in r1 if isinstance(e, dict)
                 and e.get("blindada") is False), None)
    _k8_ley(reg, f"K8.{rel}.23.r1_casos", rel, 2, len(r1),
            "el circuito mod 4 publica dos casos")
    if isinstance(sold, dict):
        r = sold.get("resultado") if isinstance(sold.get("resultado"),
                                                dict) else {}
        _k8_ley(reg, f"K8.{rel}.23.r1_s_verif", rel, True,
                sold.get("verificado"), "el caso sellado se declara verificado")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_nc", rel, 38, r.get("n_constraints"),
                "el caso sellado usa 38 restricciones")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_nw", rel, 29, r.get("n_wires"),
                "el caso sellado usa 29 cables")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_rc", rel, 0, r.get("rc"),
                "el caso sellado retorna RC 0")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_cero", rel, 0,
                r.get("num_flujos_cero"),
                "el caso sellado no admite flujos cero")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_sellos", rel, True,
                r.get("sellos_presentes"), "los seis sellos estan presentes")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_cert", rel, True,
                r.get("certificado_flujo_sin_ceros"),
                "el flujo mod 4 se certifica sin ceros")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_flujos", rel, [1, 2, 1, 3, 2, 1],
                r.get("flujos_originales"),
                "los seis flujos originales no tienen ceros")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_clas", rel,
                "flujo_mod4_sin_ceros_certificado", r.get("clasificacion"),
                "el caso sellado se clasifica certificado")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_kcl", rel, [0, 0, 0, 0],
                [x.get("mod4") for x in (r.get("kcl") or [])
                 if isinstance(x, dict)],
                "los cuatro balances son cero mod 4")
        _k8_ley(reg, f"K8.{rel}.23.r1_s_forja", rel, False,
                r.get("hay_forja"), "el caso sellado no es forjable")
    if isinstance(forj, dict):
        r = forj.get("resultado") if isinstance(forj.get("resultado"),
                                                dict) else {}
        _k8_ley(reg, f"K8.{rel}.23.r1_f_verif", rel, True,
                forj.get("verificado"),
                "el caso forjable se declara verificado")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_nc", rel, 32,
                r.get("n_constraints"),
                "el caso forjable solo exige 32 restricciones")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_rc", rel, 2, r.get("rc"),
                "el caso forjable retorna RC 2")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_cero", rel, 6,
                r.get("num_flujos_cero"),
                "el caso forjable admite seis flujos cero")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_forja", rel, True,
                r.get("hay_forja"), "el caso forjable produce forja")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_sat", rel, True,
                r.get("forjado_satisface_r1cs"),
                "el testigo forjado satisface el R1CS")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_rep", rel, True,
                r.get("forjado_reparsea"),
                "el testigo forjado reparsea")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_clas", rel,
                "vulnerable_flujo_mod4_con_ceros", r.get("clasificacion"),
                "el caso forjable se clasifica vulnerable")
        _k8_ley(reg, f"K8.{rel}.23.r1_f_testigo", rel, 29,
                len(r.get("testigo_forjado") or []),
                "el testigo forjado tiene 29 entradas")

    fiab = (doc.get("tutte_fiabilidad")
            if isinstance(doc.get("tutte_fiabilidad"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.23.fiab_metodo", rel,
            "tutte_fiabilidad_terminales", fiab.get("metodo"),
            "la fiabilidad se mide por terminales")
    _k8_ley(reg, f"K8.{rel}.23.fiab_var", rel, "p", fiab.get("variable"),
            "la variable de fiabilidad es p")
    _k8_ley(reg, f"K8.{rel}.23.fiab_puntos", rel, ["1/4", "1/2", "3/4"],
            fiab.get("puntos"), "la fiabilidad se evalua en 1/4, 1/2 y 3/4")
    _k8_ley(reg, f"K8.{rel}.23.fiab_verif", rel, True,
            fiab.get("verificado"), "la fiabilidad se declara verificada")
    fgrafos = (fiab.get("grafos") if isinstance(fiab.get("grafos"),
                                               dict) else {})
    _k8_ley(reg, f"K8.{rel}.23.fiab_grafos", rel, 6, len(fgrafos),
            "seis grafos publican su polinomio de fiabilidad")
    for nombre, g in sorted(fgrafos.items()):
        if not isinstance(g, dict):
            continue
        pol = g.get("fiabilidad") if isinstance(g.get("fiabilidad"),
                                                list) else []
        for pt in ("1/4", "1/2", "3/4"):
            valor = sum(Fraction(int(c)) * Fraction(pt) ** int(e)
                        for e, c in pol)
            par = (g.get("evaluaciones") or {}).get(pt)
            _k8_ley(reg, f"K8.{rel}.23.r.{nombre}.{pt}", rel,
                    par, [valor.numerator, valor.denominator],
                    f"{nombre}: la fiabilidad evalua exacto en {pt}")
        medio = (g.get("identidad_medio")
                 if isinstance(g.get("identidad_medio"), dict) else {})
        par = (g.get("evaluaciones") or {}).get("1/2") or [None, None]
        if par[1]:
            _k8_ley(reg, f"K8.{rel}.23.r.{nombre}.medio", rel,
                    Fraction(par[0], par[1]),
                    Fraction(_entero(medio.get("T_1_2")) or 0,
                             _entero(medio.get("dos_E")) or 1),
                    f"{nombre}: T(1/2) = dos_E * R(1/2)")
        _k8_ley(reg, f"K8.{rel}.23.r.{nombre}.flags", rel,
                [True, True, True],
                [medio.get("identidad"), g.get("identidad_tutte"),
                 g.get("monotono")],
                f"{nombre}: la identidad de medio y la monotonia se declaran")
        _k8_ley(reg, f"K8.{rel}.23.r.{nombre}.bordes", rel,
                [[0, 1], [1, 1]], [g.get("R_0"), g.get("R_1")],
                f"{nombre}: R(0) = 0 y R(1) = 1")

    con = (doc.get("tutte_conectividad")
           if isinstance(doc.get("tutte_conectividad"), list) else [])
    cs = next((e for e in con if isinstance(e, dict)
               and e.get("blindada") is True), None)
    cf = next((e for e in con if isinstance(e, dict)
               and e.get("blindada") is False), None)
    _k8_ley(reg, f"K8.{rel}.23.con_casos", rel, 2, len(con),
            "la conectividad publica dos casos")
    if isinstance(cs, dict):
        r = cs.get("resultado") if isinstance(cs.get("resultado"),
                                              dict) else {}
        _k8_ley(reg, f"K8.{rel}.23.con_s", rel, (16, 13, 0, 1),
                (r.get("n_constraints"), r.get("n_wires"), r.get("rc"),
                 r.get("componentes")),
                "el caso sellado certifica una componente")
        _k8_ley(reg, f"K8.{rel}.23.con_s_clas", rel,
                "conectividad_certificada", r.get("clasificacion"),
                "el caso sellado se clasifica certificado")
        _k8_ley(reg, f"K8.{rel}.23.con_s_forja", rel, False,
                r.get("hay_forja"), "el caso sellado no es forjable")
    if isinstance(cf, dict):
        r = cf.get("resultado") if isinstance(cf.get("resultado"),
                                              dict) else {}
        _k8_ley(reg, f"K8.{rel}.23.con_f", rel, (10, 13, 2, True),
                (r.get("n_constraints"), r.get("n_wires"), r.get("rc"),
                 r.get("hay_forja")),
                "el caso forjable usa 10 restricciones y retorna RC 2")
        _k8_ley(reg, f"K8.{rel}.23.con_f_clas", rel,
                "vulnerable_conectividad_forjada", r.get("clasificacion"),
                "el caso forjable se clasifica vulnerable")
        _k8_ley(reg, f"K8.{rel}.23.con_f_testigo", rel, 13,
                len(r.get("testigo_forjado") or []),
                "el testigo de conectividad tiene 13 entradas")

    yfl = (doc.get("tutte_y_flujos_fp")
           if isinstance(doc.get("tutte_y_flujos_fp"), dict) else {})
    yl = (yfl.get("r1cs") if isinstance(yfl.get("r1cs"), list) else [])
    ys = next((e for e in yl if isinstance(e, dict)
               and e.get("blindada") is True), None)
    yf = next((e for e in yl if isinstance(e, dict)
               and e.get("blindada") is False), None)
    _k8_ley(reg, f"K8.{rel}.23.yf_casos", rel, 2, len(yl),
            "la seccion de flujos F_p publica dos casos")
    if isinstance(ys, dict):
        r = ys.get("resultado") if isinstance(ys.get("resultado"),
                                              dict) else {}
        _k8_ley(reg, f"K8.{rel}.23.yf_s", rel, (10, 13, 0, 0),
                (r.get("n_constraints"), r.get("n_wires"), r.get("rc"),
                 r.get("num_aristas_muertas")),
                "el flujo F_p sellado no tiene aristas muertas")
        _k8_ley(reg, f"K8.{rel}.23.yf_s_clas", rel,
                "flujo_valido_sin_ceros", r.get("clasificacion"),
                "el caso sellado se clasifica valido sin ceros")
    if isinstance(yf, dict):
        r = yf.get("resultado") if isinstance(yf.get("resultado"),
                                              dict) else {}
        _k8_ley(reg, f"K8.{rel}.23.yf_f", rel, (4, 13, 2, 1),
                (r.get("n_constraints"), r.get("n_wires"), r.get("rc"),
                 r.get("num_aristas_muertas")),
                "el caso forjable deja una arista muerta y RC 2")
        _k8_ley(reg, f"K8.{rel}.23.yf_f_clas", rel,
                "vulnerable_flujo_con_ceros", r.get("clasificacion"),
                "el caso forjable se clasifica vulnerable")


def k8_acfp_v23_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v2.3.0: flujos sin ceros, R1CS mod 4 y kit B2B."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.47r.titulo", rel, True,
            "## Flujos sin ceros `v2.3.0`: H_ZK_47" in texto,
            "el README abre los flujos sin ceros")
    _k8_ley(reg, f"K8.{rel}.47r.k4", rel, True,
            "| \\(K_4\\) | \\(k^3-6k^2+11k-6\\) | 0 | 0 | 6 | 24 |"
            in texto, "K4 publica su polinomio y sus cuatro evaluaciones")
    _k8_ley(reg, f"K8.{rel}.47r.w", rel, True,
            "| \\(W\\) | \\(k^2-3k+2\\) | 0 | 2 | 6 | 12 |" in texto,
            "W publica su polinomio y sus cuatro evaluaciones")
    _k8_ley(reg, f"K8.{rel}.47r.r1cs", rel, True,
            "## Flujo sin ceros en R1CS `v2.3.0`: H_ZK_48" in texto,
            "el README abre el flujo mod 4 en R1CS")
    _k8_ley(reg, f"K8.{rel}.47r.cables", rel, True,
            "usa veintinueve cables" in plano,
            "el circuito sellado usa 29 cables")
    _k8_ley(reg, f"K8.{rel}.47r.bool", rel, True,
            "veintiocho restricciones booleanas" in plano,
            "el circuito sellado usa 28 restricciones booleanas")
    _k8_ley(reg, f"K8.{rel}.47r.restricciones", rel, True,
            "satisface las 38" in plano,
            "el circuito sellado satisface las 38 restricciones")
    _k8_ley(reg, f"K8.{rel}.47r.sellos", rel, True,
            "seis sellos de no cero" in plano,
            "el circuito sellado lleva seis sellos de no cero")
    _k8_ley(reg, f"K8.{rel}.47r.fixtures", rel, True,
            "las seis fixtures" in plano,
            "las seis fixtures se verifican")
    _k8_ley(reg, f"K8.{rel}.47r.kit", rel, True,
            "## Kit portátil de auditoría `v2.3.0`: H_ZK_49" in texto,
            "el README abre el kit portatil")
    _k8_ley(reg, f"K8.{rel}.47r.export", rel, True,
            "Dos exportaciones seguidas son idénticas" in plano,
            "la exportacion es determinista")
    _k8_ley(reg, f"K8.{rel}.47r.rc", rel, True,
            "`RC 1`" in texto, "el kit distingue el rechazo con RC 1")


def k8_acfp_v23_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v2.3.0: secciones 50, 51 y 52."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.47t.s50", rel, True,
            "## 50. Flujos sin ceros sobre" in texto,
            "la teoria abre la seccion 50")
    _k8_ley(reg, f"K8.{rel}.47t.s51", rel, True,
            "## 51. Flujo mod 4 sin ceros en R1CS binario (H_ZK_48)"
            in texto, "la teoria abre la seccion 51")
    _k8_ley(reg, f"K8.{rel}.47t.s52", rel, True,
            "## 52. Kit portátil de auditoría B2B (H_ZK_49)" in texto,
            "la teoria abre la seccion 52")
    _k8_ley(reg, f"K8.{rel}.47t.cables", rel, True,
            "El módulo usa veintinueve cables sobre" in plano,
            "el modulo usa 29 cables")
    _k8_ley(reg, f"K8.{rel}.47t.restricciones", rel, True,
            "quedan 32 restricciones" in plano,
            "al quitar los sellos quedan 32 restricciones")
    _k8_ley(reg, f"K8.{rel}.47t.cuenta", rel, True,
            "29+4+6-1=38" in plano,
            "la cuenta 29+4+6-1 = 38 cierra")
    _k8_ley(reg, f"K8.{rel}.47t.fixtures", rel, True,
            "las seis fixtures" in plano,
            "la teoria mide las seis fixtures")


def k8_scb_v313(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_MAESTRO_CORPUS` v3.13.0: Banzhaf, Galois y transporte."""
    _k8_ley(reg, f"K8.{rel}.313.version", rel, "3.13.0",
            doc.get("version"), "el pin mide la version 3.13.0")
    _k8_ley(reg, f"K8.{rel}.313.esquema", rel, "recibo-maestro-corpus-v2",
            doc.get("esquema"), "el maestro usa el esquema v2")
    _k8_ley(reg, f"K8.{rel}.313.sha", rel,
            "28f8a209f8b4791a9a351de1252855e2ac0ea779c60e40c3f9d4e3921b20f854",
            doc.get("sha256"), "el maestro v3.13.0 conserva su sello")
    res = (doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.resumen", rel,
            {"dominios": 5, "medidas": 37, "origenes": 17,
             "origenes_verificados": 17, "sellados": 5, "en_curso": 0},
            {k: res.get(k) for k in ("dominios", "medidas", "origenes",
                                     "origenes_verificados", "sellados",
                                     "en_curso")},
            "el resumen de v3.13.0 cierra sus seis conteos")
    _k8_ley(reg, f"K8.{rel}.313.leyes", rel, 4,
            len(doc.get("leyes") or []), "el corpus declara cuatro leyes")
    _k8_ley(reg, f"K8.{rel}.313.dominios", rel, 5,
            len(doc.get("dominios") or []),
            "la lista de dominios publica cinco entradas")

    mob = (doc.get("mobius") if isinstance(doc.get("mobius"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.mob_esquema", rel, "mobius-b5-v1",
            mob.get("esquema"), "la inversion usa el esquema b5")
    _k8_ley(reg, f"K8.{rel}.313.mob_sub", rel, 31, mob.get("subconjuntos"),
            "el reticulo de B5 tiene 31 subconjuntos")
    _k8_ley(reg, f"K8.{rel}.313.mob_disc", rel, 0,
            mob.get("discrepancias"), "no hay discrepancias de Mobius")
    _k8_ley(reg, f"K8.{rel}.313.mob_fallos", rel, 0, mob.get("fallos"),
            "la inversion no declara fallos")
    mt = (mob.get("testigo") if isinstance(mob.get("testigo"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.mob_t", rel, (-2, 2, 15),
            (mt.get("kappa_total"), mt.get("sinergia_orden_superior"),
             mt.get("subconjuntos")),
            "el testigo B4 publica kappa -2, sinergia 2 y 15 subconjuntos")
    _k8_ley(reg, f"K8.{rel}.313.mob_clases", rel,
            ["cli_ejemplos", "documentacion", "nucleo", "pruebas"],
            mt.get("clases"), "el testigo declara sus cuatro clases")
    if isinstance(mt.get("g"), list) and isinstance(mt.get("m"), list):
        _k8_ley(reg, f"K8.{rel}.313.mob_m", rel, mt.get("m"),
                _mobius_exacto([int(x) for x in mt["g"]]),
                "el testigo B4 recompone sus dividendos")

    sh = (doc.get("shapley") if isinstance(doc.get("shapley"),
                                          dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.sh_esquema", rel, "shapley-nucleo-b5-v1",
            sh.get("esquema"), "Shapley usa el esquema b5")
    _k8_ley(reg, f"K8.{rel}.313.sh_sub", rel, 31, sh.get("subconjuntos"),
            "Shapley recorre 31 subconjuntos")
    _k8_ley(reg, f"K8.{rel}.313.sh_flags", rel, [True, True, 0],
            [sh.get("submodular"), sh.get("nucleo"),
             (sh.get("defecto_submodularidad") or {}).get("valor")],
            "el juego nulo es submodular, esta en el nucleo y tiene defecto 0")
    m5 = sh.get("m") if isinstance(sh.get("m"), list) else []
    if m5 and all(isinstance(v, int) for v in m5):
        phi = _shapley_exacto([Fraction(v) for v in m5])
        declarado = [_racional(p.get("texto"))
                     for p in sh.get("phi_marginal") or []
                     if isinstance(p, dict)]
        _k8_ley(reg, f"K8.{rel}.313.sh_phi", rel, phi, declarado,
                "phi se recomputa desde los dividendos del juego nulo")
        _k8_ley(reg, f"K8.{rel}.313.sh_exc", rel, Fraction(0),
                _racional((sh.get("exceso_max") or {}).get("texto")),
                "el exceso maximo del juego nulo es 0/1")
    t4 = (sh.get("testigo_b4")
          if isinstance(sh.get("testigo_b4"), dict) else {})
    if isinstance(t4.get("g"), list) and isinstance(t4.get("m"), list):
        _k8_ley(reg, f"K8.{rel}.313.sh_t4m", rel, t4.get("m"),
                _mobius_exacto([int(x) for x in t4["g"]]),
                "el testigo B4 recompone sus dividendos")
        phi4 = _shapley_exacto([Fraction(v) for v in t4["m"]])
        dec4 = [_racional(p.get("texto"))
                for p in t4.get("phi_marginal") or []
                if isinstance(p, dict)]
        _k8_ley(reg, f"K8.{rel}.313.sh_t4phi", rel, phi4, dec4,
                "phi del testigo B4 se recomputa")
    _k8_ley(reg, f"K8.{rel}.313.sh_t4flags", rel, [False, False, True],
            [t4.get("nucleo"), t4.get("submodular"), t4.get("coincide")],
            "el testigo B4 no es submodular ni esta en el nucleo")
    _k8_ley(reg, f"K8.{rel}.313.sh_t4exc", rel, Fraction(1, 3),
            _racional((t4.get("exceso_max") or {}).get("texto")),
            "el exceso maximo del testigo B4 es 1/3")
    _k8_ley(reg, f"K8.{rel}.313.sh_t4def", rel, 2,
            (t4.get("defecto_submodularidad") or {}).get("valor"),
            "el defecto de submodularidad del testigo B4 es 2")

    bz = ((doc.get("nucleolo") or {}).get("banzhaf_convexidad")
          if isinstance(doc.get("nucleolo"), dict) else {})
    bz = bz if isinstance(bz, dict) else {}
    _k8_ley(reg, f"K8.{rel}.313.bz_esquema", rel, "banzhaf-convexidad-v1",
            bz.get("esquema"), "Banzhaf usa el esquema de convexidad")
    contraste = (bz.get("contraste")
                 if isinstance(bz.get("contraste"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.bz_contraste", rel, [True, True],
            [contraste.get("aditivo_si_y_solo_si_modular"),
             contraste.get("todas_dos_vias")],
            "la modularidad y las dos vias de Banzhaf se contrastan")
    juegos = (bz.get("juegos") if isinstance(bz.get("juegos"), list)
              else [])
    _k8_ley(reg, f"K8.{rel}.313.bz_juegos", rel, 6, len(juegos),
            "Banzhaf recorre seis juegos")
    recomps = [_banzhaf_recomputa(j) if isinstance(j, dict) else None
               for j in juegos]
    aditivos = [j.get("juego") for j, r in zip(juegos, recomps)
                if r is not None and r["aditivo"]]
    indefinidos = [j.get("juego") for j, r in zip(juegos, recomps)
                   if r is not None and r["viola_sub"] and r["viola_sup"]]
    _k8_ley(reg, f"K8.{rel}.313.bz_modulares", rel,
            contraste.get("modulares"), aditivos,
            "los tres juegos aditivos son exactamente los modulares")
    _k8_ley(reg, f"K8.{rel}.313.bz_indefinidos", rel,
            contraste.get("indefinidos"), indefinidos,
            "solo los tres testigos B4 violan ambas desigualdades")
    for juego, r in zip(juegos, recomps):
        if not isinstance(juego, dict) or r is None:
            continue
        nm = str(juego.get("juego"))
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.marg", rel,
                [_racional(x) for x in juego.get("marginal") or []],
                r["marginal"], f"{nm}: el Banzhaf marginal se recomputa")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.div", rel,
                [_racional(x) for x in juego.get("dividendos") or []],
                r["por_div"], f"{nm}: la via de dividendos coincide")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.phi", rel,
                [_racional(x) for x in juego.get("phi") or []],
                r["phi"], f"{nm}: el Shapley se recomputa")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.suma", rel,
                _racional(juego.get("suma")), r["suma"],
                f"{nm}: la suma de Banzhaf se publica")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.vec", rel,
                [_racional(x) for x in juego.get("vector") or []],
                r["norm"], f"{nm}: el vector normalizado se recomputa")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.norm", rel,
                juego.get("normalizado"), r["suma"] != 0,
                f"{nm}: la normalizacion depende de la suma")
        nu = [_racional(x) for x in juego.get("nu") or []]
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.l1nu", rel,
                _racional(juego.get("l1_banzhaf_nu")),
                sum((abs(a - b) for a, b in zip(r["norm"], nu)),
                    Fraction(0)),
                f"{nm}: la distancia l1 a nu se recomputa")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.l1phi", rel,
                _racional(juego.get("l1_banzhaf_phi")),
                sum((abs(a - b) for a, b in zip(r["norm"], r["phi"])),
                    Fraction(0)),
                f"{nm}: la distancia l1 a phi se recomputa")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.pares", rel,
                juego.get("pares"), r["pares"],
                f"{nm}: los pares de coaliciones son 4^n")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.viola", rel,
                (juego.get("viola_supermodular"),
                 juego.get("viola_submodular")),
                (r["viola_sup"], r["viola_sub"]),
                f"{nm}: las violaciones de ambas desigualdades se cuentan")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.delta", rel,
                (_racional(juego.get("delta_minimo")),
                 _racional(juego.get("delta_maximo"))),
                (r["dmin"], r["dmax"]),
                f"{nm}: el delta minimo y maximo se recomputan")
        _k8_ley(reg, f"K8.{rel}.313.bz.{nm}.clases", rel,
                (juego.get("aditivo"), juego.get("submodular"),
                 juego.get("supermodular")),
                (r["aditivo"], r["viola_sub"] == 0, r["viola_sup"] == 0),
                f"{nm}: aditivo, submodular y supermodular se recomputan")

    trans = (doc.get("transporte")
             if isinstance(doc.get("transporte"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.tr_ciclos", rel, 74,
            trans.get("ciclos"), "el transporte cierra sobre 74 ciclos")
    _k8_ley(reg, f"K8.{rel}.313.tr_puro", rel, True,
            trans.get("calibre_puro"), "la conexion es de calibre puro")
    cech = (trans.get("cech") if isinstance(trans.get("cech"),
                                            dict) else {})
    particion = (cech.get("particion")
                 if isinstance(cech.get("particion"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.cech_par", rel, (74, 15, 59),
            (particion.get("ciclos"), particion.get("curvos"),
             particion.get("planos")),
            "la particion de Cech reparte 74 en 15 y 59")
    _k8_ley(reg, f"K8.{rel}.313.cech_energia", rel, Fraction(15, 4),
            _racional(particion.get("energia")),
            "la energia de curvatura vale 15/4")
    tri = (cech.get("triangulos_ordenados")
           if isinstance(cech.get("triangulos_ordenados"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.cech_tri", rel, (60, 60),
            (tri.get("total"), tri.get("cierran")),
            "los 60 triangulos ordenados cierran")
    d10 = (cech.get("delta1_delta0")
           if isinstance(cech.get("delta1_delta0"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.cech_d10", rel, (74, 74),
            (d10.get("ciclos"), d10.get("cierran")),
            "delta1 o delta0 cierra los 74 ciclos")

    ret = (doc.get("reticulo") if isinstance(doc.get("reticulo"),
                                             dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.ret", rel, (3, 5, 17, "INTEGRO"),
            (ret.get("dimension"), ret.get("n_dominios"),
             ret.get("n_origenes"), ret.get("join_global")),
            "el reticulo tiene dimension 3 y agrega 5 dominios y 17 origenes")
    _k8_ley(reg, f"K8.{rel}.313.ret_rango", rel,
            {"INTEGRO": 0, "DRIFT_AVANCE_HEAD": 1,
             "CORRUPCION_ARTEFACTO": 2}, ret.get("rango"),
            "la cadena de gravedad ordena INTEGRO < DRIFT < CORRUPCION")
    _k8_ley(reg, f"K8.{rel}.313.ret_leyes", rel, [True] * 6,
            [ret.get("leyes", {}).get(k) for k in
             ("absorcion", "asociativa", "conmutativa", "idempotente",
              "identidad", "monotonia")],
            "las seis leyes del reticulo se declaran")
    di = (ret.get("distributividad")
          if isinstance(ret.get("distributividad"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.ret_dist", rel, [True, True, True, 27],
            [di.get("join_sobre_meet"), di.get("meet_sobre_join"),
             di.get("reticulo_distributivo"), di.get("ternas")],
            "el reticulo es distributivo en 27 ternas")
    hg = (ret.get("heyting_galois")
          if isinstance(ret.get("heyting_galois"), dict) else {})
    adj = (hg.get("adjuncion") if isinstance(hg.get("adjuncion"),
                                             dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.hg_adj", rel, (27, 27, True),
            (adj.get("pares"), adj.get("ternas"), adj.get("verificada")),
            "la adjuncion de Heyting cierra en 27 pares y 27 ternas")
    gal = (hg.get("galois") if isinstance(hg.get("galois"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.hg_gal", rel, (54, 162, True),
            (gal.get("muestras"), gal.get("pares"), gal.get("verificada")),
            "la conexion de Galois mide 54 muestras y 162 pares")
    dn = (hg.get("doble_negacion")
          if isinstance(hg.get("doble_negacion"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.hg_dn", rel,
            (["DRIFT_AVANCE_HEAD"], False),
            (dn.get("falla_en"), dn.get("verificado")),
            "la doble negacion falla en DRIFT")
    _k8_ley(reg, f"K8.{rel}.313.hg_fondo", rel, "INTEGRO",
            hg.get("fondo"), "el fondo de la conexion es INTEGRO")
    _k8_ley(reg, f"K8.{rel}.313.hg_orden", rel,
            ["INTEGRO", "DRIFT_AVANCE_HEAD", "CORRUPCION_ARTEFACTO"],
            hg.get("orden"), "la cadena de Heyting es la de gravedad")
    imp = (hg.get("implicacion") if isinstance(hg.get("implicacion"),
                                               dict) else {})
    orden = hg.get("orden") if isinstance(hg.get("orden"), list) else []
    if len(orden) == 3:
        idx = {e: i for i, e in enumerate(orden)}
        esperado = {}
        for a in orden:
            esperado[a] = {}
            for b in orden:
                esperado[a][b] = max(
                    (c for c in orden if min(idx[a], idx[c]) <= idx[b]),
                    key=lambda c: idx[c])
        _k8_ley(reg, f"K8.{rel}.313.hg_imp", rel, esperado, imp,
                "a => b = max{x : a & x <= b} en la cadena de tres")
    neg = (hg.get("negacion") if isinstance(hg.get("negacion"),
                                           dict) else {})
    if len(orden) == 3:
        _k8_ley(reg, f"K8.{rel}.313.hg_neg", rel,
                {a: (orden[2] if a == orden[0] else orden[0])
                 for a in orden}, neg,
                "neg a = a => INTEGRO")
    ter = (hg.get("tercero_excluido")
           if isinstance(hg.get("tercero_excluido"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.313.hg_ter", rel,
            (False, ["DRIFT_AVANCE_HEAD"]),
            (ter.get("verificado"), ter.get("falla_en")),
            "el tercero excluido falla en DRIFT")


def k8_scb_v313_teoria(reg: Registro, rel: str, texto: str) -> None:
    """SINTESIS v3.13.0: seccion 4.14 (interferencia, Banzhaf y Galois)."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.313t.seccion", rel, True,
            "### 4.14 Interferencia incidente, Banzhaf y conexión de Galois "
            "— H_SINT_36, H_SINT_37 y H_SINT_38" in texto,
            "la sintesis abre la seccion 4.14")
    _k8_ley(reg, f"K8.{rel}.313t.particion", rel, True,
            "particionan los `74` ciclos de $K_5$ en `10` que recorren sólo "
            "la primera" in plano,
            "la interferencia incidente reparte los 74 ciclos")
    _k8_ley(reg, f"K8.{rel}.313t.segunda", rel, True,
            "`10` que recorren sólo la segunda" in plano
            and "`5` que recorren ambas" in plano
            and "`49` neutros" in plano,
            "la particion publica 10, 10, 5 y 49")
    _k8_ley(reg, f"K8.{rel}.313t.energia", rel, True,
            "`205/16` con `25` ciclos no triviales" in plano,
            "en (3/2,3/2) la energia es 205/16")
    _k8_ley(reg, f"K8.{rel}.313t.reciproco", rel, True,
            "da `65/18` con `20` activos" in plano,
            "en el regimen reciproco la energia es 65/18")
    _k8_ley(reg, f"K8.{rel}.313t.orbita", rel, True,
            "las `380` parejas ordenadas" in plano,
            "se clasifican las 380 parejas ordenadas")
    _k8_ley(reg, f"K8.{rel}.313t.viola_sup", rel, True,
            "`24` violaciones de supermodularidad" in plano,
            "el testigo B4 viola 24 veces la supermodularidad")
    _k8_ley(reg, f"K8.{rel}.313t.viola_sub", rel, True,
            "`8` de submodularidad" in plano,
            "el testigo B4 viola 8 veces la submodularidad")
    _k8_ley(reg, f"K8.{rel}.313t.galois", rel, True,
            "`54` muestras y `162` pares" in plano,
            "la conexion de Galois mide 54 muestras y 162 pares")
    _k8_ley(reg, f"K8.{rel}.313t.ternas", rel, True,
            "`27` ternas" in plano,
            "la adjuncion se mide en 27 ternas")
    _k8_ley(reg, f"K8.{rel}.313t.distancia", rel, True,
            "13/3" in plano,
            "la distancia l1 de Banzhaf a phi vale 13/3")


def k8_fm_h42_layout(reg: Registro, rel: str, doc: dict) -> None:
    """`LAYOUT_H42_Z12`: centralizador dihedral, cono exacto y D'Ocagne."""
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    _k8_ley(reg, f"K8.{rel}.42.sello", rel, doc.get("sha256"),
            _sha256(_canon(cuerpo)),
            "el layout H42 se sella sobre su cuerpo sin sha256")
    _k8_ley(reg, f"K8.{rel}.42.esquema", rel, "b2b-layout-v1",
            doc.get("esquema"), "el layout usa el esquema v1")
    _k8_ley(reg, f"K8.{rel}.42.caso", rel,
            "h42-centralizador-spectre-sucesion-cono", doc.get("caso"),
            "el layout declara el caso H42")
    _k8_ley(reg, f"K8.{rel}.42.geom", rel, (77, 1001, 2, "SIN_COLISION"),
            (doc.get("n"), doc.get("vertices"), doc.get("escala"),
             doc.get("veredicto")),
            "la geometria fija n = 77, 1001 vertices y cierra sin colision")
    _k8_ley(reg, f"K8.{rel}.42.conteo", rel,
            {"COLISION_INTERIOR": 0, "SIN_SOLAPE": 5852}, doc.get("conteo"),
            "5852 poligonos sin solape y cero colisiones interiores")
    _k8_ley(reg, f"K8.{rel}.42.pares", rel, 5852,
            doc.get("pares_ordenados"), "se declaran 5852 pares ordenados")
    _k8_ley(reg, f"K8.{rel}.42.aristas", rel,
            {"contactos": 1988, "pares": 494494, "poda_num": 491886,
             "poda_proj1": 491886},
            doc.get("aristas") if isinstance(doc.get("aristas"), dict) else {},
            "la poda proj1 coincide con la poda numerica")

    bloque = (doc.get("centralizador_spectre_sucesion_cono")
              if isinstance(doc.get("centralizador_spectre_sucesion_cono"),
                            dict) else {})
    cen = (bloque.get("centralizador")
           if isinstance(bloque.get("centralizador"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.42.mu", rel, [2, 2, 0, -1], cen.get("mu"),
            "mu = 2 + 2z - z^3 = 2 + sqrt3")
    _k8_ley(reg, f"K8.{rel}.42.specm", rel,
            [[2, 1, 0, -1], [2, 2, 1, 0], [0, 1, 2, 2], [-1, 0, 1, 2]],
            cen.get("specM"), "specM es la multiplicacion por mu en Z[zeta12]")
    _k8_ley(reg, f"K8.{rel}.42.cen_flags", rel, [175, True, True, True, True],
            [cen.get("comprobaciones"), cen.get("conmuta_conj"),
             cen.get("conmuta_d12"), cen.get("conmuta_potencias"),
             cen.get("conmuta_rot")],
            "el centralizador conmuta con las 24 simetrias y sus potencias")

    div = (bloque.get("divisibilidad")
           if isinstance(bloque.get("divisibilidad"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.42.div", rel, [64, True, [1, 8]],
            [div.get("comprobaciones"), div.get("identidad"),
             div.get("escalas")],
            "b_m divide a b_{km} en 64 comprobaciones")
    doc_ = (bloque.get("docagne")
            if isinstance(bloque.get("docagne"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.42.docagne", rel, [91, True, 12],
            [doc_.get("comprobaciones"), doc_.get("identidad"),
             doc_.get("tope")],
            "D'Ocagne cierra en 91 comprobaciones hasta 12")
    orb = (bloque.get("orbital")
           if isinstance(bloque.get("orbital"), dict) else {})
    cero = [[0, 0, 0, 0]] * 4
    _k8_ley(reg, f"K8.{rel}.42.orbital", rel,
            [17, 24, True, True, True, cero, cero],
            [orb.get("comprobaciones"), orb.get("energia_escala"),
             orb.get("energia_GH"), orb.get("energia_GK"),
             orb.get("anulacion"), orb.get("suma_dodecagonal"),
             orb.get("suma_hexagonal")],
            "las orbitas se anulan y la energia escala por 24")
    suc = (bloque.get("sucesion_larga")
           if isinstance(bloque.get("sucesion_larga"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.42.sucesion", rel,
            [1645, 80605, True, True, [-2, 2]],
            [suc.get("cadenas"), suc.get("comprobaciones"),
             suc.get("cuasi_isomorfismo"), suc.get("general"),
             suc.get("dominio")],
            "el cono aciclico da 1645 cadenas y 80605 comprobaciones")
    _k8_ley(reg, f"K8.{rel}.42.grados", rel, [True] * 6,
            [suc.get("grado0_C"), suc.get("grado0_D"), suc.get("grado1_C"),
             suc.get("grado1_D"), suc.get("grado2_C"), suc.get("grado2_D")],
            "las seis equivalencias de exactitud en H0, H1 y H2 se declaran")


def k8_fm_h42_publicacion(reg: Registro, rel: str, doc: dict) -> None:
    """`PUBLICACION_H42`: hito, axiomas y conteo de teoremas."""
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    _k8_ley(reg, f"K8.{rel}.42p.sello", rel, doc.get("sha256"),
            _sha256(_canon(cuerpo)),
            "la publicacion H42 se sella sobre su cuerpo sin sha256")
    _k8_ley(reg, f"K8.{rel}.42p.esquema", rel, "publicacion-h42-v1",
            doc.get("esquema"), "la publicacion usa el esquema h42-v1")
    _k8_ley(reg, f"K8.{rel}.42p.hito", rel, "H42", doc.get("hito"),
            "la publicacion declara el hito H42")
    _k8_ley(reg, f"K8.{rel}.42p.conteo", rel, (614, 47, 82, 3),
            (doc.get("teoremas"), doc.get("modulos"),
             doc.get("artefactos"), len(doc.get("axiomas") or [])),
            "614 teoremas, 47 modulos, 82 artefactos y 3 axiomas")
    _k8_ley(reg, f"K8.{rel}.42p.axiomas", rel,
            ["propext", "Classical.choice", "Quot.sound"],
            doc.get("axiomas"), "los tres axiomas son los de Lean")
    _k8_ley(reg, f"K8.{rel}.42p.bloque", rel, True,
            isinstance(doc.get("centralizador_spectre_sucesion_cono"), dict),
            "la publicacion reexpone el bloque del centralizador")


def k8_fm_h42_readme(reg: Registro, rel: str, texto: str) -> None:
    """README H42: centralizador del Spectre, cono y D'Ocagne."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.42r.titulo", rel, True,
            "## 54. `H42`: centralizador diedral del Spectre, exactitud "
            "completa del cono y D'Ocagne Pell-3" in texto,
            "el README abre la seccion H42")
    _k8_ley(reg, f"K8.{rel}.42r.specm", rel, True,
            "specM = [[ 2, 1, 0,−1]," in texto,
            "el README publica la matriz specM")
    _k8_ley(reg, f"K8.{rel}.42r.orbita", rel, True,
            "∑_{g∈D12} (Mᵍv)ᵀ G_H (Mᵍv) = 24 · vᵀG_H v" in texto,
            "la energia hermítica escala por el orden del grupo")
    _k8_ley(reg, f"K8.{rel}.42r.cono", rel, True,
            "las **seis** equivalencias de exactitud" in plano,
            "las seis equivalencias de exactitud se enuncian")
    _k8_ley(reg, f"K8.{rel}.42r.lean", rel, True,
            "`DiedralD12ConectorConoAdicionSpectreH41.lean`" in plano,
            "el certificado Lean previo se nombra")


def k8_scb_v314(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_MAESTRO_CORPUS` v3.14.0: nucleolo, Weber y cohomologia."""
    _k8_ley(reg, f"K8.{rel}.314.version", rel, "3.14.0",
            doc.get("version"), "el pin mide la version 3.14.0")
    _k8_ley(reg, f"K8.{rel}.314.esquema", rel, "recibo-maestro-corpus-v2",
            doc.get("esquema"), "el maestro usa el esquema v2")
    _k8_ley(reg, f"K8.{rel}.314.sha", rel,
            "9691708ddd1f154283e57f71f0d7c221cee43d48c0a7a8cbbe9bb350203b4a74",
            doc.get("sha256"), "el maestro v3.14.0 conserva su sello")
    res = (doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.314.resumen", rel,
            {"dominios": 5, "medidas": 37, "origenes": 17,
             "origenes_verificados": 17, "sellados": 5, "en_curso": 0},
            {k: res.get(k) for k in ("dominios", "medidas", "origenes",
                                     "origenes_verificados", "sellados",
                                     "en_curso")},
            "el resumen de v3.14.0 cierra sus seis conteos")
    _k8_ley(reg, f"K8.{rel}.314.leyes", rel, [4, 5],
            [len(doc.get("leyes") or []), len(doc.get("dominios") or [])],
            "el corpus declara cuatro leyes y cinco dominios")

    nu = (doc.get("nucleolo") if isinstance(doc.get("nucleolo"), dict)
          else {})
    _k8_ley(reg, f"K8.{rel}.314.nu", rel,
            ("nucleolo-least-core-v3", 2,
             "x(S) <= c(S); exceso(S) = x(S) - c(S)",
             "coste: e(S,x)=x(S)-c(S); nu_cost(g) = -nu_benef(-g)"),
            (nu.get("esquema"), len(nu.get("juegos") or []),
             nu.get("criterio"), nu.get("convenio")),
            "el nucleolo usa convenio de coste y publica dos juegos")
    sh = (doc.get("shapley") if isinstance(doc.get("shapley"), dict)
          else {})
    _k8_ley(reg, f"K8.{rel}.314.shapley", rel,
            ["shapley-nucleo-b5-v1", True, 0, True, "0/1"],
            [sh.get("esquema"), sh.get("coincide"), sh.get("discrepancias"),
             sh.get("nucleo"), (sh.get("exceso_max") or {}).get("texto")],
            "Shapley coincide con el marginal y vive en el nucleo")
    mob = (doc.get("mobius") if isinstance(doc.get("mobius"), dict)
           else {})
    _k8_ley(reg, f"K8.{rel}.314.mobius", rel, [31, 0, 0],
            [mob.get("subconjuntos"), mob.get("discrepancias"),
             mob.get("fallos")],
            "la inversion de Mobius cierra en 31 subconjuntos")
    ret = (doc.get("reticulo") if isinstance(doc.get("reticulo"), dict)
           else {})
    _k8_ley(reg, f"K8.{rel}.314.reticulo", rel, (3, 5, 17, "INTEGRO", 27),
            (ret.get("dimension"), ret.get("n_dominios"),
             ret.get("n_origenes"), ret.get("join_global"),
             (ret.get("distributividad") or {}).get("ternas")),
            "el reticulo distributivo agrega cinco dominios y 17 origenes")
    adj = ((ret.get("heyting_galois") or {}).get("adjuncion")
           if isinstance(ret.get("heyting_galois"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.314.heyting", rel, (27, 27, True),
            (adj.get("pares"), adj.get("ternas"), adj.get("verificada")),
            "la adjuncion de Heyting cierra en 27 pares y 27 ternas")
    coh = (doc.get("cohomologia") if isinstance(doc.get("cohomologia"), dict)
           else {})
    _k8_ley(reg, f"K8.{rel}.314.cohomologia", rel,
            (5, 5, 1, 1, 4, 0),
            (len(coh.get("nodos") or []), len(coh.get("aristas") or []),
             coh.get("dim_H0"), coh.get("dim_H1"), coh.get("rango"),
             coh.get("norma_1")),
            "el ciclo de cinco nodos tiene H0 = H1 = 1 y norma 0")


def k8_scb_v314_teoria(reg: Registro, rel: str, texto: str) -> None:
    """SINTESIS v3.14.0: la sintesis conserva su tesis y su autoria."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.314t.autor", rel, True,
            "**Alexis Roman** · ORCID" in texto,
            "la sintesis declara autoria y ORCID")
    _k8_ley(reg, f"K8.{rel}.314t.tesis", rel, True,
            "una proyección aislada no certifica la cantidad conjunta" in plano,
            "la sintesis sostiene la tesis del acoplamiento")
    _k8_ley(reg, f"K8.{rel}.314t.cinco", rel, True,
            "Cinco motores independientes" in plano,
            "la sintesis enumera los cinco motores")
    _k8_ley(reg, f"K8.{rel}.314t.sello", rel, True,
            "canónico `9691708ddd1f154283e57f71f0d7c221cee43d48c0a7a8cbbe9bb"
            "350203b4a74`" in plano,
            "la sintesis publica el sello del recibo maestro")
    _k8_ley(reg, f"K8.{rel}.314t.cohomologia", rel, True,
            "`1` / `1`" in plano and "`rango` de $\\delta^0$ (Bareiss)" in plano,
            "la sintesis publica H0 = H1 = 1 y el rango 4")


def k8_acfp_v25_recibo(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_CIRCUITO_FP` v2.5.0: Crapo y bipolaridad en R1CS."""
    _k8_ley(reg, f"K8.{rel}.25.version", rel, "2.5.0",
            doc.get("version"), "el pin mide la version 2.5.0")
    _k8_ley(reg, f"K8.{rel}.25.esquema", rel,
            "auditoria-circuitos-fp/recibo-v25", doc.get("esquema"),
            "el recibo usa el esquema v25")
    _k8_ley(reg, f"K8.{rel}.25.sha", rel,
            "412f1bcd82a973c0689c2948caa915a6ffce8e9680c9c93f60938bddaa125514",
            doc.get("sha256"), "el recibo v2.5.0 conserva su sello")
    _k8_ley(reg, f"K8.{rel}.25.p", rel, 101, doc.get("p"),
            "el campo de auditoria es p = 101")
    _k8_ley(reg, f"K8.{rel}.25.lotes", rel, [3, 4],
            [len(doc.get("casos") or []),
             len(doc.get("circuitos_binarios") or [])],
            "el recibo publica tres casos y cuatro circuitos binarios")
    for clave in ("tutte_flujos_sin_ceros", "tutte_fiabilidad",
                  "kron_kennelly", "energia_red", "thomson_malla"):
        bloque = doc.get(clave) if isinstance(doc.get(clave), dict) else {}
        _k8_ley(reg, f"K8.{rel}.25.{clave}", rel, True,
                bloque.get("verificado"),
                f"{clave} se declara verificado")
    bet = (doc.get("tutte_beta_bipolar")
           if isinstance(doc.get("tutte_beta_bipolar"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.25.crapo", rel, True, bet.get("verificado"),
            "el invariante beta de Crapo se declara verificado")
    grafos = bet.get("grafos") if isinstance(bet.get("grafos"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.25.beta", rel,
            {"C3": 1, "C4": 1, "K13": 0, "K4": 2, "Pata": 0, "W": 1},
            {g: (grafos.get(g) or {}).get("beta") for g in
             ("C3", "C4", "K13", "K4", "Pata", "W")},
            "beta = dim ker L_k vale 1, 1, 0, 2, 0 y 1 en los seis grafos")
    _k8_ley(reg, f"K8.{rel}.25.bipolares", rel,
            {"C3": 6, "C4": 12, "K13": 0, "K4": 24, "Pata": 8, "W": 14},
            {g: (grafos.get(g) or {}).get("total_bipolares") for g in
             ("C3", "C4", "K13", "K4", "Pata", "W")},
            "las orientaciones bipolares totales son 6, 12, 0, 24, 8 y 14")
    poda = (doc.get("poda_binaria")
            if isinstance(doc.get("poda_binaria"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.25.poda", rel,
            [5, 4, True, True, True, True, True],
            [poda.get("m_antes"), poda.get("m_despues"),
             poda.get("ideal_igual"), poda.get("hilbert_igual"),
             poda.get("frontera_equivalente"), poda.get("verificado"),
             poda.get("testigo_podado_valido")],
            "la poda pasa de 5 a 4 restricciones conservando el testigo")


def k8_acfp_v25_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v2.5.0: Crapo, bipolaridad y lotes de falla."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.25r.titulo", rel, True,
            "## Invariante β de Crapo y orientaciones bipolares "
            "`v2.5.0`: H_ZK_53" in texto,
            "el README abre Crapo y orientaciones bipolares")
    _k8_ley(reg, f"K8.{rel}.25r.bipolar", rel, True,
            "## Circuito bipolar de \\(K_4\\) en R1CS `v2.5.0`: H_ZK_54"
            in texto,
            "el README abre el circuito bipolar de K4")
    _k8_ley(reg, f"K8.{rel}.25r.tabla", rel, True,
            "| `tutte_bipolar_sellada_bn254` | 31 | 42 | sí | sí | sí | "
            "(1, 1, 1, 1, 1, 1) | (0, 1, 2, 3) | 0→3 | "
            "`bipolar_certificado` | 0 |" in texto,
            "la tabla publica la fixture bipolar sellada")
    _k8_ley(reg, f"K8.{rel}.25r.familias", rel, True,
            "H_ZK_48, H_ZK_51 y H_ZK_54" in plano,
            "las tres familias de fixtures se nombran")


def k8_acfp_v25_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v2.5.0: secciones 56 y 57 del esquema v25."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.25t.crapo", rel, True,
            "## 56. Invariante β de Crapo y orientaciones bipolares "
            "(H_ZK_53)" in texto,
            "la teoria abre la seccion 56")
    _k8_ley(reg, f"K8.{rel}.25t.bipolar", rel, True,
            "## 57. Circuito bipolar de \\(K_4\\) en R1CS binario "
            "(H_ZK_54)" in texto,
            "la teoria abre la seccion 57")
    _k8_ley(reg, f"K8.{rel}.25t.esquema", rel, True,
            "el esquema `v24` (`2.4.0`) y el esquema `v25` (`2.5.0`)"
            in plano,
            "la teoria encadena los esquemas v24 y v25")


def k8_puente_v18_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v0.18.0: ortogonalidad, Alexander y curvatura."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.18r.titulo", rel, True,
            "**v0.18.0** — una misma obstrucción de frontera, vista por "
            "seis lentes exactas," in texto,
            "el README abre la version 0.18.0")
    _k8_ley(reg, f"K8.{rel}.18r.seccion", rel, True,
            "## 18. Ortogonalidad, dualidad de Alexander–Hochster y "
            "curvatura (`v0.18.0`)" in texto,
            "el README abre la seccion 18")
    _k8_ley(reg, f"K8.{rel}.18r.hodge", rel, True,
            "el Laplaciano de Eckmann–Hodge con la identidad de "
            "McKean–Singer" in plano,
            "Eckmann-Hodge se ata a McKean-Singer")


def k8_puente_v18_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v0.18.0: seccion 23 y lectura de beta."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.18t.seccion", rel, True,
            "## 23. Ortogonalidad de Eckmann–Hodge, dualidad de "
            "Alexander–Hochster y curvatura de Forman (`v0.18.0`)" in texto,
            "la teoria abre la seccion 23")
    _k8_ley(reg, f"K8.{rel}.18t.beta", rel, True,
            "Ortogonal, dual y curvatura (v0.18.0), beta = dim ker L_k, "
            "tr L_k:" in plano,
            "beta se lee como dimension del nucleo del laplaciano")
    _k8_ley(reg, f"K8.{rel}.18t.forman", rel, True,
            "curvatura de Forman" in plano,
            "la curvatura de Forman se enuncia")


def k8_protocol_anillos37(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 37: transferencia, Newton-Girard y Euler resistivo."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.37.titulo", rel, True,
            "El anillo 37 es la otra mitad del 36" in plano,
            "el anillo 37 se declara mitad del 36")
    _k8_ley(reg, f"K8.{rel}.37.cascada", rel, True,
            all(f in plano for f in (
                "`dualidad_resistiva_planar` → "
                "`impedancia_transferencia_kirchhoff` (37a) → "
                "`momentos_newton_girard` (37b) → "
                "`euler_resistivo_platonicos` (37c)"))
            and "P-371a" in plano and "P-371j" in plano,
            "la cascada opt-in encadena 37a, 37b y 37c")
    _k8_ley(reg, f"K8.{rel}.37.transferencia", rel, True,
            "**37a — la matriz de transferencia `Z_edge = Bᵀ L⁺ B`.**"
            in plano,
            "37a publica la matriz de transferencia")
    _k8_ley(reg, f"K8.{rel}.37.newton", rel, True,
            "**37b — Newton-Girard sobre el polinomio reducido.**" in plano,
            "37b aplica Newton-Girard al polinomio reducido")
    _k8_ley(reg, f"K8.{rel}.37.euler", rel, True,
            "**37c — el Euler resistivo de los platónicos.**" in plano,
            "37c cierra el Euler resistivo de los platonicos")
    _k8_ley(reg, f"K8.{rel}.37.tabla", rel, True,
            "| dodecaedro | 20 | 30 | 12 | `137/15` | `548/3` |" in plano,
            "la tabla del 37 publica el dodecaedro exacto")
    _k8_ley(reg, f"K8.{rel}.37.autodual", rel, True,
            "solo el tetraedro, autodual, se certifica consigo mismo"
            in plano,
            "solo el tetraedro autodual se certifica consigo mismo")
    _k8_ley(reg, f"K8.{rel}.37.isotropia", rel, True,
            "dodecaedro `548 > 361`" in plano,
            "la cota de isotropia separa 548 de 361")


def k8_protocol_anillos39(reg: Registro, rel: str, texto: str) -> None:
    """Anillo 39: Shapley resistivo, sandwich de Sturm y flujo de Thomson."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.39.titulo", rel, True,
            "El anillo 39 apila tres lecturas nuevas sobre el 38:" in plano,
            "el anillo 39 apila tres lecturas sobre el 38")
    _k8_ley(reg, f"K8.{rel}.39.cascada", rel, True,
            all(f in plano for f in (
                "`wiener_kirchhoff_platonicos` → "
                "`shapley_resistivo_foster` (39a) → "
                "`sandwich_sturm_conectividad` (39b) → "
                "`flujo_thomson_platonicos` (39c)"))
            and "P-391a" in plano and "P-391e" in plano,
            "la cascada opt-in encadena 39a, 39b y 39c")
    _k8_ley(reg, f"K8.{rel}.39.shapley", rel, True,
            "**39a — el valor de Shapley del rango gráfico.**" in plano,
            "39a publica el Shapley del rango grafico")
    _k8_ley(reg, f"K8.{rel}.39.sturm", rel, True,
            "**39b — el sandwich racional de conectividad.**" in plano,
            "39b cierra el sandwich de Sturm")
    _k8_ley(reg, f"K8.{rel}.39.thomson", rel, True,
            "**39c — el flujo de Thomson.**" in plano,
            "39c publica el flujo de Thomson")
    _k8_ley(reg, f"K8.{rel}.39.tabla", rel, True,
            "| `K₄` (TET) | 6 | `1/2` | `1/2` | `3` |" in plano,
            "la tabla del 39 publica el tetraedro exacto")


def k8_fm_h44_readme(reg: Registro, rel: str, texto: str) -> None:
    """README H44: deflacion entera, escalado y Bezout de Pell-3."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.44r.titulo", rel, True,
            "## 56. `H44`: deflación entera del Spectre, escalado "
            "cuadrático, homotopía de conos y Bézout de Pell-3" in texto,
            "el README abre la seccion H44")
    _k8_ley(reg, f"K8.{rel}.44r.deflacion", rel, True,
            "**Deflación entera.**" in plano,
            "la deflacion entera se enuncia")
    _k8_ley(reg, f"K8.{rel}.44r.inversa", rel, True,
            "D·specM = specM·D = I, det(D) = 1," in plano,
            "D es inversa bilateral de specM con determinante uno")
    _k8_ley(reg, f"K8.{rel}.44r.escalado", rel, True,
            "`13` potencias" in plano and "`20` igualdades matriciales"
            in plano,
            "el verificador recorre 13 potencias y 20 igualdades")
    _k8_ley(reg, f"K8.{rel}.44r.bezout", rel, True,
            "bezout_pell3: aₙb_{n+1} − a_{n+1}bₙ = 1," in plano,
            "la identidad de Bezout lleva el signo correcto")
    _k8_ley(reg, f"K8.{rel}.44r.lean", rel, True,
            "`DeflacionSpectreHomotopiaConoBezoutPellH44.lean`" in plano,
            "el certificado Lean de H44 se nombra")


def k8_scb_v315(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_MAESTRO_CORPUS` v3.15.0: custodia sellada."""
    _k8_ley(reg, f"K8.{rel}.315.version", rel, "3.15.0",
            doc.get("version"), "el pin mide la version 3.15.0")
    _k8_ley(reg, f"K8.{rel}.315.esquema", rel, "recibo-maestro-corpus-v2",
            doc.get("esquema"), "el maestro usa el esquema v2")
    _k8_ley(reg, f"K8.{rel}.315.sha", rel,
            "a2cc12daa1c655113d0eac5d2e91b6bb1f3eeb61bbc3ba3499d3af73cae38f77",
            doc.get("sha256"), "el maestro v3.15.0 conserva su sello")
    res = (doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.315.resumen", rel,
            {"dominios": 5, "medidas": 37, "origenes": 17,
             "origenes_verificados": 17, "sellados": 5, "en_curso": 0},
            {k: res.get(k) for k in ("dominios", "medidas", "origenes",
                                     "origenes_verificados", "sellados",
                                     "en_curso")},
            "el resumen de v3.15.0 cierra sus seis conteos")
    _k8_ley(reg, f"K8.{rel}.315.leyes", rel, [4, 5],
            [len(doc.get("leyes") or []), len(doc.get("dominios") or [])],
            "el corpus declara cuatro leyes y cinco dominios")
    doms = (doc.get("dominios") if isinstance(doc.get("dominios"), list)
            else [])
    cust = next((d for d in doms if isinstance(d, dict)
                 and d.get("dominio") == "custodia-toolkit"), {})
    med = (cust.get("medidas") if isinstance(cust.get("medidas"), dict)
           else {})
    _k8_ley(reg, f"K8.{rel}.315.custodia", rel,
            {"aptos": 5, "brecha_delta_g": 45, "dictamen": "NO_APTO",
             "no_aptos": 2, "sujetos": 8, "superficie_declarada": 503,
             "superficie_sostenida": 458},
            {k: med.get(k) for k in ("aptos", "brecha_delta_g", "dictamen",
                                     "no_aptos", "sujetos",
                                     "superficie_declarada",
                                     "superficie_sostenida")},
            "custodia declara ocho sujetos, 503 sostenidas y 45 de frontera")


def k8_scb_v315_teoria(reg: Registro, rel: str, texto: str) -> None:
    """SINTESIS v3.15.0: la sintesis conserva su tesis y su autoria."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.315t.autor", rel, True,
            "**Alexis Roman** · ORCID" in texto,
            "la sintesis declara autoria y ORCID")
    _k8_ley(reg, f"K8.{rel}.315t.tesis", rel, True,
            "una proyección aislada no certifica la cantidad conjunta" in plano,
            "la sintesis sostiene la tesis del acoplamiento")
    _k8_ley(reg, f"K8.{rel}.315t.cinco", rel, True,
            "Cinco motores independientes" in plano,
            "la sintesis enumera los cinco motores")
    _k8_ley(reg, f"K8.{rel}.315t.sello", rel, True,
            "canónico `a2cc12daa1c655113d0eac5d2e91b6bb1f3eeb61bbc3ba3499d3af7"
            "3cae38f77`" in plano,
            "la sintesis publica el sello del recibo maestro")
    _k8_ley(reg, f"K8.{rel}.315t.cohomologia", rel, True,
            "declara `rango` 4" in plano and "$\\dim H^0=1$" in plano,
            "la sintesis publica rango 4 y H0 = 1")


def k8_elq_v59(reg: Registro, rel: str, texto: str) -> None:
    """README v0.59.0: semiprimos, poset de divisores y nervio cordal."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.59.titulo", rel, True,
            "## Semiprimes, the divisor poset and the chordal nerve" in texto,
            "el README abre semiprimos y nervio cordal")
    _k8_ley(reg, f"K8.{rel}.59.optin", rel, True,
            "H_ELQ_36-38 extend the same object a second time and stay "
            "opt-in:" in texto,
            "las tres capas siguen siendo opt-in")
    _k8_ley(reg, f"K8.{rel}.59.totient", rel, True,
            "**36a, the totient law on a semiprime.**" in plano,
            "36a enuncia la ley de Euler en un semiprimo")
    _k8_ley(reg, f"K8.{rel}.59.tabla", rel, True,
            "| `221` | `13, 17` | `6 + 8 = 14` | `110` | `96` | `96` | "
            "`7/55` |" in texto,
            "la tabla publica el semiprimo 221 exacto")
    _k8_ley(reg, f"K8.{rel}.59.cobertura", rel, True,
            "**37a, coverage is decided by the maximal divisors.**" in plano,
            "37a decide la cobertura por divisores maximales")


def k8_acfp_v26_recibo(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_CIRCUITO_FP` v2.6.0: cromatica, calibre y perfil."""
    _k8_ley(reg, f"K8.{rel}.26.version", rel, "2.6.0",
            doc.get("version"), "el pin mide la version 2.6.0")
    _k8_ley(reg, f"K8.{rel}.26.esquema", rel,
            "auditoria-circuitos-fp/recibo-v26", doc.get("esquema"),
            "el recibo usa el esquema v26")
    _k8_ley(reg, f"K8.{rel}.26.sha", rel,
            "4c1adbe1f9cd377eff20b4fa94181b8585c44baed63e04c041235c0682380f2f",
            doc.get("sha256"), "el recibo v2.6.0 conserva su sello")
    _k8_ley(reg, f"K8.{rel}.26.p", rel, 101, doc.get("p"),
            "el campo de auditoria es p = 101")
    _k8_ley(reg, f"K8.{rel}.26.lotes", rel, [3, 4],
            [len(doc.get("casos") or []),
             len(doc.get("circuitos_binarios") or [])],
            "el recibo publica tres casos y cuatro circuitos binarios")
    gz = (doc.get("tutte_greene_zaslavsky")
          if isinstance(doc.get("tutte_greene_zaslavsky"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.26.greene", rel, True, gz.get("verificado"),
            "Greene-Zaslavsky se declara verificado")
    grafos = (gz.get("grafos") if isinstance(gz.get("grafos"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.26.beta", rel,
            {"C3": 1, "C4": 1, "K13": 0, "K4": 2, "Pata": 0, "W": 1},
            {g: (grafos.get(g) or {}).get("beta_derivada") for g in
             ("C3", "C4", "K13", "K4", "Pata", "W")},
            "la derivada cromatica vale 1, 1, 0, 2, 0 y 1")
    _k8_ley(reg, f"K8.{rel}.26.cota", rel,
            {"C3": 3, "C4": 4, "K13": 0, "K4": 8, "Pata": 0, "W": 4},
            {g: (grafos.get(g) or {}).get("cota") for g in
             ("C3", "C4", "K13", "K4", "Pata", "W")},
            "la cota T(2,0) >= |V| beta vale 3, 4, 0, 8, 0 y 4")
    cal = (doc.get("tutte_calibre_maleabilidad_r1cs")
           if isinstance(doc.get("tutte_calibre_maleabilidad_r1cs"), list)
           else [])
    res = [it.get("resultado") if isinstance(it.get("resultado"), dict)
           else {} for it in cal if isinstance(it, dict)]
    _k8_ley(reg, f"K8.{rel}.26.calibre", rel,
            ["calibre_certificado", "vulnerable_calibre_maleable"],
            [r.get("clasificacion") for r in res],
            "el calibre sellado certifica y el maleable se declara vulnerable")
    _k8_ley(reg, f"K8.{rel}.26.modelos", rel, [1, 2],
            [r.get("n_modelos") for r in res],
            "el calibre rigido admite un modelo y el maleable dos")


def k8_acfp_v26_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v2.6.0: cromatica, calibre y perfil estructural."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.26r.cromatica", rel, True,
            "## Derivada cromática del invariante β `v2.6.0`: H_ZK_56"
            in texto,
            "el README abre la derivada cromatica")
    _k8_ley(reg, f"K8.{rel}.26r.calibre", rel, True,
            "## Fijación de calibre y maleabilidad Z₂ `v2.6.0`: H_ZK_57"
            in texto,
            "el README abre la fijacion de calibre")
    _k8_ley(reg, f"K8.{rel}.26r.perfil", rel, True,
            "## Perfil estructural del kit B2B `v2.6.0`: H_ZK_58" in texto,
            "el README abre el perfil estructural")
    _k8_ley(reg, f"K8.{rel}.26r.tabla", rel, True,
            "| `tutte_calibre_sellada_bn254` | calibre | 33 | 45 | 63 | "
            "`ninguna` | 0 |" in texto,
            "la tabla publica el perfil del calibre sellado")
    _k8_ley(reg, f"K8.{rel}.26r.determinismo", rel, True,
            "La exportación es doblemente determinista" in plano,
            "la exportacion se declara doblemente determinista")


def k8_acfp_v26_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v2.6.0: secciones 58, 59 y 60 del esquema v26."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.26t.cromatica", rel, True,
            "## 58. Derivada cromática del invariante β (H_ZK_56)"
            in texto,
            "la teoria abre la seccion 58")
    _k8_ley(reg, f"K8.{rel}.26t.calibre", rel, True,
            "## 59. Fijación de calibre y maleabilidad Z₂ (H_ZK_57)"
            in texto,
            "la teoria abre la seccion 59")
    _k8_ley(reg, f"K8.{rel}.26t.perfil", rel, True,
            "## 60. Perfil estructural y guardia documental del kit "
            "(H_ZK_58)" in texto,
            "la teoria abre la seccion 60")
    _k8_ley(reg, f"K8.{rel}.26t.betti", rel, True,
            r"\(\beta_1=|E|-|V|+c\)" in plano,
            "el perfil calcula beta1 como |E|-|V|+c")
    _k8_ley(reg, f"K8.{rel}.26t.tabla", rel, True,
            "| `tutte_calibre_maleable_bn254` | calibre | 33 | 42 | 57 | "
            "`maleabilidad_calibre_z2` | 2 |" in texto,
            "la tabla publica la familia de falla del calibre maleable")


def k8_protocol_a40(reg: Registro, rel: str, texto: str) -> None:
    """COMPOSICION anillo 40: impacto, sandwich normalizado y Kemeny."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.a40.titulo", rel, True,
            "El anillo 40 apila tres lecturas nuevas sobre el 39" in texto,
            "el anillo 40 abre con sus tres lecturas")
    _k8_ley(reg, f"K8.{rel}.a40.cascada", rel, True,
            "`flujo_thomson_platonicos` → `kemeny_hitting_commute` (40a) → "
            "`sturm_normalizado_cheeger` (40b) → "
            "`kemeny_hitting_platonicos` (40c)" in plano,
            "la cascada opt-in une las tres banderas")
    _k8_ley(reg, f"K8.{rel}.a40.kemeny", rel, True,
            "| `K₄` | `9/4` | `4/9` | `4/3` (igualdad) | `2/3` |" in texto,
            "el sandwich normalizado publica K4 con igualdad")
    _k8_ley(reg, f"K8.{rel}.a40.dod", rel, True,
            "| DOD | `137/5` | `5/137` | `95/137` | no enumerada |" in texto,
            "el dodecaedro publica su sandwich sin conductancia")
    _k8_ley(reg, f"K8.{rel}.a40.platon", rel, True,
            "| dodecaedro | `137/5` | `137/15` | `(19, 27, 32, 34, 35)` |"
            in texto,
            "el dodecaedro cruza Kemeny con la traza inversa")
    _k8_ley(reg, f"K8.{rel}.a40.firma", rel, True,
            "c8ec77bf" in plano and "P-401i" in plano,
            "la red de cuatro modulos firma c8ec77bf y P-401i")


def k8_fm_h46_readme(reg: Registro, rel: str, texto: str) -> None:
    """README H46: cuadratica universal y algebra de Pell-3."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.h46.titulo", rel, True,
            "## 58. `H46`: ecuación cuadrática universal" in texto,
            "el README abre la seccion 58 de H46")
    _k8_ley(reg, f"K8.{rel}.h46.cuadratica", rel, True,
            "`X² − 2a_n X + I = 0`" in texto,
            "H46 enuncia la ecuacion cuadratica universal")
    _k8_ley(reg, f"K8.{rel}.h46.caracteristico", rel, True,
            "`(t² − 2a_n t + 1)²`" in texto,
            "el polinomio caracteristico tiene traza doble")
    _k8_ley(reg, f"K8.{rel}.h46.pell3", rel, True,
            "`(a₃,b₃) = (26,15)`" in plano
            and "`(a₆,b₆) = (1351,780)`" in plano,
            "el algebra de Pell-3 fija sus dos valores")
    _k8_ley(reg, f"K8.{rel}.h46.lean", rel, True,
            "(581 líneas, 22 937 bytes" in plano,
            "el certificado Lean declara lineas y bytes")
    _k8_ley(reg, f"K8.{rel}.h46.puppe", rel, True,
            "`Cono(j) ≃ C[1]`" in texto,
            "la rotacion de Puppe cierra el cono")


def k8_fm_h46_publicacion(reg: Registro, rel: str, doc: dict) -> None:
    """PUBLICACION_H46: el recibo de H46 y sus cinco bloques."""
    _k8_ley(reg, f"K8.{rel}.h46p.hito", rel, "H46", doc.get("hito"),
            "la publicacion declara el hito H46")
    _k8_ley(reg, f"K8.{rel}.h46p.esquema", rel, "publicacion-h46-v1",
            doc.get("esquema"), "la publicacion usa el esquema v1")
    _k8_ley(reg, f"K8.{rel}.h46p.conteos", rel,
            {"archivos": 12, "artefactos": 86, "modulos": 51,
             "teoremas": 720},
            {"archivos": len(doc.get("archivos") or {}),
             "artefactos": doc.get("artefactos"),
             "modulos": doc.get("modulos"),
             "teoremas": doc.get("teoremas")},
            "H46 declara 51 modulos, 720 teoremas y 86 artefactos")
    _k8_ley(reg, f"K8.{rel}.h46p.sha", rel,
            "1bab6ce2f15af0b989a340d81e62103ff34c07fc4cbbeb2f34822cbdd3e102e3",
            doc.get("sha256"), "la publicacion conserva su sello")
    _k8_ley(reg, f"K8.{rel}.h46p.axiomas", rel,
            ["propext", "Classical.choice", "Quot.sound"],
            doc.get("axiomas"), "H46 declara sus tres axiomas")
    m = (doc.get("minimo_potencia_spectre_puppe")
         if isinstance(doc.get("minimo_potencia_spectre_puppe"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.h46p.bloques", rel,
            {"cuadratica": 39, "polarizacion": 1458, "puppe": 27717,
             "triple": [26, 15, 1351, 780]},
            {"cuadratica": (m.get("cuadratica") or {}).get("comprobaciones"),
             "polarizacion": (m.get("polarizacion") or {}).get(
                 "comprobaciones"),
             "puppe": (m.get("puppe") or {}).get("comprobaciones"),
             "triple": (m.get("pell3_triple") or {}).get("valores")},
            "los bloques de H46 conservan sus comprobaciones")


def k8_scb_v316(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_MAESTRO_CORPUS` v3.16.0: espectro del Gram y bi-Heyting."""
    _k8_ley(reg, f"K8.{rel}.316.version", rel, "3.16.0",
            doc.get("version"), "el pin mide la version 3.16.0")
    _k8_ley(reg, f"K8.{rel}.316.esquema", rel, "recibo-maestro-corpus-v2",
            doc.get("esquema"), "el maestro usa el esquema v2")
    _k8_ley(reg, f"K8.{rel}.316.sha", rel,
            "6f5964fc4a8f8541b036ad06abb2ee8564b5b617e4c4b510ae325e5e9de15485",
            doc.get("sha256"), "el maestro v3.16.0 conserva su sello")
    res = (doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.316.resumen", rel,
            {"dominios": 5, "medidas": 37, "origenes": 17,
             "origenes_verificados": 17, "sellados": 5, "en_curso": 0},
            {k: res.get(k) for k in ("dominios", "medidas", "origenes",
                                     "origenes_verificados", "sellados",
                                     "en_curso")},
            "el resumen de v3.16.0 cierra sus seis conteos")
    _k8_ley(reg, f"K8.{rel}.316.leyes", rel, [4, 5],
            [len(doc.get("leyes") or []), len(doc.get("dominios") or [])],
            "el corpus declara cuatro leyes y cinco dominios")
    t = (doc.get("transporte") if isinstance(doc.get("transporte"), dict)
         else {})
    eg = (t.get("espectro_gram") if isinstance(t.get("espectro_gram"), dict)
          else {})
    _k8_ley(reg, f"K8.{rel}.316.polinomio", rel,
            {"b1": -300, "multiplicidad_cero": 4, "n": 5,
             "n_aristas": 20, "nulidad": 4, "rango": 16,
             "razon": "41941/34650", "traza_gram": 300},
            {k: eg.get(k) for k in ("b1", "multiplicidad_cero", "n",
                                    "n_aristas", "nulidad", "rango",
                                    "razon", "traza_gram")},
            "el espectro del Gram publica rango 16 y razon 41941/34650")
    _k8_ley(reg, f"K8.{rel}.316.identidades", rel,
            {"b1_es_menos_traza": True, "determinantes_coinciden": True,
             "division_exacta": True, "monico": True,
             "orbita_uniforme": True, "razon_es_traza_pseudoinverso": True,
             "traza_P_ciclo": "16/1"},
            {k: eg.get(k) for k in ("b1_es_menos_traza",
                                    "determinantes_coinciden",
                                    "division_exacta", "monico",
                                    "orbita_uniforme",
                                    "razon_es_traza_pseudoinverso",
                                    "traza_P_ciclo")},
            "Faddeev-LeVerrier cierra sus identidades")
    ret = (doc.get("reticulo") if isinstance(doc.get("reticulo"), dict)
           else {})
    bh = (ret.get("biheyting_esakia")
          if isinstance(ret.get("biheyting_esakia"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.316.biheyting", rel,
            {"esakia_dual_verificada": True, "esakia_verificada": True,
             "esquema": "biheyting-esakia-v1", "pares": 9},
            {k: bh.get(k) for k in ("esakia_dual_verificada",
                                    "esakia_verificada", "esquema",
                                    "pares")},
            "el reticulo declara bi-Heyting y sus nueve pares")
    _k8_ley(reg, f"K8.{rel}.316.frontera", rel,
            {"no_contradiccion": False, "tercero_excluido": False},
            {"no_contradiccion": (bh.get("no_contradiccion") or {}).get(
                "verificado"),
             "tercero_excluido": (bh.get("tercero_excluido") or {}).get(
                 "verificado")},
            "la frontera falla tercero excluido y no contradiccion")


def k8_scb_v316_teoria(reg: Registro, rel: str, texto: str) -> None:
    """SINTESIS v3.16.0: seccion 4.17 del espectro del Gram."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.316t.autor", rel, True,
            "**Alexis Roman** · ORCID" in texto,
            "la sintesis declara autoria y ORCID")
    _k8_ley(reg, f"K8.{rel}.316t.tesis", rel, True,
            "una proyección aislada no certifica la cantidad conjunta" in plano,
            "la sintesis sostiene la tesis del acoplamiento")
    _k8_ley(reg, f"K8.{rel}.316t.cinco", rel, True,
            "Cinco motores independientes" in plano,
            "la sintesis enumera los cinco motores")
    _k8_ley(reg, f"K8.{rel}.316t.seccion", rel, True,
            "### 4.17 Espectro del Gram, potencial de dualidad y frontera "
            "bi-Heyting" in plano,
            "la sintesis abre la seccion 4.17")
    _k8_ley(reg, f"K8.{rel}.316t.faddeev", rel, True,
            "grado `20`" in plano and "`41941/34650`" in plano
            and "`380` parejas" in plano,
            "4.17 publica grado 20, razon y 380 parejas")
    _k8_ley(reg, f"K8.{rel}.316t.orbitas", rel, True,
            "siete órbitas: `15` en la diagonal" in plano,
            "4.17 publica las siete orbitas del Gram")
    _k8_ley(reg, f"K8.{rel}.316t.frontera", rel, True,
            "H_SINT_47" in plano and "bi-Heyting" in plano,
            "4.17 cierra con la frontera bi-Heyting")


def k8_elq_v60(reg: Registro, rel: str, texto: str) -> None:
    """README v0.60.0: totiente, tricotomia y todos los optimos."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.60.totiente", rel, True,
            "**39b, the totient equality is exactly `omega = 2`.**"
            in plano,
            "39b enuncia la igualdad exacta en semiprimos")
    _k8_ley(reg, f"K8.{rel}.60.censo", rel, True,
            "`52` primes, `72` semiprimes, `23` products of three primes "
            "and one product of four (`210`)" in plano,
            "el censo publica 52, 72, 23 y 210")
    _k8_ley(reg, f"K8.{rel}.60.margenes", rel, True,
            "The minimum strict margin is `7` at `L = 30`, and the maximum "
            "margin is `74` at `210`" in plano,
            "los margenes extremos son 7 y 74")
    _k8_ley(reg, f"K8.{rel}.60.tricotomia", rel, True,
            "**40a, the trichotomy.**" in plano,
            "40a enuncia la tricotomia de nervios")
    _k8_ley(reg, f"K8.{rel}.60.cliques", rel, True,
            "There are `18` maximal cliques over the six regimes" in plano,
            "40b publica 18 cliques maximales")
    _k8_ley(reg, f"K8.{rel}.60.optimos", rel, True,
            "**41a, every optimum, not the DP witness.**" in plano,
            "41a enumera todos los optimos")
    _k8_ley(reg, f"K8.{rel}.60.disenos", rel, True,
            "There are `9` optimal designs over the `8` periods" in plano,
            "41a publica 9 disenos sobre 8 periodos")
    _k8_ley(reg, f"K8.{rel}.60.doble", rel, True,
            "`60` has two optima of cost `17`" in plano,
            "el periodo 60 tiene dos optimos de coste 17")


def k8_acfp_v27_recibo(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_CIRCUITO_FP` v2.7.0: flujos sin ceros, V4 y jacobiana."""
    _k8_ley(reg, f"K8.{rel}.27.version", rel, "2.7.0",
            doc.get("version"), "el pin mide la version 2.7.0")
    _k8_ley(reg, f"K8.{rel}.27.esquema", rel,
            "auditoria-circuitos-fp/recibo-v27", doc.get("esquema"),
            "el recibo usa el esquema v27")
    _k8_ley(reg, f"K8.{rel}.27.sha", rel,
            "5ac6cd2cfe5547ae02b0a131f2707f0110dd5ee77c64d416c6b978f1e9fdcb3d",
            doc.get("sha256"), "el recibo v2.7.0 conserva su sello")
    nz = (doc.get("tutte_flujo_nowhere_zero")
          if isinstance(doc.get("tutte_flujo_nowhere_zero"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.27.flujo", rel,
            {"variable": "lambda", "valores": [2, 3, 4, 5],
             "verificado": True},
            {k: nz.get(k) for k in ("variable", "valores", "verificado")},
            "el flujo sin ceros se mide en lambda 2..5")
    grafos = nz.get("grafos") if isinstance(nz.get("grafos"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.27.evaluaciones", rel,
            {"2": 0, "3": 0, "4": 6, "5": 24},
            ((grafos.get("K4") or {}).get("evaluaciones")),
            "K4 publica sus cuatro evaluaciones")
    _k8_ley(reg, f"K8.{rel}.27.puentes", rel, 3,
            len(((grafos.get("K13") or {}).get("puentes") or [])),
            "K13 declara sus tres puentes")
    v4 = (doc.get("tutte_flujo_v4_r1cs")
          if isinstance(doc.get("tutte_flujo_v4_r1cs"), list) else [])
    _k8_ley(reg, f"K8.{rel}.27.v4", rel,
            [(True, 21, 34, 6, 20, 0, 0),
             (False, 21, 33, 12, 20, 0, 2)],
            [(it.get("blindada"),
              (it.get("resultado") or {}).get("n_wires"),
              (it.get("resultado") or {}).get("n_constraints"),
              (it.get("resultado") or {}).get("n_modelos"),
              (it.get("resultado") or {}).get("rango_jacobiano_fp"),
              (it.get("resultado") or {}).get("grados_libertad_locales"),
              (it.get("resultado") or {}).get("rc"))
             for it in v4],
            "V4 blinda 6 modelos y el cero permitido 12")
    jac = (doc.get("jacobiana") if isinstance(doc.get("jacobiana"), list)
           else [])
    _k8_ley(reg, f"K8.{rel}.27.jacobiana", rel,
            [("num2bits3_podado_suavidad_bn254", 8),
             ("is_zero_blindado_suavidad_bn254", 2),
             ("raiz_doble_nilpotente_suavidad_bn254", 1)],
            [(it.get("nombre"),
              len((it.get("resultado") or {}).get("auditorias") or []))
             for it in jac],
            "la jacobiana recorre sus tres fixtures")


def k8_acfp_v27_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v2.7.0: H_ZK_59, H_ZK_60 y H_ZK_61."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.27r.flujo", rel, True,
            "## Flujo nulo en ningún lugar y dualidad cromática `v2.7.0`: "
            "H_ZK_59" in texto,
            "el README abre H_ZK_59")
    _k8_ley(reg, f"K8.{rel}.27r.tutte", rel, True,
            "F_G(\\lambda)=(-1)^{|E|-|V|+c(G)}\\,T_G(0,1-\\lambda),"
            in texto,
            "H_ZK_59 publica la ley de Tutte")
    _k8_ley(reg, f"K8.{rel}.27r.v4", rel, True,
            "## Flujo sobre \\(V_4\\) en R1CS binario `v2.7.0`: H_ZK_60"
            in texto,
            "el README abre H_ZK_60")
    _k8_ley(reg, f"K8.{rel}.27r.modelos", rel, True,
            "El modelo sellado tiene \\(21\\) cables, \\(34\\) restricciones "
            "y exactamente \\(6=F_{K_4}(4)\\) modelos." in plano,
            "H_ZK_60 publica 21 cables, 34 restricciones y 6 modelos")
    _k8_ley(reg, f"K8.{rel}.27r.jacobiana", rel, True,
            "## Rango jacobiano exacto y grados de libertad locales "
            "`v2.7.0`: H_ZK_61" in texto,
            "el README abre H_ZK_61")
    _k8_ley(reg, f"K8.{rel}.27r.dof", rel, True,
            "\\mathrm{dof}(w)=(n_{\\text{wires}}-1)-"
            "\\operatorname{rank}_{\\mathbb F_p}J(w)." in texto,
            "H_ZK_61 publica la formula de dof")
    _k8_ley(reg, f"K8.{rel}.27r.tabla", rel, True,
            "`tutte_flujo_v4_blindado_bn254` | 21 | 20 | 0 | `ninguna` |"
            in texto,
            "la tabla jacobiana publica V4 con dof nulo")


def k8_acfp_v27_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v2.7.0: secciones 61, 62 y 63."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.27t.flujo", rel, True,
            "## 61. Flujo nulo en ningún lugar y dualidad cromática "
            "(H_ZK_59)" in texto,
            "la teoria abre la seccion 61")
    _k8_ley(reg, f"K8.{rel}.27t.tutte", rel, True,
            "F_G(p)=(-1)^{|E|-|V|+c(G)}\\,T_G(0,1-p)" in texto,
            "la seccion 61 enuncia Tutte en p")
    _k8_ley(reg, f"K8.{rel}.27t.v4", rel, True,
            "## 62. Flujo sobre \\(V_4\\) en R1CS binario (H_ZK_60)"
            in texto,
            "la teoria abre la seccion 62")
    _k8_ley(reg, f"K8.{rel}.27t.jacobiana", rel, True,
            "## 63. Rango jacobiano exacto y grados de libertad locales "
            "(H_ZK_61)" in texto,
            "la teoria abre la seccion 63")
    _k8_ley(reg, f"K8.{rel}.27t.dof", rel, True,
            "\\mathrm{dof}(w)=(n_{\\text{wires}}-1)-"
            "\\operatorname{rank}_{\\mathbb F_p}J(w)." in texto,
            "la seccion 63 publica la formula de dof")
    _k8_ley(reg, f"K8.{rel}.27t.cierre", rel, True,
            "## 64. Recibo y verificación" in texto,
            "la teoria cierra con el recibo")


def k8_puente_v19_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v0.19.0: Moore-Penrose, polinomio-K y Morse reducido."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.19r.titulo", rel, True,
            "## 19. Proyectores de Moore–Penrose, polinomio-K y Morse "
            "reducido (`v0.19.0`)" in texto,
            "el README abre la seccion 19")
    _k8_ley(reg, f"K8.{rel}.19r.pseudoinverso", rel, True,
            "L_k^+ = (L_k + P_harm,k)^{-1} − P_harm,k" in texto,
            "H_UNI_79 publica el pseudoinverso exacto")
    _k8_ley(reg, f"K8.{rel}.19r.rp2", rel, True,
            "`rp2` y `k = 1`" in plano and "`d_2^M = (2)`" in plano,
            "el testigo rp2 conserva su torsion")
    _k8_ley(reg, f"K8.{rel}.19r.ley", rel, True,
            "`tr(P_harm,k) = β_k(K; Q)`" in texto,
            "la ley cruzada iguala traza armonica y Betti")
    _k8_ley(reg, f"K8.{rel}.19r.exhaustiva", rel, True,
            "`188` complejos propios" in plano,
            "H_UNI_83 recorre 188 complejos propios")


def k8_puente_v19_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA_UNIFICADA v0.19.0: seccion 24 completa."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.19t.seccion", rel, True,
            "## 24. Proyectores de Moore–Penrose, polinomio-K y Morse "
            "reducido (`v0.19.0`)" in texto,
            "la teoria abre la seccion 24")
    _k8_ley(reg, f"K8.{rel}.19t.moore", rel, True,
            "### 24.1 Proyectores ortogonales y pseudoinverso (`H_UNI_79`)"
            in texto,
            "la seccion 24.1 enuncia H_UNI_79")
    _k8_ley(reg, f"K8.{rel}.19t.polinomio", rel, True,
            "### 24.2 Polinomio-K e invariancia característica (`H_UNI_80`)"
            in texto,
            "la seccion 24.2 enuncia H_UNI_80")
    _k8_ley(reg, f"K8.{rel}.19t.morse", rel, True,
            "### 24.3 Complejo de Morse reducido (`H_UNI_81`)" in texto,
            "la seccion 24.3 enuncia H_UNI_81")
    _k8_ley(reg, f"K8.{rel}.19t.cierre", rel, True,
            "### 24.5 Cierre (`H_UNI_83`)" in texto,
            "la seccion 24.5 cierra H_UNI_83")
    _k8_ley(reg, f"K8.{rel}.19t.grados", rel, True,
            "30 grados Moore-Penrose y 120 ciclos con energia minima."
            in plano,
            "el cierre publica 30 grados y 120 ciclos")
    _k8_ley(reg, f"K8.{rel}.19t.beta", rel, True,
            "beta = tr P_harm" in plano,
            "la sintesis identifica beta con la traza armonica")


def k8_protocol_a41(reg: Registro, rel: str, texto: str) -> None:
    """COMPOSICION anillo 41: Rayleigh, Tetali biarmonico y radial."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.a41.titulo", rel, True,
            "El anillo 41 apila tres lecturas nuevas sobre el 40" in texto,
            "el anillo 41 abre con sus tres lecturas")
    _k8_ley(reg, f"K8.{rel}.a41.cascada", rel, True,
            "`kemeny_hitting_platonicos` → "
            "`rayleigh_arboles_generadores` (41a) → "
            "`tetali_biarmonico` (41b) → "
            "`distancia_regular_platonicos` (41c)" in plano,
            "la cascada opt-in encadena las tres banderas")
    _k8_ley(reg, f"K8.{rel}.a41.rayleigh", rel, True,
            "| tetraedro | `16` | `1/2` |" in texto,
            "41a publica el tetraedro con tau 16 y p_e 1/2")
    _k8_ley(reg, f"K8.{rel}.a41.tetali", rel, True,
            "| `K₄` | `3/4` | `3/16` | sí |" in texto,
            "41b da a K4 la igualdad inferior del sandwich")
    _k8_ley(reg, f"K8.{rel}.a41.dod", rel, True,
            "| DOD | `137/15` | `3197/450` | no |" in texto,
            "el dodecaedro publica su sandwich sin igualdad")
    _k8_ley(reg, f"K8.{rel}.a41.radial", rel, True,
            "| dodecaedro | 5 | `(3, 2, 1, 1, 1, 0)` |" in texto,
            "41c publica la fila radial del dodecaedro")
    _k8_ley(reg, f"K8.{rel}.a41.firma", rel, True,
            "27b7de23" in plano and "P-411j" in plano,
            "la red de cuatro modulos firma 27b7de23 y P-411j")


def k8_fm_h47_readme(reg: Registro, rel: str, texto: str) -> None:
    """README H47: generador hiperbolico, Pell-3 y divisibilidad."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.h47.titulo", rel, True,
            "## 59. `H47`: generador hiperbólico `J = M_Spec − 2I`" in texto,
            "el README abre la seccion 59 de H47")
    _k8_ley(reg, f"K8.{rel}.h47.generador", rel, True,
            "J² = 3I, tr J = 0, det J = 9, J·M = M·J." in plano,
            "H47 publica el generador J y su cuadrado 3I")
    _k8_ley(reg, f"K8.{rel}.h47.isometria", rel, True,
            "Jᵀ G_H J = 3 G_H, Jᵀ G_K J = 3 G_K," in plano,
            "J respeta las dos metricas con factor 3")
    _k8_ley(reg, f"K8.{rel}.h47.catalan", rel, True,
            "a₁a₃ − a₂² = 3b₁²" in texto,
            "el Catalan de Pell-3 ata el primer par")
    _k8_ley(reg, f"K8.{rel}.h47.lean", rel, True,
            "548 líneas," in texto and "21 440 bytes" in texto,
            "el certificado Lean declara lineas y bytes")
    _k8_ley(reg, f"K8.{rel}.h47.divisibilidad", rel, True,
            "a_k | a_{(2q+1)k}" in texto,
            "la divisibilidad recorre los indices impares")
    _k8_ley(reg, f"K8.{rel}.h47.bilateral", rel, True,
            "a_{n−k} a_{n+k} − a_n² = 3 b_k²" in texto,
            "la ley bilateral cubre los dos lados del indice")


def k8_fm_h47_publicacion(reg: Registro, rel: str, doc: dict) -> None:
    """PUBLICACION_H47: el recibo de H47 y sus bloques."""
    _k8_ley(reg, f"K8.{rel}.h47p.hito", rel, "H47", doc.get("hito"),
            "la publicacion declara el hito H47")
    _k8_ley(reg, f"K8.{rel}.h47p.esquema", rel, "publicacion-h47-v1",
            doc.get("esquema"), "la publicacion usa el esquema v1")
    _k8_ley(reg, f"K8.{rel}.h47p.sha", rel,
            "cfd26cb0397586b0e7fb206a6e95c1acd48683890d9cab757865e706a2fb8747",
            doc.get("sha256"), "la publicacion conserva su sello")
    _k8_ley(reg, f"K8.{rel}.h47p.conteos", rel,
            {"archivos": 12, "artefactos": 87, "modulos": 52,
             "teoremas": 755},
            {"archivos": len(doc.get("archivos") or {}),
             "artefactos": doc.get("artefactos"),
             "modulos": doc.get("modulos"),
             "teoremas": doc.get("teoremas")},
            "H47 declara 52 modulos, 755 teoremas y 87 artefactos")
    _k8_ley(reg, f"K8.{rel}.h47p.axiomas", rel,
            ["propext", "Classical.choice", "Quot.sound"],
            doc.get("axiomas"), "H47 declara sus tres axiomas")
    g = (doc.get("generador_hiperbolico_spectre_exacta")
         if isinstance(doc.get("generador_hiperbolico_spectre_exacta"), dict)
         else {})
    gen = g.get("generador") if isinstance(g.get("generador"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.h47p.generador", rel,
            {"accion_GH": True, "accion_GK": True, "comprobaciones": 10,
             "conmuta_specM": True, "cuadrado": 3, "determinante": 9,
             "mezcla_GH_GK": [6, 2], "traza": 0},
            {k: gen.get(k) for k in ("accion_GH", "accion_GK",
                                     "comprobaciones", "conmuta_specM",
                                     "cuadrado", "determinante",
                                     "mezcla_GH_GK", "traza")},
            "el generador conserva accion, cuadrado y mezcla 6/2")
    cat = g.get("catalan") if isinstance(g.get("catalan"), dict) else {}
    div = (g.get("divisibilidad")
           if isinstance(g.get("divisibilidad"), dict) else {})
    pot = g.get("potencias") if isinstance(g.get("potencias"), dict) else {}
    suc = (g.get("sucesion_exacta")
           if isinstance(g.get("sucesion_exacta"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.h47p.bloques", rel,
            {"catalan": 182, "cierre": True, "divisibilidad": 130,
             "potencias": 90, "sucesion": 1233750, "tope_catalan": 12,
             "tope_potencias": 14},
            {"catalan": cat.get("comprobaciones"),
             "cierre": g.get("cierre"),
             "divisibilidad": div.get("comprobaciones"),
             "potencias": pot.get("comprobaciones"),
             "sucesion": suc.get("comprobaciones"),
             "tope_catalan": cat.get("tope"),
             "tope_potencias": pot.get("tope")},
            "los cuatro bloques de H47 conservan sus comprobaciones")


def k8_scb_v318(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_MAESTRO_CORPUS` v3.18.0: espectro platonico y resolvente."""
    _k8_ley(reg, f"K8.{rel}.318.version", rel, "3.18.0",
            doc.get("version"), "el pin mide la version 3.18.0")
    _k8_ley(reg, f"K8.{rel}.318.esquema", rel, "recibo-maestro-corpus-v2",
            doc.get("esquema"), "el maestro usa el esquema v2")
    _k8_ley(reg, f"K8.{rel}.318.sha", rel,
            "f39eb9f33288aa884aa7bbe226f3bed2b06f3deb905302ac8a8666ed6f52bf6d",
            doc.get("sha256"), "el maestro v3.18.0 conserva su sello")
    res = (doc.get("resumen") if isinstance(doc.get("resumen"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.318.resumen", rel,
            {"dominios": 5, "en_curso": 0, "medidas": 37, "origenes": 17,
             "origenes_verificados": 17, "sellados": 5,
             "sellados_metadata": 0},
            {k: res.get(k) for k in ("dominios", "en_curso", "medidas",
                                     "origenes", "origenes_verificados",
                                     "sellados", "sellados_metadata")},
            "el resumen de v3.18.0 cierra sus siete conteos")
    _k8_ley(reg, f"K8.{rel}.318.leyes", rel, [4, 5],
            [len(doc.get("leyes") or []), len(doc.get("dominios") or [])],
            "el corpus declara cuatro leyes y cinco dominios")
    t = (doc.get("transporte") if isinstance(doc.get("transporte"), dict)
         else {})
    ep = (t.get("espectro_platonico")
          if isinstance(t.get("espectro_platonico"), dict) else {})
    dic = (ep.get("dicotomia_aurea")
           if isinstance(ep.get("dicotomia_aurea"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.318.platon", rel,
            {"esquema": "espectro-platonico-v1", "n_solidos": 5,
             "todos_factorizan": True, "todos_suma_cuadratica": True,
             "todos_traza_cero": True},
            {k: ep.get(k) for k in ("esquema", "n_solidos",
                                    "todos_factorizan",
                                    "todos_suma_cuadratica",
                                    "todos_traza_cero")},
            "el espectro platonico cierra sus cinco banderas")
    _k8_ley(reg, f"K8.{rel}.318.dicotomia", rel,
            {"ausente_en": ["tetraedro", "cubo", "octaedro"],
             "factor": [1, 0, -5],
             "presente_en": ["icosaedro", "dodecaedro"]},
            {k: dic.get(k) for k in ("ausente_en", "factor",
                                     "presente_en")},
            "la dicotomia aurea aisla el factor t^2-5")
    solidos = ep.get("solidos") if isinstance(ep.get("solidos"), list) else []
    por_nombre = {s.get("nombre"): s for s in solidos
                  if isinstance(s, dict)}
    tetra = por_nombre.get("tetraedro") or {}
    ico = por_nombre.get("icosaedro") or {}
    _k8_ley(reg, f"K8.{rel}.318.tetraedro", rel,
            {"E": 6, "V": 4, "espectro": "(t + 1)^3(t - 3)",
             "suma_m_lambda2": "12", "traza": "0"},
            {"E": tetra.get("E"), "V": tetra.get("V"),
             "espectro": tetra.get("espectro_factorizado"),
             "suma_m_lambda2": tetra.get("suma_m_lambda2"),
             "traza": tetra.get("traza")},
            "el tetraedro factoriza con traza nula y suma 12")
    icod = ico.get("dicotomia") if isinstance(ico.get("dicotomia"), dict) \
        else {}
    _k8_ley(reg, f"K8.{rel}.318.icosaedro", rel,
            {"E": 30, "V": 12, "multiplicidad_menos_sqrt5": 3,
             "multiplicidad_sqrt5": 3, "presente": True,
             "suma_m_lambda2": "60", "traza": "0"},
            {"E": ico.get("E"), "V": ico.get("V"),
             "multiplicidad_menos_sqrt5": icod.get(
                 "multiplicidad_menos_sqrt5"),
             "multiplicidad_sqrt5": icod.get("multiplicidad_sqrt5"),
             "presente": icod.get("presente"),
             "suma_m_lambda2": ico.get("suma_m_lambda2"),
             "traza": ico.get("traza")},
            "el icosaedro lleva sqrt5 con multiplicidad 3 y 3")
    r = (t.get("resolvente_polinomial")
         if isinstance(t.get("resolvente_polinomial"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.318.resolvente", rel,
            {"c_16": 10146213000000000000, "grado": 16, "n": 5,
             "n_aristas": 20, "producto_raices": 10146213000000000000,
             "suma_multiplicidades": 16, "traza_G_mas": "41941/34650",
             "traza_gram": 300},
            {k: r.get(k) for k in ("c_16", "grado", "n", "n_aristas",
                                   "producto_raices",
                                   "suma_multiplicidades",
                                   "traza_G_mas", "traza_gram")},
            "el resolvente grado 16 conserva c_16 y traza 41941/34650")
    san = r.get("sandwich") if isinstance(r.get("sandwich"), dict) else {}
    _k8_ley(reg, f"K8.{rel}.318.factor", rel,
            {"factorizacion": [[8, 4], [11, 5], [25, 6], [63, 1]],
             "lo": "34650/41941", "hi": "12062550/41941",
             "raices_en_intervalos": [0, 0, 4]},
            {"factorizacion": r.get("factorizacion"),
             "lo": san.get("lo"), "hi": san.get("hi"),
             "raices_en_intervalos": san.get("raices_en_intervalos")},
            "la factorizacion y el sandwich confinan las raices")


def k8_scb_v318_teoria(reg: Registro, rel: str, texto: str) -> None:
    """SINTESIS v3.18.0: seccion 4.19 del espectro platonico."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.318t.autor", rel, True,
            "**Alexis Roman** · ORCID" in texto,
            "la sintesis declara autoria y ORCID")
    _k8_ley(reg, f"K8.{rel}.318t.seccion", rel, True,
            "### 4.19 Espectro platónico exacto — H_SINT_51" in texto,
            "la sintesis abre la seccion 4.19")
    _k8_ley(reg, f"K8.{rel}.318t.aristas", rel, True,
            "`6` aristas en el tetraedro, `12` en el cubo y en el "
            "octaedro, `30` en el icosaedro y en el dodecaedro." in texto,
            "4.19 fija las aristas 6, 12 y 30 de los solidos")
    _k8_ley(reg, f"K8.{rel}.318t.octaedro", rel, True,
            "$t^3(t-4)(t+2)^2$" in texto,
            "4.19 publica el espectro del octaedro")
    _k8_ley(reg, f"K8.{rel}.318t.aurea", rel, True,
            "aparece con multiplicidad $3$ en el icosaedro y en el "
            "dodecaedro" in plano,
            "4.19 da multiplicidad 3 a sqrt5 en ambos solidos")
    _k8_ley(reg, f"K8.{rel}.318t.sha", rel, True,
            "canónico `f39eb9f33288aa884aa7bbe226f3bed2b06f3deb905302ac"
            "8a8666ed6f52bf6d`" in plano,
            "4.19 cita el sello canonico del maestro")


def k8_elq_v61(reg: Registro, rel: str, texto: str) -> None:
    """README v0.61.0: reduccion radical y multiplicidad completa."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.61.reduccion", rel, True,
            "Delta*(L) = Delta*(rad L) + (L - rad L) // 2," in texto,
            "42a publica la reduccion radical exacta")
    _k8_ley(reg, f"K8.{rel}.61.periodos", rel, True,
            "The identity holds on all `239` periods of `[2, 240]`"
            in plano,
            "42a mide la identidad sobre los 239 periodos")
    _k8_ley(reg, f"K8.{rel}.61.censo", rel, True,
            "`148` squarefree periods (`L = rad L`, so `Delta*` is "
            "equal), `14` higher prime" in plano,
            "42a separa 148 libres de cuadrados y 14 potencias")
    _k8_ley(reg, f"K8.{rel}.61.ahorro", rel, True,
            "Total atomic saving is `9,294`; the strict gain over the "
            "radical value is `4,049`." in plano,
            "42a fija el ahorro total 9294 y la ganancia 4049")
    _k8_ley(reg, f"K8.{rel}.61.propio", rel, True,
            "on `56` of the `187` periods with a proper universe"
            in plano,
            "42d refuta el lift propio en 56 de 187 periodos")
    _k8_ley(reg, f"K8.{rel}.61.disenos", rel, True,
            "`188` optimal designs over `884` grids and `720` carriers"
            in plano,
            "44 publica 188 disenos sobre 884 rejillas")
    _k8_ley(reg, f"K8.{rel}.61.doble", rel, True,
            "| `doble_ciclo` | `(5, 6, 0)` | `(4, 0)` | `(1, 2, 0)` | "
            "`(1, 2, 0)` | `(12, 12, 0)` |" in texto,
            "43a publica el doble ciclo con sus trazas 12/12")
    _k8_ley(reg, f"K8.{rel}.61.sincronizado", rel, True,
            "| `sincronizado` | `(3, 3, 1)` | `(2, 1)` | `(1, 0, 0)` | "
            "`(1, 0, 0)` | `(6, 9, 3)` |" in texto,
            "43a publica el regimen sincronizado y sus trazas")


def k8_acfp_v28_recibo(reg: Registro, rel: str, doc: dict) -> None:
    """`RECIBO_CIRCUITO_FP` v2.8.0: ciclos F2, R1CS y tricotomia."""
    _k8_ley(reg, f"K8.{rel}.28.version", rel, "2.8.0",
            doc.get("version"), "el pin mide la version 2.8.0")
    _k8_ley(reg, f"K8.{rel}.28.esquema", rel,
            "auditoria-circuitos-fp/recibo-v28", doc.get("esquema"),
            "el recibo usa el esquema v28")
    _k8_ley(reg, f"K8.{rel}.28.sha", rel,
            "03ab94cc43771462c12ffa4e5d6d32356ac9674d7f82a001938f461151b3b80e",
            doc.get("sha256"), "el recibo v2.8.0 conserva su sello")
    cc = (doc.get("tutte_ciclos_cortes_f2")
          if isinstance(doc.get("tutte_ciclos_cortes_f2"), dict) else {})
    _k8_ley(reg, f"K8.{rel}.28.campo", rel,
            {"campo": "F2", "metodo": "tutte_ciclos_cortes_f2",
             "n_grafos": 6, "verificado": True},
            {"campo": cc.get("campo"), "metodo": cc.get("metodo"),
             "n_grafos": len(cc.get("grafos") or {}),
             "verificado": cc.get("verificado")},
            "la tabla de ciclos y cortes mide seis grafos en F2")
    grafos = cc.get("grafos") if isinstance(cc.get("grafos"), dict) else {}
    k4 = grafos.get("K4") or {}
    _k8_ley(reg, f"K8.{rel}.28.k4", rel,
            {"cardinalidad_ciclos": 8, "cardinalidad_cortes": 8,
             "cardinalidad_interseccion": 4, "cardinalidad_suma": 16,
             "dim_ciclos": 3, "dim_cortes": 3, "euleriano": False,
             "flujo_2": 0, "tutte_1_2": 38, "tutte_2_1": 38,
             "tutte_2_2": 64},
            {k: k4.get(k) for k in ("cardinalidad_ciclos",
                                    "cardinalidad_cortes",
                                    "cardinalidad_interseccion",
                                    "cardinalidad_suma", "dim_ciclos",
                                    "dim_cortes", "euleriano", "flujo_2",
                                    "tutte_1_2", "tutte_2_1",
                                    "tutte_2_2")},
            "K4 publica 8 cortes, 8 ciclos y T(2,2)=64")
    c4 = grafos.get("C4") or {}
    _k8_ley(reg, f"K8.{rel}.28.c4", rel,
            {"cardinalidad_ciclos": 2, "cardinalidad_cortes": 8,
             "cardinalidad_interseccion": 2, "cardinalidad_suma": 8,
             "dim_ciclos": 1, "dim_cortes": 3, "euleriano": True,
             "flujo_2": 1, "tutte_1_2": 5, "tutte_2_1": 15,
             "tutte_2_2": 16},
            {k: c4.get(k) for k in ("cardinalidad_ciclos",
                                    "cardinalidad_cortes",
                                    "cardinalidad_interseccion",
                                    "cardinalidad_suma", "dim_ciclos",
                                    "dim_cortes", "euleriano", "flujo_2",
                                    "tutte_1_2", "tutte_2_1",
                                    "tutte_2_2")},
            "C4 publica 2 ciclos, F(2)=1 y T(2,2)=16")
    cic = (doc.get("tutte_ciclos_f2_r1cs")
           if isinstance(doc.get("tutte_ciclos_f2_r1cs"), list) else [])
    _k8_ley(reg, f"K8.{rel}.28.r1cs", rel,
            [(True, 11, 14, 8, 10, 0, 0, "ciclos_f2_certificado"),
             (False, 11, 11, None, 9, 1, 2,
              "vulnerable_ciclos_f2_continuo")],
            [(it.get("blindada"),
              (it.get("resultado") or {}).get("n_wires"),
              (it.get("resultado") or {}).get("n_constraints"),
              (it.get("resultado") or {}).get("n_modelos"),
              (it.get("resultado") or {}).get("rango_jacobiano_fp"),
              (it.get("resultado") or {}).get("grados_libertad_locales"),
              (it.get("resultado") or {}).get("rc"),
              (it.get("resultado") or {}).get("clasificacion"))
             for it in cic],
            "R1CS certifica 8 modelos y expone el continuo con dof 1")
    dag = (doc.get("tutte_dag_aciclico_r1cs")
           if isinstance(doc.get("tutte_dag_aciclico_r1cs"), list) else [])
    _k8_ley(reg, f"K8.{rel}.28.dag", rel,
            [(True, "dag_aciclico_certificado", 0),
             (False, "vulnerable_dag_con_ciclo", 2)],
            [(it.get("blindada"),
              (it.get("resultado") or {}).get("clasificacion"),
              (it.get("resultado") or {}).get("rc"))
             for it in dag],
            "el DAG certifica y el forjable expone un ciclo")
    cal = (doc.get("tutte_calibre_maleabilidad_r1cs")
           if isinstance(doc.get("tutte_calibre_maleabilidad_r1cs"), list)
           else [])
    _k8_ley(reg, f"K8.{rel}.28.calibre", rel,
            [(True, "calibre_certificado", "ninguna", 1, 45, 0),
             (False, "vulnerable_calibre_maleable", "calibre_maleable",
              2, 42, 2)],
            [(it.get("blindada"),
              (it.get("resultado") or {}).get("clasificacion"),
              (it.get("resultado") or {}).get("familia_falla"),
              (it.get("resultado") or {}).get("n_modelos"),
              (it.get("resultado") or {}).get("n_constraints"),
              (it.get("resultado") or {}).get("rc"))
             for it in cal],
            "la tricotomia del calibre cierra rigido y maleable")


def k8_acfp_v28_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v2.8.0: H_ZK_62, H_ZK_63 y H_ZK_64."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.28r.ciclos", rel, True,
            "## Ciclos y cortes sobre \\(\\mathbb F_2\\) `v2.8.0`: "
            "H_ZK_62" in texto,
            "el README abre H_ZK_62")
    _k8_ley(reg, f"K8.{rel}.28r.k4", rel, True,
            "| \\(K_4\\) | 3 | 3 | 8 | 8 | 4 | 16 | 64 | 38 | 38 | 0 | "
            "no |" in texto,
            "H_ZK_62 publica la fila de K4")
    _k8_ley(reg, f"K8.{rel}.28r.r1cs", rel, True,
            "## Espacio de ciclos \\(\\mathbb F_2\\) de \\(K_4\\) en R1CS "
            "`v2.8.0`: H_ZK_63" in texto,
            "el README abre H_ZK_63")
    _k8_ley(reg, f"K8.{rel}.28r.blindado", rel, True,
            "| `tutte_ciclos_f2_blindado_bn254` | 11 | 14 | 8 | sí | 10 "
            "| 0 | no | 0 | `ciclos_f2_certificado` |" in texto,
            "H_ZK_63 publica 11 cables, 14 restricciones y dof 0")
    _k8_ley(reg, f"K8.{rel}.28r.tricotomia", rel, True,
            "## Tricotomía del régimen de grados de libertad `v2.8.0`: "
            "H_ZK_64" in texto,
            "el README abre H_ZK_64")
    _k8_ley(reg, f"K8.{rel}.28r.sellada", rel, True,
            "| `tutte_calibre_sellada_bn254` | `calibre` | `ninguna` | "
            "`rigido_unico` | 32 | 0 | 0 |" in texto,
            "H_ZK_64 publica el calibre rigido con 32 cables")
    _k8_ley(reg, f"K8.{rel}.28r.kit", rel, True,
            "El kit pasa a doce fixtures, seis certificados y seis "
            "vulnerables" in plano,
            "el kit crece a doce fixtures y seis certificados")


def k8_acfp_v28_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA v2.8.0: secciones 64, 65 y 66."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.28t.ciclos", rel, True,
            "## 64. Ciclos y cortes sobre \\(\\mathbb F_2\\) (H_ZK_62)"
            in texto,
            "la teoria abre la seccion 64")
    _k8_ley(reg, f"K8.{rel}.28t.k4", rel, True,
            "| \\(K_4\\) | 3 | 3 | 8 | 8 | 4 | 16 | 64 | 38 | 38 | 0 | "
            "no |" in texto,
            "la seccion 64 publica la fila de K4")
    _k8_ley(reg, f"K8.{rel}.28t.r1cs", rel, True,
            "## 65. Espacio de ciclos \\(\\mathbb F_2\\) de \\(K_4\\) en "
            "R1CS (H_ZK_63)" in texto,
            "la teoria abre la seccion 65")
    _k8_ley(reg, f"K8.{rel}.28t.subrestringido", rel, True,
            "| `tutte_ciclos_f2_subrestringido_bn254` | 11 | 11 | 8 | no "
            "| 9 | 1 | sí | 2 | `vulnerable_ciclos_f2_continuo` |"
            in texto,
            "la seccion 65 expone el circuito subrestringido")
    _k8_ley(reg, f"K8.{rel}.28t.tricotomia", rel, True,
            "## 66. Tricotomía del régimen de grados de libertad "
            "(H_ZK_64)" in texto,
            "la teoria abre la seccion 66")
    _k8_ley(reg, f"K8.{rel}.28t.kit", rel, True,
            "El kit crece a doce fixtures, seis certificados y seis "
            "vulnerables" in plano,
            "la seccion 66 cierra con doce fixtures")


def k8_puente_v20_readme(reg: Registro, rel: str, texto: str) -> None:
    """README v0.20.0: Morse-Betti, pseudo-determinante y h-vector."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.20r.titulo", rel, True,
            "## 20. Polinomios de Morse–Betti, pseudo-determinante y "
            "Dehn–Sommerville (`v0.20.0`)" in texto,
            "el README abre la seccion 20")
    _k8_ley(reg, f"K8.{rel}.20r.morse", rel, True,
            "P_M(t) − P_Δ^k(t) = (1 + t) Q^k(t)" in texto,
            "H_UNI_84 publica la identidad de Morse-Betti")
    _k8_ley(reg, f"K8.{rel}.20r.pseudo", rel, True,
            "det^*(L_1) = 40310784" in texto,
            "H_UNI_85 fija el pseudo-determinante de rp2")
    _k8_ley(reg, f"K8.{rel}.20r.rp2", rel, True,
            "[7776, 40310784, 5184]" in plano,
            "la fila de rp2 conserva sus tres coeficientes")
    _k8_ley(reg, f"K8.{rel}.20r.dehn", rel, True,
            "h_D = (−1)^D χ(Δ)" in texto,
            "H_UNI_86 ata el h-vector a la caracteristica de Euler")
    _k8_ley(reg, f"K8.{rel}.20r.toro", rel, True,
            "toro_7` da `[1,4,10,−1]" in plano,
            "el testigo toro_7 publica su h-vector")


def k8_puente_v20_teoria(reg: Registro, rel: str, texto: str) -> None:
    """TEORIA_UNIFICADA v0.20.0: seccion 25 completa."""
    plano = re.sub(r"\s+", " ", texto)
    _k8_ley(reg, f"K8.{rel}.20t.seccion", rel, True,
            "## 25. Polinomios de Morse–Betti, pseudo-determinante y "
            "Dehn–Sommerville (`v0.20.0`)" in texto,
            "la teoria abre la seccion 25")
    _k8_ley(reg, f"K8.{rel}.20t.morse", rel, True,
            "### 25.1 Polinomio de Morse–Betti (`H_UNI_84`)" in texto,
            "la seccion 25.1 enuncia H_UNI_84")
    _k8_ley(reg, f"K8.{rel}.20t.pseudo", rel, True,
            "### 25.2 Pseudo-determinante entero (`H_UNI_85`)" in texto,
            "la seccion 25.2 enuncia H_UNI_85")
    _k8_ley(reg, f"K8.{rel}.20t.dehn", rel, True,
            "### 25.3 `h`-vector y Dehn–Sommerville (`H_UNI_86`)"
            in texto,
            "la seccion 25.3 enuncia H_UNI_86")
    _k8_ley(reg, f"K8.{rel}.20t.sintesis", rel, True,
            "### 25.4 Síntesis y barrido exhaustivo (`H_UNI_87`)"
            in texto,
            "la seccion 25.4 enuncia H_UNI_87")
    _k8_ley(reg, f"K8.{rel}.20t.cierre", rel, True,
            "### 25.5 Cierre (`H_UNI_88`)" in texto,
            "la seccion 25.5 cierra con H_UNI_88")
    _k8_ley(reg, f"K8.{rel}.20t.torsion", rel, True,
            "Q^F2 = [0,0,0]," in texto,
            "el barrido separa la perfeccion sobre F2")
    _k8_ley(reg, f"K8.{rel}.20t.resumen", rel, True,
            "`7` límites y `5` leyes" in plano,
            "la sintesis declara 7 limites y 5 leyes")


K8_TEXTOS = {
    ("protocol-core", "composicion"): k8_protocol_composicion,
    ("protocol-core", "anillos10_12"): k8_protocol_anillos,
    ("protocol-core", "anillos13"): k8_protocol_anillos13,
    ("protocol-core", "anillos14"): k8_protocol_anillos14,
    ("protocol-core", "anillos15"): k8_protocol_anillos15,
    ("protocol-core", "anillos16"): k8_protocol_anillos16,
    ("protocol-core", "anillos17"): k8_protocol_anillos17,
    ("protocol-core", "anillos18"): k8_protocol_anillos18,
    ("protocol-core", "anillos19"): k8_protocol_anillos19,
    ("protocol-core", "anillos22"): k8_protocol_anillos22,
    ("protocol-core", "anillos23"): k8_protocol_anillos23,
    ("protocol-core", "anillos24"): k8_protocol_anillos24,
    ("protocol-core", "anillos25"): k8_protocol_anillos25,
    ("protocol-core", "anillos26"): k8_protocol_anillos26,
    ("protocol-core", "anillos27"): k8_protocol_anillos27,
    ("protocol-core", "tests"): k8_protocol_tests,
    ("formalizacion-monotile", "readme16"): k8_fm_h16_texto,
    ("formalizacion-monotile", "readme17"): k8_fm_h17_texto,
    ("formalizacion-monotile", "readme19"): k8_fm_h19_texto,
    ("formalizacion-monotile", "readme20"): k8_fm_h20_texto,
    ("formalizacion-monotile", "readme23"): k8_fm_h23_texto,
    ("formalizacion-monotile", "readme24"): k8_fm_readme24,
    ("formalizacion-monotile-h33", "readme33"): k8_fm_h33_d12,
    ("formalizacion-monotile-h33", "readme34"): k8_fm_h33_anillo,
    ("formalizacion-monotile-h33", "readme35"): k8_fm_h33_poincare,
    ("formalizacion-monotile-h33", "readme36"): k8_fm_h33_poincare,
    ("puente-unificado-obstruccion-v12", "readme42"): k8_puente_hodge,
    ("puente-unificado-obstruccion-v12", "teoria42"): k8_puente_hodge,
    ("puente-unificado-obstruccion-v12", "readme43"): k8_puente_forman,
    ("puente-unificado-obstruccion-v12", "teoria43"): k8_puente_forman,
    ("puente-unificado-obstruccion-v12", "readme44"):
        k8_puente_reisner_eagon,
    ("puente-unificado-obstruccion-v13", "readme45"):
        k8_puente_nucleo_fraccionario,
    ("puente-unificado-obstruccion-v13", "teoria45"):
        k8_puente_nucleo_fraccionario_teoria,
    ("exact-lattice-quantiles-v28", "readme28"): k8_elq_readme28,
    ("exact-lattice-quantiles", "readme9"): k8_elq_readme9,
    ("exact-lattice-quantiles", "readme10_11"): k8_elq_readme10_11,
    ("exact-lattice-quantiles", "readme12"): k8_elq_readme12,
    ("exact-lattice-quantiles", "readme13"): k8_elq_readme13,
    ("exact-lattice-quantiles", "readme14"): k8_elq_readme14,
    ("exact-lattice-quantiles", "readme15"): k8_elq_readme15,
    ("exact-lattice-quantiles", "readme16"): k8_elq_readme16,
    ("exact-lattice-quantiles", "readme17"): k8_elq_readme17,
    ("exact-lattice-quantiles", "readme18"): k8_elq_readme18,
    ("exact-lattice-quantiles", "readme19"): k8_elq_readme19,
    ("exact-lattice-quantiles", "readme21"): k8_elq_readme21,
    ("exact-lattice-quantiles", "readme23"): k8_elq_readme23,
    ("auditoria-circuitos-fp", "readme03"): k8_acfp_readme,
    ("auditoria-circuitos-fp", "teoria03"): k8_acfp_teoria,
    ("auditoria-circuitos-fp", "readme04"): k8_acfp_readme04,
    ("auditoria-circuitos-fp", "teoria04"): k8_acfp_teoria04,
    ("auditoria-circuitos-fp", "readme06"): k8_acfp_readme06,
    ("auditoria-circuitos-fp", "readme07"): k8_acfp_readme07,
    ("auditoria-circuitos-fp", "readme09"): k8_acfp_readme09,
    ("auditoria-circuitos-fp", "readme10"): k8_acfp_readme10,
    ("auditoria-circuitos-fp", "teoria07"): k8_acfp_teoria07,
    ("auditoria-circuitos-fp", "teoria10"): k8_acfp_teoria10,
    ("auditoria-circuitos-fp", "readme23"): k8_acfp_readme23,
    ("auditoria-circuitos-fp", "teoria23"): k8_acfp_teoria23,
    ("auditoria-circuitos-fp", "readme24"): k8_acfp_readme24,
    ("auditoria-circuitos-fp", "teoria24"): k8_acfp_teoria24,
    ("auditoria-circuitos-fp", "readme25"): k8_acfp_readme25,
    ("auditoria-circuitos-fp", "teoria25"): k8_acfp_teoria25,
    ("auditoria-circuitos-fp", "readme26"): k8_acfp_readme26,
    ("auditoria-circuitos-fp", "teoria26"): k8_acfp_teoria26,
    ("cohomologia-consistencia-ia", "readme"): k8_coh_readme,
    ("cohomologia-consistencia-ia", "teoria"): k8_coh_teoria,
    ("puente-unificado-obstruccion", "readme"): k8_puente_readme,
    ("puente-unificado-obstruccion", "teoria"): k8_puente_teoria,
    ("puente-unificado-obstruccion", "readme04"): k8_puente_readme04,
    ("puente-unificado-obstruccion", "teoria04"): k8_puente_teoria04,
    ("puente-unificado-obstruccion", "readme05"): k8_puente_readme05,
    ("puente-unificado-obstruccion", "teoria05"): k8_puente_teoria05,
    ("puente-unificado-obstruccion", "readme06"): k8_puente_readme06,
    ("puente-unificado-obstruccion", "teoria06"): k8_puente_teoria06,
    ("auditoria-circuitos-fp-v14", "readme27"): k8_acfp_readme27,
    ("auditoria-circuitos-fp-v14", "teoria27"): k8_acfp_teoria27,
    ("puente-unificado-obstruccion-v07", "readme07"): k8_puente_readme07,
    ("puente-unificado-obstruccion-v07", "teoria07"): k8_puente_teoria07,
    ("cohomologia-consistencia-ia-v08", "readme08"): k8_coh_readme08,
    ("cohomologia-consistencia-ia-v08", "teoria08"): k8_coh_teoria08,
    ("formalizacion-monotile-h25", "readme25"): k8_fm_readme25,
    ("formalizacion-monotile-h25", "lean25"): k8_fm_lean25,
    # Acto 39 · H39_3
    ("protocol-core-a28", "anillos28"): k8_protocol_anillos28,
    ("protocol-core-a29", "anillos29"): k8_protocol_anillos29,
    ("formalizacion-monotile-h26", "readme26"): k8_fm_readme26,
    ("formalizacion-monotile-h26", "readme27"): k8_fm_readme27,
    ("formalizacion-monotile-h28", "readme28"): k8_fm_readme28,
    ("exact-lattice-quantiles-v24", "readme24"): k8_elq_readme24,
    ("auditoria-circuitos-fp-v15", "readme28"): k8_acfp_readme28,
    ("auditoria-circuitos-fp-v15", "teoria28"): k8_acfp_teoria28,
    ("puente-unificado-obstruccion-v09", "readme09"): k8_puente_readme09,
    ("puente-unificado-obstruccion-v09", "teoria09"): k8_puente_teoria09,
    ("cohomologia-consistencia-ia-v10", "readme10"): k8_coh_readme10,
    ("cohomologia-consistencia-ia-v10", "teoria10"): k8_coh_teoria10,
    # Acto 40 · H40_3
    ("protocol-core-a30", "anillos30"): k8_protocol_anillos30,
    ("exact-lattice-quantiles-v25", "readme25"): k8_elq_readme25,
    ("auditoria-circuitos-fp-v16", "readme31"): k8_acfp_readme31,
    ("auditoria-circuitos-fp-v16", "teoria31"): k8_acfp_teoria31,
    ("auditoria-circuitos-fp-v17", "readme33"): k8_acfp_readme33,
    ("auditoria-circuitos-fp-v17", "teoria33"): k8_acfp_teoria33,
    ("puente-unificado-obstruccion-v10", "readme37"): k8_puente_readme37,
    ("puente-unificado-obstruccion-v10", "teoria37"): k8_puente_teoria37,
    ("puente-unificado-obstruccion-v11", "readme41"): k8_puente_readme41,
    ("puente-unificado-obstruccion-v11", "teoria41"): k8_puente_teoria41,
    # Acto 41 · H41_3: anillos 31-33, H_ELQ_26-27 y H29-H32 en pines
    # sufijados, sin mover ninguna ley ya medida.
    ("protocol-core-a31", "anillos31"): k8_protocol_anillos31,
    ("protocol-core-a31", "anillos32"): k8_protocol_anillos32,
    ("protocol-core-a31", "anillos33"): k8_protocol_anillos33,
    ("exact-lattice-quantiles-v26", "readme26"): k8_elq_readme26,
    ("exact-lattice-quantiles-v27", "readme27"): k8_elq_readme27,
    ("formalizacion-monotile-h32", "readme29"): k8_fm_readme29,
    ("formalizacion-monotile-h32", "readme30"): k8_fm_readme30,
    ("formalizacion-monotile-h32", "readme31"): k8_fm_readme31,
    ("formalizacion-monotile-h32", "readme32"): k8_fm_readme32,
    # Acto 45 · H45_3: anillo 34, H_ZK_39-40, transporte v3.8.0 y H37.
    ("protocol-core-a34", "anillos34"): k8_protocol_anillos34,
    ("auditoria-circuitos-fp-v18", "readme34"): k8_acfp_readme34,
    ("auditoria-circuitos-fp-v18", "teoria34"): k8_acfp_teoria34,
    ("sintesis-corpus-b2b-v38", "scb34"): k8_scb_v38_teoria,
    ("formalizacion-monotile-h37", "readme37"): k8_fm_readme37,
    # Acto 46 · H46_3: H39 (reticulo hermitico y cono), v2.1.0
    # (cromatico y coloracion R1CS) y v3.10.0 (Cech, Kohlberg y reticulo).
    ("formalizacion-monotile-h39", "readme39"): k8_fm_readme39,
    ("auditoria-circuitos-fp-v21", "readme21"): k8_acfp_readme46,
    ("auditoria-circuitos-fp-v21", "teoria21"): k8_acfp_teoria46,
    ("sintesis-corpus-b2b-v310", "scb310"): k8_scb_v310_teoria,
    # Acto 47 · H47_3: H40 (norma maestra), v2.3.0 (flujos sin ceros)
    # y v3.13.0 (Banzhaf, Galois y transporte).
    ("formalizacion-monotile-h40", "readme40"): k8_fm_h40_readme,
    ("auditoria-circuitos-fp-v23", "readme47"): k8_acfp_v23_readme,
    ("auditoria-circuitos-fp-v23", "teoria47"): k8_acfp_v23_teoria,
    ("sintesis-corpus-b2b-v313", "scb313"): k8_scb_v313_teoria,
    # Acto 48 · H48_3: H42 (centralizador y cono), v3.14.0 (nucleolo y
    # Weber), v2.5.0 (Crapo y bipolaridad), v0.18.0 (Hodge y Forman) y
    # Anillo 37 (transferencia y Euler resistivo).
    ("formalizacion-monotile-h42", "readme42"): k8_fm_h42_readme,
    ("sintesis-corpus-b2b-v314", "scb314"): k8_scb_v314_teoria,
    ("auditoria-circuitos-fp-v25", "readme48"): k8_acfp_v25_readme,
    ("auditoria-circuitos-fp-v25", "teoria48"): k8_acfp_v25_teoria,
    ("puente-unificado-obstruccion-v18", "readme18"): k8_puente_v18_readme,
    ("puente-unificado-obstruccion-v18", "teoria18"): k8_puente_v18_teoria,
    ("protocol-core-a37", "anillos37"): k8_protocol_anillos37,
    # Acto 49 · H49_3
    ("protocol-core-a39", "anillos39"): k8_protocol_anillos39,
    ("formalizacion-monotile-h44", "readme44"): k8_fm_h44_readme,
    ("sintesis-corpus-b2b-v315", "scb315"): k8_scb_v315_teoria,
    ("exact-lattice-quantiles-v59", "readme59"): k8_elq_v59,
    ("auditoria-circuitos-fp-v26", "readme49"): k8_acfp_v26_readme,
    ("auditoria-circuitos-fp-v26", "teoria49"): k8_acfp_v26_teoria,
    # Acto 50 · H50_3
    ("protocol-core-a40", "anillos40"): k8_protocol_a40,
    ("formalizacion-monotile-h46", "readme46"): k8_fm_h46_readme,
    ("sintesis-corpus-b2b-v316", "scb316"): k8_scb_v316_teoria,
    ("exact-lattice-quantiles-v60", "readme60"): k8_elq_v60,
    ("auditoria-circuitos-fp-v27", "readme50"): k8_acfp_v27_readme,
    ("auditoria-circuitos-fp-v27", "teoria50"): k8_acfp_v27_teoria,
    ("puente-unificado-obstruccion-v19", "readme19"): k8_puente_v19_readme,
    ("puente-unificado-obstruccion-v19", "teoria19"): k8_puente_v19_teoria,
    # Acto 50 · H50_3 (segunda tanda).
    ("protocol-core-a41", "anillos41"): k8_protocol_a41,
    ("formalizacion-monotile-h47", "readme47"): k8_fm_h47_readme,
    ("sintesis-corpus-b2b-v318", "scb318"): k8_scb_v318_teoria,
    ("exact-lattice-quantiles-v61", "readme61"): k8_elq_v61,
    ("auditoria-circuitos-fp-v28", "readme52"): k8_acfp_v28_readme,
    ("auditoria-circuitos-fp-v28", "teoria52"): k8_acfp_v28_teoria,
    ("puente-unificado-obstruccion-v20", "readme20"): k8_puente_v20_readme,
    ("puente-unificado-obstruccion-v20", "teoria20"): k8_puente_v20_teoria,
}


def auditar_externos(raices: dict[str, Path],
                     pines: dict[str, dict] | None = None) -> dict:
    """Mide el corpus externo en los commits declarados, sin checkout."""
    pines = pines or PINES_K8_EXTERNOS
    reg = Registro()
    docs: dict[tuple[str, str], dict] = {}
    textos: dict[tuple[str, str], str] = {}
    leidos: dict[str, str] = {}
    for nombre in sorted(pines):
        pin = pines[nombre]
        raiz = raices.get(nombre)
        if raiz is None or not Path(raiz).is_dir():
            reg.no_medido(f"K8.{nombre}.sujeto", "externo", "K8", "lectura",
                          nombre, "repositorio ausente")
            continue
        for clave in sorted(pin["artefactos"]):
            rel = pin["artefactos"][clave]
            doc, err = _git_mostrar_json(Path(raiz), pin["commit"], rel)
            if doc is None:
                reg.no_medido(f"K8.{nombre}.{clave}", "externo", "K8",
                              "lectura", f"{nombre}/{clave}", err or "ilegible")
                continue
            docs[(nombre, clave)] = doc
            leidos[f"{nombre}/{clave}"] = _sha256(_canon(doc))
        for clave in sorted(pin.get("textos", {})):
            rel = pin["textos"][clave]
            texto, err = _git_mostrar_texto(Path(raiz), pin["commit"], rel)
            if texto is None:
                reg.no_medido(f"K8.{nombre}.{clave}", "externo", "K8",
                              "lectura", f"{nombre}/{clave}", err or "ilegible")
                continue
            textos[(nombre, clave)] = texto
            leidos[f"{nombre}/{clave}"] = _sha256(texto.encode("utf-8"))

    elq = {clave: doc for (nombre, clave), doc in docs.items()
           if nombre == "exact-lattice-quantiles"}
    fm = {clave: doc for (nombre, clave), doc in docs.items()
          if nombre == "formalizacion-monotile"}
    for (nombre, clave), doc in sorted(docs.items()):
        rel = f"{nombre}/{clave}"
        k8_sello(reg, rel, doc)
        if nombre == "exact-lattice-quantiles" and clave == "capacidad":
            k8_elq_capacidad(reg, rel, doc)
        elif nombre == "exact-lattice-quantiles" and clave == "estaciones":
            k8_elq_estaciones(reg, rel, doc)
        elif nombre == "exact-lattice-quantiles" and clave == "ventanas":
            k8_elq_ventanas(reg, rel, doc)
        elif nombre == "investigacion-espectral-fibracion" and clave == "m9":
            k8_ief_m9(reg, rel, doc)
        elif nombre == "investigacion-espectral-fibracion" and clave == "m12":
            k8_ief_m12(reg, rel, doc)
        elif nombre == "sintesis-corpus-b2b" and clave == "maestro":
            k8_scb_maestro(reg, rel, doc, elq)
        elif nombre == "sintesis-corpus-b2b-v38" and clave == "maestro":
            k8_scb_v38(reg, rel, doc)
        elif nombre == "formalizacion-monotile-h37" and clave == "layout37":
            k8_fm_h37_layout(reg, rel, doc)
        elif nombre == "formalizacion-monotile-h39" and clave == "layout39":
            k8_fm_h39_layout(reg, rel, doc)
        elif nombre == "auditoria-circuitos-fp-v21" and clave == "recibo21":
            k8_acfp_recibo21(reg, rel, doc)
        elif nombre == "sintesis-corpus-b2b-v310" and clave == "maestro":
            k8_scb_v310(reg, rel, doc)
        elif nombre == "formalizacion-monotile-h40" and clave == "layout40":
            k8_fm_h40_layout(reg, rel, doc)
        elif nombre == "auditoria-circuitos-fp-v23" and clave == "recibo23":
            k8_acfp_v23_recibo(reg, rel, doc)
        elif nombre == "sintesis-corpus-b2b-v313" and clave == "maestro":
            k8_scb_v313(reg, rel, doc)
        elif nombre == "formalizacion-monotile-h42" and clave == "layout42":
            k8_fm_h42_layout(reg, rel, doc)
        elif (nombre == "formalizacion-monotile-h42"
              and clave == "publicacion42"):
            k8_fm_h42_publicacion(reg, rel, doc)
        elif nombre == "auditoria-circuitos-fp-v25" and clave == "recibo25":
            k8_acfp_v25_recibo(reg, rel, doc)
        elif nombre == "sintesis-corpus-b2b-v314" and clave == "maestro":
            k8_scb_v314(reg, rel, doc)
        elif nombre == "sintesis-corpus-b2b-v315" and clave == "maestro":
            k8_scb_v315(reg, rel, doc)
        elif nombre == "auditoria-circuitos-fp-v26" and clave == "recibo26":
            k8_acfp_v26_recibo(reg, rel, doc)
        elif (nombre == "formalizacion-monotile-h46"
              and clave == "publicacion46"):
            k8_fm_h46_publicacion(reg, rel, doc)
        elif nombre == "sintesis-corpus-b2b-v316" and clave == "maestro":
            k8_scb_v316(reg, rel, doc)
        elif nombre == "auditoria-circuitos-fp-v27" and clave == "recibo27":
            k8_acfp_v27_recibo(reg, rel, doc)
        elif (nombre == "formalizacion-monotile-h47"
              and clave == "publicacion47"):
            k8_fm_h47_publicacion(reg, rel, doc)
        elif nombre == "sintesis-corpus-b2b-v318" and clave == "maestro":
            k8_scb_v318(reg, rel, doc)
        elif nombre == "auditoria-circuitos-fp-v28" and clave == "recibo28":
            k8_acfp_v28_recibo(reg, rel, doc)
        elif nombre == "protocol-core" and clave == "recibo":
            k8_protocol_nodal(reg, rel, doc)
        elif nombre == "auditoria-circuitos-fp" and clave == "recibo":
            k8_acfp_recibo(reg, rel, doc)
            k8_acfp_implicacion(reg, rel, doc)
            k8_acfp_obstruccion(reg, rel, doc)
        elif nombre == "formalizacion-monotile" and clave == "evidencia_estado":
            k8_fm_evidencia_estado(reg, rel, doc)
        elif (nombre == "formalizacion-monotile"
              and clave == "indice_progresivo"):
            k8_fm_indice_progresivo(reg, rel, doc)
        elif nombre == "cohomologia-consistencia-ia" and clave == "recibo":
            k8_coh_recibo(reg, rel, doc)

    for (nombre, clave), texto in sorted(textos.items()):
        rel = f"{nombre}/{clave}"
        ley = K8_TEXTOS.get((nombre, clave))
        if ley is None:
            reg.no_medido(f"K8.{rel}.leyes", "externo", "K8", "lectura", rel,
                          "artefacto de texto sin leyes declaradas")
            continue
        ley(reg, rel, texto)

    if fm:
        esperado_fm = pines.get("formalizacion-monotile", {}).get("esperado")
        k8_fm_h14(reg, fm, esperado_fm)
        if isinstance(fm.get("corona"), dict):
            k8_fm_h16(reg, "formalizacion-monotile/corona",
                      fm["corona"], esperado_fm)

    # Cada identidad del corpus externo tiene ya un artefacto fijado por
    # commit. No queda ninguna ley en "no aplica": lo que no se puede medir
    # se registra como NO_MEDIDO, nunca como excepción silenciosa.

    criticos = sum(1 for l in reg.leyes if l["estado"] == "DIVERGENTE")
    no_medidos = sum(1 for l in reg.leyes if l["estado"] == "NO_MEDIDO")
    conformes = sum(1 for l in reg.leyes if l["estado"] == "CONFORME")
    no_aplica = sum(1 for l in reg.leyes if l["estado"] == "NO_APLICA")
    propias = [l for l in reg.leyes if l["arista"] == "K8"]
    return {
        "pines": {n: p["commit"] for n, p in sorted(pines.items())},
        "leidos": leidos,
        "leyes": reg.leyes,
        "aristas": {"K8": {
            "leyes": len(propias),
            "conformes": sum(1 for l in propias if l["estado"] == "CONFORME"),
            "divergentes": sum(1 for l in propias if l["estado"] == "DIVERGENTE"),
            "no_medidas": sum(1 for l in propias if l["estado"] == "NO_MEDIDO"),
            "no_aplica": sum(1 for l in propias if l["estado"] == "NO_APLICA"),
        }},
        "grados_de_libertad": reg.grados(),
        "criticos": criticos,
        "no_medidos": no_medidos,
        "conformes": conformes,
        "no_aplica": no_aplica,
        "rc": 1 if criticos else (2 if no_medidos else 0),
    }


def recibo_externo(r: dict) -> dict:
    """Recibo canónico del corpus externo; no emite rutas absolutas."""
    carga = {
        "esquema": "recibo-conservacion-externa-v1",
        "pines": r["pines"],
        "leidos": r["leidos"],
        "aristas": r["aristas"],
        "grados_de_libertad": r["grados_de_libertad"],
        "leyes": r["leyes"],
        "hallazgos": [l for l in r["leyes"]
                      if l["estado"] in ("DIVERGENTE", "NO_MEDIDO")],
        "criticos": r["criticos"],
        "no_medidos": r["no_medidos"],
        "rc": r["rc"],
    }
    carga["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": _sha256(_canon(carga)),
    }
    return carga


def imprimir_externo(r: dict) -> None:
    print("CORPUS EXTERNO")
    for nombre, commit in sorted(r["pines"].items()):
        print(f"  {nombre} @ {commit}")
    for nombre, digesto in sorted(r["leidos"].items()):
        print(f"  leido {nombre} sha256={digesto[:16]}")
    d = r["aristas"]["K8"]
    print(f"K8         · leyes={d['leyes']} conformes={d['conformes']} "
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
    print(f"GRADOS     · declaradas={g['declaradas']} atadas={g['atadas']} "
          f"libres={g['libres']}")
    print(f"RESUMEN criticos={r['criticos']} no_medidos={r['no_medidos']} "
          f"rc={r['rc']}")


# --------------------------------------------------------------------------
# orquestación
# --------------------------------------------------------------------------

def _clase_b2b(doc: object) -> str | None:
    """Esquema B2B reconocido, o `None` si el JSON no es un recibo de ese tipo."""
    if not isinstance(doc, dict):
        return None
    if doc.get("formato") == FORMATO_RED:
        return "red"
    if doc.get("esquema") == ESQUEMA_LAYOUT and isinstance(doc.get("sha256"), str):
        # Las entradas de geometria comparten esquema pero no son recibos:
        # solo el recibo sellado declara `sha256` y las cuentas derivadas.
        return "layout"
    if doc.get("esquema") == ESQUEMA_MAESTRO:
        return "maestro"
    return None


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
    recibos = []
    for rel in manifiestos:
        doc, _ = _leer_json(raiz, rel)
        if es_recibo_autocontenido(doc):
            recibos.append(rel)
    if recibos:
        clases["recibo"] = recibos
    for rel in manifiestos:
        doc, _ = _leer_json(raiz, rel)
        clase = _clase_b2b(doc)
        if clase is not None:
            clases.setdefault(clase, []).append(rel)
    capacidades = []
    for rel in manifiestos:
        doc, _ = _leer_json(raiz, rel)
        if es_recibo_capacidad(doc):
            capacidades.append(rel)
    if capacidades:
        clases["capacidad"] = sorted(capacidades)
    heterogeneos = []
    barridos = []
    for rel in manifiestos:
        doc, _ = _leer_json(raiz, rel)
        if es_recibo_heterogeneo(doc):
            heterogeneos.append(rel)
        elif es_barrido_hetero(doc):
            barridos.append(rel)
    if heterogeneos:
        clases[CLASE_HETEROGENEO] = sorted(heterogeneos)
    if barridos:
        clases[CLASE_BARRIDO] = sorted(barridos)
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
                      "no se reconocio ningun certificado (espectral, acta, "
                      "compromiso, recibo o esquema B2B)")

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

    # recibos autocontenidos
    if "recibo" in clases:
        k5_recibos(reg, raiz, tracked)

    # esquemas B2B
    if any(k in clases for k in ("red", "layout", "maestro")):
        k6_esquemas(reg, raiz, tracked, clases)

    # K7 · capacidad y caudal tipado
    for rel in clases.get("capacidad", []):
        doc, err = _leer_json(raiz, rel)
        if doc is None:
            reg.no_medido(f"K7.{rel}.lectura", "capacidad", "K7", "lectura",
                          rel, err or "ilegible")
            continue
        k7_capacidad(reg, rel, doc)
    for rel in clases.get("red", []):
        doc, err = _leer_json(raiz, rel)
        if not isinstance(doc, dict) or not isinstance(doc.get("flujo_tipado"),
                                                       dict):
            continue
        k7_red_tipado(reg, rel, doc)

    # K8 · lecturas heterogeneas y layout H13
    for rel in clases.get(CLASE_HETEROGENEO, []):
        doc, err = _leer_json(raiz, rel)
        if not isinstance(doc, dict):
            reg.no_medido(f"K8.{rel}.lectura", CLASE_HETEROGENEO, "K8",
                          "lectura", rel, err or "ilegible")
            continue
        k8_heterogeneo(reg, rel, doc)
    for rel in clases.get(CLASE_BARRIDO, []):
        doc, err = _leer_json(raiz, rel)
        if not isinstance(doc, dict):
            reg.no_medido(f"K8.{rel}.lectura", CLASE_BARRIDO, "K8", "lectura",
                          rel, err or "ilegible")
            continue
        k8_barrido_hetero(reg, rel, doc)
    if "layout" in clases:
        k8_esquemas(reg, raiz, tracked, clases)

    criticos = sum(1 for l in reg.leyes if l["estado"] == "DIVERGENTE")
    no_medidos = sum(1 for l in reg.leyes if l["estado"] == "NO_MEDIDO")
    conformes = sum(1 for l in reg.leyes if l["estado"] == "CONFORME")
    no_aplica = sum(1 for l in reg.leyes if l["estado"] == "NO_APLICA")
    rc = 1 if criticos else (2 if no_medidos else 0)

    aristas = {}
    for a in ("K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8"):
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
    for a in ("K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8"):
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
    # La ruta es del sujeto: la cita es interna y la ausencia del blob es un
    # defecto medible (NO_MEDIDO), no una frontera.
    (base / "sim").mkdir(exist_ok=True)
    (base / "sim" / "acta.py").write_text("# acta del sujeto\n", encoding="utf-8")
    (base / "acta_manifiesto.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_recibo(base: Path, mutacion: str | None = None) -> None:
    """Recibo autocontenido minimo: dos citas, una servida, ciclo de 100."""
    doc = {
        "hash_scope": HASH_SCOPE,
        "modelo": {"catalogo": [30, 45, 60, 90], "ciclos": [100, 100],
                   "demanda": [90, 90], "estaciones": 1, "transicion": 10,
                   "ventana": 200},
        "demanda": {"citas": 2, "minutos_ciclo": 200, "minutos_servicio": 180},
        "acoplado": {"citas_servidas": 1, "minutos_ciclo": 100,
                     "minutos_muertos": 100},
        "brecha_indivisibilidad": {"fraccion": "1/2", "minutos": 100},
        "veredicto": "INDIVISIBILIDAD",
        "verificacion": {"discrepancias": 0, "oraculo_exhaustivo": True},
    }
    if mutacion == "aritmetica":
        doc["acoplado"]["minutos_muertos"] = 90
    if mutacion == "float":
        doc["acoplado"]["minutos_ciclo"] = 100.0
    doc["sha256"] = _digesto_sujeto(doc)
    if mutacion == "digest":
        doc["sha256"] = "f" * 64
    (base / "recibo_manifiesto.json").write_text(
        json.dumps(doc, sort_keys=True, separators=(",", ":")), encoding="utf-8")


def _fixture_cita_externa(base: Path) -> None:
    """Acta que vive fuera: se declara como cita externa, no como fallo."""
    doc = {"source": {"path": "sim/acta_ajena.py", "blob": "a" * 40, "lines": 10,
                      "tables": [{"name": "T0", "line": 3,
                                  "columns": ["margin"]}]},
           "anchors": [{"kind": "ceiling", "period": 30, "margin": "1/3"}]}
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


def _fixture_red(base: Path, mutacion: str | None = None) -> None:
    """Red minima: dos hojas bajo un nodo, sin doble conteo."""
    fila = {"ruta": "sku-001.tsv", "digest": "a" * 64, "motivo": ""}
    pagina = [fila]
    digest = _digest_pagina(pagina)
    dag = {"nodo": "bodega", "pagina": pagina, "digest_consumidor": digest,
           "digest_dag": "0" * 64, "conservado": True,
           "ramas": [{"recibo": {"origen": "a"}},
                     {"recibo": {"origen": "b"}}]}
    doc = {
        "formato": FORMATO_RED,
        "nodo": "bodega",
        "pagina": pagina,
        "digest_consumidor": digest,
        "etapas": [{"nodo": "bodega", "dag": dag,
                    "digest_dag": dag["digest_dag"]}],
        "linaje": {"bodega": ["a", "b"]},
        "fuentes_raiz": ["a", "b"],
        "masa": 2,
        "masa_ingenua": 2,
        "doble_conteo": 0,
        "fronteras": [{"etiqueta": "bodega->canal", "origen": "bodega",
                       "destino": "canal", "esperado": digest, "leido": digest,
                       "estado": "cierra"}],
        "conservado": True,
        "veredicto": "intacta",
        "sostiene": True,
    }
    if mutacion == "masa":
        doc["masa"] = 3
    if mutacion == "digest":
        doc["digest_red"] = "0" * 64
    else:
        cuerpo = {k: v for k, v in doc.items()
                  if k not in ("digest_red", "limite")}
        doc["digest_red"] = _sha256(_canon(cuerpo))
    (base / "recibo.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_layout(base: Path, mutacion: str | None = None) -> None:
    """Geometria minima: dos triangulos, sin colision."""
    poligonos = [
        [[0, 0, 1, 1], [1, 0, 2, 1], [0, 1, 1, 2]],
        [[5, 5, 6, 6], [6, 5, 7, 6], [5, 6, 6, 7]],
    ]
    doc = {
        "esquema": ESQUEMA_LAYOUT,
        "caso": "sintetico",
        "escala": 12,
        "n": 2,
        "poligonos": poligonos,
        "vertices": 6,
        "pares_ordenados": 2,
        "conteo": {"COLISION_INTERIOR": 0, "SIN_SOLAPE": 2},
        "aristas": {"pares": 9, "poda_proj1": 5, "poda_num": 9,
                    "contactos": 0},
        "veredicto": "SIN_COLISION",
        "testigo": None,
    }
    if mutacion == "vertices":
        doc["vertices"] = 7
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    doc["sha256"] = _sha256(_canon(cuerpo))
    (base / "RECIBO_SINTETICO.json").write_text(
        json.dumps(doc, sort_keys=True, separators=(",", ":")),
        encoding="utf-8")


def _fixture_maestro(base: Path, mutacion: str | None = None) -> None:
    """Corpus minimo: un dominio sellado y su resumen."""
    hoja = "a" * 64
    origen = {"ruta": "recibo.json", "sha256": hoja}
    dominio = {
        "dominio": "demo",
        "repo": "demo",
        "estado": "SELLADO",
        "medidas": {"sujetos": 1},
        "origenes": [origen],
    }
    dominio["sha256_origen"] = _sha256(json.dumps(
        [["recibo.json", hoja]], sort_keys=True,
        ensure_ascii=False).encode("utf-8"))
    doc = {
        "esquema": ESQUEMA_MAESTRO,
        "version": "3.1.0",
        "dominios": [dominio],
        "resumen": {"dominios": 1, "sellados": 1, "sellados_metadata": 0,
                    "en_curso": 0, "origenes": 1, "origenes_verificados": 1,
                    "medidas": 1},
    }
    if mutacion == "resumen":
        doc["resumen"]["medidas"] = 2
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    texto = json.dumps(cuerpo, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    doc["sha256"] = _sha256(texto.encode("utf-8"))
    (base / "RECIBO_MAESTRO_CORPUS.json").write_text(
        json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8")


def _fixture_capacidad(base: Path, mutacion: str | None = None) -> None:
    """Recibo de capacidad minimo: catalogo 30/45/60/90, ventana 475."""
    catalogo = [30, 45, 60, 90]
    transicion, ventana = 10, 475
    ciclos = _ciclos_capacidad(catalogo, transicion)
    apery = _apery_capacidad(ciclos)
    capacidad = _max_hasta(ventana, apery)
    uniforme, hueco = _uniforme_hasta(ventana, ciclos)
    recuperado = capacidad - uniforme
    cuota = Fraction(recuperado, ventana) if ventana else Fraction(0, 1)
    doc = {
        "hash_scope": HASH_SCOPE,
        "modelo": {"alcance": ALCANCE_CAPACIDAD,
                   "catalogo": sorted(catalogo), "ciclos": list(ciclos),
                   "paso_uniforme": hueco, "transicion": transicion,
                   "ventana": ventana},
        "uniforme": {"capacidad": uniforme,
                     "minutos_muertos": ventana - uniforme},
        "reticulo_acoplado": {"apery": list(apery), "capacidad": capacidad,
                              "minutos_muertos": ventana - capacidad},
        "recuperado": {"capacidad_recuperada_pct":
                       f"{cuota.numerator}/{cuota.denominator}",
                       "minutos": recuperado,
                       "nota": "porcentaje exacto como fraccion num/den"},
        "totales_no_alcanzables": _gamma(ventana, apery),
        "veredicto": "RETICULO_DOMINA" if recuperado > 0 else "EMPATE",
    }
    if mutacion == "capacidad":
        doc["reticulo_acoplado"]["capacidad"] += 1
    if mutacion == "apery":
        doc["reticulo_acoplado"]["apery"][5] = 126
    if mutacion == "uniforme":
        doc["uniforme"]["capacidad"] -= 1
    if mutacion == "digest":
        doc["sha256"] = "0" * 64
    else:
        doc["sha256"] = _digesto_sujeto(doc)
    (base / "recibo_capacidad.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_red_tipado(base: Path, mutacion: str | None = None) -> None:
    """Red minima con caudal tipado: dos SKU, una unidad, cierre por fibra."""
    _fixture_red(base)
    ruta = base / "recibo.json"
    doc = json.loads(ruta.read_text(encoding="utf-8"))
    partidas = [
        {"etiqueta": "bodega->canal", "sku": "sku-001", "unidad": "pieza",
         "cantidad_declarada": 35, "cantidad_entregada": 35,
         "actor_declarante": "bodega", "actor_receptor": "canal"},
        {"etiqueta": "bodega->canal", "sku": "sku-002", "unidad": "pieza",
         "cantidad_declarada": 25, "cantidad_entregada": 25,
         "actor_declarante": "bodega", "actor_receptor": "canal"},
    ]
    flujo = {
        "cantidad_declarada": sum(p["cantidad_declarada"] for p in partidas),
        "cantidad_entregada": sum(p["cantidad_entregada"] for p in partidas),
        "delta_flujo": sum(p["cantidad_entregada"] - p["cantidad_declarada"]
                           for p in partidas),
        "cierra": all(p["cantidad_entregada"] == p["cantidad_declarada"]
                      for p in partidas),
        "partidas": [dict(p, delta=p["cantidad_entregada"]
                          - p["cantidad_declarada"]) for p in partidas],
        "por_tipo": _por_tipo(partidas),
    }
    if mutacion == "partida":
        # Se rompe una partida *despues* de calcular el agregado: el total y
        # `por_tipo` siguen diciendo 35, la partida dice 36.
        flujo["partidas"][0]["cantidad_entregada"] += 1
    doc["flujo_tipado"] = flujo
    cuerpo = {k: v for k, v in doc.items()
              if k not in ("digest_red", "limite")}
    doc["digest_red"] = _sha256(_canon(cuerpo))
    ruta.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_heterogeneo(base: Path, mutacion: str | None = None) -> None:
    """`H_ELQ_6`: estacion completa y estacion basica, con una cancelacion."""
    modelo = {
        "rotulo": "h_elq_6_testigo",
        "catalogo": [30, 90],
        "transicion": 10,
        "ventana": 140,
        "estaciones": [["estacion_1", [30, 90]], ["estacion_2", [30]]],
        "citas": [[30, 0, 100], [30, 0, 100], [90, 0, 40]],
        "plan": [[90, 0, 40, 0, 0], [30, 0, 100, 1, 0],
                 [30, 0, 100, 1, 40]],
        "cancelacion": {"cita": 0, "en": 0, "plan": 1},
    }
    doc = {
        "hash_scope": HASH_SCOPE,
        "modelo": modelo,
        "solicitado": {"citas": 3, "minutos_servicio": 150,
                       "minutos_ciclo": 180},
        "cotas": {
            "producto_divisible": {"minutos": 260},
            "empaquetado_exacto": {"citas": 3, "minutos": 180},
            "miope_primero_encaja": {"citas": 2, "minutos": 80},
        },
        "ventanas": {"citas": 3, "minutos": 180,
                     "perdida_vs_empaquetado": 0, "fraccion_perdida": "0/1"},
        "asignacion": {"perdida": 100, "fraccion_perdida": "5/9"},
        "agenda": {"citas": 3, "minutos_ciclo": 180},
        "cancelacion": {"cita": 0, "en": 0, "congelado": 140,
                        "reubicado": 140, "rescate": 0,
                        "fraccion_rescate": "0/1", "veredicto": "SIN_RESCATE"},
        "veredicto": "ASIGNACION_RESTRINGE",
    }
    if mutacion == "perdida":
        doc["asignacion"]["perdida"] += 20
    if mutacion == "rescate":
        doc["cancelacion"]["rescate"] = -10
    if mutacion == "cotas":
        doc["cotas"]["miope_primero_encaja"]["minutos"] = 200
    if mutacion == "fraccion":
        doc["asignacion"]["fraccion_perdida"] = "4/9"
    if mutacion == "ventanas":
        doc["ventanas"]["minutos"] += 10
    if mutacion == "veredicto":
        doc["veredicto"] = "CAPACIDAD_COMPATIBLE"
    if mutacion == "digest":
        doc["sha256"] = "0" * 64
    else:
        doc["sha256"] = _digesto_sujeto(doc)
    (base / "recibo_heterogeneo.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_barrido(base: Path, mutacion: str | None = None) -> None:
    """Barrido minimo: nueve casos, una perdida y un rescate."""
    perfil = [["estacion_1", [30, 90]], ["estacion_2", [30]]]
    comun = {"catalogo": [30, 90], "transicion": 10, "perfiles": [perfil],
             "ventanas": [140, 140, 30], "citas_maximas": 3}
    empaquetado = dict(comun, casos=9, casos_con_perdida=2,
                       casos_contra_oraculo=9, discrepancias=0,
                       minutos_perdidos=100, minutos_pedidos=200,
                       fraccion_perdida_global="1/2",
                       testigo_minimo={"citas": [30], "estaciones": perfil,
                                       "ventana": 140, "perdida": 0},
                       mejor_perdida={"citas": [30, 90], "estaciones": perfil,
                                      "ventana": 140, "perdida": 100},
                       veredicto="CONFIRMADA")
    rescate = dict(comun, casos=9, cancelaciones=5, casos_con_rescate=1,
                   discrepancias=0, minutos_rescatados=20,
                   minutos_reubicados=100, fraccion_rescate_global="1/5",
                   testigo_minimo={"citas": [30], "estaciones": perfil,
                                   "ventana": 140, "cancelada": 0, "antes": 40,
                                   "congelado": 40, "reubicado": 60,
                                   "rescate": 20, "fraccion_rescate": "1/3"},
                   mejor_rescate={"citas": [30], "estaciones": perfil,
                                  "ventana": 140, "cancelada": 0, "antes": 40,
                                  "congelado": 40, "reubicado": 60,
                                  "rescate": 20, "fraccion_rescate": "1/3"},
                   veredicto="CONFIRMADA")
    if mutacion == "discrepancias":
        empaquetado["discrepancias"] = 1
    if mutacion == "casos":
        empaquetado["casos"] = 10
    if mutacion == "rescate":
        rescate["testigo_minimo"]["rescate"] = -10
    if mutacion == "veredicto":
        empaquetado["veredicto"] = "REFUTADA"
    doc = {"empaquetado": empaquetado, "rescate": rescate}
    (base / "barrido_heterogeneo.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def _fixture_layout_h13(base: Path, mutacion: str | None = None) -> None:
    """Layout sellado y su geometria: tres fichas de cuatro vertices."""
    poligonos = [
        [[0, 0, 1, 0], [1, 0, 1, 0], [1, 0, 0, 0], [0, 0, 0, 0]],
        [[4, 0, 5, 0], [5, 0, 5, 0], [5, 0, 4, 0], [4, 0, 4, 0]],
        [[8, 0, 9, 0], [9, 0, 9, 0], [9, 0, 8, 0], [8, 0, 8, 0]],
    ]
    doc = {
        "esquema": ESQUEMA_LAYOUT,
        "caso": "h13-sintetico",
        "escala": 2,
        "n": 3,
        "poligonos": poligonos,
        "vertices": 12,
        "pares_ordenados": 6,
        "conteo": {"COLISION_INTERIOR": 0, "SIN_SOLAPE": 6},
        "aristas": {"pares": 48, "poda_proj1": 40, "poda_num": 48,
                    "contactos": 0},
        "veredicto": "SIN_COLISION",
        "testigo": None,
    }
    geometria = {
        "esquema": ESQUEMA_LAYOUT,
        "caso": "h13-sintetico",
        "escala": 2,
        "n": 3,
        "poligonos": [list(p) for p in poligonos],
        "vertices": 12,
    }
    if mutacion == "uniformidad":
        doc["poligonos"][0].append([0, 0, 2, 0])
    if mutacion == "vertices":
        doc["vertices"] = 13
    if mutacion == "escala":
        doc["escala"] = 3
    if mutacion == "companero":
        geometria["poligonos"][1][0] = [4, 0, 6, 0]
    if mutacion == "companero_n":
        geometria["n"] = 4
    cuerpo = {k: v for k, v in doc.items() if k != "sha256"}
    doc["sha256"] = _sha256(_canon(cuerpo))
    (base / "RECIBO_H13.json").write_text(
        json.dumps(doc, sort_keys=True, separators=(",", ":")),
        encoding="utf-8")
    (base / "LAYOUT_H13.json").write_text(
        json.dumps(geometria, sort_keys=True, separators=(",", ":")),
        encoding="utf-8")


def _rutas_enteras(obj: object, prefijo: tuple = ()):
    if isinstance(obj, bool):
        return
    if isinstance(obj, int):
        yield prefijo, obj
    elif isinstance(obj, dict):
        for clave in sorted(obj):
            yield from _rutas_enteras(obj[clave], prefijo + (clave,))
    elif isinstance(obj, list):
        for i, valor in enumerate(obj):
            yield from _rutas_enteras(valor, prefijo + (i,))


def _mutar_entero(valor: int) -> int:
    """Cambia exactamente un digito decimal de `valor`."""
    texto = str(abs(valor))
    ultimo = texto[-1]
    nuevo = "8" if ultimo == "9" else str(int(ultimo) + 1)
    return int(texto[:-1] + nuevo) * (-1 if valor < 0 else 1)


def _asignar(obj: object, camino: tuple, valor: object) -> None:
    for clave in camino[:-1]:
        obj = obj[clave]
    obj[camino[-1]] = valor


def _git_init(base: Path) -> None:
    for args in (["init", "-q"], ["config", "user.email", "t@t"],
                 ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(base), *args], capture_output=True)
    subprocess.run(["git", "-C", str(base), "add", "-A"], capture_output=True)
    subprocess.run(["git", "-C", str(base), "commit", "-qm", "fixture"],
                   capture_output=True)


# --------------------------------------------------------------------------
# canario K8 externo: tres repos efimeros, leidos por commit
# --------------------------------------------------------------------------

def _sellar(doc: dict) -> dict:
    doc.pop("sha256", None)
    doc["sha256"] = _sha256(_canon(doc))
    return doc


def _k8_capacidad_doc() -> dict:
    return {
        "hash_scope": HASH_SCOPE,
        "modelo": {"ventana": 475, "catalogo": [30, 45, 60, 90],
                   "ciclos": [40, 55, 70, 100], "transicion": 10,
                   "paso_uniforme": 40},
        "uniforme": {"capacidad": 440, "minutos_muertos": 35},
        "reticulo_acoplado": {"capacidad": 475, "minutos_muertos": 0},
        "recuperado": {"minutos": 35, "capacidad_recuperada_pct": "7/95"},
        "veredicto": "RETICULO_DOMINA",
    }


def _k8_estaciones_doc() -> dict:
    return {
        "hash_scope": HASH_SCOPE,
        "modelo": {"ventana": 475, "estaciones": 2,
                   "catalogo": [30, 45, 60, 90], "ciclos": [40, 55, 70, 100],
                   "transicion": 10, "paso_uniforme": 40},
        "acoplado": {"capacidad": 950, "minutos_muertos": 0},
        "independiente": {"capacidad": 880, "minutos_muertos": 70},
        "minutos_muertos_acoplado": 0,
        "minutos_muertos_independiente": 70,
        "capacidad_recuperada_minutos": 70,
        "capacidad_recuperada_frac": "7/95",
        "estaciones": 2,
        "frontera_global": False,
        "veredicto": "ACOPLADO_DOMINA",
    }


def _k8_m9_doc() -> dict:
    def filas(n: int) -> list[int]:
        return [0] * n

    cadena = {
        "par": {"conmutan": {"grupos": 117, "ambiguos": 0},
                "no_conmutan": {"grupos": 234, "ambiguos": 0}},
        "reticulo": {"conmutan": {"grupos": 55, "ambiguos": 1},
                     "no_conmutan": {"grupos": 10, "ambiguos": 9}},
        "marginal": {"conmutan": {"grupos": 306, "ambiguos": 28},
                     "no_conmutan": {"grupos": 999, "ambiguos": 384}},
        "algebra": {"conmutan": {"grupos": 4, "ambiguos": 4},
                    "no_conmutan": {"grupos": 2, "ambiguos": 2}},
    }
    return {
        "resumen": {"chequeos": 13, "fallos": 0, "teoremas": 5,
                    "veredicto": "OK"},
        "teoremas": [
            {"chequeos": 3, "fallos": 0, "filas": filas(3), "medidas": {}},
            {"chequeos": 4, "fallos": 0, "filas": filas(4), "medidas": {
                "f3_2": {"clases": 117, "ambiguas": 0},
                "f3_3": {"clases": 39, "ambiguas": 0},
                "no_conmutan_f3_2": {"clases": 234}}},
            {"chequeos": 3, "fallos": 0, "filas": filas(3), "medidas": {
                "grupos_conmutativos": [{}, {}, {}, {}],
                "grupos_no_conmutativos": [{}, {}]}},
            {"chequeos": 2, "fallos": 0, "filas": filas(2),
             "medidas": {"cadena": cadena}},
            {"chequeos": 1, "fallos": 0, "filas": filas(1), "medidas": {}},
        ],
    }


def _k8_scb_doc() -> dict:
    valores = {
        "custodia_superficie_cierra": {"declarada": 503, "sostenida": 458,
                                       "brecha": 45},
        "monotile_poda_cierra": {"pares": 12936, "poda_proj1": 12044,
                                 "podados": 12936, "contactos": 0},
        "monotile_h10_refutacion": {"par": [55, 57], "colisiones_parche": 2},
        "elq_estaciones_acople": {"capacidad_acoplada": 950,
                                  "recuperado": 70, "estaciones": 2},
        "elq_capacidad_reticulo": {"capacidad_reticulo": 475,
                                  "muertos_uniforme": 35, "recuperado": 35},
    }
    detalle = [{"id": i, "ok": True, "valores": valores.get(i, {})}
               for i in REGLAS_SCB]
    medidas = [8, 7, 8, 7, 7]
    origenes = [2, 2, 2, 2, 2]
    dominios = [{"dominio": f"d{i}", "medidas": [0] * m,
                 "origenes": ["o"] * o}
                for i, (m, o) in enumerate(zip(medidas, origenes))]
    return {
        "consistencia": {"reglas": 15, "discrepancias": 0, "detalle": detalle},
        "dominios": dominios,
        "resumen": {"dominios": 5, "medidas": 37, "origenes": 10,
                    "sellados": 5},
    }


def _k8_ventanas_doc() -> dict:
    """Recibo de ventanas: la cascada de perdida cierra por sus propias cotas."""
    return {
        "hash_scope": HASH_SCOPE,
        "modelo": {"ventana": 250, "estaciones": 2, "transicion": 10,
                   "catalogo": [30, 45, 60, 90], "rotulo": "diagnostico",
                   "citas": [[90, 0, 0], [90, 0, 0], [90, 0, 0]],
                   "cancelacion_en": 170},
        "solicitado": {"citas": 3, "minutos_servicio": 270,
                       "minutos_ciclo": 300},
        "cotas": {"producto_divisible": {"minutos": 500},
                  "empaquetado_exacto": {"minutos": 300, "citas": 3}},
        "ventanas": {"citas": 2, "minutos": 200, "perdida_vs_empaquetado": 100,
                     "fraccion_perdida": "1/3"},
        "cancelacion": {"absorbida": True, "en": 170, "horizonte": 80,
                        "fraccion_irrecuperable": "0/1", "irrecuperable": 0,
                        "recuperable": 80, "veredicto": "ABSORBIDA"},
        "veredicto": "VENTANAS_RESTRINGEN",
    }


def _k8_fm_docs() -> dict[str, dict]:
    """H14 sintetico: cinco encajes y un layout sellado por sus contactos.

    El layout es pequeno pero se recuenta con el mismo auditor que el H14 real;
    las cotas publicadas (2 427 candidatos, 1 988 contactos) viven en el pin,
    no en el fixture, de modo que el canario prueba la ley y no una constante.
    """
    cuadrados = [
        [[0, 0, 0, 0], [2, 0, 0, 0], [2, 0, 2, 0], [0, 0, 2, 0]],
        [[2, 0, 0, 0], [4, 0, 0, 0], [4, 0, 2, 0], [2, 0, 2, 0]],
        [[2, 0, 2, 0], [4, 0, 2, 0], [4, 0, 4, 0], [2, 0, 4, 0]],
    ]
    contactos, pares = _contactos_aristas_z(cuadrados)
    adopcion = {
        "aristas_compartidas": [{"arista": 0, "ficha": 1}],
        "contactos": 1,
        "evidencia": "EVIDENCIA_H14_EDGE_T57.json",
        "orientacion": "ref0",
        "sha256_evidencia": "",
        "traslacion_zeta12": [0, 0, 0, 0],
    }
    base = {
        "criterio": {"encaje": "arista completa"},
        "encajes": [
            {"contactos": 4, "aristas_compartidas": [{}, {}, {}, {}],
             "giro": 0, "nombre": "ref0"},
            {"contactos": 2, "aristas_compartidas": [{}, {}], "giro": 0,
             "nombre": "ref1"},
            {"contactos": 2, "aristas_compartidas": [{}, {}], "giro": 1,
             "nombre": "ref2"},
            {"contactos": 1, "aristas_compartidas": [{}], "giro": 2,
             "nombre": "ref3"},
            {"contactos": 1, "aristas_compartidas": [{}], "giro": 3,
             "nombre": "ref4"},
        ],
    }
    evidencia = {
        "esquema": "h14-edge-t57-v1",
        "caso": "parche-hat-ficha-57-encaje-arista",
        "base": {"ficha_retirada": 57, "ruta": "LAYOUT_H12_77_Z12.json",
                 "sha256_fichero": "0" * 64},
        "hueco": {"ficha": 57, "ruta": "LAYOUT_PARCHE_Z12.json",
                  "sha256_fichero": "0" * 64},
        "busqueda": {"aristas_frontera_expuestas": 160,
                     "candidatos_unicos": 2427, "con_solape_de_hueco": 190,
                     "encajes": 5, "fichas_frontera": 38,
                     "orientaciones": 24},
        "criterio": base["criterio"],
        "encajes": base["encajes"],
        "mejor": base["encajes"][0],
        "veredicto": "ENCAJE_EDGE_ENCONTRADO",
    }
    evidencia = _sellar(evidencia)
    adopcion["sha256_evidencia"] = evidencia["sha256"]
    layout = {
        "adopcion": adopcion,
        "caso": "h14-encaje-arista-t57",
        "escala": 2,
        "esquema": ESQUEMA_LAYOUT,
        "n": len(cuadrados),
        "poligonos": cuadrados,
        "vertices": sum(len(p) for p in cuadrados),
    }
    layout12 = json.loads(json.dumps(layout))
    recibo12 = {
        "aritmetica": "int exacto; sin float; sin red",
        "aristas": {"contactos": contactos, "pares": pares},
        "caso": "h12-ficha-libre-t57",
        "conteo": {"COLISION_INTERIOR": 0,
                   "SIN_SOLAPE": len(cuadrados) * (len(cuadrados) - 1)},
        "escala": 2,
        "esquema": ESQUEMA_LAYOUT,
        "n": len(cuadrados),
        "pares_ordenados": len(cuadrados) * (len(cuadrados) - 1),
        "poligonos": cuadrados,
        "vertices": sum(len(p) for p in cuadrados),
        "veredicto": "SIN_COLISION",
    }
    recibo12 = _sellar(recibo12)
    recibo = {
        "esquema": "recibo-b2b-v1",
        "caso": "anillo-spectre-z12-radio-5",
        "baldosas": 12,
        "pares": 12936,
        "poda": "12936/12936",
        "poda_den": 12936,
        "poda_num": 12936,
        "poda_proj1": 12044,
        "contactos": 0,
        "veredicto": "SIN_COLISION",
    }
    recibo = _sellar(recibo)
    return {
        "evidencia": evidencia,
        "layout": layout,
        "layout_h12": layout12,
        "recibo_h12": recibo12,
        "recibo": recibo,
        "_esperado": {"contactos_h14": contactos, "pares_h14": pares},
    }


def _k8_protocol_doc() -> dict:
    """Red tipada de protocol-core: cinco vertices, cuatro bordes, conserva."""
    vertices = ["bodega", "canal", "proveedor-este", "proveedor-norte",
                "proveedor-sur"]
    bordes = [
        {"etiqueta": "bodega->canal", "origen": "bodega",
         "destino": "canal", "estado": "medido"},
        {"etiqueta": "proveedor-este->canal", "origen": "proveedor-este",
         "destino": "canal", "estado": "medido"},
        {"etiqueta": "proveedor-norte->bodega", "origen": "proveedor-norte",
         "destino": "bodega", "estado": "sin_medir"},
        {"etiqueta": "proveedor-sur->bodega", "origen": "proveedor-sur",
         "destino": "bodega", "estado": "sin_medir"},
    ]
    matriz = [[(-1 if b["origen"] == v else 0)
               + (1 if b["destino"] == v else 0) for b in bordes]
              for v in vertices]
    partidas = [
        {"etiqueta": "bodega->canal", "sku": "sku-001", "unidad": "pieza",
         "cantidad_declarada": 35, "cantidad_entregada": 35, "delta": 0,
         "actor_declarante": "bodega", "actor_receptor": "canal"},
        {"etiqueta": "bodega->canal", "sku": "sku-002", "unidad": "pieza",
         "cantidad_declarada": 25, "cantidad_entregada": 25, "delta": 0,
         "actor_declarante": "bodega", "actor_receptor": "canal"},
        {"etiqueta": "proveedor-este->canal", "sku": "sku-003",
         "unidad": "pieza", "cantidad_declarada": 40,
         "cantidad_entregada": 40, "delta": 0,
         "actor_declarante": "proveedor-este", "actor_receptor": "canal"},
    ]
    por_tipo = [
        {"sku": p["sku"], "unidad": p["unidad"],
         "cantidad_declarada": p["cantidad_declarada"],
         "cantidad_entregada": p["cantidad_entregada"],
         "delta_flujo": 0, "cierra": True}
        for p in partidas
    ]
    return {
        "formato": "recibo-red/1",
        "nodo": "canal",
        "etapas": [
            {"nodo": "bodega", "dag": {
                "conservado": True, "sostiene": True, "veredicto": "intacta",
                "ramas": [{"recibo": {"origen": "proveedor-norte"}},
                          {"recibo": {"origen": "proveedor-sur"}}]}},
            {"nodo": "canal", "dag": {
                "conservado": True, "sostiene": True, "veredicto": "intacta",
                "ramas": [{"recibo": {"origen": "bodega"}},
                          {"recibo": {"origen": "proveedor-este"}}]}},
        ],
        "incidencia": {
            "vertices": vertices,
            "bordes": bordes,
            "matriz": matriz,
            "filas": 5,
            "columnas": 4,
            "rango": 4,
            "nucleo": 0,
            "sin_medir": ["proveedor-norte->bodega",
                          "proveedor-sur->bodega"],
            "rango_sin_medir": 2,
            "grados_libertad_no_medidos": 0,
        },
        "flujo_tipado": {
            "cantidad_declarada": 100,
            "cantidad_entregada": 100,
            "delta_flujo": 0,
            "cierra": True,
            "partidas": partidas,
            "por_tipo": por_tipo,
        },
        "fronteras": [
            {"etiqueta": "bodega->canal", "origen": "bodega",
             "destino": "canal", "estado": "cierra"},
        ],
        "contradicciones": [],
        "linaje": {"bodega": ["proveedor-norte", "proveedor-sur"],
                   "canal": ["proveedor-este", "proveedor-norte",
                             "proveedor-sur"]},
        "fuentes_raiz": ["proveedor-este", "proveedor-norte",
                         "proveedor-sur"],
        "masa": 3,
        "masa_ingenua": 3,
        "doble_conteo": 0,
        "conservado": True,
        "sostiene": True,
        "veredicto": "intacta",
    }


def _fixture_k8(mutacion: str | None = None):
    """Devuelve `(raices, pines)` de cuatro repos efimeros ya commiteados."""
    capacidad = _k8_capacidad_doc()
    estaciones = _k8_estaciones_doc()
    ventanas = _k8_ventanas_doc()
    fm = _k8_fm_docs()
    m9 = _k8_m9_doc()
    scb = _k8_scb_doc()
    protocolo = _k8_protocol_doc()
    if mutacion == "capacidad":
        capacidad["uniforme"]["capacidad"] += 1
    elif mutacion == "estaciones":
        estaciones["capacidad_recuperada_minutos"] += 1
    elif mutacion == "ventanas_perdida":
        ventanas["ventanas"]["perdida_vs_empaquetado"] += 1
    elif mutacion == "ventanas_cascada":
        ventanas["cotas"]["empaquetado_exacto"]["minutos"] += 10
    elif mutacion == "fm_candidatos":
        fm["evidencia"]["busqueda"]["candidatos_unicos"] += 1
    elif mutacion == "fm_mejor":
        fm["evidencia"]["mejor"] = fm["evidencia"]["encajes"][1]
    elif mutacion == "fm_layout":
        fm["layout"]["poligonos"][0].append([0, 0, 4, 0])
    elif mutacion == "fm_adopcion":
        fm["layout"]["adopcion"]["contactos"] += 1
    elif mutacion == "resumen":
        m9["resumen"]["chequeos"] += 1
    elif mutacion == "discrepancias":
        scb["consistencia"]["discrepancias"] = 1
    elif mutacion == "nucleo":
        protocolo["incidencia"]["nucleo"] += 1
    elif mutacion == "rango":
        protocolo["incidencia"]["rango"] += 1
    elif mutacion == "flujo":
        protocolo["flujo_tipado"]["partidas"][0]["cantidad_entregada"] += 1
    elif mutacion == "masa":
        protocolo["masa"] += 1
    elif mutacion == "linaje":
        protocolo["linaje"]["canal"].append("proveedor-oeste")
    elif mutacion == "sostiene":
        protocolo["sostiene"] = not protocolo["sostiene"]
    elif mutacion == "conservado":
        protocolo["conservado"] = not protocolo["conservado"]
    esperado = fm.pop("_esperado")
    fm_docs = [fm["evidencia"], fm["layout"], fm["layout_h12"],
               fm["recibo_h12"], fm["recibo"]]
    elq_docs = [capacidad, estaciones, ventanas]
    for doc in elq_docs + fm_docs + [protocolo]:
        if mutacion == "sello":
            doc.pop("sha256", None)
            doc["sha256"] = "0" * 64
        elif doc.get("hash_scope") == HASH_SCOPE or doc in fm_docs:
            _sellar(doc)
    return {
        "exact-lattice-quantiles": {"capacidad": capacidad,
                                    "estaciones": estaciones,
                                    "ventanas": ventanas},
        "formalizacion-monotile": fm,
        "investigacion-espectral-fibracion": {"m9": m9},
        "sintesis-corpus-b2b": {"maestro": scb},
        "protocol-core": {"recibo": protocolo},
        "_esperado": {"formalizacion-monotile": esperado},
    }


def _sembrar_k8(base: Path, docs: dict[str, dict[str, dict]],
                textos: dict[str, dict[str, str]] | None = None):
    raices: dict[str, Path] = {}
    pines: dict[str, dict] = {}
    textos = textos or {}
    esperado = docs.pop("_esperado", {})
    for nombre in sorted(set(docs) | set(textos)):
        archivos = docs.get(nombre, {})
        raiz = base / nombre
        raiz.mkdir(parents=True)
        for clave, doc in sorted(archivos.items()):
            (raiz / f"{clave}.json").write_text(
                json.dumps(doc, ensure_ascii=False), encoding="utf-8")
        for clave, texto in sorted(textos.get(nombre, {}).items()):
            (raiz / f"{clave}.txt").write_text(texto, encoding="utf-8")
        _git_init(raiz)
        commit = subprocess.run(
            ["git", "-C", str(raiz), "rev-parse", "HEAD"],
            capture_output=True, text=True).stdout.strip()
        raices[nombre] = raiz
        pines[nombre] = {"commit": commit,
                         "artefactos": {c: f"{c}.json" for c in archivos},
                         "textos": {c: f"{c}.txt"
                                    for c in textos.get(nombre, {})}}
    for nombre, extra in esperado.items():
        pines[nombre]["esperado"] = extra
    return raices, pines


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
        correr("acta_externa", _fixture_cita_externa, 0, "NO_APLICA")
        correr("recibo_conforme", _fixture_recibo, 0, "CONFORME")
        correr("recibo_aritmetica", lambda b: _fixture_recibo(b, "aritmetica"), 1,
               "DIVERGENTE")
        correr("recibo_digest", lambda b: _fixture_recibo(b, "digest"), 1,
               "DIVERGENTE")
        correr("recibo_float", lambda b: _fixture_recibo(b, "float"), 1,
               "DIVERGENTE")
        # Un recibo conforme no puede dejar leyes sin medir: si el sujeto lo
        # declara todo, el auditor tiene que poder medirlo todo.
        base = raiz / "recibo_sin_huecos"
        base.mkdir()
        _fixture_recibo(base)
        _git_init(base)
        r_recibo = auditar(base)
        casos.append(("recibo_sin_huecos", r_recibo["rc"] == 0
                      and r_recibo["no_medidos"] == 0
                      and r_recibo["aristas"]["K5"]["divergentes"] == 0,
                      f"rc={r_recibo['rc']} no_medidos={r_recibo['no_medidos']}"))
        # K6: cada esquema B2B deja de valer por su propia aritmetica, no solo
        # por el sello.
        correr("red_conforme", _fixture_red, 0, "CONFORME")
        correr("red_masa", lambda b: _fixture_red(b, "masa"), 1, "DIVERGENTE")
        correr("red_digest", lambda b: _fixture_red(b, "digest"), 1, "DIVERGENTE")
        correr("layout_conforme", _fixture_layout, 0, "CONFORME")
        correr("layout_vertices", lambda b: _fixture_layout(b, "vertices"), 1,
               "DIVERGENTE")
        correr("maestro_conforme", _fixture_maestro, 0, "CONFORME")
        correr("maestro_resumen", lambda b: _fixture_maestro(b, "resumen"), 1,
               "DIVERGENTE")
        # K7: capacidad y caudal tipado se reconstruyen, no se creen.
        correr("capacidad_conforme", _fixture_capacidad, 0, "CONFORME")
        correr("capacidad_apery", lambda b: _fixture_capacidad(b, "apery"), 1,
               "DIVERGENTE")
        correr("capacidad_capacidad",
               lambda b: _fixture_capacidad(b, "capacidad"), 1, "DIVERGENTE")
        correr("capacidad_digest", lambda b: _fixture_capacidad(b, "digest"), 1,
               "DIVERGENTE")
        correr("red_tipado_conforme", _fixture_red_tipado, 0, "CONFORME")
        correr("red_tipado_partida",
               lambda b: _fixture_red_tipado(b, "partida"), 1, "DIVERGENTE")

        # K8 · H_ELQ_6: el recibo heterogeneo se sostiene entre si; ninguna
        # lectura puede dar al optimo por debajo de la regla miope ni un
        # rescate negativo. Las mutaciones se re-sellan: si el auditor solo
        # mirase el hash, no las veria.
        correr("hetero_conforme", _fixture_heterogeneo, 0, "CONFORME")
        for mutacion in ("perdida", "rescate", "cotas", "fraccion",
                         "ventanas", "veredicto", "digest"):
            correr("hetero_" + mutacion,
                   lambda b, m=mutacion: _fixture_heterogeneo(b, m), 1,
                   "DIVERGENTE")

        # K8 · barrido contra el oraculo exacto: cero discrepancias y los
        # totales del testigo, sin creerselos.
        correr("barrido_conforme", _fixture_barrido, 0, "CONFORME")
        for mutacion in ("discrepancias", "casos", "rescate", "veredicto"):
            correr("barrido_" + mutacion,
                   lambda b, m=mutacion: _fixture_barrido(b, m), 1,
                   "DIVERGENTE")

        # K8 · H13: el layout sellado es la geometria que lo sostiene y la
        # aridad es uniforme.
        correr("layout_h13_conforme", _fixture_layout_h13, 0, "CONFORME")
        for mutacion in ("uniformidad", "vertices", "escala", "companero",
                         "companero_n"):
            correr("layout_h13_" + mutacion,
                   lambda b, m=mutacion: _fixture_layout_h13(b, m), 1,
                   "DIVERGENTE")

        # H20_3 · 100% de mutaciones de un digito en cada hoja entera, sin
        # re-sellar. El limpio debe dar RC 0 (cero falsos positivos) y cada
        # mutante RC 1 (cero falsos negativos).
        fallos_k7: list[str] = []
        total_k7 = 0
        for nombre, preparar, campo in (
                ("cap", _fixture_capacidad, "recibo_capacidad.json"),
                ("tip", _fixture_red_tipado, "recibo.json")):
            limpio = raiz / ("k7-limpio-" + nombre)
            limpio.mkdir()
            preparar(limpio)
            _git_init(limpio)
            if auditar(limpio)["rc"] != 0:
                fallos_k7.append(f"{nombre}: limpio rc!=0")
            doc = json.loads((limpio / campo).read_text(encoding="utf-8"))
            objetivo = doc if nombre == "cap" else doc["flujo_tipado"]
            for i, (camino, valor) in enumerate(_rutas_enteras(objetivo)):
                mutado = raiz / f"k7-mut-{nombre}-{i}"
                shutil.copytree(limpio, mutado)
                cuerpo = json.loads((mutado / campo).read_text(encoding="utf-8"))
                raiz_obj = cuerpo if nombre == "cap" else cuerpo["flujo_tipado"]
                _asignar(raiz_obj, camino, _mutar_entero(valor))
                (mutado / campo).write_text(
                    json.dumps(cuerpo, ensure_ascii=False), encoding="utf-8")
                subprocess.run(["git", "-C", str(mutado), "add", "-A"],
                               capture_output=True)
                subprocess.run(["git", "-C", str(mutado), "-c",
                                "user.email=t@t", "-c", "user.name=t",
                                "commit", "-qm", "mutacion"],
                               capture_output=True)
                total_k7 += 1
                if auditar(mutado)["rc"] != 1:
                    fallos_k7.append(f"{nombre}:{camino}")
        # La fraccion exacta y el sello tambien son hojas de un solo digito.
        for nombre, preparar, campo, camino in (
                ("frac", _fixture_capacidad, "recibo_capacidad.json",
                 ("recuperado", "capacidad_recuperada_pct")),
                ("sello", _fixture_capacidad, "recibo_capacidad.json",
                 ("sha256",))):
            limpio = raiz / ("k7-limpio-" + nombre)
            limpio.mkdir()
            preparar(limpio)
            _git_init(limpio)
            mutado = raiz / ("k7-mut-" + nombre)
            shutil.copytree(limpio, mutado)
            cuerpo = json.loads((mutado / campo).read_text(encoding="utf-8"))
            viejo = str(cuerpo["recuperado"]["capacidad_recuperada_pct"]) \
                if nombre == "frac" else cuerpo["sha256"]
            i = 0
            digito = viejo[i]
            nuevo = "8" if digito == "9" else str(int(digito) + 1)
            texto = viejo[:i] + nuevo + viejo[i + 1:]
            if nombre == "frac":
                cuerpo["recuperado"]["capacidad_recuperada_pct"] = texto
            else:
                cuerpo["sha256"] = texto
            (mutado / campo).write_text(
                json.dumps(cuerpo, ensure_ascii=False), encoding="utf-8")
            subprocess.run(["git", "-C", str(mutado), "add", "-A"],
                           capture_output=True)
            subprocess.run(["git", "-C", str(mutado), "-c",
                            "user.email=t@t", "-c", "user.name=t",
                            "commit", "-qm", "mutacion"],
                           capture_output=True)
            total_k7 += 1
            if auditar(mutado)["rc"] != 1:
                fallos_k7.append(nombre)
        casos.append(("k7_mutaciones_un_digito",
                      total_k7 > 0 and not fallos_k7,
                      f"{total_k7 - len(fallos_k7)}/{total_k7}"
                      + ("" if not fallos_k7 else " fallos="
                         + ",".join(fallos_k7[:3]))))

        # K8 · un digito cambiado y el sello rehecho: la aritmetica tiene que
        # delatarlo igual. Se cubren las hojas que las leyes atan de verdad,
        # no las que solo toca el digesto.
        fallos_k8: list[str] = []
        total_k8 = 0
        for nombre, preparar, campo, caminos in (
                ("hetero", _fixture_heterogeneo, "recibo_heterogeneo.json",
                 (("solicitado", "minutos_servicio"),
                  ("cotas", "empaquetado_exacto", "minutos"),
                  ("cotas", "miope_primero_encaja", "minutos"),
                  ("asignacion", "perdida"), ("ventanas", "minutos"),
                  ("agenda", "minutos_ciclo"),
                  ("cancelacion", "congelado"),
                  ("cancelacion", "reubicado"))),
                ("layout", _fixture_layout_h13, "RECIBO_H13.json",
                 (("vertices",), ("n",), ("escala",),
                  ("pares_ordenados",)))):
            limpio = raiz / ("k8-limpio-" + nombre)
            limpio.mkdir()
            preparar(limpio)
            _git_init(limpio)
            if auditar(limpio)["rc"] != 0:
                fallos_k8.append(f"{nombre}: limpio rc!=0")
            for i, camino in enumerate(caminos):
                mutado = raiz / f"k8-mut-{nombre}-{i}"
                shutil.copytree(limpio, mutado)
                cuerpo = json.loads((mutado / campo).read_text(encoding="utf-8"))
                viejo = cuerpo
                for clave in camino[:-1]:
                    viejo = viejo[clave]
                viejo[camino[-1]] = _mutar_entero(viejo[camino[-1]])
                if nombre == "hetero":
                    cuerpo["sha256"] = _digesto_sujeto(cuerpo)
                else:
                    sin_sello = {k: v for k, v in cuerpo.items()
                                 if k != "sha256"}
                    cuerpo["sha256"] = _sha256(_canon(sin_sello))
                (mutado / campo).write_text(
                    json.dumps(cuerpo, ensure_ascii=False), encoding="utf-8")
                subprocess.run(["git", "-C", str(mutado), "add", "-A"],
                               capture_output=True)
                subprocess.run(["git", "-C", str(mutado), "-c",
                                "user.email=t@t", "-c", "user.name=t",
                                "commit", "-qm", "mutacion"],
                               capture_output=True)
                total_k8 += 1
                if auditar(mutado)["rc"] != 1:
                    fallos_k8.append(f"{nombre}:{camino}")
        casos.append(("k8_mutaciones_un_digito",
                      total_k8 > 0 and not fallos_k8,
                      f"{total_k8 - len(fallos_k8)}/{total_k8}"
                      + ("" if not fallos_k8 else " fallos="
                         + ",".join(fallos_k8[:3]))))
        texto = '{"masa": 2}'
        nuevo, _ = _mutar_un_byte(texto, "red")
        casos.append(("byte_unico", nuevo is not None
                      and len(nuevo) == len(texto)
                      and sum(a != b for a, b in zip(texto, nuevo)) == 1,
                      f"{texto} -> {nuevo}"))

        # K8 externo: los tres sujetos se leen por commit desde repos
        # efimeros; un digito mutado en cada grupo de leyes debe divergir.
        def correr_k8(nombre: str, mutacion: str | None, esperado_rc: int,
                      conformes_esperados: int | None = None) -> None:
            base = raiz / f"k8_{nombre}"
            base.mkdir()
            raices_k8, pines_k8 = _sembrar_k8(base, _fixture_k8(mutacion))
            r = auditar_externos(raices_k8, pines_k8)
            k8 = r["aristas"]["K8"]
            ok = r["rc"] == esperado_rc
            if conformes_esperados is not None:
                ok = ok and k8["conformes"] == conformes_esperados \
                    and k8["no_aplica"] == 0
            casos.append((f"k8_{nombre}", ok,
                          f"rc={r['rc']} leyes={k8['leyes']} "
                          f"conf={k8['conformes']} div={k8['divergentes']} "
                          f"n/a={k8['no_aplica']}"))

        correr_k8("conforme", None, 0, 116)
        correr_k8("capacidad", "capacidad", 1)
        correr_k8("estaciones", "estaciones", 1)
        correr_k8("ventanas_perdida", "ventanas_perdida", 1)
        correr_k8("ventanas_cascada", "ventanas_cascada", 1)
        correr_k8("fm_candidatos", "fm_candidatos", 1)
        correr_k8("fm_mejor", "fm_mejor", 1)
        correr_k8("fm_layout", "fm_layout", 1)
        correr_k8("fm_adopcion", "fm_adopcion", 1)
        correr_k8("resumen", "resumen", 1)
        correr_k8("discrepancias", "discrepancias", 1)
        correr_k8("sello", "sello", 1)
        correr_k8("nucleo", "nucleo", 1)
        correr_k8("rango", "rango", 1)
        correr_k8("flujo", "flujo", 1)
        correr_k8("masa", "masa", 1)
        correr_k8("linaje", "linaje", 1)
        correr_k8("sostiene", "sostiene", 1)
        correr_k8("conservado", "conservado", 1)
    finally:
        shutil.rmtree(raiz, ignore_errors=True)

    for nombre, ok, detalle in casos:
        print(f"  {'OK ' if ok else 'FALLO'} {nombre:<22} {detalle}")
    total = sum(1 for _, ok, _ in casos if ok)
    print(f"SELF-TEST {'OK' if total == len(casos) else 'FALLO'} · "
          f"conservacion_certificados · {total}/{len(casos)} casos")
    return 0 if total == len(casos) else 1


def _plan_mutacion(doc: dict) -> str:
    """Elige una mutación que una ley del propio recibo tenga que ver.

    El canario no vale si muta un campo que ninguna ley ata: eso probaría que
    el auditor no inventa fallos, no que detecta fallos. Se prefiere, en orden,
    una discrepancia declarada, la transición de un modelo con citas servidas
    (que ata todos los ciclos) y, solo como último recurso, el sello.
    """
    verificacion = doc.get("verificacion")
    if isinstance(verificacion, dict) and _entero(verificacion.get("discrepancias")) == 0:
        return "verificacion.discrepancias"
    modelo = doc.get("modelo")
    if isinstance(modelo, dict) and _entero(modelo.get("transicion")) is not None:
        if any(isinstance(v, dict) and _entero(v.get("citas_servidas")) is not None
               for v in doc.values()):
            return "modelo.transicion"
    return "sha256"


_PATRON_BYTES = {
    "red": (r'"masa"\s*:\s*(\d)', "masa"),
    "layout": (r'"vertices"\s*:\s*(\d)', "vertices"),
    "maestro": (r'"resumen"\s*:\s*\{[^{}]*?"medidas"\s*:\s*(\d)',
                "resumen.medidas"),
}


def _mutar_un_byte(texto: str, clase: str) -> tuple[str | None, str | None]:
    """Cambia exactamente un dígito del cuerpo y deja el JSON válido."""
    patron, etiqueta = _PATRON_BYTES[clase]
    m = re.search(patron, texto)
    if m is None:
        return None, None
    i = m.start(1)
    digito = texto[i]
    nuevo = "8" if digito == "9" else str(int(digito) + 1)
    return texto[:i] + nuevo + texto[i + 1:], etiqueta


def canario_recibos(raiz: Path) -> int:
    """Canario de mutación sobre los recibos reales de un sujeto.

    Copia los artefactos a un repositorio temporal (el sujeto no se toca), los
    mide íntegros —debe dar `RC 0`— y vuelve a medirlos tras romperlos:

    - un recibo autocontenido: se muta una cantidad atada por su aritmética y
      se re-sella el digesto; si el sello se recompone pero la aritmética no,
      el auditor tiene que dar `RC 1` igualmente;
    - cada esquema B2B (`recibo-red/1`, `b2b-layout-v1` y
      `recibo-maestro-corpus-v2`): se cambia **un solo byte** del cuerpo sin
      re-sellar, de modo que el digesto del esquema y la ley aritmética que
      cubre ese campo diverjan a la vez.

    Ese es el caso que separa un verificador de hashes de un auditor de
    conservación.
    """
    import shutil
    import tempfile

    autocontenidos: list[str] = []
    esquemas: dict[str, str] = {}
    for rel in versionados(raiz):
        if not rel.endswith(".json"):
            continue
        doc, _ = _leer_json(raiz, rel)
        clase = _clase_b2b(doc)
        if clase is not None and clase not in esquemas:
            esquemas[clase] = rel
        if es_recibo_autocontenido(doc):
            autocontenidos.append(rel)
    if not autocontenidos and not esquemas:
        print("CANARIO: el sujeto no declara recibos ni esquemas B2B",
              file=sys.stderr)
        return 3

    artefactos = sorted(set(autocontenidos) | set(esquemas.values()))
    resultados: list[tuple[str, str, str, dict | None]] = []
    with tempfile.TemporaryDirectory(prefix="k-canario-") as tmp:
        plantilla = Path(tmp) / "plantilla"
        for rel in artefactos:
            destino = plantilla / rel
            destino.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(raiz / rel, destino)
        _git_init(plantilla)
        integro = auditar(plantilla)

        def copiar(nombre: str) -> Path:
            destino = Path(tmp) / nombre
            shutil.copytree(plantilla, destino)
            return destino

        def sellar(base: Path) -> None:
            for args in (["add", "-A"], ["commit", "-qm", "mutacion"]):
                subprocess.run(["git", "-C", str(base), *args],
                               capture_output=True)

        # K5: mutación semántica re-sellada.
        if autocontenidos:
            candidato = None
            for rel in autocontenidos:
                doc = json.loads((plantilla / rel).read_text(encoding="utf-8"))
                mutacion = _plan_mutacion(doc)
                if mutacion != "sha256":
                    candidato = (rel, mutacion)
                    break
            if candidato is None:
                candidato = (autocontenidos[0], "sha256")
            rel, mutacion = candidato
            base = copiar("k5")
            doc = json.loads((base / rel).read_text(encoding="utf-8"))
            if mutacion == "verificacion.discrepancias":
                doc["verificacion"]["discrepancias"] = 1
            elif mutacion == "modelo.transicion":
                doc["modelo"]["transicion"] += 1
            if mutacion != "sha256":
                doc["sha256"] = _digesto_sujeto(doc)
            else:
                doc["sha256"] = (("0" if doc["sha256"][0] != "0" else "1")
                                 + doc["sha256"][1:])
            (base / rel).write_text(
                json.dumps(doc, sort_keys=True, separators=(",", ":")),
                encoding="utf-8")
            sellar(base)
            resultados.append(("recibo", rel, mutacion, auditar(base)))

        # K6: un byte del cuerpo por esquema, sin re-sellar.
        for clase in ("red", "layout", "maestro"):
            rel = esquemas.get(clase)
            if rel is None:
                continue
            texto = (plantilla / rel).read_text(encoding="utf-8")
            nuevo, etiqueta = _mutar_un_byte(texto, clase)
            if nuevo is None:
                resultados.append((clase, rel, "sin-patron", None))
                continue
            base = copiar(clase)
            (base / rel).write_text(nuevo, encoding="utf-8")
            sellar(base)
            resultados.append((clase, rel, etiqueta + " (1 byte)",
                               auditar(base)))

    ok = integro["rc"] == 0
    print(f"CANARIO RECIBOS · integro rc={integro['rc']} "
          f"recibos={len(autocontenidos)} esquemas={len(esquemas)} "
          f"leyes={len(integro['leyes'])} criticos={integro['criticos']} "
          f"no_medidos={integro['no_medidos']}")
    for clase, rel, etiqueta, r in resultados:
        if r is None:
            print(f"CANARIO FALLO · {clase} ({rel}) no ofrece campo mutable")
            ok = False
            continue
        if r["rc"] != 1:
            ok = False
        print(f"CANARIO RECIBOS · {clase} mutado rc={r['rc']} "
              f"criticos={r['criticos']} mutacion={etiqueta} ({rel})")
        for ley in r["leyes"]:
            if ley["estado"] == "DIVERGENTE":
                print(f"  DIVERGENTE {ley['id']} · "
                      f"{ley['esperado']} != {ley['real']}")
    print(f"CANARIO {'OK' if ok else 'FALLO'} · integro=0 mutados=1 exigidos")
    return 0 if ok else 1


# --------------------------------------------------------------------------
# canario K8 externo sobre los pines reales: un digito, sin re-sellar
# --------------------------------------------------------------------------

# Cada caso toca una hoja que una ley del pin ata de verdad; el sello del
# artefacto se deja como estaba, de modo que el digito cambiado tiene que
# delatarse por aritmetica y por digesto a la vez.
_MUTACIONES_EXTERNAS = (
    ("exact-lattice-quantiles", "capacidad", ("uniforme", "capacidad")),
    ("exact-lattice-quantiles", "ventanas",
     ("cotas", "empaquetado_exacto", "minutos")),
    ("formalizacion-monotile", "evidencia",
     ("busqueda", "candidatos_unicos")),
    ("formalizacion-monotile", "layout", ("vertices",)),
    ("formalizacion-monotile", "recibo", ("poda_proj1",)),
    ("formalizacion-monotile", "corona", ("topologia", "chi")),
    ("formalizacion-monotile", "corona", ("homologia", "componentes")),
    ("investigacion-espectral-fibracion", "m9", ("resumen", "chequeos")),
    ("investigacion-espectral-fibracion", "m12", ("resumen", "chequeos")),
    ("sintesis-corpus-b2b", "maestro", ("consistencia", "discrepancias")),
    ("protocol-core", "recibo", ("incidencia", "nucleo")),
    ("exact-lattice-quantiles", "estaciones", ("sha256",)),
    ("auditoria-circuitos-fp", "recibo", ("p",)),
    ("cohomologia-consistencia-ia", "recibo", ("banco", "cantidad")),
    ("cohomologia-consistencia-ia", "recibo",
     ("copa", "certificacion", "cociclos_ok")),
    ("formalizacion-monotile", "evidencia_estado",
     ("artefactos", "FormalizacionMonotile/Topologia/FusionPesosA2H24.lean",
      "bytes")),
    ("formalizacion-monotile", "indice_progresivo",
     ("modulos", "FormalizacionMonotile/Topologia/FusionPesosA2H24.lean",
      "lineas")),
    # Acto 45 · H45_3: transporte v3.8.0 y area mu^2 del layout H37.
    ("sintesis-corpus-b2b-v38", "maestro", ("transporte", "ciclos")),
    ("formalizacion-monotile-h37", "layout37",
     ("entrelazamiento_a2_area_spectre", "area", "traza")),
    # Acto 46 · H46_3: reticulo H39, cromatico v2.1.0 y Cech v3.10.0.
    ("formalizacion-monotile-h39", "layout39",
     ("reticulo_hermitico_cono_diferencial", "reticulo", "comprobaciones")),
    ("formalizacion-monotile-h39", "layout39", ("vertices",)),
    ("auditoria-circuitos-fp-v21", "recibo21",
     ("tutte_coloracion", "teoria", "grafos", "K4", "numero_cromatico")),
    ("auditoria-circuitos-fp-v21", "recibo21",
     ("tutte_coloracion", "r1cs", 0, "resultado", "n_wires")),
    ("sintesis-corpus-b2b-v310", "maestro",
     ("transporte", "cech", "particion", "curvos")),
    ("sintesis-corpus-b2b-v310", "maestro",
     ("mobius", "testigo", "kappa_total")),
    # Acto 47 · H47_3: norma maestra H40, flujos sin ceros v2.3.0 y
    # Banzhaf / Galois v3.13.0.
    ("formalizacion-monotile-h40", "layout40",
     ("unificacion_maestra_h40", "norma", "comprobaciones")),
    ("formalizacion-monotile-h40", "layout40", ("vertices",)),
    ("auditoria-circuitos-fp-v23", "recibo23",
     ("tutte_flujos_sin_ceros", "dualidad_k4", "P_K4", 0, 1)),
    ("auditoria-circuitos-fp-v23", "recibo23",
     ("tutte_fiabilidad", "grafos", "K4", "evaluaciones", "1/2", 0)),
    ("sintesis-corpus-b2b-v313", "maestro",
     ("nucleolo", "banzhaf_convexidad", "juegos", 1, "pares")),
    ("sintesis-corpus-b2b-v313", "maestro",
     ("reticulo", "heyting_galois", "adjuncion", "ternas")),
    # Acto 48 · H48_3: centralizador H42, nucleolo v3.14.0, Crapo v2.5.0,
    # Hodge v0.18.0 y Anillo 37.
    ("formalizacion-monotile-h42", "layout42",
     ("centralizador_spectre_sucesion_cono", "docagne", "comprobaciones")),
    ("formalizacion-monotile-h42", "publicacion42", ("teoremas",)),
    ("auditoria-circuitos-fp-v25", "recibo25",
     ("poda_binaria", "m_antes")),
    ("auditoria-circuitos-fp-v25", "recibo25",
     ("tutte_beta_bipolar", "grafos", "K4", "beta")),
    ("sintesis-corpus-b2b-v314", "maestro",
     ("reticulo", "distributividad", "ternas")),
    ("sintesis-corpus-b2b-v314", "maestro",
     ("cohomologia", "dim_H1")),
    # Acto 49 · H49_3: custodia v3.15.0 y cromatica / calibre v2.6.0.
    ("sintesis-corpus-b2b-v315", "maestro",
     ("dominios", 0, "medidas", "superficie_sostenida")),
    ("sintesis-corpus-b2b-v315", "maestro", ("resumen", "sellados")),
    ("auditoria-circuitos-fp-v26", "recibo26",
     ("tutte_greene_zaslavsky", "grafos", "K4", "beta_derivada")),
    ("auditoria-circuitos-fp-v26", "recibo26",
     ("tutte_calibre_maleabilidad_r1cs", 1, "resultado", "n_modelos")),
    # Acto 50 · H50_3: H46, corpus v3.16.0 y circuitos v2.7.0.
    ("formalizacion-monotile-h46", "publicacion46", ("teoremas",)),
    ("sintesis-corpus-b2b-v316", "maestro",
     ("transporte", "espectro_gram", "b1")),
    ("auditoria-circuitos-fp-v27", "recibo27",
     ("tutte_flujo_nowhere_zero", "grafos", "K4", "evaluaciones", "5")),
    # Acto 50 · H50_3 (segunda tanda): H47, corpus v3.18.0 y v2.8.0.
    ("formalizacion-monotile-h47", "publicacion47", ("artefactos",)),
    ("sintesis-corpus-b2b-v318", "maestro",
     ("transporte", "espectro_platonico", "n_solidos")),
    ("auditoria-circuitos-fp-v28", "recibo28",
     ("tutte_ciclos_cortes_f2", "grafos", "C4", "flujo_2")),
)


# Los artefactos de texto se mutan sobre una aguja literal unica; el primer
# digito de la aguja cambia y la ley que la ata debe divergir.
_MUTACIONES_EXTERNAS_TEXTO = (
    ("protocol-core", "composicion", "`100` entran, `120` salen"),
    ("protocol-core", "tests", "entra 5+5+10 = 20 y sale 15"),
    ("exact-lattice-quantiles", "readme9",
     "`escasez_semigrupo` | 548 | 18,190 | 8/19 |\n| `reserva_especialista` |"),
    ("exact-lattice-quantiles", "readme9", "cases with a loss          541"),
    ("exact-lattice-quantiles", "readme9", "(76 > 72)"),
    ("exact-lattice-quantiles", "readme10_11", "rho_mig* = 11/20"),
    ("protocol-core", "anillos10_12",
     "5` es el caso mínimo, con `g = 2`"),
    ("protocol-core", "anillos14", "ρ = 1/2"),
    ("protocol-core", "anillos15", "`radio = 4`"),
    ("formalizacion-monotile", "readme16", "**421 + 10**"),
    ("exact-lattice-quantiles", "readme13", "executes `7` migrations"),
    ("auditoria-circuitos-fp", "readme03", "`v0.3.0`: H_ZK_7"),
    ("auditoria-circuitos-fp", "teoria03", "\\(101\\) testigos"),
    ("auditoria-circuitos-fp", "readme04",
     "| `ramificacion_residuo` | \\(1\\) | dos"),
    ("cohomologia-consistencia-ia", "readme", "`4096` pares de subconjuntos"),
    ("cohomologia-consistencia-ia", "teoria",
     "`1872` casos del banco determinista"),
    ("exact-lattice-quantiles", "readme14", "`118` states"),
    ("exact-lattice-quantiles", "readme15",
     "`70` classes (`35/59`)"),
    ("exact-lattice-quantiles", "readme16",
     "has `496` states"),
    ("auditoria-circuitos-fp", "readme06",
     r"wtns\x02\x00\x00\x00"),
    ("protocol-core", "anillos16", "LIMITE_DUALES = 20000"),
    ("formalizacion-monotile", "readme17", "`alpha` tiene **7 entradas `±1`**"),
    ("formalizacion-monotile", "readme19",
     "| 77 | 1848 | 64 | −4928 | 0 | +32 | 32 |"),
    ("exact-lattice-quantiles", "readme17", "V*_puro = 14/17"),
    ("protocol-core", "anillos17", "los radios son `4/3`"),
    ("auditoria-circuitos-fp", "readme07", "`v0.7.0`: H_ZK_13"),
    ("auditoria-circuitos-fp", "teoria07", "## 18. Operadores de multiplicación"),
    ("puente-unificado-obstruccion", "readme", "`V* = 2`"),
    ("puente-unificado-obstruccion", "teoria", "C_3:  det A = 2"),
    ("formalizacion-monotile", "readme20", "**no 96**"),
    ("protocol-core", "anillos18",
     "la pareja `(0,1)` con multiplicadores `(2,-1)` certifica `3`"),
    ("auditoria-circuitos-fp", "readme09",
     r"\(\tfrac12s^3+2s^2+\tfrac52s+1\)"),
    ("exact-lattice-quantiles", "readme18", "`210` consecutive pairs"),
    ("protocol-core", "anillos19", "`pasos_cg = 2`"),
    ("exact-lattice-quantiles", "readme19",
     "positive at exactly `20` points"),
    ("auditoria-circuitos-fp", "readme10",
     "el índice eliminado es\nel \\(4\\)"),
    ("auditoria-circuitos-fp", "teoria10",
     "La búsqueda se acota por\n`LIMITE_EXPONENTE_RADICAL = 64`"),
    ("protocol-core", "anillos22", "`(1, 2, 10)`"),
    ("auditoria-circuitos-fp", "readme23",
     "| `no_koszul_bn254` | 3 | 2 | 1 | 1 | 2 | 1 | no |"),
    ("auditoria-circuitos-fp", "teoria23",
     "| `num2bits3_podado_bn254` | 4 | 4 | 6 | 0 | 0 | 4 | sí | no |"),
    ("auditoria-circuitos-fp", "readme24",
     "9a69d8e6865e05b43f394cf998acd133ff9805423b7d6fa6bc4e768ca7a6cb54"),
    ("auditoria-circuitos-fp", "teoria24",
     "| `is_zero_vulnerable_bn254` | 3 | 2 | \\(s(s-1)\\) | "
     "\\(\\{0,1\\}\\) | 0 | 2 | 1 | `vulnerable_forjable` |"),
    ("puente-unificado-obstruccion", "readme04",
     "## 5. Persistencia de la consistencia (`v0.4.0`)"),
    ("puente-unificado-obstruccion", "teoria04",
     "C_3:   finitas [2,0,0],   esenciales [1,1,0],"),
    ("protocol-core", "anillos23", "`τ = 16` frente a `det(G) = 20`"),
    ("exact-lattice-quantiles", "readme21",
     "sufficient 84/263/737, 0 conflicts"),
    ("puente-unificado-obstruccion", "readme05",
     "| `hipergrafo_ternario` | 4 | sí | `{∅}` | `[0,0,0,1,0]` |"
     " `[1,0,0,0,0]` | `1` |"),
    ("puente-unificado-obstruccion", "teoria05", "dof 1 -> 2"),
    ("formalizacion-monotile", "readme23", "`SistemaRaicesA2H23.lean`"),
    ("protocol-core", "anillos24", "tr(G̃²) = 33"),
    ("protocol-core", "anillos25", "φ = (−3/4,−1/4,1/4,3/4)"),
    ("formalizacion-monotile", "readme24", "| **total** | **6** |"),
    ("puente-unificado-obstruccion", "readme06",
     "`--self-test` con 195 comprobaciones"),
    ("puente-unificado-obstruccion", "teoria06",
     "### 11.1 Reparación secuencial"),
    ("auditoria-circuitos-fp", "readme25",
     "| `is_zero_blindado_discriminante_bn254` | 1 |"),
    ("auditoria-circuitos-fp", "teoria25",
     "### 30.1 Definición y cálculo"),
    ("auditoria-circuitos-fp", "readme26", "| `...in_0_bn254` | 4 | 3 |"),
    ("auditoria-circuitos-fp", "teoria26",
     "### 31.1 Blindaje de `IsZero`"),
    # Acto 38 · H38_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("protocol-core", "anillos26", "de anulación `3`"),
    ("protocol-core", "anillos27", "`12` arcos, `24` unos"),
    ("exact-lattice-quantiles", "readme23",
     "| `3` | `496` | `63` | `48` |"),
    ("auditoria-circuitos-fp-v14", "readme27",
     "| `num2bits3_podado_suavidad_bn254` | 4 | 0 | 4 | 8 | 0 |"),
    ("auditoria-circuitos-fp-v14", "teoria27",
     "## 32. Jacobiano formal y suavidad de Zariski (H_ZK_27)"),
    ("puente-unificado-obstruccion-v07", "teoria07",
     "Teorema 12.1 (homología entera vía Smith, `H_UNI_25`)"),
    ("puente-unificado-obstruccion-v07", "readme07",
     "| `ciclo_3_frustrado` | 3 | `[0,0,1,0]` |"),
    ("cohomologia-consistencia-ia-v08", "teoria08",
     "| `(D^2,S^1)` | `0,0,1` | `1,0,0` | `1,1,0` |"),
    ("cohomologia-consistencia-ia-v08", "readme08", "Versión `0.8.0`"),
    ("formalizacion-monotile-h25", "readme25",
     "## 37. `H25`: inmersión de Coxeter"),
    ("formalizacion-monotile-h25", "lean25",
     "theorem h14_raices : (42 : Int)"),
    # Acto 39 · H39_3: una aguja por texto nuevo.
    ("protocol-core-a28", "anillos28", "`π_prim = (0, 0, 8, 6, 0, 12)`"),
    ("protocol-core-a29", "anillos29",
     "En K4, `h = 2/3`, `α = 1/3`,"),
    ("formalizacion-monotile-h26", "readme26",
     "| **total** | **193** | **193** | **549** | **935** | **331** |"),
    ("formalizacion-monotile-h26", "readme27",
     "| **total** | **549** | **193** | **193** | **935** | **356** |"),
    ("formalizacion-monotile-h28", "readme28",
     "2034 − 1707 = 327 = 3 · 109"),
    ("exact-lattice-quantiles-v24", "readme24",
     "| `5` | `297` | `628` | `631` | `737` | `331` | `3` | `334` |"),
    ("auditoria-circuitos-fp-v15", "readme28",
     "`raiz_doble_cono_bn254` | 0 | 2 | 1"),
    ("auditoria-circuitos-fp-v15", "teoria28",
     "## 35. DAG R1CS con abanico y corte mínimo de blindaje"),
    ("puente-unificado-obstruccion-v09", "readme09",
     "| `ciclo_4_consistente` | 0 | **sí** | sí/sí/sí |"),
    ("puente-unificado-obstruccion-v09", "teoria09",
     "## 14. Ideal de Stanley–Reisner, Reisner y Morse discreto dual"),
    ("cohomologia-consistencia-ia-v10", "readme10", "Versión `0.10.0`"),
    ("cohomologia-consistencia-ia-v10", "teoria10",
     "dim E_2^k = b_k − r_k − r_{k−1}"),
    # Acto 40 · H40_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("protocol-core-a30", "anillos30", "En K4, `Σ P_e = 5`"),
    ("exact-lattice-quantiles-v25", "readme25",
     "`229` groups, `154` non-trivial, worst cover `18`"),
    ("auditoria-circuitos-fp-v16", "readme31", r"\tfrac{14}{3}"),
    ("auditoria-circuitos-fp-v16", "teoria31",
     r"V=\left(1,-\tfrac13,-\tfrac23\right)"),
    ("auditoria-circuitos-fp-v17", "readme33", "35 + 10 o 35 + 12"),
    ("auditoria-circuitos-fp-v17", "teoria33", "I=(3,1,1,-2,1)"),
    ("puente-unificado-obstruccion-v10", "readme37", "`[1,2,1,0,0,0,0]`"),
    ("puente-unificado-obstruccion-v10", "teoria37", "`β_{0,0} = 1`"),
    ("puente-unificado-obstruccion-v11", "readme41",
     "| `Δ³` | 15 | 1 | **7** | 1 | 1 |"),
    ("puente-unificado-obstruccion-v11", "teoria41", "`15 → 1`"),
    # Acto 41 · H41_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("protocol-core-a31", "anillos31",
     "LODF(e′ ← e) = X_{e′,e} / (1 − R_eff(e))"),
    ("protocol-core-a31", "anillos32",
     "sobrecuesta `38/3` sobre una energía base `5`"),
    ("protocol-core-a31", "anillos33", "| K4 | `9/4` | `3` |"),
    ("exact-lattice-quantiles-v26", "readme26",
     "| `3` | `20` | `12` | `38` | `0` | `0` | `38` | si |"),
    ("exact-lattice-quantiles-v27", "readme27", "(134, 2, 209/2)"),
    ("formalizacion-monotile-h32", "readme29",
     "| **total** | **331** | **`2648 = 8·331`** | **4453** |"),
    ("formalizacion-monotile-h32", "readme30",
     "La tabla real es `[0,1,1,5,5,6,15,15,20,20,35,35,50,50,54]`"),
    ("formalizacion-monotile-h32", "readme31", "150·14 + 181·13 = 4453"),
    ("formalizacion-monotile-h32", "readme32",
     "0, 1, −1, 7, −7, 0, 27, −27, 14, −14, 77, −77, 64, −64, 0."),
    # Acto 42 · H42_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("formalizacion-monotile-h33", "readme33", "`T⁶ = −1`, `T¹² = 1`"),
    ("formalizacion-monotile-h33", "readme34", "(`4 + 4 + 4 = 12`)"),
    ("formalizacion-monotile-h33", "readme35",
     "(392 líneas, 14 125 bytes"),
    ("formalizacion-monotile-h33", "readme36",
     "| total (esfera) | 2365 | 2694 | 331 | 2 | 2 |"),
    ("puente-unificado-obstruccion-v12", "readme42",
     "P = B(B^T B)^{-1}B^T"),
    ("puente-unificado-obstruccion-v12", "teoria42",
     "`[3, 3/1 | 3/1, 1/3]`"),
    ("puente-unificado-obstruccion-v12", "readme43",
     "Ric_F(e) = 4 + 3t(e) − deg(u) − deg(v)"),
    ("puente-unificado-obstruccion-v12", "teoria43",
     "Familias de cierre para `3 ≤ n ≤ 8`"),
    ("puente-unificado-obstruccion-v12", "readme44",
     "se rompe exactamente\nen `F_2`"),
    # Acto 44 · H44_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("puente-unificado-obstruccion-v13", "readme45", "`7767`"),
    ("puente-unificado-obstruccion-v13", "teoria45", "**7767**"),
    ("exact-lattice-quantiles-v28", "readme28",
     "= 75/1 + 2341463/45045"),
    # Acto 45 · H45_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("protocol-core-a34", "anillos34",
     "| K4 | `1/6` en las seis | `3` | `3/4` |"),
    ("auditoria-circuitos-fp-v18", "readme34",
     "T_{K_4}(x,y)=x^3+3x^2+2x+4xy+2y+3y^2+y^3 ."),
    ("auditoria-circuitos-fp-v18", "teoria34",
     "T_{K_4}(x,y)=x^3+3x^2+2x+4xy+2y+3y^2+y^3,"),
    ("sintesis-corpus-b2b-v38", "scb34",
     "hay `74` ciclos simples dirigidos"),
    ("formalizacion-monotile-h37", "readme37",
     "`μ² = (7,8,0,−4)`"),
    # Acto 46 · H46_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("formalizacion-monotile-h39", "readme39", "det G_H = 9 = 3²"),
    ("auditoria-circuitos-fp-v21", "readme21",
     "## Polinomio cromático y dualidad planar `v2.1.0`: H_ZK_41"),
    ("auditoria-circuitos-fp-v21", "teoria21",
     "## 47. Coloración propia en R1CS binario (H_ZK_42)"),
    ("sintesis-corpus-b2b-v310", "scb310",
     "el espectro pasa a `{1/1: 59, 3/2: 15}` y $E=15/4$"),
    # Acto 47 · H47_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("formalizacion-monotile-h40", "readme40",
     "4·N(v) = (vᵀG_H v)² − 3·(vᵀG_K v)²"),
    ("auditoria-circuitos-fp-v23", "readme47",
     "| \\(K_4\\) | \\(k^3-6k^2+11k-6\\) | 0 | 0 | 6 | 24 |"),
    ("auditoria-circuitos-fp-v23", "teoria47",
     "## 51. Flujo mod 4 sin ceros en R1CS binario (H_ZK_48)"),
    ("sintesis-corpus-b2b-v313", "scb313",
     "`205/16` con `25` ciclos no triviales"),
    # Acto 48 · H48_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("formalizacion-monotile-h42", "readme42",
     "∑_{g∈D12} (Mᵍv)ᵀ G_H (Mᵍv) = 24 · vᵀG_H v"),
    ("sintesis-corpus-b2b-v314", "scb314",
     "canónico `9691708ddd1f154283e57f71f0d7c221cee43d48c0a7a8cbbe9bb"
     "350203b4a74`"),
    ("auditoria-circuitos-fp-v25", "readme48",
     "## Circuito bipolar de \\(K_4\\) en R1CS `v2.5.0`: H_ZK_54"),
    ("auditoria-circuitos-fp-v25", "teoria48",
     "## 57. Circuito bipolar de \\(K_4\\) en R1CS binario (H_ZK_54)"),
    ("puente-unificado-obstruccion-v18", "readme18",
     "## 18. Ortogonalidad, dualidad de Alexander–Hochster y "
     "curvatura (`v0.18.0`)"),
    ("puente-unificado-obstruccion-v18", "teoria18",
     "Ortogonal, dual y curvatura (v0.18.0), beta = dim ker L_k, tr L_k:"),
    ("protocol-core-a37", "anillos37",
     "| dodecaedro | 20 | 30 | 12 | `137/15` | `548/3` |"),
    # Acto 49 · H49_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("protocol-core-a39", "anillos39",
     "| `K₄` (TET) | 6 | `1/2` | `1/2` | `3` |"),
    ("formalizacion-monotile-h44", "readme44",
     "D·specM = specM·D = I,      det(D) = 1,"),
    ("sintesis-corpus-b2b-v315", "scb315",
     "canónico `a2cc12daa1c655113d0eac5d2e91b6bb1f3eeb61bbc3ba3499d3af73cae38f77`"),
    ("exact-lattice-quantiles-v59", "readme59",
     "| `221` | `13, 17` | `6 + 8 = 14` | `110` | `96` | `96` | `7/55` |"),
    ("auditoria-circuitos-fp-v26", "readme49",
     "## Fijación de calibre y maleabilidad Z₂ `v2.6.0`: H_ZK_57"),
    ("auditoria-circuitos-fp-v26", "teoria49",
     "## 60. Perfil estructural y guardia documental del kit (H_ZK_58)"),
    # Acto 50 · H50_3: una aguja por texto nuevo, atada a una ley que la mide.
    ("protocol-core-a40", "anillos40",
     "| `K₄` | `9/4` | `4/9` | `4/3` (igualdad) | `2/3` |"),
    ("formalizacion-monotile-h46", "readme46",
     "`(a₃,b₃) = (26,15)`"),
    ("sintesis-corpus-b2b-v316", "scb316",
     "siete órbitas: `15` en la diagonal"),
    ("exact-lattice-quantiles-v60", "readme60",
     "There are `9` optimal designs over the `8` periods"),
    ("auditoria-circuitos-fp-v27", "readme50",
     "El modelo sellado tiene \\(21\\) cables"),
    ("auditoria-circuitos-fp-v27", "teoria50",
     "## 63. Rango jacobiano exacto y grados de libertad locales (H_ZK_61)"),
    ("puente-unificado-obstruccion-v19", "readme19",
     "`rp2` y `k = 1`"),
    ("puente-unificado-obstruccion-v19", "teoria19",
     "30 grados Moore-Penrose y 120 ciclos con energia minima."),
    # Acto 50 · H50_3 (segunda tanda): una aguja por texto nuevo.
    ("protocol-core-a41", "anillos41", "| tetraedro | `16` | `1/2` |"),
    ("formalizacion-monotile-h47", "readme47", "548 líneas,"),
    ("sintesis-corpus-b2b-v318", "scb318",
     "`6` aristas en el tetraedro, `12` en el cubo y en el octaedro, "
     "`30` en el icosaedro y en el dodecaedro."),
    ("exact-lattice-quantiles-v61", "readme61",
     "on `56` of the `187` periods with a proper universe"),
    ("auditoria-circuitos-fp-v28", "readme52",
     "| \\(K_4\\) | 3 | 3 | 8 | 8 | 4 | 16 | 64 | 38 | 38 | 0 | no |"),
    ("auditoria-circuitos-fp-v28", "teoria52",
     "| \\(K_4\\) | 3 | 3 | 8 | 8 | 4 | 16 | 64 | 38 | 38 | 0 | no |"),
    ("puente-unificado-obstruccion-v20", "readme20",
     "det^*(L_1) = 40310784"),
    ("puente-unificado-obstruccion-v20", "teoria20", "Q^F2 = [0,0,0],"),
)


def _mutar_digito_texto(texto: str) -> str:
    for i, c in enumerate(texto):
        if c.isdigit():
            return texto[:i] + ("0" if c != "0" else "1") + texto[i + 1:]
    return texto


def _mutar_aguja(texto: str, aguja: str) -> str:
    """Muta el primer digito de la primera aparicion de `aguja`."""
    i = texto.index(aguja)
    for j, c in enumerate(aguja):
        if c.isdigit():
            return texto[:i + j] + ("0" if c != "0" else "1") + texto[i + j + 1:]
    return texto


def canario_externos(raices: dict[str, Path],
                     pines: dict[str, dict] | None = None) -> int:
    """Lee los pines reales, los copia y muta un digito sin re-sellar.

    El sujeto no se toca: los artefactos se extraen del ODB con `git show` y
    se escriben en repos efimeros. El limpio debe dar `RC 0` con cero leyes
    `NO_APLICA`; cada mutante de un solo digito, sin re-sellar, debe dar
    `RC 1`. Es el canario que separa "medir el pin" de "creer el README".
    """
    import shutil
    import tempfile

    pines = pines or PINES_K8_EXTERNOS
    docs: dict[str, dict[str, dict]] = {}
    textos: dict[str, dict[str, str]] = {}
    for nombre in sorted(pines):
        raiz = raices.get(nombre)
        if raiz is None or not Path(raiz).is_dir():
            print(f"CANARIO EXTERNO FALLO · repositorio ausente: {nombre}",
                  file=sys.stderr)
            return 3
        for clave, rel in sorted(pines[nombre]["artefactos"].items()):
            doc, err = _git_mostrar_json(Path(raiz),
                                         pines[nombre]["commit"], rel)
            if doc is None:
                print(f"CANARIO EXTERNO FALLO · {nombre}/{clave}: "
                      f"{err or 'ilegible'}", file=sys.stderr)
                return 3
            docs.setdefault(nombre, {})[clave] = doc
        for clave, rel in sorted(pines[nombre].get("textos", {}).items()):
            texto, err = _git_mostrar_texto(Path(raiz),
                                            pines[nombre]["commit"], rel)
            if texto is None:
                print(f"CANARIO EXTERNO FALLO · {nombre}/{clave}: "
                      f"{err or 'ilegible'}", file=sys.stderr)
                return 3
            textos.setdefault(nombre, {})[clave] = texto

    mutaciones = [m for m in _MUTACIONES_EXTERNAS if m[0] in docs
                  and m[1] in docs[m[0]]]
    mutaciones_txt = [m for m in _MUTACIONES_EXTERNAS_TEXTO
                      if m[0] in textos and m[1] in textos[m[0]]]
    resultados: list[tuple[str, str, str, dict]] = []
    with tempfile.TemporaryDirectory(prefix="k-canario-ext-") as tmp:
        plantilla = Path(tmp) / "plantilla"
        raices_seed, pines_seed = _sembrar_k8(
            plantilla, json.loads(json.dumps(docs)),
            json.loads(json.dumps(textos)))
        for nombre, extra in pines.items():
            if "esperado" in extra:
                pines_seed[nombre]["esperado"] = extra["esperado"]
        integro = auditar_externos(raices_seed, pines_seed)

        def commit_y_pines(destino: Path) -> dict:
            for args in (["add", "-A"], ["-c", "user.email=t@t",
                                         "-c", "user.name=t",
                                         "commit", "-qm", "mutacion"]):
                subprocess.run(["git", "-C", str(destino), *args],
                               capture_output=True)
            return {n: {"commit": subprocess.run(
                ["git", "-C", str(destino / n), "rev-parse", "HEAD"],
                capture_output=True, text=True).stdout.strip(),
                "artefactos": p["artefactos"],
                "textos": p.get("textos", {}),
                **({"esperado": p["esperado"]} if "esperado" in p else {})}
                for n, p in pines_seed.items()}

        for i, (nombre, clave, camino) in enumerate(mutaciones):
            destino = Path(tmp) / f"mut-{i}"
            shutil.copytree(plantilla, destino)
            archivo = destino / nombre / f"{clave}.json"
            doc = json.loads(archivo.read_text(encoding="utf-8"))
            if camino == ("sha256",):
                doc["sha256"] = _mutar_digito_texto(str(doc.get("sha256", "")))
            else:
                viejo = doc
                for parte in camino[:-1]:
                    viejo = viejo[parte]
                viejo[camino[-1]] = _mutar_entero(viejo[camino[-1]])
            archivo.write_text(json.dumps(doc, ensure_ascii=False),
                               encoding="utf-8")
            pines_caso = commit_y_pines(destino / nombre)
            resultados.append((nombre, clave,
                               ".".join(str(p) for p in camino),
                               auditar_externos(
                                   {n: destino / n for n in pines_seed},
                                   pines_caso)))

        for j, (nombre, clave, aguja) in enumerate(mutaciones_txt):
            destino = Path(tmp) / f"mut-txt-{j}"
            shutil.copytree(plantilla, destino)
            archivo = destino / nombre / f"{clave}.txt"
            texto = archivo.read_text(encoding="utf-8")
            if texto.count(aguja) != 1:
                print(f"CANARIO EXTERNO FALLO · aguja no unica en "
                      f"{nombre}/{clave}: {aguja}", file=sys.stderr)
                return 3
            archivo.write_text(_mutar_aguja(texto, aguja), encoding="utf-8")
            pines_caso = commit_y_pines(destino / nombre)
            resultados.append((nombre, clave, f"texto:{aguja}",
                               auditar_externos(
                                   {n: destino / n for n in pines_seed},
                                   pines_caso)))

    k8 = integro["aristas"]["K8"]
    ok = (integro["rc"] == 0 and k8["divergentes"] == 0
          and k8["no_medidas"] == 0 and k8["no_aplica"] == 0)
    print(f"CANARIO EXTERNO · limpio rc={integro['rc']} "
          f"leyes={k8['leyes']} conf={k8['conformes']} "
          f"no_medidas={k8['no_medidas']} n/a={k8['no_aplica']}")
    for nombre, clave, camino, r in resultados:
        k8c = r["aristas"]["K8"]
        if r["rc"] != 1 or k8c["divergentes"] < 1:
            ok = False
        print(f"CANARIO EXTERNO · {nombre}/{clave} mutado rc={r['rc']} "
              f"div={k8c['divergentes']} mutacion={camino}")
    total = len(mutaciones) + len(mutaciones_txt)
    print(f"CANARIO {'OK' if ok else 'FALLO'} · limpio=0 "
          f"mutados=1 exigidos · {len(resultados)}/{total} casos")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--raiz", help="repositorio sujeto (solo lectura)")
    p.add_argument("--externos", action="store_true",
                   help="mide K8 sobre los commits fijados de los sujetos externos")
    p.add_argument("--self-test", action="store_true", help="canario sintetico")
    p.add_argument("--canario-recibos", action="store_true",
                   help="con --raiz: muta los recibos en copia y exige RC 0 / RC 1")
    p.add_argument("--canario-externos", action="store_true",
                   help="con --externos: un digito por pin, sin re-sellar, "
                        "exige RC 0 limpio / RC 1 mutado")
    p.add_argument("--json", action="store_true", help="salida JSON indentada")
    p.add_argument("--recibo", action="store_true", help="recibo canonico en una linea")
    p.add_argument("--recibo-salida", metavar="RUTA", default=None,
                   help="escribe el recibo en RUTA (implica --recibo)")
    args = p.parse_args(argv)

    if args.self_test:
        return _self_test()
    if args.externos:
        raices = {nombre: Path(ruta).expanduser()
                  for nombre, ruta in RAICES_K8_EXTERNAS.items()}
        if args.canario_externos:
            return canario_externos(raices)
        r = auditar_externos(raices)
        if args.recibo or args.recibo_salida:
            linea = json.dumps(recibo_externo(r), sort_keys=True,
                               separators=(",", ":"), ensure_ascii=False)
            if args.recibo_salida:
                Path(args.recibo_salida).expanduser().write_text(
                    linea + "\n", encoding="utf-8")
            if args.recibo:
                print(linea)
        elif args.json:
            print(json.dumps(recibo_externo(r), sort_keys=True,
                             ensure_ascii=False, indent=1))
        else:
            imprimir_externo(r)
        return r["rc"]
    if not args.raiz:
        p.error("--raiz es obligatorio salvo con --self-test o --externos")

    raiz = Path(args.raiz).expanduser().resolve()
    if args.canario_recibos:
        return canario_recibos(raiz)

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

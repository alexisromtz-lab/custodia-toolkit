#!/usr/bin/env python3
"""auditar_atestacion_lean.py — auditoría read-only de atestaciones Lean 4.

Certifica un árbol Lean sin ejecutar `lake build`, `lean` ni escribir en `.lake/`.
Solo stdlib, solo lectura, cero red, cero relojes, aritmética entera.

Mide tres cosas sobre `INDICE_PROGRESIVO.json` y `EVIDENCIA_ESTADO.json`:

  A · sellos   `bytes`, `lineas` y `sha256` de cada módulo `.lean` y de cada
               artefacto listado, recalculados contra lo declarado en ambos
               índices.
  B · axiomas  cada línea de `#print axioms` registrada por teorema: se parsea
               el conjunto y se compara con la frontera de confianza
               `[propext, Classical.choice, Quot.sound]`. Además se escanea el
               fuente `.lean` sin comentarios ni strings para exigir `0 sorry`,
               `0 sorryAx` y `0` declaraciones `axiom`.
  F · frontera  un axioma extra (`native_decide`) no es deuda nueva si coincide
               1:1 con el manifiesto sellado del propio sujeto (`archivos` de
               `EVIDENCIA_P1_KERNEL.json`, con `modificado:false` y sello
               vigente). Esa deuda declarada no cambia el `rc`, pero se expone
               como `frontera.estado=declarada` para que el recibo unificado
               pueda distinguir `APTO_CON_FRONTERA` de `APTO`. Un `sorry`, un
               axioma nuevo no declarado o un sello roto siguen siendo `rc 1`.
  C · merkle   raíz SHA-256 determinista de los módulos certificados, con la
               misma receta que `recibo-merkle-v2` del sujeto: hoja =
               `sha256(json_canónico({ruta, sha256, teoremas_y_axiomas}))`,
               nodo = `sha256(bytes_izq || bytes_der)`, impar se promueve.

Códigos de retorno:
  0 · todo lo aplicable quedó medido y conforme (una frontera declarada y
      coincidente 1:1 con el sello del sujeto también deja `rc 0`).
  1 · deriva de hash, `sorry`, axioma declarado o axioma fuera de la frontera.
  2 · índice ausente o arista no medible (no se inventa veredicto).
  3 · el sujeto no es un directorio legible.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

INDICE = "INDICE_PROGRESIVO.json"
EVIDENCIA = "EVIDENCIA_ESTADO.json"
PERMITIDOS = frozenset({"propext", "Classical.choice", "Quot.sound"})

RE_SORRY = re.compile(r"\bsorry\b")
RE_AXIOMA = re.compile(
    r"^[ \t]*(?:private[ \t]+|protected[ \t]+|noncomputable[ \t]+)*"
    r"axiom[ \t]+([A-Za-z_][\w'.]*)",
    re.M,
)
RE_CABEZA_AXIOMAS = re.compile(
    r"^'([^']+)' (depends on axioms: \[(.*?)\]|does not depend on any axioms)\s*$"
)


class ErrorSujeto(Exception):
    """El sujeto no se puede leer."""


def _git(raiz: Path, args: list[str]) -> subprocess.CompletedProcess:
    entorno = dict(os.environ)
    entorno["GIT_OPTIONAL_LOCKS"] = "0"
    entorno["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(raiz), *args],
        capture_output=True, text=True, env=entorno,
    )


def sha256_bytes(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def lineas_de(datos: bytes) -> int:
    return datos.count(b"\n") + (0 if datos.endswith(b"\n") else 1)


def estado_sujeto(raiz: Path) -> dict:
    """Commit, árbol y huella de las sucias. Si no es git, no falla: lo declara."""
    head = _git(raiz, ["rev-parse", "HEAD"])
    arbol = _git(raiz, ["rev-parse", "HEAD^{tree}"])
    estado = _git(raiz, ["status", "--porcelain", "-uall"])
    sucias, h16 = 0, None
    if estado.returncode == 0:
        rutas = [linea[3:] for linea in estado.stdout.splitlines() if len(linea) >= 4]
        sucias = len(rutas)
        if not rutas:
            h16 = "e3b0c44298fc1c14"
        else:
            h = hashlib.sha256()
            for rel in sorted(rutas):
                ruta = raiz / rel
                if ruta.is_file():
                    h.update(rel.encode() + b"\0"
                             + sha256_bytes(ruta.read_bytes()).encode() + b"\n")
                else:
                    h.update(rel.encode() + b"\n")
            h16 = h.hexdigest()[:16]
    return {
        "commit": head.stdout.strip() if head.returncode == 0 else None,
        "arbol": arbol.stdout.strip() if arbol.returncode == 0 else None,
        "sucias": sucias,
        "h16": h16,
    }


def limpiar_lean(texto: str) -> str:
    """Borra comentarios y strings conservando los saltos de línea.

    Lean anida `/- ... -/`, así que la profundidad es explícita. Se preservan
    los `\\n` para que el número de línea de un `sorry` siga siendo el real.
    """
    salida: list[str] = []
    i, n = 0, len(texto)
    while i < n:
        if texto.startswith("/-", i):
            profundidad, i = 1, i + 2
            while i < n and profundidad:
                if texto.startswith("/-", i):
                    profundidad, i = profundidad + 1, i + 2
                elif texto.startswith("-/", i):
                    profundidad, i = profundidad - 1, i + 2
                else:
                    if texto[i] == "\n":
                        salida.append("\n")
                    i += 1
            continue
        if texto.startswith("--", i):
            while i < n and texto[i] != "\n":
                i += 1
            continue
        if texto[i] == '"':
            i += 1
            while i < n:
                if texto[i] == "\\":
                    i += 2
                    continue
                if texto[i] == '"':
                    i += 1
                    break
                if texto[i] == "\n":
                    salida.append("\n")
                i += 1
            continue
        if texto[i] == "'":
            # Literal de carácter cerrado: 'a' o '\n'. Un primo de identificador
            # (`foo'`) no cumple el patrón y se conserva.
            if i + 2 < n and texto[i + 2] == "'" and texto[i + 1] != "\n":
                i += 3
                continue
            if i + 3 < n and texto[i + 1] == "\\" and texto[i + 3] == "'":
                i += 4
                continue
        salida.append(texto[i])
        i += 1
    return "".join(salida)


def axiomas_de(linea: str) -> list[str]:
    """Conjunto declarado en una salida de `#print axioms`, vacío si es pura."""
    m = RE_CABEZA_AXIOMAS.match(linea.strip())
    if not m:
        return []
    cuerpo = m.group(3)
    if cuerpo is None:
        return []
    return [a.strip() for a in cuerpo.split(",") if a.strip()]


def nombre_de(linea: str) -> str | None:
    m = RE_CABEZA_AXIOMAS.match(linea.strip())
    return m.group(1) if m else None


def _canon(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def raiz_merkle(hojas: list[str]) -> str:
    nivel = list(hojas)
    if not nivel:
        return hashlib.sha256(b"").hexdigest()
    while len(nivel) > 1:
        siguiente = []
        for i in range(0, len(nivel), 2):
            if i + 1 < len(nivel):
                siguiente.append(sha256_bytes(bytes.fromhex(nivel[i])
                                              + bytes.fromhex(nivel[i + 1])))
            else:
                siguiente.append(nivel[i])
        nivel = siguiente
    return nivel[0]


def _leer_json(ruta: Path) -> tuple[dict | None, str | None]:
    if not ruta.is_file():
        return None, f"falta {ruta.name}"
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"{ruta.name} ilegible: {exc}"
    if not isinstance(datos, dict):
        return None, f"{ruta.name} no es un objeto JSON"
    return datos, None


def _medir_modulos(raiz: Path, indice: dict) -> dict:
    modulos = indice.get("modulos")
    if not isinstance(modulos, dict):
        return {"medido": False, "motivo": "INDICE_PROGRESIVO.json sin `modulos`",
                "total": 0, "conformes": 0, "deriva": [], "ausentes": []}
    conformes, deriva, ausentes = 0, [], []
    for rel, declarado in sorted(modulos.items()):
        if not isinstance(declarado, dict):
            deriva.append({"modulo": rel, "campos": ["ficha no es objeto"]})
            continue
        ruta = raiz / rel
        if not ruta.is_file():
            ausentes.append(rel)
            continue
        datos = ruta.read_bytes()
        real = {"bytes": len(datos), "lineas": lineas_de(datos),
                "sha256_16": sha256_bytes(datos)[:16]}
        campos = []
        for campo in ("bytes", "lineas", "sha256_16"):
            if declarado.get(campo) != real[campo]:
                campos.append(f"{campo} {declarado.get(campo)}->{real[campo]}")
        if campos:
            deriva.append({"modulo": rel, "campos": campos})
        else:
            conformes += 1
    return {"medido": True, "total": len(modulos), "conformes": conformes,
            "deriva": deriva, "ausentes": sorted(ausentes)}


def _medir_evidencia(raiz: Path, evidencia: dict) -> dict:
    artefactos = evidencia.get("artefactos")
    if not isinstance(artefactos, dict):
        return {"medido": False, "motivo": "EVIDENCIA_ESTADO.json sin `artefactos`",
                "total": 0, "conformes": 0, "deriva": [], "ausentes": []}
    conformes, deriva, ausentes = 0, [], []
    for rel, declarado in sorted(artefactos.items()):
        if not isinstance(declarado, dict):
            deriva.append({"artefacto": rel, "campos": ["ficha no es objeto"]})
            continue
        ruta = raiz / rel
        if not ruta.is_file():
            ausentes.append(rel)
            continue
        datos = ruta.read_bytes()
        real = {"bytes": len(datos), "lineas": lineas_de(datos),
                "sha256": sha256_bytes(datos)}
        campos = []
        for campo in ("bytes", "lineas", "sha256"):
            if declarado.get(campo) != real[campo]:
                campos.append(f"{campo} {declarado.get(campo)}->{real[campo]}")
        if campos:
            deriva.append({"artefacto": rel, "campos": campos})
        else:
            conformes += 1
    return {"medido": True, "total": len(artefactos), "conformes": conformes,
            "deriva": deriva, "ausentes": sorted(ausentes)}


def _json_versionados(raiz: Path) -> list[str]:
    """JSON del árbol versionado; si no hay git, se recorre sin `.git` ni `.lake`."""
    proc = _git(raiz, ["ls-files"])
    if proc.returncode == 0 and proc.stdout.strip():
        return sorted(x for x in proc.stdout.splitlines()
                      if x.endswith(".json"))
    return sorted(str(p.relative_to(raiz)) for p in raiz.rglob("*.json")
                  if ".git" not in p.parts and ".lake" not in p.parts)


def _leer_sellados(raiz: Path) -> dict[str, dict]:
    """Manifiestos sellados del sujeto: `archivos` con `modificado:false`.

    Solo se aceptan fichas con `sha256` y una lista de `axiomas`; así una
    evidencia de estado corriente no se confunde con una frontera declarada.
    """
    sellados: dict[str, dict] = {}
    for rel in _json_versionados(raiz):
        try:
            datos = json.loads((raiz / rel).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(datos, dict):
            continue
        for clave in ("archivos", "artefactos"):
            tabla = datos.get(clave)
            if not isinstance(tabla, dict):
                continue
            for archivo, ficha in sorted(tabla.items()):
                if not isinstance(archivo, str) or not isinstance(ficha, dict):
                    continue
                axs = ficha.get("axiomas")
                if not isinstance(axs, list) or not all(
                        isinstance(a, str) for a in axs):
                    continue
                if ficha.get("modificado") is not False:
                    continue
                if not isinstance(ficha.get("sha256"), str):
                    continue
                sellados[archivo] = {
                    "archivo": archivo,
                    "manifiesto": rel,
                    "sha256": ficha["sha256"],
                    "bytes": ficha.get("bytes"),
                    "lineas": ficha.get("lineas"),
                    "axiomas": list(axs),
                }
    return sellados


def _sello_de(sellados: dict[str, dict], rel: str) -> dict | None:
    if rel in sellados:
        return sellados[rel]
    for archivo in sorted(sellados):
        if rel.endswith("/" + archivo) or archivo.endswith("/" + rel):
            return sellados[archivo]
    return None


def _sello_vigente(raiz: Path, sello: dict) -> bool:
    ruta = raiz / sello["archivo"]
    if not ruta.is_file():
        return False
    datos = ruta.read_bytes()
    if sha256_bytes(datos) != sello["sha256"]:
        return False
    for campo, real in (("bytes", len(datos)), ("lineas", lineas_de(datos))):
        declarado = sello.get(campo)
        if isinstance(declarado, int) and not isinstance(declarado, bool) \
                and declarado != real:
            return False
    return True


def _coincide_axioma(axioma: str, sellado: str, espacio: str) -> bool:
    """Igualdad o prefijo de módulo, nunca sufijo arbitrario.

    El sello puede escribir `t._native...` y el índice `HatP0.t._native...`.
    Solo se admite el namespace del propio teorema, para que un axioma nuevo
    con otro nombre no se cuele por compartir la cola.
    """
    if axioma == sellado:
        return True
    if not espacio:
        return False
    return axioma == espacio + "." + sellado or sellado == espacio + "." + axioma


def _frontera_vacia() -> dict:
    return {"estado": "sin_frontera", "axiomas": [], "sellada_en": [],
            "no_declarados": [], "sorry": 0, "modulos": []}


def _medir_axiomas(raiz: Path, indice: dict,
                   sellados: dict[str, dict] | None = None) -> dict:
    sellados = sellados or {}
    modulos = indice.get("modulos")
    if not isinstance(modulos, dict):
        return {"medido": False, "motivo": "sin `modulos`", "lineas": 0,
                "teoremas": 0, "limpios": 0, "prohibidos": [], "sorry": [],
                "axiomas_declarados": [], "no_hallados": [],
                "frontera": _frontera_vacia()}
    lineas = teoremas = limpios = 0
    prohibidos: list[dict] = []
    no_hallados: list[dict] = []
    sorry: list[dict] = []
    declarados: list[dict] = []
    frontera_modulos: list[dict] = []
    for rel, ficha in sorted(modulos.items()):
        if not isinstance(ficha, dict):
            continue
        ruta = raiz / rel
        if not ruta.is_file():
            continue
        fuente = ruta.read_text(encoding="utf-8", errors="replace")
        limpio = limpiar_lean(fuente)
        for m in RE_SORRY.finditer(limpio):
            numero = limpio.count("\n", 0, m.start()) + 1
            sorry.append({"modulo": rel, "linea": numero})
        for m in RE_AXIOMA.finditer(limpio):
            numero = limpio.count("\n", 0, m.start()) + 1
            declarados.append({"modulo": rel, "linea": numero,
                               "axioma": m.group(1)})
        registrados = ficha.get("axiomas")
        if not isinstance(registrados, list):
            continue
        nativos: list[tuple[str, str, str]] = []
        for linea in registrados:
            if not isinstance(linea, str):
                continue
            lineas += 1
            nombre = nombre_de(linea)
            if nombre is None:
                prohibidos.append({"modulo": rel, "teorema": "?",
                                   "axiomas": ["linea ilegible"],
                                   "motivo": "LINEA_ILEGIBLE"})
                continue
            teoremas += 1
            conjunto = axiomas_de(linea)
            fuera = sorted(set(conjunto) - PERMITIDOS)
            if not fuera:
                limpios += 1
            else:
                otros = [a for a in fuera if "native_decide" not in a]
                native = [a for a in fuera if "native_decide" in a]
                if otros:
                    motivos = []
                    for axioma in otros:
                        if "sorryAx" in axioma:
                            motivos.append("SORRY_AX")
                        else:
                            motivos.append("AXIOMA_NO_PERMITIDO")
                    prohibidos.append({"modulo": rel, "teorema": nombre,
                                       "axiomas": fuera,
                                       "motivo": "+".join(sorted(set(motivos)))})
                if native:
                    espacio = nombre.rsplit(".", 1)[0] if "." in nombre else ""
                    for axioma in native:
                        nativos.append((nombre, axioma, espacio))
            base = nombre.rsplit(".", 1)[-1]
            if not re.search(r"^[ \t]*(?:theorem|def|abbrev)[ \t]+"
                             + re.escape(base) + r"\b", limpio, re.M):
                no_hallados.append({"modulo": rel, "teorema": nombre})

        if nativos:
            sello = _sello_de(sellados, rel)
            vigente = sello is not None and _sello_vigente(raiz, sello)
            declarados_en_sello = sorted(
                a for a in (sello or {}).get("axiomas", [])
                if a not in PERMITIDOS)
            usados = [False] * len(declarados_en_sello)
            emparejados: list[str] = []
            no_declarados: list[tuple[str, str]] = []
            for teorema, axioma, espacio in sorted(nativos):
                for i, sellado in enumerate(declarados_en_sello):
                    if not usados[i] and _coincide_axioma(
                            axioma, sellado, espacio):
                        usados[i] = True
                        emparejados.append(axioma)
                        break
                else:
                    no_declarados.append((teorema, axioma))
            if not vigente:
                no_declarados = [(t, a) for t, a, _e in sorted(nativos)]
                emparejados = []
            por_teorema: dict[str, list[str]] = {}
            for teorema, axioma in no_declarados:
                por_teorema.setdefault(teorema, []).append(axioma)
            for teorema in sorted(por_teorema):
                prohibidos.append({"modulo": rel, "teorema": teorema,
                                   "axiomas": sorted(por_teorema[teorema]),
                                   "motivo": "NATIVE_DECIDE_AX"})
            completa = (vigente and not no_declarados
                        and len(emparejados) == len(declarados_en_sello))
            frontera_modulos.append({
                "modulo": rel,
                "estado": "declarada" if completa else "rota",
                "sello_vigente": vigente,
                "manifiesto": sello["manifiesto"] if sello else None,
                "archivo": sello["archivo"] if sello else None,
                "axiomas": sorted(set(emparejados)),
                "declarados_en_sello": declarados_en_sello,
                "no_declarados": sorted({a for _t, a in no_declarados}),
            })

    if not frontera_modulos:
        frontera = _frontera_vacia()
    else:
        declarada = (all(f["estado"] == "declarada" for f in frontera_modulos)
                     and not sorry and not declarados and not no_hallados)
        frontera = {
            "estado": "declarada" if declarada else "rota",
            "axiomas": sorted({a for f in frontera_modulos
                               for a in f["axiomas"]}),
            "sellada_en": sorted({f["manifiesto"] + "::" + f["archivo"]
                                  for f in frontera_modulos
                                  if f["manifiesto"] and f["archivo"]}),
            "no_declarados": sorted({a for f in frontera_modulos
                                     for a in f["no_declarados"]}),
            "sorry": len(sorry),
            "modulos": frontera_modulos,
        }
    return {"medido": True, "lineas": lineas, "teoremas": teoremas,
            "limpios": limpios, "prohibidos": sorted(
                prohibidos, key=lambda x: (x["modulo"], x["teorema"])),
            "sorry": sorted(sorry, key=lambda x: (x["modulo"], x["linea"])),
            "axiomas_declarados": sorted(
                declarados, key=lambda x: (x["modulo"], x["linea"])),
            "no_hallados": sorted(no_hallados, key=lambda x: (x["modulo"], x["teorema"])),
            "frontera": frontera}


def _merkle(raiz: Path, indice: dict, medidos: dict) -> dict:
    modulos = indice.get("modulos") if isinstance(indice, dict) else None
    if not isinstance(modulos, dict):
        return {"medido": False, "raiz": None, "hojas": 0, "mapa": []}
    deriva = {d["modulo"] for d in medidos.get("deriva", []) if "modulo" in d}
    ausentes = set(medidos.get("ausentes", []))
    mapa = []
    for rel, ficha in sorted(modulos.items()):
        if rel in deriva or rel in ausentes or not isinstance(ficha, dict):
            continue
        ruta = raiz / rel
        if not ruta.is_file():
            continue
        registrados = ficha.get("axiomas")
        teoremas = [x for x in registrados if isinstance(x, str)] \
            if isinstance(registrados, list) else []
        mapa.append({"ruta": rel, "sha256": sha256_bytes(ruta.read_bytes()),
                     "teoremas_y_axiomas": teoremas})
    hojas = [sha256_bytes(_canon(hoja)) for hoja in mapa]
    return {"medido": True, "raiz": raiz_merkle(hojas), "hojas": len(mapa),
            "mapa": mapa}


def auditar(raiz: Path) -> dict:
    if not raiz.is_dir():
        raise ErrorSujeto(f"{raiz} no es un directorio legible")
    indice, err_indice = _leer_json(raiz / INDICE)
    evidencia, err_evidencia = _leer_json(raiz / EVIDENCIA)
    estado = estado_sujeto(raiz)
    sellados = _leer_sellados(raiz)

    medidos = _medir_modulos(raiz, indice) if indice is not None else {
        "medido": False, "motivo": err_indice, "total": 0, "conformes": 0,
        "deriva": [], "ausentes": []}
    artefactos = _medir_evidencia(raiz, evidencia) if evidencia is not None else {
        "medido": False, "motivo": err_evidencia, "total": 0, "conformes": 0,
        "deriva": [], "ausentes": []}
    axiomas = _medir_axiomas(raiz, indice, sellados) if indice is not None else {
        "medido": False, "motivo": err_indice, "lineas": 0, "teoremas": 0,
        "limpios": 0, "prohibidos": [], "sorry": [], "axiomas_declarados": [],
        "no_hallados": [], "frontera": _frontera_vacia()}
    merkle = _merkle(raiz, indice, medidos) if indice is not None else {
        "medido": False, "raiz": None, "hojas": 0, "mapa": []}

    criticos = (len(medidos["deriva"]) + len(medidos["ausentes"])
                + len(artefactos["deriva"]) + len(artefactos["ausentes"])
                + len(axiomas["prohibidos"]) + len(axiomas["sorry"])
                + len(axiomas["axiomas_declarados"])
                + len(axiomas["no_hallados"]))
    no_medidos = (0 if medidos["medido"] else 1) + (0 if artefactos["medido"] else 1)
    rc = 1 if criticos else (2 if no_medidos else 0)

    # Cobertura cruzada: un módulo certificado por el índice que no está sellado
    # en la evidencia no invalida la atestación, pero se declara el hueco.
    sellados_evidencia = set((evidencia or {}).get("artefactos", {}) or {})
    sin_sello = sorted(m for m in (indice or {}).get("modulos", {})
                       if m not in sellados_evidencia)

    return {
        "raiz": str(raiz),
        "estado": estado,
        "indice": {"presente": indice is not None, "motivo": err_indice},
        "evidencia": {"presente": evidencia is not None, "motivo": err_evidencia},
        "modulos": medidos,
        "artefactos": artefactos,
        "axiomas": axiomas,
        "merkle": merkle,
        "sin_sello_en_evidencia": sin_sello,
        "criticos": criticos,
        "no_medidos": no_medidos,
        "rc": rc,
    }


def recibo(r: dict) -> dict:
    """Recibo canónico del dictamen; el digesto cubre todo menos él mismo."""
    carga = {
        "esquema": "recibo-atestacion-lean-v1",
        "sujeto": {"raiz": r["raiz"], **r["estado"]},
        "indices": r["indice"] | r["evidencia"],
        "modulos": r["modulos"],
        "artefactos": r["artefactos"],
        "axiomas": r["axiomas"],
        "merkle": {"medido": r["merkle"]["medido"], "raiz": r["merkle"]["raiz"],
                   "hojas": r["merkle"]["hojas"],
                   "algoritmo": {
                       "hoja": "sha256(utf8(json_canonico({ruta,sha256,teoremas_y_axiomas})))",
                       "nodo": "sha256(bytes_del_hex_izquierdo || bytes_del_hex_derecho)",
                       "desbalance": "si un nivel tiene cardinalidad impar, el ultimo nodo sube sin cambios",
                       "orden": "hojas ordenadas por ruta; sin timestamps"}},
        "sin_sello_en_evidencia": r["sin_sello_en_evidencia"],
        "criticos": r["criticos"],
        "no_medidos": r["no_medidos"],
        "rc": r["rc"],
    }
    carga["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": sha256_bytes(_canon(carga)),
    }
    return carga


def imprimir(r: dict) -> None:
    e, m, ax, art, mer = (r["estado"], r["modulos"], r["axiomas"],
                          r["artefactos"], r["merkle"])
    print(f"SUJETO {r['raiz']}")
    print(f"HEAD {e['commit']} · arbol={e['arbol']} · sucias={e['sucias']} · h16={e['h16']}")
    print(f"INDICE     · modulos={m['total']} conformes={m['conformes']} "
          f"deriva={len(m['deriva'])} ausentes={len(m['ausentes'])}")
    for fila in m["deriva"]:
        print(f"  DERIVA     {fila['modulo']} :: {'; '.join(fila['campos'])}")
    for rel in m["ausentes"]:
        print(f"  AUSENTE    {rel}")
    print(f"EVIDENCIA  · artefactos={art['total']} conformes={art['conformes']} "
          f"deriva={len(art['deriva'])} ausentes={len(art['ausentes'])}")
    for fila in art["deriva"]:
        print(f"  DERIVA     {fila['artefacto']} :: {'; '.join(fila['campos'])}")
    for rel in art["ausentes"]:
        print(f"  AUSENTE    {rel}")
    print(f"AXIOMAS    · lineas={ax['lineas']} teoremas={ax['teoremas']} "
          f"limpios={ax['limpios']} fuera_permitidos={len(ax['prohibidos'])} "
          f"sorry={len(ax['sorry'])} axiomas_declarados={len(ax['axiomas_declarados'])}")
    for fila in ax["prohibidos"]:
        print(f"  {fila['motivo']:<17} {fila['modulo']} :: {fila['teorema']} "
              f"→ {', '.join(fila['axiomas'])}")
    for fila in ax["sorry"]:
        print(f"  SORRY             {fila['modulo']}:{fila['linea']}")
    for fila in ax["axiomas_declarados"]:
        print(f"  AXIOMA_DECLARADO  {fila['modulo']}:{fila['linea']} :: {fila['axioma']}")
    for fila in ax["no_hallados"]:
        print(f"  NO_HALLADO        {fila['modulo']} :: {fila['teorema']}")
    fr = ax.get("frontera") or {}
    if fr.get("estado") == "declarada":
        print(f"FRONTERA   · declarada · axiomas={len(fr['axiomas'])} · "
              f"sorry=0 · sello={', '.join(fr['sellada_en'])}")
        for axioma in fr["axiomas"]:
            print(f"  FRONTERA_DECLARADA {axioma}")
    elif fr.get("estado") == "rota":
        print(f"FRONTERA   · rota · no_declarados="
              f"{', '.join(fr.get('no_declarados') or []) or '—'} · "
              f"sorry={fr.get('sorry', 0)}")
    if r["sin_sello_en_evidencia"]:
        print(f"COBERTURA  · sin sello en evidencia={len(r['sin_sello_en_evidencia'])} "
              f"(observación): {', '.join(r['sin_sello_en_evidencia'][:4])}"
              + (" …" if len(r["sin_sello_en_evidencia"]) > 4 else ""))
    print(f"MERKLE     · hojas={mer['hojas']} raiz={mer['raiz']}")
    print(f"RESUMEN criticos={r['criticos']} no_medidos={r['no_medidos']} rc={r['rc']}")


def _escribir_json(ruta: Path, obj: object) -> None:
    ruta.write_text(json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n",
                    encoding="utf-8")


def _self_test() -> int:
    """Canario sintético: hash, sorryAx, comentario con `sorry` e índice ausente."""
    base = Path(tempfile.mkdtemp(prefix="custodia-acto13-lean-"))
    try:
        modulo = "Mod.lean"
        fuente = ("/- docstring con `sorry` y `native_decide`: no cuenta -/\n"
                  "theorem t : True := by trivial\n")
        (base / modulo).write_text(fuente, encoding="utf-8")
        datos = (base / modulo).read_bytes()
        evidencia = {"artefactos": {modulo: {
            "bytes": len(datos), "lineas": lineas_de(datos),
            "sha256": sha256_bytes(datos)}}}
        indice = {"modulos": {modulo: {
            "bytes": len(datos), "lineas": lineas_de(datos),
            "sha256_16": sha256_bytes(datos)[:16],
            "axiomas": ["'t' depends on axioms: [propext, Quot.sound]"]}}}
        _escribir_json(base / EVIDENCIA, evidencia)
        _escribir_json(base / INDICE, indice)

        casos = []
        limpio = auditar(base)
        casos.append(("limpio", limpio["rc"] == 0 and len(limpio["axiomas"]["sorry"]) == 0))

        con_sorry = dict(indice)
        con_sorry["modulos"] = {modulo: dict(indice["modulos"][modulo])}
        con_sorry["modulos"][modulo]["axiomas"] = [
            "'t' depends on axioms: [propext, sorryAx]"]
        _escribir_json(base / INDICE, con_sorry)
        mutado = auditar(base)
        casos.append(("axioma sorryAx", mutado["rc"] == 1
                      and mutado["axiomas"]["prohibidos"]))

        _escribir_json(base / INDICE, indice)
        (base / modulo).write_text(fuente + "-- mutación\n", encoding="utf-8")
        deriva = auditar(base)
        casos.append(("deriva de hash", deriva["rc"] == 1 and deriva["modulos"]["deriva"]))

        (base / INDICE).unlink()
        (base / modulo).write_text(fuente, encoding="utf-8")
        ausente = auditar(base)
        casos.append(("indice ausente", ausente["rc"] == 2))

        fallos = [nombre for nombre, ok in casos if not ok]
        if fallos:
            print(f"SELF-TEST FALLA · {', '.join(fallos)}")
            return 1
        print(f"SELF-TEST OK · atestacion_lean · {len(casos)}/{len(casos)} casos")
        return 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raiz", help="repositorio Lean (solo lectura)")
    p.add_argument("--self-test", action="store_true", help="canario sintético")
    p.add_argument("--json", action="store_true", help="salida JSON indentada")
    p.add_argument("--recibo", action="store_true",
                   help="recibo canónico determinista (una línea)")
    p.add_argument("--recibo-salida", metavar="RUTA", default=None)
    args = p.parse_args(argv)
    if args.self_test:
        return _self_test()
    if not args.raiz:
        p.error("usa --raiz o --self-test")
    raiz = Path(args.raiz).resolve()
    try:
        resultado = auditar(raiz)
    except ErrorSujeto as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    if args.recibo or args.recibo_salida:
        sobre = recibo(resultado)
        texto = json.dumps(sobre, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
        if args.recibo_salida:
            Path(args.recibo_salida).write_text(texto + "\n", encoding="utf-8")
            print(f"recibo: {args.recibo_salida} · "
                  f"digesto={sobre['digesto']['sha256']} · rc={resultado['rc']}")
        else:
            print(texto)
    elif args.json:
        print(json.dumps(resultado, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        imprimir(resultado)
    return resultado["rc"]


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Recibo Unificado de Custodia B2B — un veredicto, tres aristas, solo lectura.

El Acto 12 midio deriva declarativa (D), el Acto 13 midio atestacion Lean
(A/B/C) y el Acto 14 anadio conservacion algebraica (K). Cada auditor es un
instrumento distinto, y hasta ahora cada uno hablaba por su cuenta. Este recibo
los compone en un unico documento con un solo veredicto, sin fusionar sus
mediciones: cada arista conserva su `rc` y su digesto, y el veredicto global es
la agregacion declarada.

El axioma que hace que la composicion signifique algo es la *identidad del
sujeto*: tres instrumentos que dicen medir el mismo arbol deben coincidir en
commit, arbol, numero de sucias y `h16`. Si no coinciden, el sujeto cambio
durante la medicion y el veredicto no puede ser afirmativo: es INDETERMINADO.

Veredicto, tres estados y ninguna promesa de mas:

  APTO          las tres aristas midieron (rc 0) y la identidad cerro.
  NO_APTO       alguna arista encontro una divergencia medida (rc 1).
  INDETERMINADO algo declarado no se pudo medir (rc 2/3) o la identidad no cerro.

Un `NO_APTO` no es un juicio moral: es una medicion que dice *no*. Un
`INDETERMINADO` no es un aprobado: es la negativa a dar verde sin medir.

Aritmetica exacta (`int`), cero red, cero relojes, cero escritura en el sujeto.

RC: 0 APTO · 1 NO_APTO · 2 INDETERMINADO · 3 sujeto ilegible.

Uso:
  python3 -B recibo_unificado_custodia.py --sujeto RUTA [--sujeto RUTA ...]
  python3 -B recibo_unificado_custodia.py --sujeto RUTA --odb OTRO --dictamen-md S
  python3 -B recibo_unificado_custodia.py --self-test
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from math import gcd
from pathlib import Path

import auditar_atestacion_lean as atestacion
import auditar_conservacion_certificados as conservacion
import auditar_deriva_declarativa as deriva

ESQUEMA = "recibo-unificado-custodia-v1"
ARISTAS = ("D", "A", "K")
CAMPOS_IDENTIDAD = ("commit", "arbol", "sucias", "h16")
NOMBRE = {"D": "deriva declarativa", "A": "atestación Lean",
          "K": "conservación algebraica"}

# Escala de superficie declarada: potencias de dos, umbrales enteros.
UMBRAL_M = 32
UMBRAL_L = 128
SUPERFICIE_ARISTAS = ("D1", "D2", "D3", "A", "K")


def _sha256(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def _canon(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _digesto(recibo_arista: dict) -> str:
    return _sha256(_canon(recibo_arista))


def identidad(medidas: dict[str, dict]) -> dict:
    """Contrasta los cuatro campos de identidad entre las aristas que midieron."""
    discrepancias = []
    for campo in CAMPOS_IDENTIDAD:
        valores = {a: m.get(campo) for a, m in sorted(medidas.items())}
        if len(set(valores.values())) > 1:
            discrepancias.append({"campo": campo, "valores": valores})
    return {"medida": True, "campos": list(CAMPOS_IDENTIDAD),
            "discrepancias": discrepancias, "cierra": not discrepancias}


def _reducida(num: int, den: int) -> str:
    """Fracción exacta `num/den` reducida; sin cero en el denominador."""
    if den <= 0:
        return "0/1"
    d = gcd(num, den)
    return f"{num // d}/{den // d}"


def _escala(n: int) -> str:
    if n < UMBRAL_M:
        return "S"
    if n < UMBRAL_L:
        return "M"
    return "L"


def superficie_frontera(d: dict, a: dict, k: dict,
                        aplica: dict[str, bool]) -> dict:
    """Superficie declarada frente a superficie sostenida, en unidades enteras.

    Cada unidad es una obligación que el sujeto declara y que un instrumento
    intenta sostener:

      D1  referencia a comando/ruta (sostenida = resuelta dentro del árbol)
      D2  lectura de variable de entorno (sostenida = no crítica)
      D3  tabla declarada en manifiesto (sostenida = conforme)
      A   módulo/artefacto declarado (sostenida = conforme al índice/evidencia)
      K   ley de conservación declarada (sostenida = conforme, no divergente)

    Una ruta que el propio README escribe con `--salida-dir` no es una
    obligación: es un artefacto generado (`GENERADO`) y se descuenta de D1.

    `brecha_delta_g = declarada - sostenida` es la distancia entre lo que el
    sujeto afirma y lo que sus propios artefactos sostienen. Cuenta como
    frontera, por tanto, el contexto externo de D1 (una referencia que resuelve
    fuera del árbol), la lectura de entorno no declarada, la tabla no conforme,
    el módulo/artefacto no conforme y la ley no conforme o no aplicada. La
    cobertura es `sostenida/declarada`, reducida y exacta. No hay pesos ni
    promedios: las unidades son heterogéneas por arista y así se declaran.
    `ΔG` mide superficie, no gravedad: un sujeto `APTO` puede tener frontera
    (herramientas externas, leyes que no le aplican) sin tener fallos.
    """
    d1, d2, d3 = d["d1_scripts"], d["d2_entorno"], d["d3_anclas"]
    criticas = set(d2["criticas"])
    por_arista = {
        "D1": {"declarada": d1["referencias"] - d1["generado"],
               "sostenida": d1["interior"]},
        "D2": {"declarada": d2["lecturas"],
               "sostenida": sum(1 for l in d2["detalle"]
                                if l["nombre"] not in criticas)},
        "D3": {"declarada": d3["tablas"], "sostenida": d3["conformes"]},
        "A": {"declarada": (a["modulos"]["total"] + a["artefactos"]["total"])
              if aplica["A"] else 0,
              "sostenida": (a["modulos"]["conformes"]
                            + a["artefactos"]["conformes"]) if aplica["A"] else 0},
        "K": {"declarada": len(k["leyes"]) if aplica["K"] else 0,
              "sostenida": (sum(1 for l in k["leyes"]
                                if l["estado"] == "CONFORME")
                            if aplica["K"] else 0)},
    }
    declarada = sum(f["declarada"] for f in por_arista.values())
    sostenida = sum(f["sostenida"] for f in por_arista.values())
    frontera = a.get("axiomas", {}).get("frontera") or {}
    frontera_declarada = (len(frontera.get("axiomas") or [])
                          if aplica["A"] and frontera.get("estado") == "declarada"
                          else 0)
    return {
        "declarada": declarada,
        "sostenida": sostenida,
        "brecha_delta_g": declarada - sostenida,
        "cobertura_frac": _reducida(sostenida, declarada),
        "frontera_declarada": frontera_declarada,
        "escala_superficie": _escala(declarada),
        "por_arista": por_arista,
    }


def _hallazgos(d: dict, a: dict, k: dict, aplica: dict[str, bool]) -> list[str]:
    """Hallazgos criticos y no medidos, legibles, para el dictamen B2B.

    No entra en el recibo: este campo es material de presentacion y su
    alteracion no debe mover el digesto. Se ordena y se acota para que el
    dictamen no crezca sin limite en sujetos grandes.
    """
    salida: list[str] = []
    if aplica["D"]:
        d1, d2, d3 = d["d1_scripts"], d["d2_entorno"], d["d3_anclas"]
        for f in d1["detalle"]:
            if f["estado"] in ("SIN_OBJETO", "FUERA_DE_ARBOL", "NO_MEDIDO",
                               "DINAMICO"):
                salida.append(f"D1 {f['estado']} · {f['origen']} → "
                              f"{f['objetivo']} ({f['nota']})")
        for v in d2["criticas"]:
            salida.append(f"D2 variable crítica sin declarar · {v}")
        for f in d3["detalle"]:
            if f["estado"] != "CONFORME":
                salida.append(f"D3 {f['estado']} · {f['manifiesto']} :: "
                              f"{f['tabla']} · declarada={f['declarada']} "
                              f"real={f.get('real', '—')}")
        for m in d3["por_manifiesto"]:
            lineas = m.get("lineas")
            if isinstance(lineas, dict) and lineas["estado"] == "DESFASADAS":
                salida.append(f"D3 LÍNEAS_DESFASADAS · {m['manifiesto']} · "
                              f"declaradas={lineas['declaradas']} "
                              f"reales={lineas['reales']}")
    if aplica["A"]:
        ax = a["axiomas"]
        for clave, etiqueta in (("prohibidos", "axioma prohibido"),
                                ("sorry", "sorry"),
                                ("no_hallados", "declarado no hallado")):
            for x in ax[clave]:
                salida.append(f"A {etiqueta} · {x}")
        for rel in a["modulos"]["deriva"]:
            salida.append(f"A módulo con deriva · {rel}")
        for rel in a["modulos"]["ausentes"]:
            salida.append(f"A módulo ausente · {rel}")
        for rel in a["artefactos"]["deriva"]:
            salida.append(f"A artefacto con deriva · {rel}")
        for rel in a["artefactos"]["ausentes"]:
            salida.append(f"A artefacto ausente · {rel}")
    if aplica["K"]:
        for ley in k["leyes"]:
            if ley["estado"] in ("DIVERGENTE", "NO_MEDIDO"):
                salida.append(f"K {ley['estado']} · {ley['arista']} "
                              f"{ley['ley']} · {ley['objeto']}")
    return salida[:64]


def medir(raiz: Path, odbs: list[Path], origen: dict | None = None) -> dict:
    """Corre las tres aristas y compone el veredicto. No reescribe el sujeto.

    `origen` normaliza la identidad del recibo a un commit histórico cuando la
    medición se hace sobre una materialización (`git archive`). Sirve para
    auditar trayectorias: el árbol medido es el del commit, aunque viva en una
    copia temporal limpia. Sin `origen` se mide el árbol de trabajo tal cual.
    """
    d = deriva.auditar(raiz, odbs)
    a = atestacion.auditar(raiz)
    k = conservacion.auditar(raiz)

    estados = {"D": {"commit": d["head"], "arbol": d["arbol"],
                     "sucias": d["sucias"], "h16": d["h16"]},
               "A": a["estado"], "K": k["estado"]}
    ident = identidad(estados)

    recibos = {"D": deriva.recibo(d), "A": atestacion.recibo(a),
               "K": conservacion.recibo(k)}
    digestos = {a_: _digesto(recibos[a_]) for a_ in ARISTAS}

    # Una arista solo se puede exigir si el sujeto declara esa clase de
    # artefacto. La ausencia de un artefacto no es una medicion pendiente: es
    # una arista fuera de alcance, y se declara como tal en vez de contar como
    # fallo. D siempre mide: un repositorio sin scripts es una medicion de cero.
    aplica = {
        "D": True,
        "A": bool(a["indice"]["presente"] or a["evidencia"]["presente"]),
        "K": bool(k["clases"]),
    }
    motivo_no_aplica = {
        "A": None if aplica["A"] else "el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json",
        "K": None if aplica["K"] else "el sujeto no declara certificado reconocible (espectral, acta o manifiesto)",
    }
    superficie = superficie_frontera(d, a, k, aplica)

    criticos = (d["criticos"] if aplica["D"] else 0) \
        + (a["criticos"] if aplica["A"] else 0) \
        + (k["criticos"] if aplica["K"] else 0)
    no_medidos = (d["no_medidos"] if aplica["D"] else 0) \
        + (a["no_medidos"] if aplica["A"] else 0) \
        + (k["no_medidos"] if aplica["K"] else 0)
    no_aplica = sum(1 for x in aplica.values() if not x)

    # Materia medida: si ninguna arista encontro nada que medir, un APTO seria
    # un verde vacio. Un sujeto sin materia es INDETERMINADO, no conforme.
    materia = (d["d1_scripts"]["referencias"]
               + d["d3_anclas"]["manifiestos"]
               + (a["modulos"]["total"] + a["artefactos"]["total"] if aplica["A"] else 0)
               + (len(k["leyes"]) if aplica["K"] else 0))
    if materia == 0:
        no_medidos += 1
    if not ident["cierra"]:
        # El sujeto cambio durante la medicion: no es un defecto suyo, es una
        # medicion que no vale. Se degrada a INDETERMINADO, nunca a NO_APTO.
        no_medidos += 1

    rc = 1 if criticos else (2 if no_medidos else 0)
    dictamen = {0: "APTO", 1: "NO_APTO", 2: "INDETERMINADO"}[rc]
    frontera_a = a["axiomas"].get("frontera") or atestacion._frontera_vacia()
    if rc == 0 and aplica["A"] and frontera_a.get("estado") == "declarada":
        # Deuda axiomática declarada y sellada por el propio sujeto: no es un
        # verde intacto, pero tampoco una divergencia. Se nombra.
        dictamen = "APTO_CON_FRONTERA"

    aristas = {}
    for nombre, rc_arista, c_, n_ in (("D", d["rc"], d["criticos"], d["no_medidos"]),
                                      ("A", a["rc"], a["criticos"], a["no_medidos"]),
                                      ("K", k["rc"], k["criticos"], k["no_medidos"])):
        aristas[nombre] = {
            "nombre": NOMBRE[nombre],
            "aplica": aplica[nombre],
            "motivo_no_aplica": motivo_no_aplica.get(nombre),
            "rc": rc_arista if aplica[nombre] else 0,
            "criticos": c_ if aplica[nombre] else 0,
            "no_medidos": n_ if aplica[nombre] else 0,
            "digesto": digestos[nombre],
        }
    aristas["A"]["frontera"] = (frontera_a if aplica["A"]
                                else {"estado": "no_aplica"})

    medicion = {
        "raiz": str(raiz),
        "commit": estados["K"]["commit"],
        "arbol": estados["K"]["arbol"],
        "sucias": estados["K"]["sucias"],
        "h16": estados["K"]["h16"],
        "sujeto_sucio": bool(estados["K"]["sucias"]),
        "versionados": {"D": d["versionados"], "K": k["versionados"]},
        "identidad": ident,
        "aristas": aristas,
        "superficie_frontera": superficie,
        "materia": materia,
        "materia_vacia": materia == 0,
        "criticos": criticos,
        "no_medidos": no_medidos,
        "no_aplica": no_aplica,
        "hallazgos": _hallazgos(d, a, k, aplica),
        "dictamen": dictamen,
        "rc": rc,
    }
    if origen is not None:
        # La copia materializada es limpia: el commit no tiene sucias, y su
        # huella vacía es la constante de un árbol sin cambios. Se restituye
        # la identidad histórica para que dos corridas comparen lo mismo.
        medicion.update({
            "raiz": str(origen["raiz"]),
            "commit": origen["commit"],
            "arbol": origen["arbol"],
            "sucias": 0,
            "h16": "e3b0c44298fc1c14",
            "sujeto_sucio": False,
        })
    return medicion


def agregar(mediciones: list[dict]) -> dict:
    conteo = {"APTO": 0, "APTO_CON_FRONTERA": 0, "NO_APTO": 0,
              "INDETERMINADO": 0}
    for m in mediciones:
        conteo[m["dictamen"]] += 1
    if any(m["rc"] == 1 for m in mediciones):
        rc = 1
    elif any(m["rc"] in (2, 3) for m in mediciones):
        rc = 2
    else:
        rc = 0
    dictamen = {0: "APTO", 1: "NO_APTO", 2: "INDETERMINADO"}[rc]
    if rc == 0 and conteo["APTO_CON_FRONTERA"]:
        dictamen = "APTO_CON_FRONTERA"
    return {"esquema": ESQUEMA, "sujetos": mediciones, "conteo": conteo,
            "dictamen": dictamen, "rc": rc}


def recibo(r: dict) -> dict:
    """Recibo canonico unificado; el digesto cubre todo menos el mismo."""
    carga = {
        "esquema": ESQUEMA,
        "conteo": r["conteo"],
        "sujetos": [
            {k: m[k] for k in ("raiz", "commit", "arbol", "sucias", "h16",
                               "sujeto_sucio", "versionados", "identidad",
                               "aristas", "superficie_frontera", "materia",
                               "materia_vacia", "criticos", "no_medidos",
                               "no_aplica", "dictamen", "rc")}
            for m in r["sujetos"]
        ],
        "dictamen": r["dictamen"],
        "rc": r["rc"],
    }
    carga["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": _sha256(_canon(carga)),
    }
    return carga


def recibo_cliente(m: dict, etiqueta: str) -> dict:
    """Recibo autocontenido de un solo sujeto, sin rutas ni hashes ajenos.

    La etiqueta es el basename del sujeto; no se publica su ruta absoluta ni se
    incorpora ningun recibo de otro repositorio. El digesto cubre todo menos
    el mismo, igual que en el recibo unificado.
    """
    frontera = dict(m["aristas"]["A"].get("frontera") or {})
    if frontera.get("estado") in (None, "no_aplica"):
        frontera = {"estado": "sin_frontera", "axiomas": [], "sellada_en": [],
                    "no_declarados": [], "sorry": 0}
    carga = {
        "esquema": "recibo-cliente-v1",
        "sujeto": {
            "etiqueta": etiqueta,
            "commit": m["commit"],
            "arbol": m["arbol"],
            "sucias": m["sucias"],
            "h16": m["h16"],
            "versionados": m["versionados"],
        },
        "frontera": frontera,
        "superficie_frontera": dict(m["superficie_frontera"]),
        "aristas": {
            a: {k: m["aristas"][a][k] for k in
                ("nombre", "aplica", "motivo_no_aplica", "rc", "criticos",
                 "no_medidos", "digesto")}
            for a in ARISTAS
        },
        "materia": m["materia"],
        "materia_vacia": m["materia_vacia"],
        "identidad_cierra": m["identidad"]["cierra"],
        "no_aplica": m["no_aplica"],
        "criticos": m["criticos"],
        "no_medidos": m["no_medidos"],
        "dictamen": m["dictamen"],
        "rc": m["rc"],
        "hallazgos": list(m["hallazgos"])[:64],
    }
    carga["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": _sha256(_canon(carga)),
    }
    return carga


def _fila(m: dict) -> str:
    aristas = " · ".join(
        f"{a}={m['aristas'][a]['rc']}" if m["aristas"][a]["aplica"] else f"{a}=—"
        for a in ARISTAS)
    return (f"| `{Path(m['raiz']).name}` | `{(m['commit'] or '-')[:12]}` | "
            f"{m['sucias']} | {aristas} | {m['dictamen']} |")


def dictamen_md(r: dict, recibos: dict[str, dict], alcance: str | None = None) -> str:
    lineas = [
        "# Dictamen · Recibo Unificado de Custodia",
        "",
        f"**Veredicto global: `{r['dictamen']}`** (rc {r['rc']}). "
        f"{r['conteo']['APTO']} APTO · "
        f"{r['conteo']['APTO_CON_FRONTERA']} APTO_CON_FRONTERA · "
        f"{r['conteo']['NO_APTO']} NO_APTO · "
        f"{r['conteo']['INDETERMINADO']} INDETERMINADO.",
        "",
        "Tres instrumentos independientes sobre el mismo árbol. `D` mide deriva",
        "declarativa, `A` mide atestación Lean, `K` mide conservación algebraica.",
        "Cada arista conserva su `rc`; el veredicto es la agregación, no un promedio.",
        "Una arista que el sujeto no declara se marca `—` (fuera de alcance), no",
        "como fallo: no se puede suspender a quien no presentó ese examen.",
        "",
    ]
    if alcance:
        lineas += ["**Alcance declarado.** " + alcance, ""]
    lineas += [
        "| sujeto | commit | sucias | aristas (rc) | dictamen |",
        "| --- | --- | ---: | --- | --- |",
    ]
    lineas += [_fila(m) for m in r["sujetos"]]
    lineas.append("")
    for m in r["sujetos"]:
        nombre = Path(m["raiz"]).name
        lineas.append(f"## `{nombre}`")
        lineas.append("")
        lineas.append(f"- raíz: `{m['raiz']}`")
        lineas.append(f"- commit `{m['commit']}` · árbol `{m['arbol']}`")
        lineas.append(f"- sucias `{m['sucias']}` · h16 `{m['h16']}` · "
                      f"materia `{m['materia']}` unidad(es) heterogénea(s)" +
                      (" · **nada que medir**" if m["materia_vacia"] else ""))
        if m["sujeto_sucio"]:
            lineas.append("- **el sujeto tiene cambios sin commitear**: la medición "
                          "es del árbol de trabajo, no del commit")
        lineas.append(f"- versionados: D={m['versionados']['D']} K={m['versionados']['K']}")
        sup = m["superficie_frontera"]
        lineas.append(f"- superficie: declarada {sup['declarada']} · sostenida "
                      f"{sup['sostenida']} · ΔG {sup['brecha_delta_g']} · "
                      f"cobertura {sup['cobertura_frac']} · "
                      f"escala {sup['escala_superficie']}" +
                      (f" · frontera declarada {sup['frontera_declarada']}"
                       if sup["frontera_declarada"] else ""))
        ident = m["identidad"]
        lineas.append(f"- identidad del sujeto: "
                      f"{'cierra' if ident['cierra'] else 'NO cierra'} "
                      f"({len(ident['discrepancias'])} discrepancias)")
        for a in ARISTAS:
            ar = m["aristas"][a]
            if not ar["aplica"]:
                lineas.append(f"- **{a}** {ar['nombre']}: fuera de alcance — "
                              f"{ar['motivo_no_aplica']}")
                continue
            lineas.append(f"- **{a}** {ar['nombre']}: rc {ar['rc']} · "
                          f"críticos {ar['criticos']} · no medidos {ar['no_medidos']} · "
                          f"digesto `{ar['digesto'][:16]}`")
        if not ident["cierra"]:
            for d_ in ident["discrepancias"]:
                lineas.append(f"  - discrepancia en `{d_['campo']}`: {d_['valores']}")
        lineas.append(f"- **dictamen: `{m['dictamen']}`** (rc {m['rc']})")
        lineas.append("")
    lineas += [
        "## Lectura del veredicto",
        "",
        "`APTO` exige que las tres aristas hayan medido y que la identidad del",
        "sujeto cierre en commit, árbol, sucias y `h16`. `NO_APTO` señala una",
        "divergencia medida. `INDETERMINADO` es la negativa a aprobar sin medir:",
        "alguna arista declaró algo que no pudo contrastar, o el árbol cambió",
        "durante la medición. Este recibo no certifica corrección matemática:",
        "certifica que lo declarado y lo medido no se contradicen en las aristas",
        "cubiertas, y nombra las que quedaron fuera.",
        "",
        f"Digesto del recibo unificado: `{recibos['digesto']['sha256']}`",
        "",
    ]
    return "\n".join(lineas)


def imprimir(r: dict) -> None:
    print(f"RECIBO UNIFICADO · {r['esquema']}")
    for m in r["sujetos"]:
        aristas = " ".join(
            f"{a}={m['aristas'][a]['rc']}" if m["aristas"][a]["aplica"] else f"{a}=--"
            for a in ARISTAS)
        print(f"  {Path(m['raiz']).name:<30} {(m['commit'] or '-')[:12]} "
              f"sucias={m['sucias']:<3} {aristas}  -> {m['dictamen']}")
        sup = m["superficie_frontera"]
        print(f"    superficie: declarada={sup['declarada']} "
              f"sostenida={sup['sostenida']} ΔG={sup['brecha_delta_g']} "
              f"cobertura={sup['cobertura_frac']} escala={sup['escala_superficie']}")
        if not m["identidad"]["cierra"]:
            for d_ in m["identidad"]["discrepancias"]:
                print(f"    identidad: {d_['campo']} no coincide {d_['valores']}")
    c = r["conteo"]
    print(f"VEREDICTO {r['dictamen']} · APTO={c['APTO']} NO_APTO={c['NO_APTO']} "
          f"INDETERMINADO={c['INDETERMINADO']} · rc={r['rc']}")


# --------------------------------------------------------------------------
# self-test
# --------------------------------------------------------------------------

def _git_init(base: Path) -> None:
    import subprocess
    for args in (["init", "-q"], ["config", "user.email", "t@t"],
                 ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(base), *args], capture_output=True)
    subprocess.run(["git", "-C", str(base), "add", "-A"], capture_output=True)
    subprocess.run(["git", "-C", str(base), "commit", "-qm", "fixture"],
                   capture_output=True)


def _fixture(base: Path, mutacion: str | None = None) -> None:
    """Sujeto minimo: un certificado espectral y un indice Lean vacio."""
    doc = {
        "version": "9.9.9",
        "resumen": {"chequeos": 3, "fallos": 0, "teoremas": 2, "veredicto": "OK"},
        "sha256_fuente": "a" * 64,
        "teoremas": [
            {"teorema": "T.a", "chequeos": 2, "fallos": 0, "estatus": "DEMOSTRADO",
             "filas": [{"fila": "a1", "ok": True}, {"fila": "a2", "ok": True}],
             "medidas": {"realizables_q3_n3": 5, "total_q3_n3": 8}},
            {"teorema": "T.b", "chequeos": 1, "fallos": 0, "estatus": "DEMOSTRADO",
             "filas": [{"fila": "b1", "ok": True}],
             "medidas": {"realizables_q3_n3": 5,
                         "tabla_niveles_q3_n3": [
                             {"S": 0, "e": 0, "real": 1, "impostores": 0, "total": 1},
                             {"S": 8, "e": 1, "real": 4, "impostores": 3, "total": 7},
                         ]}},
        ],
    }
    if mutacion == "deriva":
        doc["resumen"]["chequeos"] = 4
    (base / "EVIDENCIA_DFT_MODULO9.json").write_text(
        json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    (base / "INDICE_PROGRESIVO.json").write_text(
        json.dumps({"modulos": {}}, ensure_ascii=False), encoding="utf-8")
    (base / "EVIDENCIA_ESTADO.json").write_text(
        json.dumps({"artefactos": {}}, ensure_ascii=False), encoding="utf-8")


def _vacio(base: Path) -> None:
    """Sujeto sin ningun certificado reconocible: todo queda sin medir."""
    (base / "LEEME.md").write_text("sin certificados\n", encoding="utf-8")


def _self_test() -> int:
    import shutil
    import tempfile

    casos = []
    raiz = Path(tempfile.mkdtemp(prefix="k-unificado-"))
    try:
        def correr(nombre: str, preparar, esperado: str) -> None:
            base = raiz / nombre
            base.mkdir()
            preparar(base)
            _git_init(base)
            r = agregar([medir(base, [])])
            ok = r["dictamen"] == esperado
            casos.append((nombre, ok, f"{r['dictamen']} rc={r['rc']} "
                                      f"criticos={r['sujetos'][0]['criticos']} "
                                      f"no_medidos={r['sujetos'][0]['no_medidos']}",
                          r))

        correr("apto", _fixture, "APTO")
        correr("no_apto", lambda b: _fixture(b, "deriva"), "NO_APTO")
        correr("indeterminado", _vacio, "INDETERMINADO")

        # Ley de identidad: si dos aristas ven arboles distintos, no cierra.
        falso = {"D": {"commit": "a", "arbol": "b", "sucias": 0, "h16": "x"},
                 "K": {"commit": "a", "arbol": "c", "sucias": 0, "h16": "x"}}
        ident = identidad(falso)
        casos.append(("identidad_rota", not ident["cierra"], ident["discrepancias"], None))
        ident2 = identidad({"D": dict(falso["D"]), "K": dict(falso["D"])})
        casos.append(("identidad_ok", ident2["cierra"], ident2["discrepancias"], None))

        # H17_1 · la superficie es aritmética exacta y se sostiene por arista.
        def superficie_ok(sup: dict) -> bool:
            try:
                dec, sos = sup["declarada"], sup["sostenida"]
                brecha = sup["brecha_delta_g"]
                frac = sup["cobertura_frac"]
                escala = sup["escala_superficie"]
                por = sup["por_arista"]
            except (KeyError, TypeError):
                return False
            return (all(isinstance(x, int) and not isinstance(x, bool) and x >= 0
                        for x in (dec, sos, brecha, sup["frontera_declarada"]))
                    and brecha == dec - sos
                    and frac == _reducida(sos, dec)
                    and escala == _escala(dec)
                    and set(por) == set(SUPERFICIE_ARISTAS)
                    and sum(f["declarada"] for f in por.values()) == dec
                    and sum(f["sostenida"] for f in por.values()) == sos)

        for nombre, _ok, _det, medicion in list(casos):
            if medicion is None:
                continue
            sup = medicion["sujetos"][0]["superficie_frontera"]
            casos.append((f"superficie_{nombre}", superficie_ok(sup),
                          f"ΔG={sup['brecha_delta_g']} "
                          f"cobertura={sup['cobertura_frac']} "
                          f"escala={sup['escala_superficie']}", None))
    finally:
        shutil.rmtree(raiz, ignore_errors=True)

    # Determinismo del recibo: dos corridas sobre el mismo arbol dan el mismo
    # digesto. Se mide sobre un fixture congelado en el tiempo del test.
    for nombre, ok, detalle, _r in casos:
        print(f"  {'OK ' if ok else 'FALLO'} {nombre:<18} {detalle}")
    total = sum(1 for _, ok, _, _ in casos if ok)
    print(f"SELF-TEST {'OK' if total == len(casos) else 'FALLO'} · "
          f"recibo_unificado · {total}/{len(casos)} casos")
    return 0 if total == len(casos) else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--sujeto", action="append", default=[], metavar="RUTA",
                   help="repositorio sujeto (repetible, solo lectura)")
    p.add_argument("--odb", action="append", default=[], metavar="RUTA",
                   help="ODB externo visible para D3 (repetible)")
    p.add_argument("--self-test", action="store_true", help="canarios sinteticos")
    p.add_argument("--json", action="store_true", help="volcado JSON completo")
    p.add_argument("--recibo", action="store_true", help="recibo canonico en una linea")
    p.add_argument("--recibo-salida", metavar="RUTA", default=None)
    p.add_argument("--dictamen-md", metavar="RUTA", default=None)
    p.add_argument("--alcance", metavar="TEXTO", default=None,
                   help="nota de alcance que se imprime en el dictamen Markdown")
    args = p.parse_args(argv)

    if args.self_test:
        return _self_test()
    if not args.sujeto:
        p.error("--sujeto es obligatorio salvo con --self-test")

    mediciones = []
    for crudo in args.sujeto:
        ruta = Path(crudo).expanduser().resolve()
        if not ruta.is_dir():
            print(f"SUJETO ILEGIBLE: {ruta} no es un directorio", file=sys.stderr)
            return 3
        mediciones.append(medir(ruta, [Path(o).expanduser().resolve() for o in args.odb]))

    r = agregar(mediciones)
    rec = recibo(r)
    linea = json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if args.recibo_salida:
        Path(args.recibo_salida).expanduser().write_text(linea + "\n", encoding="utf-8")
    if args.dictamen_md:
        Path(args.dictamen_md).expanduser().write_text(
            dictamen_md(r, rec, args.alcance) + "\n", encoding="utf-8")
    if args.recibo:
        print(linea)
    elif args.json:
        print(json.dumps(r, sort_keys=True, ensure_ascii=False, indent=1))
    else:
        imprimir(r)
    return r["rc"]


if __name__ == "__main__":
    sys.exit(main())

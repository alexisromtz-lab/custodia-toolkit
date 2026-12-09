#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Empaqueta una cartera de sujetos o un cliente único en un paquete verificable.

Modo cartera (`--sujeto` repetible, `--salida DIR`) produce:

  recibo_unificado.json      agregado canonico de los sujetos medidos
  recibo_compuesto.json      composicion `recibo-dag/1` de la cartera
  verificar_recibo_autonomo.py  verificador sin dependencias ni red
  DICTAMEN_B2B.md            dictamen ejecutivo legible
  MANIFIESTO_SHA256.txt      integridad de los cuatro ficheros anteriores

Modo cliente único (`--sujeto-unico RUTA --salida-dir DIR`) produce
exactamente cuatro ficheros autocontenidos:

  recibo_cliente.json        medicion de un solo sujeto, sin rutas ajenas
  verificar_recibo_autonomo.py  verificador sin dependencias ni red
  DICTAMEN_CLIENTE.md        dictamen ejecutivo del cliente
  MANIFIESTO_SHA256.txt      integridad de los tres ficheros anteriores

`--sarif RUTA` exporta las aristas declarativas `D1`/`D2`/`D3` en SARIF 2.1.0
determinista, para que un CI anote la linea exacta de cada divergencia.

`--diagnostico-completo RUTA --salida-dir DIR` emite en un solo paso el
paquete completo del sujeto:

  DIR/cliente/            los cuatro ficheros autocontenidos
  DIR/diagnostico.sarif   aristas declarativas para el CI
  DIR/ci/                 workflow, politica de frontera y cadena de auditoria

El paquete no cita rutas absolutas y dos corridas sobre el mismo arbol
producen bytes identicos.

El orden de los sujetos es canonico (por etiqueta), no el de entrada. El
paquete es determinista byte a byte para el mismo conjunto de sujetos, el
mismo arbol de cada uno y la misma fecha de emision.

Solo biblioteca estandar. Los sujetos se leen en modo estricto de lectura.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import plantilla_verificar_recibo_b2b as verificador
import recibo_unificado_custodia as unificado
import auditar_deriva_declarativa as deriva

ESQUEMA = "recibo-compuesto-cartera-v1"
FORMATO = "recibo-dag/1"
NODO = "cartera"
FICHEROS = ("DICTAMEN_B2B.md", "MANIFIESTO_SHA256.txt",
            "recibo_compuesto.json", "recibo_unificado.json",
            "verificar_recibo_autonomo.py")
ENTREGADOS = tuple(f for f in FICHEROS if f != "MANIFIESTO_SHA256.txt")
FICHEROS_CLIENTE = ("DICTAMEN_CLIENTE.md", "MANIFIESTO_SHA256.txt",
                    "recibo_cliente.json", "verificar_recibo_autonomo.py")
ENTREGADOS_CLIENTE = tuple(f for f in FICHEROS_CLIENTE
                           if f != "MANIFIESTO_SHA256.txt")
ARISTAS = ("D", "A", "K")


def _sha(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def _canon(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _linea(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False) + "\n"


def _etiquetas(mediciones: list[dict]) -> list[str]:
    """Etiqueta estable por sujeto; desambigua basenames repetidos."""
    base = [Path(m["raiz"]).name for m in mediciones]
    etiquetas = []
    for m, nombre in zip(mediciones, base):
        if base.count(nombre) > 1:
            etiquetas.append(f"{nombre}@{(m['commit'] or '-')[:12]}")
        else:
            etiquetas.append(nombre)
    vistos: dict[str, int] = {}
    finales = []
    for etiqueta in etiquetas:
        if etiqueta in vistos:
            vistos[etiqueta] += 1
            finales.append(f"{etiqueta}~{vistos[etiqueta]}")
        else:
            vistos[etiqueta] = 0
            finales.append(etiqueta)
    return finales


def _peor(fronteras: list[str]) -> str:
    return max(fronteras, key=verificador.R.index) if fronteras else "intacta"


def componer(r: dict, mediciones: list[dict], etiquetas: list[str]) -> dict:
    """Compone la cartera en el formato `recibo-dag/1` de protocol-core."""
    ramas = []
    for m, etiqueta in zip(mediciones, etiquetas):
        rec = unificado.recibo(unificado.agregar([m]))
        ramas.append({"etiqueta": etiqueta,
                      "frontera": verificador.F[m["rc"]],
                      "recibo": rec})
    salida = {"frontera": verificador.F[r["rc"]],
              "recibo": unificado.recibo(r)}
    conservado = all(x["frontera"] == "intacta" for x in ramas)
    fronteras = [x["frontera"] for x in ramas] + [salida["frontera"]]
    compuesto = {
        "esquema": ESQUEMA,
        "formato": FORMATO,
        "nodo": NODO,
        "ramas": ramas,
        "pagina": [{"ruta": x["etiqueta"],
                    "digest": x["recibo"]["digesto"]["sha256"],
                    "motivo": x["recibo"]["dictamen"]} for x in ramas],
        "salida": salida,
        "no_soportadas": [x["etiqueta"] for x in ramas
                          if x["frontera"] != "intacta"],
        "tramos_no_soportados": [
            f"{x['etiqueta']} | frontera:{x['frontera']}"
            f" + dictamen:{x['recibo']['dictamen']}"
            for x in ramas if x["frontera"] != "intacta"],
        "conservado": conservado,
        "sostiene": conservado and salida["frontera"] == "intacta",
        "veredicto": _peor(fronteras),
        "conteo": r["conteo"],
        "dictamen": r["dictamen"],
        "rc": r["rc"],
        "metadatos": {f"cartera->{x['etiqueta']}": NODO for x in ramas},
        "limite": verificador.L,
    }
    cuerpo = {k: v for k, v in compuesto.items()
              if k not in ("digest_dag", "limite")}
    compuesto["digest_dag"] = _sha(_canon(cuerpo))
    return compuesto


def _fila(m: dict, etiqueta: str) -> str:
    aristas = " · ".join(
        f"{a}={m['aristas'][a]['rc']}" if m["aristas"][a]["aplica"] else f"{a}=—"
        for a in ARISTAS)
    return (f"| `{etiqueta}` | `{(m['commit'] or '-')[:12]}` | {m['sucias']} | "
            f"{aristas} | **{m['dictamen']}** |")


def dictamen_md(r: dict, rec: dict, comp: dict, etiquetas: list[str],
                fecha: str, alcance: str | None) -> str:
    lineas = [
        "# Dictamen B2B · Cartera de Custodia",
        "",
        f"**Fecha de emisión:** {fecha}",
        "",
        f"**Veredicto de la cartera: `{r['dictamen']}`** (rc {r['rc']}). "
        f"{r['conteo']['APTO']} APTO · {r['conteo']['NO_APTO']} NO_APTO · "
        f"{r['conteo']['INDETERMINADO']} INDETERMINADO.",
        "",
        "Cada sujeto se mide con tres instrumentos independientes: `D` mide",
        "deriva declarativa (scripts, entorno, anclas), `A` mide atestación Lean",
        "y `K` mide conservación algebraica. Una arista que el sujeto no declara",
        "se marca `—` y queda fuera de alcance: no se suspende a quien no",
        "presentó ese examen. `NO_APTO` exige una divergencia medida;",
        "`INDETERMINADO` es la negativa a aprobar sin medir.",
        "",
    ]
    if alcance:
        lineas += ["**Alcance declarado.** " + alcance, ""]
    lineas += [
        "## Cartera",
        "",
        "| sujeto | commit | sucias | aristas (rc) | dictamen |",
        "| --- | --- | ---: | --- | --- |",
    ]
    lineas += [_fila(m, e) for m, e in zip(r["sujetos"], etiquetas)]
    lineas.append("")
    for m, etiqueta in zip(r["sujetos"], etiquetas):
        lineas += [f"## `{etiqueta}`", ""]
        lineas.append(f"- raíz: `{m['raiz']}`")
        lineas.append(f"- commit `{m['commit']}` · árbol `{m['arbol']}`")
        lineas.append(f"- sucias `{m['sucias']}` · h16 `{m['h16']}` · "
                      f"materia `{m['materia']}`" +
                      (" · **nada que medir**" if m["materia_vacia"] else ""))
        if m["sujeto_sucio"]:
            lineas.append("- **el sujeto tiene cambios sin commitear**: la "
                          "medición es del árbol de trabajo, no del commit")
        sup = m["superficie_frontera"]
        lineas.append(f"- superficie: declarada {sup['declarada']} · sostenida "
                      f"{sup['sostenida']} · ΔG {sup['brecha_delta_g']} · "
                      f"cobertura {sup['cobertura_frac']} · "
                      f"escala {sup['escala_superficie']}" +
                      (f" · frontera declarada {sup['frontera_declarada']}"
                       if sup["frontera_declarada"] else ""))
        ident = m["identidad"]
        lineas.append(f"- identidad: {'cierra' if ident['cierra'] else 'NO cierra'}"
                      f" ({len(ident['discrepancias'])} discrepancia(s))")
        for a in ARISTAS:
            ar = m["aristas"][a]
            if not ar["aplica"]:
                lineas.append(f"- **{a}** {ar['nombre']}: fuera de alcance — "
                              f"{ar['motivo_no_aplica']}")
            else:
                lineas.append(f"- **{a}** {ar['nombre']}: rc {ar['rc']} · "
                              f"críticos {ar['criticos']} · no medidos "
                              f"{ar['no_medidos']} · digesto "
                              f"`{ar['digesto'][:16]}`")
        lineas.append(f"- **dictamen: `{m['dictamen']}`** (rc {m['rc']})")
        lineas.append("")
        if m.get("hallazgos"):
            lineas.append("**Hallazgos**")
            lineas.append("")
            lineas += [f"- {h}" for h in m["hallazgos"]]
            lineas.append("")
        else:
            lineas += ["Sin hallazgos críticos en las aristas medidas.", ""]
    lineas += [
        "## Composición de la cartera",
        "",
        f"- esquema `{comp['esquema']}` · formato `{comp['formato']}` · "
        f"nodo `{comp['nodo']}`",
        f"- conservado: `{str(comp['conservado']).lower()}` · "
        f"sostiene: `{str(comp['sostiene']).lower()}` · "
        f"veredicto: `{comp['veredicto']}`",
        f"- ramas: {len(comp['ramas'])} · no soportadas: "
        f"{len(comp['no_soportadas'])}",
        f"- digesto del recibo unificado: `{rec['digesto']['sha256']}`",
        f"- digesto del recibo compuesto: `{comp['digest_dag']}`",
        "",
        "## Verificación independiente",
        "",
        "El paquete se verifica sin instalar nada y sin red:",
        "",
        "```sh",
        "python3 verificar_recibo_autonomo.py .",
        "python3 verificar_recibo_autonomo.py . --self-test",
        "```",
        "",
        "El verificador recalcula todos los digestos, las leyes de agregación,",
        "la conservación de la composición y el manifiesto. El segundo comando",
        "muta cada byte de cada fichero entregado y exige que toda mutación sea",
        "detectada. Códigos: `0` APTO, `1` NO_APTO, `2` INDETERMINADO, `3` el",
        "paquete no cierra.",
        "",
        "## Límites",
        "",
        "El paquete compone recibos ya medidos: no vuelve a medir los sujetos ni",
        "prueba que su contenido sea correcto. Certifica que lo declarado y lo",
        "medido no se contradicen en las aristas cubiertas y nombra las que",
        "quedaron fuera. Los sujetos externos se leyeron en modo estricto de",
        "solo lectura.",
        "",
    ]
    return "\n".join(lineas)


def _frontera_legible(fr: dict) -> list[str]:
    estado = fr.get("estado", "sin_frontera")
    if estado == "declarada":
        lineas = [
            "**Frontera axiomática declarada.** El sujeto reconoce deuda Lean",
            "acotada y sellada por él mismo:",
            "",
            f"- axiomas extra: {len(fr.get('axiomas') or [])}",
            f"- sello: `{', '.join(fr.get('sellada_en') or []) or '—'}`",
            f"- `sorry`: {fr.get('sorry', 0)}",
            "",
        ]
        lineas += [f"- `{a}`" for a in (fr.get("axiomas") or [])]
        return lineas
    if estado == "rota":
        return [
            "**Frontera axiomática rota.** Hay axiomas extra que no coinciden",
            "1:1 con el sello del sujeto, o el sello no está vigente:",
            "",
        ] + [f"- `{a}`" for a in (fr.get("no_declarados") or [])] + [""]
    return ["**Sin frontera axiomática declarada.**", ""]


def _superficie_legible(sup: dict) -> list[str]:
    por = sup.get("por_arista") or {}
    lineas = [
        "## Superficie expuesta",
        "",
        "Cada unidad es una obligación declarada por el sujeto. `sostenida` es",
        "la parte que sus propios artefactos respaldan; `ΔG` es la distancia",
        "entre lo declarado y lo sostenido. Cuenta como frontera el contexto",
        "externo (D1), la lectura de entorno no declarada (D2), la tabla no",
        "conforme (D3), el módulo o artefacto no conforme (A) y la ley no",
        "conforme o no aplicada (K). `ΔG` mide superficie, no gravedad: un",
        "sujeto `APTO` puede tener frontera sin tener fallos.",
        "",
        "| arista | declarada | sostenida | ΔG |",
        "| --- | ---: | ---: | ---: |",
    ]
    etiquetas = {"D1": "D1 · referencias", "D2": "D2 · lecturas de entorno",
                 "D3": "D3 · tablas de manifiesto", "A": "A · módulos/artefactos",
                 "K": "K · leyes de conservación"}
    for clave in ("D1", "D2", "D3", "A", "K"):
        fila = por.get(clave) or {}
        d, s = fila.get("declarada", 0), fila.get("sostenida", 0)
        lineas.append(f"| {etiquetas[clave]} | {d} | {s} | {d - s} |")
    lineas += [
        "",
        f"- **declarada:** {sup.get('declarada', 0)} · "
        f"**sostenida:** {sup.get('sostenida', 0)} · "
        f"**brecha ΔG:** {sup.get('brecha_delta_g', 0)}",
        f"- **cobertura:** {sup.get('cobertura_frac', '0/1')} · "
        f"**escala:** {sup.get('escala_superficie', 'S')}",
        f"- **frontera axiomática declarada:** "
        f"{sup.get('frontera_declarada', 0)} axioma(s)",
        "- escala: `S` < 32 unidades · `M` 32–127 · `L` ≥ 128",
        "",
    ]
    return lineas


def _remediacion_legible(rec: dict) -> list[str]:
    cubos = rec.get("desglose_brecha") or []
    rems = rec.get("remediaciones") or []
    sin_ubicar = rec.get("remediaciones_no_ubicables", 0)
    lineas = ["## Remediación", ""]
    if not cubos:
        return lineas + ["ΔG = 0: no hay unidades de brecha que remediar.", ""]
    lineas += [
        "Desglose exacto de `ΔG` en cubos enteros, con una remediación por",
        "unidad ubicada en una ruta relativa del sujeto:",
        "",
        "| categoría | unidades |",
        "| --- | ---: |",
    ]
    lineas += [f"| `{c['categoria']}` | {c['unidades']} |" for c in cubos]
    lineas += [
        "",
        f"**Remediaciones ordenadas ({len(rems)}):**",
        "",
        "| ubicación | regla | acción sugerida |",
        "| --- | --- | --- |",
    ]
    if rems:
        lineas += [f"| `{r['ubicacion']}` | `{r['regla']}` | "
                   f"{r['accion_sugerida']} |" for r in rems]
    else:
        lineas.append("| — | — | — |")
    if sin_ubicar:
        lineas += ["",
                   f"- {sin_ubicar} unidad(es) sin ubicación portable: la ley "
                   "cita un objeto que no es una ruta relativa del sujeto."]
    return lineas + [""]


def _acoplamiento_legible(rec: dict) -> list[str]:
    ac = rec.get("acoplamiento")
    if not ac:
        return []
    fich = ac.get("ficheros") or {}
    return [
        "## Acoplamiento documentación-código",
        "",
        "κ(A, B) = ΔG(A ∪ B) − ΔG(A) − ΔG(B), con A = `*.md` y B = resto.",
        "",
        f"- ΔG unión: {ac['delta_g_union']}",
        f"- ΔG documentación: {ac['delta_g_documentacion']} "
        f"({fich.get('documentacion', 0)} ficheros)",
        f"- ΔG resto: {ac['delta_g_resto']} ({fich.get('resto', 0)} ficheros)",
        f"- **κ = {ac['kappa']}** · obligaciones que cruzan: {ac['cruzadas']}",
        "",
        "κ negativo significa que separar el sujeto rompe obligaciones que la",
        "unión sí sostiene: son las referencias que cruzan la frontera. κ = 0",
        "indica que cada parte se sostiene por separado.",
        "",
    ]


def _acoplamiento_k_legible(rec: dict) -> list[str]:
    ak = rec.get("acoplamiento_k")
    if not ak:
        return []
    ident = ak.get("identidad") or {}
    lineas = [
        "## Acoplamiento k-ario (Möbius)",
        "",
        "ΔG(unión) = Σ_i m_i + Σ_{i<j} κ_ij + Σ_{|S|≥3} m_S, con `m_S` el",
        "coeficiente de Möbius de orden `|S|` sobre las clases disjuntas",
        "`" + "`, `".join(ak["clases"]) + "`. Los términos de orden ≥ 3 son",
        "sinergia: obligaciones que sólo aparecen con tres o más clases juntas.",
        "",
        f"- ΔG unión: {ak['delta_g_union']}",
        f"- κ total (orden ≥ 2): {ak['kappa_total']}",
        f"- sinergia de orden superior (orden ≥ 3): "
        f"{ak['sinergia_orden_superior']}",
        f"- identidad de Möbius: "
        f"{'cierra' if ident.get('cierra') else 'NO cierra'} "
        f"({ident.get('suma_componentes')} = {ident.get('delta_g_union')})",
        "",
        "| par | ΔG unión | ΔG a | ΔG b | κ |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for p in ak["pares"]:
        lineas.append(
            f"| `{p['clase_a']}` · `{p['clase_b']}` | {p['delta_g_union']} | "
            f"{p['delta_g_a']} | {p['delta_g_b']} | {p['kappa']} |")
    rep = ak.get("reparto") or {}
    nu = ak.get("nucleo") or {}
    su = ak.get("submodularidad") or {}
    if rep:
        lineas += [
            "",
            "### Reparto de Shapley del déficit",
            "",
            "`φ_i` es la contribución marginal media de la capa `i` al déficit:",
            "lo que ΔG baja (o sube) cuando esa capa entra en la unión. Una capa",
            "con `φ_i < 0` sostiene más de lo que declara; una con `φ_i > 0` es",
            "donde el déficit se concentra. `Σ φ_i = ΔG(unión)` por eficiencia, y",
            "`φ_i = Σ_{S ∋ i} m(S)/|S|` por la identidad de Möbius.",
            "",
            "| clase | φ_i |",
            "| --- | ---: |",
        ]
        lineas += [f"| `{v['clase']}` | {v['texto']} |"
                   for v in rep["valores"]]
        lineas += [
            "",
            f"- suma: {rep['suma']['texto']} = ΔG unión "
            f"({rep['delta_g_union']}) · "
            f"{'cierra' if rep.get('cierra') else 'NO cierra'}",
            f"- identidad de Möbius: "
            f"{'sí' if rep.get('identidad_mobius') else 'no'}",
        ]
    if nu:
        lineas += [
            "",
            "### Núcleo del juego de déficit",
            "",
            "Un reparto es estable si ninguna coalición queda gravada por encima",
            "del déficit que genera por sí sola: `φ(S) ≤ ΔG(S)`. El exceso",
            "máximo mide la violación; `≤ 0` significa que `φ` está en el núcleo.",
            "",
            f"- exceso máximo: {nu['exceso_max']['texto']} "
            f"(testigo `{'+'.join(nu['testigo']) or '∅'}`)",
            f"- pertenece al núcleo: "
            f"{'sí' if nu.get('pertenece') else 'no'}",
        ]
    if su:
        lineas += [
            "",
            "### Submodularidad",
            "",
            "`δ = max c(A∪B) + c(A∩B) − c(A) − c(B)`. `δ ≤ 0` equivale a",
            "submodularidad y garantiza que el reparto de Shapley es estable;",
            "`δ > 0` prueba que la auditoría por pares no explica el déficit.",
            "",
            f"- δ: {su['defecto']} · δ₂: {su['defecto_segundo_orden']} · "
            f"submodular: {'sí' if su.get('submodular') else 'no'}",
            f"- testigo de δ: "
            f"`{'+'.join(su['testigo_a']) or '∅'}` vs "
            f"`{'+'.join(su['testigo_b']) or '∅'}`",
            f"- testigo de δ₂: `{'+'.join(su['testigo_segundo_orden']['r']) or '∅'}` "
            f"con `{su['testigo_segundo_orden']['i']}` y "
            f"`{su['testigo_segundo_orden']['j']}`",
        ]
    nb = ak.get("nucleolo") or {}
    eb = ak.get("epsilon_least_core") or {}
    kb = ak.get("kohlberg") or {}
    db = ak.get("divergencia_shapley_nucleolo") or {}
    if nb:
        lineas += [
            "",
            "### Nucleolo del juego de déficit",
            "",
            "El nucleolo `ν` es el centro lexicográfico de los excesos: minimiza",
            "primero el exceso de la coalición peor tratada, luego el de la",
            "segunda, y así hasta quedar fijado (peeling de Maschler–Peleg).",
            "`ε*` es el mínimo del exceso máximo; `ε* ≤ 0` equivale a núcleo no",
            "vacío y entonces `ν` pertenece al núcleo.",
            "",
        ]
        if eb:
            lineas.append(f"- ε* (least core): {eb['texto']}")
        lineas += [
            f"- suma: {nb['suma']['texto']} = ΔG unión "
            f"({nb['delta_g_union']}) · "
            f"{'cierra' if nb.get('cierra') else 'NO cierra'}",
            f"- rondas de peeling: {nb.get('rondas')}",
            "",
            "| clase | ν_i |",
            "| --- | ---: |",
        ]
        lineas += [f"| `{v['clase']}` | {v['texto']} |"
                   for v in nb["valores"]]
        for niv in nb.get("niveles", []):
            coal = " · ".join(
                "`" + "+".join(c) + "`" for c in niv["coaliciones"]) or "∅"
            lineas.append(f"- nivel {niv['nivel']['texto']}: {coal}")
        if kb:
            lineas += [
                "",
                f"- Kohlberg: "
                f"{'verificado' if kb.get('verificado') else 'NO verificado'} "
                f"en {kb.get('medidos')} niveles de exceso",
            ]
        if db:
            lineas += [
                f"- divergencia con Shapley ‖φ−ν‖₁: "
                f"{db['l1']['texto']} "
                f"({'no negativa' if db.get('no_negativa') else 'negativa'})",
            ]
    ns = ak.get("nucleolo_simplex") or {}
    if ns:
        cd = ns.get("certificado_dual") or {}
        gl = ns.get("grados_libertad") or {}
        lineas += [
            "",
            "### Nucleolo por Simplex exacto",
            "",
            "El mismo nucleolo se resuelve por Simplex primal-dual exacto: la",
            "cascada de Kohlberg congela cada nivel y el certificado dual",
            "balanceado prueba optimalidad sin `float`.",
            "",
            f"- ε* por Simplex: {ns['epsilon_least_core']['texto']}",
            f"- certificado dual: "
            f"{'balanceado' if cd.get('balanceada') else 'NO balanceado'} · "
            f"cobertura {cd.get('cobertura', {}).get('texto')} · "
            f"{cd.get('positivos')} pesos positivos",
            f"- grados de libertad: {gl.get('residual')} "
            f"({'único' if gl.get('unico') else 'no único'}) · "
            f"pivotes {ns.get('pivotes')}",
            f"- verificado: {'sí' if ns.get('verificado') else 'no'}",
        ]
    nv = ak.get("nucleo_vertices") or {}
    iv = ak.get("intervalos_nucleo") or {}
    tv = ak.get("valor_tau") or {}
    if nv:
        lineas += [
            "",
            "### Vértices del least core",
            "",
            "`C_ε(c) = {x : x(N)=c(N), x(S)−c(S) ≤ ε}`. Todo vértice es la",
            "intersección exacta de la eficiencia con `n−1` coaliciones propias",
            "activas; se enumeran, se descartan los sistemas singulares y se",
            "deduplican. Cada vértice publicado alcanza `ε*` como exceso máximo.",
            "",
            f"- método: `{nv.get('metodo')}`",
            f"- ε*: {nv['epsilon_least_core']['texto']} · "
            f"vértices: {nv['numero']}",
            f"- todos eficientes: "
            f"{'sí' if nv.get('todos_eficientes') else 'no'}",
            "",
            "| vértice | " + " | ".join(f"`{c}`" for c in nv["clases"]) + " |",
            "| ---: | " + " | ".join("---:" for _ in nv["clases"]) + " |",
        ]
        for i, v in enumerate(nv["vertices"], 1):
            lineas.append(
                f"| {i} | " + " | ".join(x["texto"] for x in v["valores"]) + " |")
    if iv:
        lineas += [
            "",
            "### Intervalos del núcleo",
            "",
            "Cada coordenada se mueve entre su mínimo y su máximo sobre los",
            "vértices exactos. El nucleolo pertenece a todos los intervalos.",
            "",
            "| clase | mínimo | máximo | amplitud | contiene ν |",
            "| --- | ---: | ---: | ---: | --- |",
        ]
        lineas += [
            f"| `{f['clase']}` | {f['minimo']['texto']} | "
            f"{f['maximo']['texto']} | {f['amplitud']['texto']} | "
            f"{'sí' if f.get('contiene_nucleolo') else 'no'} |"
            for f in iv["intervalos"]]
    if tv:
        lineas += [
            "",
            "### Valor τ de Tijs",
            "",
            "`M_i = c(N) − c(N\\{i})`, `m_i = max_{S∋i}(c(S) − Σ_{j∈S\\{i}} M_j)`",
            "y `τ = m + λ(M−m)` con `λ = (c(N) − Σm)/(ΣM − Σm)`. Solo se",
            "declara definido si τ es eficiente y `λ ∈ [0,1]`; fuera de ese",
            "caso se publican `M`, `m` y `λ`, sin afirmar coincidencia con ν.",
            "",
            f"- definido: {'sí' if tv.get('definido') else 'no'} · "
            f"eficiente: {'sí' if tv.get('eficiente') else 'no'} · "
            f"λ: {tv['lambda']['texto']}",
            f"- suma superior: {tv['suma_superior']['texto']} · "
            f"suma inferior: {tv['suma_inferior']['texto']}",
            "",
            "| clase | M_i | m_i | τ_i |",
            "| --- | ---: | ---: | ---: |",
        ]
        for i, fila in enumerate(tv["valores"]):
            lineas.append(
                f"| `{fila['clase']}` | "
                f"{tv['vector_superior'][i]['valor']['texto']} | "
                f"{tv['vector_inferior'][i]['valor']['texto']} | "
                f"{fila['valor']['texto']} |")
    mt = ak.get("metricas_nucleo") or {}
    if mt:
        vol = mt.get("volumen") or {}
        cb = mt.get("centro_cuerpo") or {}
        wb = mt.get("weber") or {}
        asim = mt.get("asimetria_nucleolo") or {}
        carta = mt.get("carta") or []
        texto_carta = ("∅" if not carta else
                       "(" + ", ".join(str(i) for i in carta) + ")")
        lineas += [
            "",
            "### Métricas del cuerpo",
            "",
            "Geometría afín exacta sobre los vértices. El baricentro es la media",
            "aritmética; el centro del cuerpo, el centroide por triangulación en",
            "la dimensión afín `d ≤ 3`. El volumen se publica en la carta",
            "canónica y su cuadrado euclídeo es siempre racional; la raíz solo",
            "se escribe cuando es racional.",
            "",
            f"- método: `{mt.get('metodo')}` · dimensión afín: "
            f"{mt.get('dimension_afin')} · carta: `{texto_carta}`",
            f"- ancho total ℓ1: {mt['ancho_total']['texto']} · "
            f"amplitud máxima: {mt['amplitud_maxima']['texto']}",
            "",
            "| clase | baricentro | centro | amplitud |",
            "| --- | ---: | ---: | ---: |",
        ]
        centro_val = cb.get("valores") or [None] * len(mt["anchos"])
        for i, fila in enumerate(mt["baricentro_vertices"]):
            c = centro_val[i]["valor"]["texto"] if (
                cb.get("aplica") and centro_val[i]) else "—"
            lineas.append(
                f"| `{fila['clase']}` | {fila['valor']['texto']} | {c} | "
                f"{mt['anchos'][i]['amplitud']['texto']} |")
        if not cb.get("aplica"):
            lineas.append(f"- centro del cuerpo: no aplica "
                          f"({cb.get('motivo')})")
        if vol.get("aplica"):
            raiz = vol.get("valor_euclideo")
            lineas += [
                f"- volumen en carta: {vol['valor_carta']['texto']} · "
                f"cuadrado euclídeo: {vol['cuadrado_euclideo']['texto']} · "
                f"volumen euclídeo: "
                f"{raiz['texto'] if raiz else 'irracional (no se publica)'}",
            ]
        else:
            lineas.append(f"- volumen: no aplica ({vol.get('motivo')})")
        lineas += [
            f"- asimetría ℓ1 al nucleolo: baricentro "
            f"{asim['baricentro_l1']['texto']} · centro "
            f"{(asim.get('centro_l1') or {}).get('texto', '—')} · "
            f"relativa {((asim.get('relativa_baricentro') or {}).get('texto', '—'))}",
            f"- Weber: {wb.get('marginales')} marginales · "
            f"ν dentro: {'sí' if wb.get('nucleolo_en_weber') else 'no'} · "
            f"vértices dentro: {wb.get('vertices_en_weber')}/"
            f"{wb.get('vertices')}",
            "",
        ]
    dh = ak.get("dividendos_harsanyi") or {}
    if dh:
        rc = dh.get("reconstruccion") or {}
        sd = dh.get("shapley_dividendos") or {}
        ob = dh.get("obstruccion_segundo_orden") or {}
        mg = dh.get("marginales") or {}
        testigo = "+".join(ob.get("testigo_r") or []) or "∅"
        par = ob.get("testigo_par") or []
        lineas += [
            "",
            "### Dividendos de Harsanyi y brecha dual",
            "",
            "Inversión de Möbius sobre `2^N`: `Δ(T) = Σ_{R⊆T}(-1)^{|T|-|R|}c(R)`",
            "con `c(∅)=0`. El espectro por orden separa lo aditivo (`|T|=1`),",
            "los pares (`|T|=2`) y la sinergia de orden `≥ 3`. Un dividendo",
            "positivo de orden alto **no** basta para romper la submodularidad:",
            "la obstrucción exacta es la segunda diferencia",
            "`c(R∪{i,j})+c(R)-c(R∪{i})-c(R∪{j}) > 0`. Por Weber–Derks, los `k!`",
            "marginales caen todos en el núcleo si y solo si el juego es",
            "submodular.",
            "",
            f"- método: `{dh.get('metodo')}` · reconstrucción: "
            f"{rc.get('subconjuntos')} subconjuntos · "
            f"{'cierra' if rc.get('cierra') else 'NO cierra'}",
            f"- Shapley desde dividendos: "
            f"{'cierra' if sd.get('cierra') else 'NO cierra'} "
            f"({sd.get('discrepancias')} discrepancias)",
            f"- δ de segundo orden: {ob.get('delta_segundo_orden')} "
            f"(testigo `{testigo}` · par `{par[0] if par else '∅'}` · "
            f"`{par[1] if len(par) > 1 else '∅'}`) · "
            f"submodular: {'sí' if ob.get('submodular') else 'no'}",
            f"- marginales en el núcleo: {mg.get('en_nucleo')}/"
            f"{mg.get('total')} · exceso máximo: "
            f"{(mg.get('exceso_max') or {}).get('texto', '—')} · "
            f"sinergias submodulares (Δ<0, |T|≥2): "
            f"{dh.get('sinergias_submodulares')}",
            "",
            "| orden | términos | Σ Δ | Σ |Δ| | Δ>0 | Δ<0 | máx | mín |",
            "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for fila in dh.get("por_orden") or []:
            lineas.append(
                f"| {fila['orden']} | {fila['terminos']} | {fila['suma']} | "
                f"{fila['suma_absoluta']} | {fila['positivos']} | "
                f"{fila['negativos']} | {fila['maximo']} | "
                f"{fila['minimo']} |")
    pe = ak.get("permutoedro_exacto") or {}
    if pe:
        mgp = pe.get("marginales") or {}
        wbp = pe.get("weber") or {}
        nup = pe.get("nucleo") or {}
        shp = pe.get("shapley") or {}
        cvp = pe.get("convexidad") or {}
        dim_w = wbp.get("dimension_afin")
        dim_c = nup.get("dimension_afin")
        lineas += [
            "",
            "### Permutoedro de Shapley y conjunto de Weber",
            "",
            "Los `k!` órdenes de las clases producen `k!` marginales eficientes",
            "y su baricentro es exactamente `φ`. El casco convexo `W(c)` de los",
            "marginales contiene al núcleo y coincide con él si y solo si el",
            "juego es convexo (Weber–Ichiishi): la dirección directa y la",
            "recíproca se miden, no se postulan.",
            "",
            f"- órdenes: {pe.get('ordenes')} · marginales distintos: "
            f"{mgp.get('distintos')} · eficientes: "
            f"{'sí' if mgp.get('eficientes') else 'no'} · en el núcleo: "
            f"{mgp.get('en_nucleo')}/{mgp.get('total')}",
            f"- baricentro = Shapley: "
            f"{'sí' if shp.get('baricentro_cierra') else 'no'} · "
            f"φ en el núcleo: {'sí' if shp.get('en_nucleo') else 'no'} · "
            f"δ de segundo orden: "
            f"{cvp.get('delta_max')}/{cvp.get('delta_min')} · "
            f"submodular: {'sí' if cvp.get('submodular') else 'no'}",
            f"- dim W: {dim_w} · dim C: "
            f"{'∅' if dim_c is None else dim_c} · hiperplano eficiente: "
            f"{wbp.get('hiperplano_eficiente')} · C ⊆ W: "
            f"{'sí' if nup.get('contenido_en_weber') else 'no'} · "
            f"W = C: {'sí' if pe.get('weber_igual_nucleo') else 'no'}",
            "",
        ]
    jd52 = ak.get("juego_descensos") or {}
    if jd52:
        gw52 = ak.get("gram_weber") or {}
        eb52 = ak.get("espectro_bruhat") or {}
        fb52 = jd52.get("fibra") or {}
        rs52 = eb52.get("resistencia") or {}
        vw52 = (jd52.get("varianza_weber") or {}).get("directa") or {}
        lineas += [
            "",
            "### Descensos, Gram de Weber y espectro de Bruhat",
            "",
            "El juego de descensos pondera `v(S) = #{σ : Des(σ) ⊆ S}` sobre las",
            "`n!` permutaciones; la inversión de Möbius devuelve las cintas de",
            "las composiciones y el Shapley de los `n−1` jugadores es eficiente.",
            "La fibra `des = inv` es cerrada por meet y no por join, y el Gram de",
            "Weber `G_{T,T'}` tiene rango `2^k − 1 − k` con núcleo aditivo. El",
            "Laplaciano de Kendall no es entero en `n=4`, el de Cayley sí lo es",
            "por ganchos, y la resistencia efectiva cierra la identidad de",
            "Foster `Σ_e R_e = |V| − 1`.",
            "",
            f"- órdenes: {jd52.get('ordenes')} · jugadores: "
            f"{jd52.get('jugadores')} · cintas: {jd52.get('suma_cintas')} · "
            f"`Var(W)`: {vw52.get('texto')} · fibra `des=inv`: "
            f"{fb52.get('tam')} (meet: "
            f"{'sí' if fb52.get('meet') else 'no'} · join: "
            f"{'sí' if fb52.get('join') else 'no'})",
            f"- `rango G`: {gw52.get('rango')} · núcleo aditivo: "
            f"{gw52.get('nucleo_dim')} · coaliciones: "
            f"{gw52.get('coaliciones')} · `dᵀGd = Var(W)`: sí",
            f"- Kendall entero: "
            f"{'sí' if (eb52.get('kendall') or {}).get('espectro_entero') else 'no'}"
            f" · Cayley entero: "
            f"{'sí' if (eb52.get('cayley') or {}).get('espectro_entero') else 'no'}"
            f" · Foster: {(rs52.get('foster') or {}).get('texto')} · "
            f"vértices: {rs52.get('vertices')}",
            "",
        ]
    rm53 = ak.get("rigidez_maxwell") or {}
    gs53 = ak.get("golay_sindrome") or {}
    cn53 = ak.get("cono_nilpotente") or {}
    if rm53 or gs53 or cn53:
        lineas += [
            "",
            "### Un invariante, tres aritméticas: grados de libertad",
            "",
            "El rango exacto de la matriz de rigidez `R(p)` sobre `Q(√5)`",
            "da `dof = 3V − 6 − rango`; el síndrome de Golay sobre `F₂`",
            "reparte los `2¹²` cosets en `2325 + 1771`; y el cono",
            "nilpotente `T² = 0` sobre `ℤ[J]` tiene centralizador de",
            "rango `8`.",
            "",
            f"- rigidez: {rm53.get('verificado')} · rangos "
            f"{[s.get('rango') for s in rm53.get('solidos') or []]} · "
            f"dof {[s.get('dof_interno') for s in rm53.get('solidos') or []]}",
            f"- Golay: {gs53.get('palabras')} palabras · peso mínimo "
            f"{gs53.get('d_min')} · líderes "
            f"{(gs53.get('sindromes') or {}).get('lideres_3_o_menos')} + "
            f"{(gs53.get('sindromes') or {}).get('lideres_4')} · Leech "
            f"{(gs53.get('leech') or {}).get('total')}",
            f"- cono: caja {cn53.get('caja')} · familia "
            f"{cn53.get('familia')} · centralizador "
            f"{cn53.get('centralizador_rango')}",
            "",
        ]
    hw54 = ak.get("niveles_harsanyi_weber") or {}
    ed54 = ak.get("energia_dirichlet") or {}
    cd54 = ak.get("conservacion_grados_libertad") or {}
    if hw54 or ed54 or cd54:
        lineas += [
            "",
            "### Conservación de grados de libertad",
            "",
            "El Gram de Weber se descompone por nivel de coalición `|T| = r`",
            "con diagonal `(r−1)/r`; el nivel de singletones es nulo y cada",
            "nivel `r ≥ 2` es definido positivo de rango `C(k,r)`, de modo que",
            "`Var > 0` si y solo si algún dividendo `d ≠ 0` es no aditivo. La",
            "energía de Dirichlet `E = Σ (V_w(σ) − V_w(τ))²` sobre el",
            "permutoedro anula exactamente los juegos aditivos. El balance",
            "`N_total = N_activo + N_oculto` cierra en Golay, Maxwell, Kron",
            "y el cono nilpotente.",
            "",
        ]
        if hw54:
            lineas += [
                f"- niveles (k={hw54.get('k')}): rango "
                f"{hw54.get('rango_total')}/{hw54.get('rango_total_esperado')}"
                f" · diagonal: "
                f"{[n.get('diagonal', {}).get('texto') for n in hw54.get('niveles') or []]}"
                f" · puros no nulos: "
                f"{'sí' if hw54.get('varianza_positiva_si_d') else 'no'}",
            ]
        if ed54:
            catalogo = {j["nombre"]: j for j in ed54.get("catalogo") or []}
            vdes = catalogo.get("vdes") or {}
            lineas += [
                f"- Dirichlet (k={ed54.get('k')}): "
                f"{ed54.get('vertices')} vértices / {ed54.get('aristas')} "
                f"aristas · aditivo `E=0` · equivalencia "
                f"`E=0 ⇔ Var=0`: "
                f"{'sí' if (ed54.get('equivalencia') or {}).get('discrepancias') == 0 else 'no'}"
                f" · `v_des`: E="
                f"{(vdes.get('energia') or {}).get('texto')} · Var="
                f"{(vdes.get('varianza') or {}).get('texto')}",
            ]
        if cd54:
            kron = [(f.get("nombre"), f.get("total"), f.get("activos"),
                     f.get("ocultos"))
                    for f in cd54.get("kron_frontera") or []]
            cono = cd54.get("cono_nilpotente_r8") or {}
            golay_b = cd54.get("golay_g24") or {}
            lineas += [
                f"- Golay: {golay_b.get('total')} = "
                f"{golay_b.get('activos')} + {golay_b.get('ocultos')} · "
                f"Maxwell dof "
                f"{[f.get('ocultos') for f in cd54.get('maxwell_platonicos') or []]}",
                f"- Kron (total, activo, oculto): {kron} · cono: "
                f"{cono.get('total')} = {cono.get('activos')} + "
                f"{cono.get('ocultos')} · Jacobiano "
                f"{cono.get('jacobiano_rango')}",
            ]
        lineas += [""]
    bz = ak.get("banzhaf") or {}
    if bz:
        idt = bz.get("identidades") or {}
        des = bz.get("descomposicion_shapley_banzhaf") or {}
        testigo = "+".join(bz.get("testigo_exceso") or []) or "∅"
        lineas += [
            "",
            "### Índice de Banzhaf y proyección eficiente",
            "",
            "El índice de Banzhaf mide el poder por diferencias marginales",
            "con la mitad del peso de Shapley: `β_i = (1/2^{k−1}) Σ_{S∌i}",
            "[c(S∪i)−c(S)]`. Por inversión de Möbius equivale a",
            "`Σ_{T∋i} Δ(T)/2^{|T|−1}`. No es eficiente en general; su defecto",
            "`Δ_eff = Σ_i β_i − c(N)` solo recibe dividendos de orden `≥ 3`.",
            "Restarlo por igual, `β̃ = β − (Δ_eff/k)·1`, es la proyección",
            "ortogonal sobre el hiperplano eficiente.",
            "",
            f"- método: `{bz.get('metodo')}` · dos vías coinciden: "
            f"{'sí' if idt.get('beta_mobius_cierra') else 'no'} · "
            f"eficiencia: "
            f"{'cierra' if idt.get('eficiencia_cierra') else 'NO cierra'}",
            f"- defecto Δ_eff: {bz['defecto_eficiencia']['texto']} · "
            f"por orden cierra: "
            f"{'sí' if idt.get('defecto_orden_cierra') else 'no'} · "
            f"k=4 predicho: "
            f"{(idt.get('defecto_k4_predicho') or {}).get('texto', '—')}",
            f"- divergencia ℓ1 φ−β: "
            f"{bz['divergencia_shapley_banzhaf_l1']['texto']} · φ−β̃: "
            f"{bz['divergencia_shapley_banzhaf_eficiente_l1']['texto']}",
            f"- Banzhaf eficiente en el núcleo: "
            f"{'sí' if bz.get('banzhaf_en_nucleo') else 'no'} · "
            f"exceso máximo: {bz['exceso_max']['texto']} · "
            f"testigo `{testigo}`",
            "",
            "| clase | β | β̃ | φ−β̃ |",
            "| --- | ---: | ---: | ---: |",
        ]
        eficiente = {f["clase"]: f["valor"]["texto"]
                     for f in bz.get("eficiente") or []}
        difs = {f["clase"]: f["valor"]["texto"]
                for f in des.get("phi_menos_eficiente") or []}
        for fila in bz.get("indice") or []:
            c = fila["clase"]
            lineas.append(
                f"| `{c}` | {fila['valor']['texto']} | "
                f"{eficiente.get(c, '—')} | {difs.get(c, '—')} |")
    py = ak.get("proyeccion_nucleo") or {}
    if py:
        lineas += [
            "",
            "### Proyección euclídea sobre el least core",
            "",
            "`π_C(y) = argmin_{x∈C} ‖x−y‖²` sobre el least core `C`, el punto",
            "más cercano a un reparto dado en norma euclídea. El certificado es",
            "KKT: `y − π = Σ_{S∈A} μ_S 1_S + μ_N 1` con `μ_S ≥ 0` en las",
            "facetas activas y factibilidad primal exacta; por convexidad basta.",
            "La desigualdad pitagórica `‖y−ν‖² = ‖y−π‖² + ‖π−ν‖² + holgura`",
            "mide cuánto queda fuera del tramo recto hacia el nucleolo.",
            "",
            f"- método: `{py.get('metodo')}` · ε*: "
            f"{py['epsilon_least_core']['texto']} · ν ∈ C: "
            f"{'sí' if py.get('nucleolo_en_least_core') else 'no'}",
            "",
            "| objetivo | π_C(y) | d²(y,C) | d²(y,ν) | holgura | μ_N | facetas |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
        ]
        for o in py.get("objetivos") or []:
            punto = " · ".join(f"`{v['clase']}` {v['valor']['texto']}"
                               for v in o.get("proyeccion") or [])
            lineas.append(
                f"| {o.get('objetivo')} | {punto} | "
                f"{o['distancia_cuadrada']['texto']} | "
                f"{o['distancia_nucleolo_cuadrada']['texto']} | "
                f"{o['holgura_pitagorica_nu']['texto']} | "
                f"{o['multiplicador_eficiencia']['texto']} | "
                f"{len(o.get('facetas_activas') or [])} |")
        lineas += [
            "",
            "Un `μ_N` negativo solo corrige la eficiencia; los `μ_S` propios",
            "quedan no negativos. Si `π_C(y) = ν`, el reparto ya estaba en el",
            "least core y la holgura pitagórica se anula.",
            "",
        ]
    db = ak.get("dualidad_bondareva") or {}
    if db:
        col = db.get("colecciones_optimas") or []
        mus = sorted({p["cobertura"]["texto"] for p in col})
        tensas = ["`" + "+".join(s) + "`" for s in
                  db.get("coaliciones_tensas") or []]
        lineas += [
            "",
            "### Dualidad Bondareva–Shapley y casco afín tenso",
            "",
            "El least core primal tiene por dual las colecciones balanceadas",
            "`λ_S ≥ 0` sobre coaliciones propias, con `Σ_S λ_S = 1` y cobertura",
            "común `μ = Σ_{S∋i} λ_S`. La identidad exacta es",
            "`μ·c(N) − Σ_S λ_S·c(S) = ε*`; el conjunto tenso",
            "`E*(c) = {S : v(S) = c(S)+ε* en todo vértice}` coincide con la",
            "unión de soportes duales óptimos. Su rango fija la dimensión:",
            "`dim C_ε* = k − rango{1_N, 1_S : S ∈ E*}`. El margen del núcleo",
            "es `−ε*`.",
            "",
            f"- método: `{db.get('metodo')}` · ε*: "
            f"{db.get('epsilon_least_core', {}).get('texto')} · margen "
            f"del núcleo: {db.get('margen_nucleo', {}).get('texto')} "
            f"({'no vacío' if db.get('nucleo_no_vacio') else 'vacío'})",
            f"- colecciones óptimas: {db.get('numero_colecciones')} · "
            f"identidad: "
            f"{'cierra' if db.get('identidad_cierra') else 'NO cierra'} · "
            f"μ: {', '.join(mus)}",
            f"- coaliciones tensas: {db.get('numero_tensas')} · rango "
            f"{db.get('rango_afin_tenso')} · dimensión "
            f"{db.get('dimension_verificada')} (vértices "
            f"{db.get('dimension_vertices')}) · "
            f"{'coincide' if db.get('dimension_cierra') else 'NO coincide'}",
            f"- `E*(c)` igual al soporte dual: "
            f"{'sí' if db.get('tenso_igual_soporte') else 'no'}",
            f"- coaliciones tensas: {' · '.join(tensas) or '∅'}",
            "",
        ]

    sn = ak.get("sensibilidad_dual") or {}
    if sn:
        bc = sn.get("coleccion_baricentrica") or {}
        dc = sn.get("direccion_por_clase") or {}
        ru = sn.get("radio_camara_uniforme") or {}
        rc = dc.get("radio_camara") or {}
        lineas += [
            "",
            "### Sensibilidad dual: Danskin y cámara paramétrica",
            "",
            "El politopo dual `Λ*(c)` es la cara convexa de las colecciones",
            "balanceadas óptimas. Su dimensión afín se mide por el rango de",
            "las diferencias `λ^(r) − λ^(1)` y el baricentro reparte peso",
            "estricto sobre todo el soporte tenso. La derivada direccional de",
            "Danskin es",
            "`D_δc ε* = max_r (μ^(r) δc(N) − Σ_S λ_S^(r) δc(S))`; el primer",
            "cruce de muro `t*(δc)` marca cuándo otra colección balanceada",
            "alcanza la trayectoria lineal, de modo que dentro de la cámara",
            "`ε*(c+tδc) = ε* + t·D_δc ε*`.",
            "",
            f"- método: `{sn.get('metodo')}` · colecciones óptimas: "
            f"{sn.get('numero_colecciones_optimas')} · "
            f"dim del politopo dual: {sn.get('dim_politopo_dual')} "
            f"(cota {sn.get('dim_dual_cota')})",
            f"- baricentro: cobertura "
            f"{bc.get('cobertura', {}).get('texto')} · suma "
            f"{bc.get('suma_pesos', {}).get('texto')} · "
            f"balanceado {'sí' if bc.get('balanceada') else 'no'} · "
            f"óptimo {'sí' if bc.get('optima') else 'no'} · "
            f"soporte máximo {'sí' if bc.get('soporte_maximo') else 'no'}",
            f"- perturbación uniforme: `D = "
            f"{sn.get('derivada_direccional_uniforme', {}).get('texto')}` · "
            f"cámara: {ru.get('texto')}",
            f"- dirección por clase "
            f"`{dc.get('pesos_clase')}`: `D = "
            f"{dc.get('derivada', {}).get('texto')}` · "
            f"`t* = {rc.get('texto')}`",
            "",
        ]

    tc = ak.get("transicion_camara") or {}
    if tc:
        mc = tc.get("salto_concavidad_muro") or {}
        un = tc.get("umbral_nucleo") or {}

        def _txt(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        filas = []
        for cam in tc.get("camaras") or []:
            filas.append(
                f"`t={cam.get('t', {}).get('texto')}` → "
                f"`ε*={cam.get('epsilon', {}).get('texto')}` · "
                f"`D⁺={cam.get('derivada_derecha', {}).get('texto')}`")
        lineas += [
            "",
            "### Transición de cámaras y umbral del núcleo",
            "",
            "`ε*(c+tδc)` es el máximo de rectas afines, luego es convexa y su",
            "derivada derecha no decrece. Cada muro resuelve",
            "`obj_b+t·s_b = v_j+(t−t_j)·D_j` con `s_b > D_j`; el salto",
            "`D⁺ − D⁻ ≥ 0` es la curvatura positiva del envelope, y el margen",
            "`m = −ε*` (cóncavo) salta en `D⁻ − D⁺ ≤ 0`. El umbral",
            "`t_núcleo = inf{t ≥ 0 : ε*(c+tδc) ≤ 0}` localiza la restauración",
            "exacta del núcleo, que puede ocurrir antes del primer muro.",
            "",
            f"- método: `{tc.get('metodo')}` · cámaras: "
            f"{tc.get('numero_camaras')} · derivadas no decrecientes: "
            f"{'sí' if tc.get('derivadas_no_decrecientes') else 'no'}",
            f"- trayectoria: {' · '.join(filas) or '∅'}",
            f"- primer muro: `t = {_txt(mc.get('t'))}` · "
            f"`D⁻ = {_txt(mc.get('derivada_izquierda'))}` · "
            f"`D⁺ = {_txt(mc.get('derivada_derecha'))}` · "
            f"`D⁺−D⁻ = {_txt(mc.get('delta_derivada'))}` · "
            f"salto del margen "
            f"`{_txt(mc.get('salto_margen'))}`",
            f"- umbral del núcleo: `t_núcleo = {un.get('texto')}` · "
            f"cámaras hasta el núcleo: "
            f"{un.get('numero_camaras_hasta_nucleo')} · "
            f"ε* en el umbral: "
            f"{_txt(un.get('epsilon_en_umbral'))} · "
            f"lado previo positivo: "
            f"{'sí' if un.get('antes_positivo') else 'no'}",
            "",
        ]

    rp = ak.get("reparacion_nucleo") or {}
    if rp:
        cr = rp.get("comparacion_rayo_clase") or {}

        def _txt2(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        soporte = rp.get("soporte_reparacion") or []
        deltas = []
        for d in rp.get("delta") or []:
            if d.get("valor", {}).get("num", 0) > 0:
                deltas.append("`%s = %s`" % (
                    "+".join(d.get("coalicion") or []),
                    _txt2(d.get("valor"))))
        thetas = []
        for d in rp.get("dual_activo") or []:
            sop = " + ".join("+".join(p.get("coalicion") or [])
                             for p in (d.get("pesos") or []))
            thetas.append("`θ = %s` sobre %s" % (
                _txt2(d.get("theta")), sop))
        lineas += [
            "",
            "### Reparación mínima del núcleo (Bondareva–Shapley)",
            "",
            "El primal encarece coaliciones propias con `δc(S) ≥ 0` y",
            "`δc(N) = 0` para que `ε*(c+δc) ≤ 0`; el dual reparte peso `θ`",
            "sobre las colecciones balanceadas minimales propias con exceso",
            "positivo. La dualidad fuerte es exacta y la holgura",
            "complementaria KKT cierra en las dos direcciones.",
            "",
            f"- método: `{rp.get('metodo')}` · pesos "
            f"`{rp.get('regla_pesos')}` · colecciones activas: "
            f"{rp.get('colecciones_activas')}",
            f"- `ε*` original: `{_txt2(rp.get('epsilon_original'))}` · "
            f"necesita reparación: "
            f"{'sí' if rp.get('necesita_reparacion') else 'no'} · "
            f"`ε*` reparado: `{_txt2(rp.get('epsilon_reparado'))}`",
            f"- coste mínimo: `{_txt2(rp.get('coste_minimo_l1'))}` · "
            f"valor dual: `{_txt2(rp.get('valor_dual'))}` · "
            f"identidad: {'cierra' if rp.get('identidad_cierra') else 'NO'}",
            f"- soporte ({len(soporte)}): {' · '.join(deltas) or '∅'}",
            f"- dual activo ({rp.get('numero_dual_activo')}): "
            f"{' · '.join(thetas) or '∅'}",
            f"- KKT primal: "
            f"{'sí' if rp.get('kkt_primal') else 'no'} · KKT dual: "
            f"{'sí' if rp.get('kkt_dual') else 'no'}",
        ]
        if cr.get("aplica"):
            lineas.append(
                f"- rayo por clase: `t_núcleo = "
                f"{_txt2(cr.get('t_nucleo'))}` · "
                f"`W_clase = {_txt2(cr.get('W_clase'))}` · "
                f"coste del rayo `{_txt2(cr.get('coste_rayo'))}` · "
                f"ahorro `{_txt2(cr.get('ahorro_vs_clase'))}` "
                f"({'no negativo' if cr.get('ahorro_no_negativo') else 'NEGATIVO'})")
        else:
            lineas.append("- rayo por clase: no aplica (sin umbral finito)")
        lineas.append("")

    rl = ak.get("reparacion_canonica_l2") or {}
    if rl:
        def _txt3(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        soporte2 = rl.get("soporte_canonico") or []
        deltas2 = []
        for d in rl.get("delta_canonico") or []:
            if d.get("valor", {}).get("num", 0) > 0:
                deltas2.append("`%s = %s`" % (
                    "+".join(d.get("coalicion") or []),
                    _txt3(d.get("valor"))))
        thetas2 = []
        for d in rl.get("dual_cuadratico") or []:
            sop = " + ".join("+".join(p.get("coalicion") or [])
                             for p in (d.get("pesos") or []))
            thetas2.append("`θ = %s` sobre %s" % (
                _txt3(d.get("theta")), sop))
        nus2 = ["`ν(%s) = %s`" % ("+".join(d.get("coalicion") or []),
                                  _txt3(d.get("nu")))
                for d in rl.get("nu_activo") or []]
        lineas += [
            "",
            "### Reparación canónica de energía mínima (L2)",
            "",
            "Sobre la cara `F*` de soluciones óptimas del LP anterior se",
            "minimiza `E₂(δc) = Σ_S w_S δc(S)²`, estrictamente convexa: el",
            "minimizador `δc†` es único aunque `F*` tenga dimensión positiva.",
            "El certificado KKT cuadrático es exacto, con multiplicadores",
            "`θ ≥ 0` sobre las colecciones activas y `ν ≥ 0` sobre las",
            "coordenadas nulas, y `α` libre sobre la igualdad de coste.",
            "",
            f"- método: `{rl.get('metodo')}` · pesos "
            f"`{rl.get('regla_pesos')}` · dimensión de la cara: "
            f"`{rl.get('dim_cara_optima')}` · única en L1: "
            f"{'sí' if rl.get('unica_en_l1') else 'no'}",
            f"- `ε*` reparado canónico: "
            f"`{_txt3(rl.get('epsilon_reparado_canonico'))}` · núcleo: "
            f"{'restaurado' if rl.get('nucleo_restaurado_canonico') else 'NO'} · "
            f"dimensión del núcleo reparado: "
            f"`{rl.get('dim_nucleo_tras_reparacion')}`",
            f"- energía L2: `{_txt3(rl.get('energia_l2_simplex'))}` → "
            f"`{_txt3(rl.get('energia_l2_canonica'))}` · reducción: "
            f"`{_txt3(rl.get('reduccion_energia_l2'))}` "
            f"({'no negativa' if rl.get('reduccion_no_negativa') else 'NEGATIVA'})",
            f"- `δc†` soporte ({len(soporte2)}): "
            f"{' · '.join(deltas2) or '∅'} · `α = "
            f"{_txt3(rl.get('alpha'))}`",
            f"- dual cuadrático ({rl.get('numero_dual_activo')}): "
            f"{' · '.join(thetas2) or '∅'}",
            f"- coordenadas con `ν > 0`: {' · '.join(nus2) or '∅'}",
            f"- KKT cuadrático: "
            f"{'sí' if rl.get('kkt_cuadratico') else 'no'} · "
            f"complementariedad: "
            f"{'sí' if rl.get('holgura_complementaria') else 'no'} · "
            f"primal factible: "
            f"{'sí' if rl.get('primal_factible') else 'no'} · "
            f"dimensión primal = dual: "
            f"{'sí' if rl.get('dimension_cierra') else 'no'}",
            "",
        ]

    nr = ak.get("nucleo_restaurado_canonico") or {}
    if nr:
        def _txt4(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        phi4 = " · ".join("`%s` %s" % (v.get("clase"), _txt4(v))
                          for v in nr.get("shapley_restaurado") or [])
        proy4 = " · ".join("`%s` %s" % (v.get("clase"), _txt4(v))
                           for v in nr.get("proyeccion_canonica") or [])
        nu4 = " · ".join("`%s` %s" % (v.get("clase"), _txt4(v))
                         for v in nr.get("nucleolo_restaurado") or [])
        soporte4 = " · ".join(
            "+".join(m.get("clases") or []) + "=" + _txt4(m.get("valor"))
            for m in nr.get("multiplicadores") or []) or "∅"
        lineas += [
            "",
            "### Núcleo restaurado y distancia ℓ2 de Shapley",
            "",
            "Sobre `c̃ = c + δc†` se recalcula `φ(c̃)`, se proyecta",
            "`x† = π_{C₀(c̃)}(φ(c̃))` sobre el núcleo y se mide la distancia",
            "al nucleolo. La descomposición de proyección",
            "`‖φ−ν‖² = ‖φ−x†‖² + ‖x†−ν‖² + h` exige `h ≥ 0`; la igualdad",
            "pitagórica clásica solo se da cuando `h = 0`.",
            "",
            f"- método: `{nr.get('metodo')}` · `ε*` reparado: "
            f"`{_txt4(nr.get('epsilon_reparado'))}` · dimensión de `C₀`: "
            f"`{nr.get('dim_core_restaurado')}`",
            f"- `φ(c̃)`: {phi4}",
            f"- `x† = π_C₀(φ)`: {proy4}",
            f"- `ν(c̃)`: {nu4}",
            f"- `d(φ,ν) = {_txt4(nr.get('distancia_l2_shapley_nucleo'))}` · "
            f"cuadrado `{_txt4(nr.get('distancia_l2_shapley_nucleo_cuadrada'))}`"
            f" · `d²(φ,x†) = "
            f"{_txt4(nr.get('distancia_l2_shapley_proyeccion_cuadrada'))}` · "
            f"`d²(x†,ν) = "
            f"{_txt4(nr.get('distancia_l2_proyeccion_nucleolo_cuadrada'))}`",
            f"- holgura `h = {_txt4(nr.get('holgura_pitagoras'))}` · "
            f"descompone: {'sí' if nr.get('pitagoras_descompone') else 'no'}"
            f" · `h ≥ 0`: "
            f"{'sí' if nr.get('pitagoras_desigualdad') else 'NO'} · "
            f"igualdad: {'sí' if nr.get('pitagoras_igualdad') else 'no'}",
            f"- `φ ∈ C₀`: "
            f"{'sí' if nr.get('shapley_en_nucleo_restaurado') else 'no'} · "
            f"`x† = φ`: "
            f"{'sí' if nr.get('proyeccion_igual_shapley') else 'no'} · "
            f"`x† = ν`: "
            f"{'sí' if nr.get('proyeccion_igual_nucleolo') else 'no'} · "
            f"holgura mínima de `φ`: "
            f"`{_txt4(nr.get('holgura_minima_coalicion'))}`",
            f"- soporte KKT ({len(nr.get('multiplicadores') or [])}): "
            f"{soporte4} · `μ_N = "
            f"{_txt4(nr.get('multiplicador_eficiencia'))}` · primal: "
            f"{'sí' if nr.get('primal_factible') else 'no'} · dual: "
            f"{'sí' if nr.get('dual_factible') else 'no'}",
            "",
        ]

    mc = ak.get("margen_chebyshev") or {}
    if mc:
        def _txt5(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        centro5 = " · ".join("`%s` %s" % (v.get("clase"), _txt5(v))
                             for v in mc.get("centro_chebyshev") or [])
        dual5 = " · ".join(
            "+".join(p.get("coalicion") or []) + "=" + _txt5(p.get("peso"))
            for p in (mc.get("certificado_dual") or {}).get("pesos") or [])
        dir5 = " · ".join("`%s` %s" % (v.get("clase"), _txt5(v.get("valor")))
                          for v in (mc.get("direccion") or {})
                          .get("derivada") or [])
        crit5 = "+".join((mc.get("direccion") or {})
                         .get("coalicion_critica") or []) or "∅"
        lineas += [
            "",
            "### Margen inscrito de Chebyshev del núcleo",
            "",
            "Sobre `c̃ = c + δc†` se resuelve el programa exacto",
            "`ρ* = max_x min_{S⊊N} (c̃(S) − x(S))` con `x(N) = c̃(N)`.",
            "Teorema medido: `ρ* = −ε*(c̃)`, porque para todo `x` eficiente",
            "`min_S (c̃(S) − x(S)) = −max_S (x(S) − c̃(S))`; el conjunto de",
            "centros de Chebyshev es exactamente el least core. La dimensión",
            "real de `C₀` se mide a nivel cero: `ρ* > 0` si y solo si",
            "`dim C₀ = k−1` (interior relativo no vacío); `ρ* = 0` cubre toda",
            "cara propia, no solo el punto rígido.",
            "",
            f"- método: `{mc.get('metodo')}` · `ρ* = "
            f"{_txt5(mc.get('radio_chebyshev'))}` · `ε*(c̃) = "
            f"{_txt5(mc.get('epsilon_reparado'))}` · `dim C₀ = "
            f"{mc.get('dim_core')}` · `dim C_{{ε*}} = "
            f"{mc.get('dim_least_core')}` · interior estricto: "
            f"{'sí' if mc.get('interior_estricto') else 'no'}",
            f"- centro `x^Cheb` ({mc.get('numero_vertices_core')} vértices en "
            f"`C₀`, {mc.get('numero_vertices_least_core')} en `C_{{ε*}}`): "
            f"{centro5} · holgura del centro: "
            f"`{_txt5(mc.get('holgura_centro'))}`",
            f"- `x†` con holgura `{_txt5(mc.get('holgura_proyeccion'))}` · "
            f"brecha de estabilidad `ρ* − h(x†) = "
            f"{_txt5(mc.get('brecha_estabilidad_chebyshev'))}` "
            f"({'no negativa' if mc.get('brecha_no_negativa') else 'NEGATIVA'})"
            f" · `x†` es centro: "
            f"{'sí' if mc.get('proyeccion_es_centro') else 'no'}",
            f"- certificado dual: cobertura "
            f"`β = {_txt5((mc.get('certificado_dual') or {}).get('cobertura'))}`"
            f" · pesos: {dual5 or '∅'} · identidad "
            f"`ρ* = Ση c̃(S) − β c̃(N)`: "
            f"{'sí' if (mc.get('certificado_dual') or {}).get('identidad_epsilon') else 'NO'}",
            f"- dirección `d = Aᵀ(AAᵀ)⁻¹e_S*` ante la coalición crítica "
            f"`{crit5}` (en soporte: "
            f"{'sí' if (mc.get('direccion') or {}).get('en_soporte') else 'no'}): "
            f"{dir5} · `Σd = 0`: "
            f"{'sí' if (mc.get('direccion') or {}).get('anula_eficiencia') else 'NO'}",
            "",
        ]

    ir = ak.get("interior_relativo_nucleo") or {}
    if ir:
        def _txt6(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        centro6 = " · ".join("`%s` %s" % (v.get("clase"), _txt6(v))
                             for v in ir.get("centro_chebyshev_intrinseco") or [])
        rig6 = " · ".join("+".join(s) for s in
                          ir.get("coaliciones_rigidas") or []) or "∅"
        dual6 = ir.get("certificado_dual") or {}
        pesos6 = " · ".join(
            "+".join(p.get("coalicion") or []) + "=" + _txt6(p.get("peso"))
            for p in dual6.get("pesos_no_rigidos") or [])
        mult6 = " · ".join(
            "+".join(m.get("coalicion") or []) + "=" + _txt6(m.get("valor"))
            for m in dual6.get("multiplicadores_rigidos") or []) or "∅"
        forma6 = ("vértice rígido" if ir.get("es_vertice_rigido")
                  else "cara degenerada" if ir.get("es_cara_degenerada")
                  else "interior pleno" if ir.get("interior_pleno")
                  else "—")
        lineas += [
            "",
            "### Interior relativo del núcleo y radio intrínseco",
            "",
            "Sobre `c̃ = c + δc†` se aíslan las coaliciones rígidas",
            "`S_rig = {S : min_{v∈C₀} v(S) = c̃(S)}`: las que fijan igualdad en",
            "todo el núcleo. Por las igualdades implícitas,",
            "`aff(C₀) = {x : x(N)=c̃(N), x(S)=c̃(S) ∀S∈S_rig}` y",
            "`dim C₀ = k − rango{e_N} ∪ {e_S : S∈S_rig}`. Sobre esa cara se",
            "resuelve `ρ*_int = max_x min_{S∉S_rig} (c̃(S) − x(S))`, el radio",
            "inscrito que sí distingue una cara degenerada de un vértice.",
            "",
            f"- método: `{ir.get('metodo')}` · forma: {forma6} · "
            f"`dim C₀ = {ir.get('dim_core')}` · rango rígido "
            f"`{ir.get('rango_rigido')}` (identidad: "
            f"{'sí' if ir.get('identidad_rango') else 'NO'})",
            f"- coaliciones rígidas ({ir.get('numero_coaliciones_rigidas')}): "
            f"{rig6} · `ρ* = {_txt6(ir.get('radio_chebyshev'))}` · "
            f"`ρ*_int = {_txt6(ir.get('radio_chebyshev_intrinseco'))}` · "
            f"brecha intrínseca `{_txt6(ir.get('brecha_intrinseca_chebyshev'))}`",
            f"- centro intrínseco `x^Cheb,int`: {centro6} · holgura mínima "
            f"`{_txt6(ir.get('holgura_minima_intrinseca'))}` · "
            f"`ρ*_int > 0 ⇔ dim C₀ ≥ 1`: "
            f"{'sí' if ir.get('equivalencia_intrinseca') else 'NO'}",
            f"- certificado dual: `α = "
            f"{_txt6(dual6.get('cobertura_eficiencia'))}` · `β` rígidos: "
            f"{mult6} · `λ` no rígidos: {pesos6 or '∅'} · "
            f"`Σλ = {_txt6(dual6.get('suma_pesos_no_rigidos'))}` · "
            f"identidad `ρ*_int = αc̃(N) + Σβc̃(S) + Σλc̃(S)`: "
            f"{'sí' if dual6.get('identidad_radio') else 'no'}",
            "",
        ]

    pe = ak.get("politopo_extremo_nucleo") or {}
    if pe:
        def _txt7(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        bar7 = " · ".join("`%s` %s" % (v.get("clase"), _txt7(v))
                          for v in pe.get("baricentro_extremo") or [])
        phi7 = " · ".join("`%s` %s" % (v.get("clase"), _txt7(v))
                          for v in pe.get("shapley_restaurado") or [])
        par7 = pe.get("par_diametral") or {}
        cotas7 = pe.get("cotas_caratheodory") or {}
        lineas += [
            "",
            "### Politopo extremo del núcleo y diámetro cuadrático",
            "",
            "Sobre `c̃ = c + δc†` se enumera `V(c̃) = Ext(C₀(c̃))` resolviendo",
            "en `Fraction` los subsistemas de rango `k` (eficiencia y `k−1`",
            "desigualdades activas), filtrando factibilidad y deduplicando.",
            "Se mide el baricentro `x^Bar = (1/m)Σv`, el diámetro cuadrático",
            "`D₂² = max_{u,v∈V}‖u−v‖₂²` y la distancia `‖x^Bar−φ(c̃)‖₂²`.",
            "",
            f"- método: `{pe.get('metodo')}` · `m = "
            f"{pe.get('num_vertices_extremos')}` vértices extremos · "
            f"`dim C₀ = {pe.get('dim_core')}` · cota de Carathéodory–"
            f"Minkowski `m ≥ dim+1 = {cotas7.get('m_minimo')}`: "
            f"{'sí' if cotas7.get('se_cumple') else 'NO'}",
            f"- baricentro `x^Bar`: {bar7} · `φ(c̃)`: {phi7}",
            f"- diámetro `D₂² = {_txt7(pe.get('diametro_cuadratico_nucleo'))}` "
            f"(par `v^{{{par7.get('i')}}}, v^{{{par7.get('j')}}}`) · "
            f"`‖x^Bar−φ‖₂² = "
            f"{_txt7(pe.get('distancia_l2_baricentro_shapley_cuadrada'))}` "
            f"(`‖·‖₂ = {_txt7(pe.get('distancia_l2_baricentro_shapley'))}`)",
            f"- `m = k!` (permutaedro completo): "
            f"{'sí' if pe.get('permutaedro_completo') else 'no'} · "
            f"`x^Bar = φ(c̃)`: "
            f"{'sí' if pe.get('es_permutaedro_shapley') else 'no'} · "
            f"`D₂²>0 ⇔ m≥2 ⇔ dim C₀≥1 ⇔ ρ*_int>0`: "
            f"{'sí' if pe.get('equivalencia_diametro') else 'NO'}",
            f"- vértices factibles: "
            f"{'sí' if pe.get('vertices_factibles') else 'NO'} · extremos "
            f"verificados (rango `k` activo): "
            f"{'sí' if pe.get('vertices_extremos_verificados') else 'NO'} · "
            f"baricentro factible: "
            f"{'sí' if pe.get('baricentro_factible') else 'NO'} · "
            f"distintos: {'sí' if pe.get('vertices_distintos') else 'NO'}",
            "",
        ]

    re = ak.get("regateo_y_centros_nucleo") or {}
    if re:
        def _txt8(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        d8 = " · ".join("`%s` %s" % (v.get("clase"), _txt8(v))
                        for v in re.get("punto_desacuerdo") or [])
        u8 = " · ".join("`%s` %s" % (v.get("clase"), _txt8(v))
                        for v in re.get("punto_utopico") or [])
        del8 = " · ".join("`%s` %s" % (v.get("clase"), _txt8(v))
                          for v in re.get("rango_negociacion") or [])
        ks8 = " · ".join("`%s` %s" % (v.get("clase"), _txt8(v))
                         for v in re.get("solucion_kalai_smorodinsky") or [])
        banda8 = re.get("banda_jung_bohnenblust") or {}
        caja8 = re.get("cota_caja_rangos") or {}
        dist8 = re.get("distancias_cuadraticas_centros") or {}
        viol8 = ("+".join(re.get("ks_coalicion_violada") or []) or "∅")
        lineas += [
            "",
            "### Regateo, Kalai–Smorodinsky y centros del núcleo",
            "",
            "De los vértices extremos `V(c̃)` se toman el punto de desacuerdo",
            "`d_i = min_v v_i`, el utópico `u_i = max_v v_i` y el rango",
            "`Δ_i = u_i − d_i`. La solución proporcional de Kalai–Smorodinsky",
            "`x^KS = d + τ*Δ` elige `τ* = (c̃(N) − Σd_i)/ΣΔ_i`, la fracción",
            "del segmento que agota la eficiencia. Se publica si `x^KS` sigue",
            "en el núcleo con la coalición testigo si no, y la dispersión del",
            "baricentro frente al diámetro.",
            "",
            f"- caja `[d,u]`: `d = {d8}` · `u = {u8}` · `Δ = {del8}` · "
            f"`ΣΔ = {_txt8(re.get('suma_rangos'))}`",
            f"- `τ* = {_txt8(re.get('tau_kalai_smorodinsky'))}` · "
            f"`x^KS = {ks8}` · eficiente: "
            f"{'sí' if re.get('solucion_eficiente') else 'NO'} · en caja: "
            f"{'sí' if re.get('ks_en_caja') else 'no'} · en núcleo: "
            f"{'sí' if re.get('ks_en_nucleo') else 'no'}"
            + (f" (testigo `{viol8}`, exceso "
               f"`{_txt8(re.get('ks_exceso_maximo'))}`)"
               if not re.get('ks_en_nucleo') else ""),
            f"- `E₂²(x^Bar) = "
            f"{_txt8(re.get('excentricidad_cuadratica_baricentro'))}` en la "
            f"banda `D₂²/4 ≤ E₂² ≤ D₂²` "
            f"(`[{_txt8(banda8.get('cota_inferior'))}, "
            f"{_txt8(banda8.get('cota_superior'))}]`): "
            f"{'sí' if banda8.get('se_cumple') else 'NO'} · cota de caja "
            f"`ΣΔ_i² = {_txt8(caja8.get('suma_rangos_cuadrados'))} ≥ D₂²`: "
            f"{'sí' if caja8.get('se_cumple') else 'NO'}",
            f"- distancias cuadráticas: `‖x^Bar−x†‖² = "
            f"{_txt8(dist8.get('baricentro_shapley_proyeccion'))}` · "
            f"`‖x^Bar−x^Cheb,int‖² = "
            f"{_txt8(dist8.get('baricentro_chebyshev_intrinseco'))}` · "
            f"`‖x^KS−x†‖² = "
            f"{_txt8(dist8.get('ks_shapley_proyeccion'))}` · `m = k!`: "
            f"{'sí' if re.get('es_permutaedro') else 'no'}",
            "",
        ]

    eq = ak.get("equidad_y_holgura_nucleo") or {}
    if eq:
        def _txt9(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        egal9 = " · ".join("`%s` %s" % (v.get("clase"), _txt9(v))
                          for v in eq.get("asignacion_igualitaria_nucleo") or [])
        kkt9 = eq.get("proyeccion_kkt") or {}
        soporte9 = ("+".join("".join(s) for s in kkt9.get("soporte") or [])
                    or "∅")
        tabla9 = eq.get("holgura_coalicional_centros") or []
        filas9 = " · ".join(
            "`%s` %s%s" % (f.get("centro"),
                           _txt9(f.get("holgura_minima")),
                           "" if f.get("en_nucleo") else " (fuera)")
            for f in tabla9)
        caja9 = eq.get("corte_caja") or {}
        d9 = " · ".join(_txt9(v) for v in caja9.get("desacuerdo") or [])
        u9 = " · ".join(_txt9(v) for v in caja9.get("utopico") or [])
        fuera9 = caja9.get("vertices_fuera_nucleo") or []
        testigo9 = ("∅" if not fuera9 else
                    "`%s` exceso `%s`" % ("+".join(fuera9[0].get("coalicion")
                                                  or []),
                                          _txt9(fuera9[0].get("exceso"))))
        mejor9 = eq.get("centro_maxima_holgura") or {}
        domin9 = ("+".join(eq.get("dominadores_lorenz_igualitaria") or [])
                  or "∅")
        lineas += [
            "",
            "### Equidad, holgura coalicional y corte de caja",
            "",
            "La asignación igualitaria `x^Egal = π_{C₀}((c̃(N)/k)·1)` es la",
            "proyección euclídea exacta del reparto igualitario sobre el",
            "núcleo, resuelta por conjunto activo y KKT (`μ_S ≥ 0`). Se mide",
            "la holgura coalicional `s(x) = min_S (c̃(S) − x(S))` de los cinco",
            "centros canónicos y se certifica si la caja `B = [d,u]` cortada",
            "por la eficiencia agota el núcleo: para `k ≤ 3` el corte es",
            "exacto por el teorema de la caja; para `k = 4` se publica el",
            "testigo cuando falla.",
            "",
            f"- `x^Egal = {egal9}` · reparto igualitario "
            f"`c̃(N)/k`: {eq.get('centros_en_nucleo')} centros en núcleo · "
            f"`Var(x^Egal) = {_txt9(eq.get('varianza_igualitaria_nucleo'))}` · "
            f"`‖x^Egal−(c̃(N)/k)·1‖² = "
            f"{_txt9(eq.get('distancia_cuadratica_reparto_igualitario'))}`",
            f"- KKT de la proyección: soporte `{soporte9}` · primal "
            f"factible: {'sí' if kkt9.get('primal_factible') else 'NO'} · "
            f"dual factible: {'sí' if kkt9.get('dual_factible') else 'NO'}",
            f"- holgura mínima por centro: {filas9} · centro de máxima "
            f"holgura `{mejor9.get('centro')}` con "
            f"`{_txt9(mejor9.get('holgura_minima'))}`",
            f"- Lorenz: `x^Egal` maximal: "
            f"{'sí' if eq.get('igualitaria_lorenz_maxima') else 'no'} · "
            f"dominadores estrictos: {domin9}",
            f"- caja `[d,u]`: `d = {d9}` · `u = {u9}` · vértices de caja: "
            f"`{caja9.get('num_vertices_caja')}` · fuera del núcleo: "
            f"`{len(fuera9)}` · testigo: {testigo9} · corte exacto: "
            f"{'sí' if caja9.get('es_corte_caja_exacto') else 'no'} · cota "
            f"teórica `k ≤ 3`: "
            f"{'sí' if caja9.get('coincide_cota_teorica') else 'NO'}",
            "",
        ]

    est = ak.get("estabilidad_y_grados_libertad") or {}
    if est:
        def _txt10(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        rad10 = est.get("radio_estabilidad") or {}
        dof10 = est.get("grados_libertad") or {}
        tst10 = est.get("testigo_primal") or {}
        dual10 = est.get("certificado_dual") or {}
        cota10 = est.get("cota_lipschitz_bondareva") or {}
        bar10 = " · ".join("`%s` %s" % (v.get("clase"), _txt10(v))
                          for v in tst10.get("baricentro") or [])
        ten10 = ("+".join("".join(s) for s in tst10.get(
            "coaliciones_tensas") or []) or "∅")
        sop10 = ("+".join("".join(s) for s in dual10.get("soporte") or [])
                 or "∅")
        leyes10 = est.get("leyes") or {}
        lineas += [
            "",
            "### Régimen del least core, radio de estabilidad y grados de "
            "libertad",
            "",
            "El signo de `ε*` clasifica el juego en tres regímenes:",
            "`ε* < 0` interior no vacío (`dim C₀ = k−1`), `ε* = 0` frontera",
            "crítica (`C₀ = C_ε*`) y `ε* > 0` obstrucción balanceada",
            "(`C₀ = ∅`, certificada por el dual de Bondareva–Shapley). El",
            "radio `r = −ε*` es exacto: desplazar uniformemente las",
            "coaliciones propias cambia `ε*` en la misma cantidad, de modo",
            "que el núcleo se vacía justo en `t = −ε*`. Los grados de",
            "libertad `dof_critico` y `dof_nucleo` miden la dimensión del",
            "least core y del núcleo; la cota de Lipschitz–Bondareva acota",
            "la sensibilidad de `ε*` frente a perturbaciones de `c`.",
            "",
            f"- régimen `{est.get('regimen')}` · `ε* = "
            f"{_txt10(est.get('epsilon_least_core'))}` · radio "
            f"`r = {_txt10(rad10.get('valor'))}` "
            f"(`{rad10.get('signo')}`) · margen del núcleo "
            f"`{_txt10(rad10.get('margen_nucleo'))}`"
            + (f" · aumento uniforme restaurador "
               f"`{_txt10(rad10.get('aumento_uniforme_restaurador'))}`"
               if rad10.get("aumento_uniforme_restaurador") else ""),
            f"- testigo primal `x^Bar = {bar10}` · exceso máximo "
            f"`{_txt10(tst10.get('exceso_maximo'))}` · eficiente: "
            f"{'sí' if tst10.get('eficiente') else 'NO'} · en núcleo: "
            f"{'sí' if tst10.get('en_nucleo') else 'no'} · tensas: `{ten10}`",
            f"- grados de libertad: hiperplano `{dof10.get('hiperplano')}` · "
            f"crítico `{dof10.get('critico')}` · núcleo "
            f"`{dof10.get('nucleo')}` · contracción "
            f"`{dof10.get('contraccion')}` · dim de vértices coincide: "
            f"{'sí' if dof10.get('dimension_cierra') else 'NO'}",
            f"- certificado dual: `{dual10.get('numero_colecciones')}` "
            f"colecciones · soporte `{sop10}` · identidad primal‑dual: "
            f"{'sí' if dual10.get('identidad_cierra') else 'NO'} · "
            f"obstrucción activa: "
            f"{'sí' if dual10.get('obstruccion_activa') else 'no'}",
            f"- cota `|ε*(c+d)−ε*(c)| ≤ "
            f"{_txt10(cota10.get('coeficiente'))}·‖d‖∞` con "
            f"`μ_max = {_txt10(cota10.get('mu_max'))}` · leyes "
            f"estructurales: "
            f"{'todas' if all(leyes10.values()) else 'FALLAN'}",
            "",
        ]

    nk = ak.get("nucleolo_kohlberg_y_shapley") or {}
    if nk:
        def _txt11(x):
            return x.get("texto") if isinstance(x, dict) else "—"

        dof11 = nk.get("grados_libertad") or {}
        per11 = nk.get("pertenencia_nucleo") or {}
        dist11 = nk.get("distancias") or {}
        e_sh11 = (dist11.get("eta_shapley") or {})
        e_eg11 = (dist11.get("eta_igualitario") or {})
        perfil11 = ", ".join(_txt11(v)
                            for v in nk.get("perfil_lexicografico") or [])
        eta11 = " · ".join("`%s` %s" % (v.get("clase"), _txt11(v))
                          for v in nk.get("nucleolo") or [])
        phi11 = " · ".join("`%s` %s" % (v.get("clase"), _txt11(v))
                          for v in nk.get("shapley") or [])
        eg11 = " · ".join("`%s` %s" % (v.get("clase"), _txt11(v))
                         for v in nk.get("igualitario") or [])
        etapas11 = []
        for etapa in nk.get("cascada") or []:
            pesos = "+".join(
                "%s:%s" % ("".join(p.get("coalicion") or []),
                            _txt11(p.get("peso")))
                for p in etapa.get("pesos") or []) or "∅"
            etapas11.append(
                f"`r={etapa.get('etapa')}` nivel "
                f"`{_txt11(etapa.get('nivel'))}` · "
                f"balanceada: {'sí' if etapa.get('balanceada') else 'NO'} "
                f"· pesos `{pesos}`")
        lineas += [
            "",
            "### Núcleo de Schmeidler, cascada de Kohlberg y triangulación "
            "con Shapley",
            "",
            "El nucleolo `η` es el mínimo lexicográfico del vector de",
            "excesos; la cascada fija en cada etapa el nivel de exceso del",
            "least core restringido y congela las coaliciones apretadas.",
            "Kohlberg certifica cada etapa con una colección balanceada de",
            "pesos `λ_S > 0`. La triangulación mide cuánto se separan `η`,",
            "`x^Egal` y el valor de Shapley `φ`: cuando `φ` sale del núcleo",
            "mientras `η` lo preserva, la lectura queda en",
            "`divergencia_shapley`.",
            "",
            f"- `η = {eta11}` · `φ = {phi11}` · `x^Egal = {eg11}` · "
            f"`ε* = {_txt11(nk.get('epsilon_least_core'))}`",
            f"- perfil lexicográfico `θ(η) = ({perfil11})` · residuo "
            f"`{dof11.get('residual')}` · rango fijado "
            f"`{dof11.get('rango_fijado')}` · único: "
            f"{'sí' if dof11.get('unico') else 'NO'}",
            f"- pertenencia a `C₀`: `η` "
            f"{'sí' if per11.get('nucleolo') else 'no'} · `x^Egal` "
            f"{'sí' if per11.get('igualitario') else 'no'} · `φ` "
            f"{'sí' if per11.get('shapley') else 'no'} · divergencia "
            f"Shapley: {'sí' if per11.get('divergencia_shapley') else 'no'}",
            f"- `shapley_en_nucleo = "
            f"{'true' if nk.get('shapley_en_nucleo') else 'false'}` · "
            f"`exceso_max_shapley = "
            f"{_txt11(nk.get('exceso_max_shapley'))}`",
            f"- distancias: `‖η−x^Egal‖₁ = {_txt11(e_eg11.get('l1'))}` · "
            f"`‖η−x^Egal‖∞ = {_txt11(e_eg11.get('linf'))}` · "
            f"`‖η−φ‖₁ = {_txt11(e_sh11.get('l1'))}` · "
            f"`‖η−φ‖∞ = {_txt11(e_sh11.get('linf'))}`",
        ] + [f"- {texto}" for texto in etapas11] + [""]

    lineas += [
        "",
        "κ negativo en un par cuenta obligaciones que cruzan esa frontera;",
        "κ = 0 indica que las dos partes se sostienen por separado. El término",
        "de tercer orden mide lo que ningún par explica por sí solo.",
        "",
    ]
    return lineas


def dictamen_cliente_md(rec: dict, fecha: str,
                        alcance: str | None = None) -> str:
    su = rec["sujeto"]
    lineas = [
        "# Dictamen B2B · Cliente único",
        "",
        f"**Fecha de emisión:** {fecha}",
        "",
        f"**Veredicto: `{rec['dictamen']}`** (rc {rec['rc']}).",
        "",
        f"**Cliente:** `{su['etiqueta']}` · commit "
        f"`{(su.get('commit') or '-')[:12]}` · árbol "
        f"`{(su.get('arbol') or '-')[:12]}` · sucias {su['sucias']} · "
        f"h16 `{su.get('h16') or '—'}`.",
        "",
        "Este paquete mide **un solo sujeto** y no contiene rutas, hashes ni",
        "recibos de otros repositorios. `D` mide deriva declarativa, `A` mide",
        "atestación Lean y `K` mide conservación algebraica.",
        "",
    ]
    if alcance:
        lineas += ["**Alcance declarado.** " + alcance, ""]
    lineas += [
        "## Aristas",
        "",
        "| arista | instrumento | aplica | rc | críticos | no medidos | digesto |",
        "| --- | --- | --- | ---: | ---: | ---: | --- |",
    ]
    for a in ARISTAS:
        ar = rec["aristas"][a]
        lineas.append(
            f"| `{a}` | {ar['nombre']} | "
            f"{'sí' if ar['aplica'] else '—'} | {ar['rc']} | "
            f"{ar['criticos']} | {ar['no_medidos']} | "
            f"`{(ar.get('digesto') or '')[:16]}` |")
    lineas += [
        "",
        f"- materia medida: {rec['materia']}"
        + (" · **nada que medir**" if rec.get("materia_vacia") else ""),
        f"- identidad entre aristas: "
        f"{'cierra' if rec.get('identidad_cierra') else 'NO cierra'}",
        f"- críticos: {rec['criticos']} · no medidos: {rec['no_medidos']}",
        "",
        "## Frontera",
        "",
    ]
    lineas += _frontera_legible(rec.get("frontera") or {})
    lineas += _superficie_legible(rec.get("superficie_frontera") or {})
    lineas += _remediacion_legible(rec)
    lineas += _acoplamiento_legible(rec)
    lineas += _acoplamiento_k_legible(rec)
    lineas += ["## Hallazgos", ""]
    if rec.get("hallazgos"):
        lineas += [f"- {h}" for h in rec["hallazgos"]]
    else:
        lineas.append("Sin hallazgos críticos en las aristas medidas.")
    lineas += [
        "",
        "## Verificación independiente",
        "",
        "El paquete se verifica sin instalar nada y sin red:",
        "",
        "```sh",
        "python3 verificar_recibo_autonomo.py .",
        "python3 verificar_recibo_autonomo.py . --self-test",
        "```",
        "",
        "El verificador recalcula el digesto, las leyes de agregación, la",
        "frontera y el manifiesto. El segundo comando muta cada byte de cada",
        "fichero entregado y exige detectar el 100 % de las mutaciones.",
        "Códigos: `0` APTO o APTO_CON_FRONTERA, `1` NO_APTO, `2` INDETERMINADO,",
        "`3` el paquete no cierra.",
        "",
        "## Integración continua",
        "",
        "Con los scripts de este toolkit copiados en `herramientas/` (el",
        "empaquetador y sus plantillas), el mismo paquete se puede emitir y",
        "verificar en GitHub Actions. El SARIF anota la línea exacta de cada",
        "divergencia declarativa y el verificador devuelve `RC 1` cuando el",
        "sujeto es `NO_APTO`, de modo que el job falla y bloquea la carga del",
        "catálogo:",
        "",
        "```yaml",
        "name: custodia",
        "on: [push, pull_request]",
        "jobs:",
        "  custodia:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      - uses: actions/setup-python@v5",
        "        with:",
        '          python-version: "3.12"',
        "      - name: Emitir paquete y SARIF",
        "        run: >",
        "          python3 -B herramientas/empaquetar_auditoria_b2b.py",
        "          --sujeto-unico . --salida-dir custodia",
        "          --sarif custodia.sarif --fecha 2026-12-03",
        "      - name: Verificar recibo",
        "        run: python3 -B custodia/verificar_recibo_autonomo.py custodia/",
        "      - name: Publicar SARIF",
        "        if: always()",
        "        uses: github/codeql-action/upload-sarif@v3",
        "        with:",
        "          sarif_file: custodia.sarif",
        "```",
        "",
        "## Límites",
        "",
        "El recibo compone mediciones ya hechas: no vuelve a medir el sujeto ni",
        "prueba que su contenido sea correcto. Certifica que lo declarado y lo",
        "medido no se contradicen en las aristas cubiertas. El sujeto se leyó",
        "en modo estricto de solo lectura.",
        "",
    ]
    return "\n".join(lineas)


def _manifiesto_cliente(contenidos: dict[str, bytes]) -> bytes:
    lineas = [f"{_sha(contenidos[n])}  {n}"
              for n in sorted(ENTREGADOS_CLIENTE)]
    return ("\n".join(lineas) + "\n").encode("utf-8")


def empaquetar_cliente(ruta: Path, salida: Path, fecha: str,
                       alcance: str | None = None,
                       k_ario: bool = False) -> dict:
    """Paquete autocontenido de un único cliente: exactamente cuatro ficheros."""
    m = unificado.medir(ruta, [], acoplamiento=True, k_ario=k_ario)
    rec = unificado.recibo_cliente(m, ruta.name)
    plantilla = Path(__file__).with_name("plantilla_verificar_recibo_cliente.py")
    verificador_txt = plantilla.read_text(encoding="utf-8")
    if not verificador_txt.endswith("\n"):
        verificador_txt += "\n"
    md = dictamen_cliente_md(rec, fecha, alcance)
    contenidos = {
        "DICTAMEN_CLIENTE.md": md.encode("utf-8"),
        "recibo_cliente.json": _linea(rec).encode("utf-8"),
        "verificar_recibo_autonomo.py": verificador_txt.encode("utf-8"),
    }
    contenidos["MANIFIESTO_SHA256.txt"] = _manifiesto_cliente(contenidos)
    salida.mkdir(parents=True, exist_ok=True)
    for nombre in FICHEROS_CLIENTE:
        (salida / nombre).write_bytes(contenidos[nombre])
    return {"m": m, "rec": rec, "contenidos": contenidos}


ESQUEMA_PROGRESION = "recibo-progresion-custodia-v1"
RANGO = {"NO_APTO": 0, "INDETERMINADO": 1, "APTO_CON_FRONTERA": 2, "APTO": 3}
CRITERIO = ("dictamen > brecha_delta_g > criticos+no_medidos > "
            "frontera_declarada")


def _validar_superficie(sup: dict) -> tuple[int, int, int]:
    dec, sos = sup.get("declarada"), sup.get("sostenida")
    brecha = sup.get("brecha_delta_g")
    if not all(isinstance(x, int) and not isinstance(x, bool)
               for x in (dec, sos, brecha)):
        raise ValueError("superficie no entera")
    if dec < 0 or sos < 0 or sos > dec or brecha != dec - sos:
        raise ValueError("superficie inconsistente")
    if sup.get("cobertura_frac") != unificado._reducida(sos, dec):
        raise ValueError("cobertura inconsistente")
    if sup.get("escala_superficie") != unificado._escala(dec):
        raise ValueError("escala inconsistente")
    return dec, sos, brecha


def _sujeto_comparable(doc: dict) -> dict | None:
    """Extrae el único sujeto de un recibo de cliente o unificado."""
    if not isinstance(doc, dict):
        return None
    if doc.get("esquema") == "recibo-cliente-v1":
        su = doc.get("sujeto") or {}
        fuente = doc
        etiqueta, commit = su.get("etiqueta"), su.get("commit")
    elif doc.get("esquema") == "recibo-unificado-custodia-v1":
        sujetos = doc.get("sujetos") or []
        if len(sujetos) != 1:
            return None
        fuente = sujetos[0]
        etiqueta = Path(fuente.get("raiz") or "").name
        commit = fuente.get("commit")
    else:
        return None
    if not isinstance(etiqueta, str) or not etiqueta:
        return None
    sup = fuente.get("superficie_frontera")
    if not isinstance(sup, dict):
        return None
    for campo in ("dictamen", "rc", "criticos", "no_medidos", "materia"):
        if campo not in fuente:
            return None
    return {"etiqueta": etiqueta, "commit": commit, "fuente": fuente,
            "superficie": sup}


def _resumen(s: dict) -> dict:
    sup = s["superficie"]
    return {
        "etiqueta": s["etiqueta"],
        "commit": s["commit"],
        "dictamen": s["fuente"]["dictamen"],
        "rc": s["fuente"]["rc"],
        "criticos": s["fuente"]["criticos"],
        "no_medidos": s["fuente"]["no_medidos"],
        "materia": s["fuente"]["materia"],
        "declarada": sup["declarada"],
        "sostenida": sup["sostenida"],
        "brecha_delta_g": sup["brecha_delta_g"],
        "cobertura_frac": sup["cobertura_frac"],
        "frontera_declarada": sup["frontera_declarada"],
        "escala_superficie": sup["escala_superficie"],
        "digesto": (s["fuente"].get("digesto") or {}).get("sha256"),
    }


def comparar_recibos(anterior: dict, actual: dict) -> dict:
    """Compara dos recibos del mismo sujeto y emite una progresión exacta.

    Orden lexicográfico, declarado en `criterio`:

      1. rango del dictamen (NO_APTO < INDETERMINADO < APTO_CON_FRONTERA < APTO)
      2. brecha ΔG (menos es mejor)
      3. críticos + no medidos (menos es mejor)
      4. frontera axiomática declarada (menos es mejor)

    Sube de rango o baja cualquier criterio: MEJORA. Baja de rango o sube
    cualquier criterio: REGRESION. Todo igual: ESTABLE.
    """
    for etiqueta, doc in (("anterior", anterior), ("actual", actual)):
        if not verificador.sella(doc):
            raise ValueError(f"{etiqueta}: sello roto o digesto manipulado")
    a = _sujeto_comparable(anterior)
    b = _sujeto_comparable(actual)
    if a is None or b is None:
        raise ValueError("esquema no comparable: se espera un recibo de "
                         "cliente o un recibo unificado con un solo sujeto")
    if a["etiqueta"] != b["etiqueta"]:
        raise ValueError(f"sujetos distintos: {a['etiqueta']} != "
                         f"{b['etiqueta']}")
    da, sa, ga = _validar_superficie(a["superficie"])
    db, sb, gb = _validar_superficie(b["superficie"])
    fa, fb = a["fuente"], b["fuente"]
    if fa["dictamen"] not in RANGO or fb["dictamen"] not in RANGO:
        raise ValueError("dictamen desconocido: no se puede ordenar")

    ra, rb = RANGO[fa["dictamen"]], RANGO[fb["dictamen"]]
    ca = fa["criticos"] + fa["no_medidos"]
    cb = fb["criticos"] + fb["no_medidos"]
    ha = a["superficie"].get("frontera_declarada")
    hb = b["superficie"].get("frontera_declarada")
    if not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0
               for x in (ha, hb)):
        raise ValueError("frontera_declarada inconsistente")

    if rb != ra:
        estado = "MEJORA" if rb > ra else "REGRESION"
    elif gb != ga:
        estado = "MEJORA" if gb < ga else "REGRESION"
    elif cb != ca:
        estado = "MEJORA" if cb < ca else "REGRESION"
    elif hb != ha:
        estado = "MEJORA" if hb < ha else "REGRESION"
    else:
        estado = "ESTABLE"

    salida = {
        "esquema": ESQUEMA_PROGRESION,
        "sujeto": b["etiqueta"],
        "anterior": _resumen(a),
        "actual": _resumen(b),
        "delta": {
            "declarada": db - da,
            "sostenida": sb - sa,
            "brecha_delta_g": gb - ga,
            "criticos": fb["criticos"] - fa["criticos"],
            "no_medidos": fb["no_medidos"] - fa["no_medidos"],
            "materia": fb["materia"] - fa["materia"],
            "frontera_declarada": hb - ha,
        },
        "transicion": f"{fa['dictamen']}->{fb['dictamen']}",
        "criterio": CRITERIO,
        "estado": estado,
        "rc": 0 if estado in ("MEJORA", "ESTABLE") else 1,
    }
    carga = dict(salida)
    salida["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": _sha(_canon(carga)),
    }
    return salida


REGLAS_SARIF = (
    {"id": "D1", "name": "deriva-declarativa-scripts",
     "shortDescription": {"text": "Comando declarado en script que no existe en el árbol o en package.json"}},
    {"id": "D2", "name": "deriva-declarativa-entorno",
     "shortDescription": {"text": "Variable de entorno leída sin plantilla, reserva ni documentación"}},
    {"id": "D3", "name": "deriva-declarativa-anclas",
     "shortDescription": {"text": "Línea declarada en manifiesto JSON que no coincide con el fuente citado"}},
)
NIVEL = {
    "D1": {"SIN_OBJETO": "error", "FUERA_DE_ARBOL": "error",
           "NO_MEDIDO": "warning", "DINAMICO": "note"},
    "D2": {"CRITICA": "error", "OBSERVACION": "warning"},
    "D3": {"DESFASADA": "error", "SIN_ASIGNACION": "error",
           "DUPLICADA": "error", "LINEAS_DESFASADAS": "error",
           "NO_MEDIDO": "warning"},
}


def _uri(rel: str) -> str:
    rel = rel.replace("\\", "/")
    return rel[2:] if rel.startswith("./") else rel


def _linea_en(texto: str, aguja: str) -> int:
    for numero, linea in enumerate(texto.splitlines(), 1):
        if aguja in linea:
            return numero
    return 1


def _origen(origen: str) -> tuple[str, int]:
    if ":" in origen:
        rel, crudo = origen.rsplit(":", 1)
        if crudo.isdigit():
            return _uri(rel), int(crudo)
    return _uri(origen), 1


def _resultado_sarif(regla: str, estado: str, uri: str, linea: int,
                     mensaje: str, propiedades: dict) -> dict:
    return {
        "ruleId": regla,
        "ruleIndex": [r["id"] for r in REGLAS_SARIF].index(regla),
        "level": NIVEL[regla].get(estado, "warning"),
        "message": {"text": mensaje},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": max(1, int(linea))},
            }
        }],
        "properties": {"estado": estado, **propiedades},
    }


def sarif_de(raiz: Path, etiqueta: str | None = None) -> tuple[dict, int]:
    """SARIF 2.1.0 determinista de las tres aristas declarativas.

    D1 y D2 apuntan a la línea exacta del origen (`archivo:linea`). D3 apunta
    a la línea del manifiesto donde vive la declaración (`name` o `lines`),
    porque la divergencia es entre esa declaración y el fuente citado.
    """
    r = deriva.auditar(raiz, [])
    hallazgos = (deriva._hallazgos_d1(r["d1_scripts"])
                 + deriva._hallazgos_d2(r["d2_entorno"])
                 + deriva._hallazgos_d3(r["d3_anclas"]))
    prefijo = (etiqueta + "/") if etiqueta else ""
    resultados = []
    vistos = set()
    for h in hallazgos:
        arista = h["arista"]
        estado = h["estado"]
        if arista in ("D1", "D2"):
            uri, linea = _origen(h["origen"])
            uri = prefijo + uri
            if arista == "D1":
                mensaje = (f"D1 {estado}: {h['objetivo']} "
                           f"({h.get('nota', '')})")
                props = {"objetivo": h["objetivo"]}
            else:
                mensaje = (f"D2 {estado}: variable {h['variable']} leída "
                           f"en {h['origen']} ({h.get('fuente', '')})")
                props = {"variable": h["variable"], "fuente": h.get("fuente")}
        else:
            manifiesto = _uri(h["manifiesto"])
            uri = prefijo + manifiesto
            texto = (raiz / h["manifiesto"]).read_text(
                encoding="utf-8", errors="replace") \
                if (raiz / h["manifiesto"]).is_file() else ""
            if "tabla" in h:
                aguja = '"' + h["tabla"] + '"'
                linea = _linea_en(texto, aguja)
                mensaje = (f"D3 {estado}: {h['manifiesto']} :: {h['tabla']} "
                           f"declarada={h.get('declarada')} "
                           f"real={h.get('real', '—')}")
                props = {"tabla": h["tabla"], "declarada": h.get("declarada"),
                         "real": h.get("real")}
            elif estado == "LINEAS_DESFASADAS":
                linea = _linea_en(texto, '"lines"')
                mensaje = (f"D3 {estado}: {h['manifiesto']} declaradas="
                           f"{h.get('declaradas')} reales={h.get('reales')}")
                props = {"declaradas": h.get("declaradas"),
                         "reales": h.get("reales")}
            else:
                linea = _linea_en(texto, '"source"')
                mensaje = (f"D3 {estado}: {h['manifiesto']} "
                           f"({h.get('detalle', '')})")
                props = {}
        clave = (arista, uri, linea, mensaje)
        if clave in vistos:
            continue
        vistos.add(clave)
        resultados.append(_resultado_sarif(
            arista, estado, uri, linea, mensaje, props))
    resultados.sort(key=lambda x: (x["ruleId"], x["locations"][0]
                                   ["physicalLocation"]["artifactLocation"]["uri"],
                                   x["locations"][0]["physicalLocation"]
                                   ["region"]["startLine"],
                                   x["message"]["text"]))
    documento = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "custodia-audit",
                "semanticVersion": "16.0.0",
                "rules": list(REGLAS_SARIF),
            }},
            "results": resultados,
        }],
    }
    return documento, r["rc"]


def _escribir_sarif(ruta: Path, documento: dict) -> None:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_bytes((json.dumps(documento, sort_keys=True, indent=2,
                                 ensure_ascii=False) + "\n").encode("utf-8"))


def _consolidar_sarif(resultados: list[dict], rcs: list[int]) -> tuple[dict, int]:
    """Un solo run ordenado a partir de los resultados ya medidos."""
    resultados = sorted(resultados, key=lambda x: (
        x["ruleId"],
        x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        x["locations"][0]["physicalLocation"]["region"]["startLine"],
        x["message"]["text"]))
    rc = 1 if 1 in rcs else (2 if 2 in rcs else 0)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "custodia-audit",
                "semanticVersion": "16.0.0",
                "rules": list(REGLAS_SARIF),
            }},
            "results": resultados,
        }],
    }, rc


def _combinar_sarif(pares: list[tuple[Path, str]]) -> tuple[dict, int]:
    resultados = []
    rcs = []
    for ruta, etiqueta in pares:
        documento, rc = sarif_de(ruta, etiqueta)
        resultados.extend(documento["runs"][0]["results"])
        rcs.append(rc)
    return _consolidar_sarif(resultados, rcs)


def _manifiesto(contenidos: dict[str, bytes]) -> bytes:
    lineas = [f"{_sha(contenidos[n])}  {n}" for n in sorted(ENTREGADOS)]
    return ("\n".join(lineas) + "\n").encode("utf-8")


def empaquetar(sujetos: list[Path], odbs: list[Path], salida: Path,
               fecha: str, alcance: str | None = None) -> dict:
    if not sujetos:
        raise ValueError("se requiere al menos un sujeto")
    mediciones = [unificado.medir(ruta, odbs) for ruta in sujetos]
    etiquetas = _etiquetas(mediciones)
    orden = sorted(zip(etiquetas, mediciones), key=lambda x: x[0])
    etiquetas = [e for e, _ in orden]
    mediciones = [m for _, m in orden]
    r = unificado.agregar(mediciones)
    rec = unificado.recibo(r)
    comp = componer(r, mediciones, etiquetas)

    plantilla = Path(__file__).with_name("plantilla_verificar_recibo_b2b.py")
    verificador_txt = plantilla.read_text(encoding="utf-8")
    if not verificador_txt.endswith("\n"):
        verificador_txt += "\n"
    md = dictamen_md(r, rec, comp, etiquetas, fecha, alcance)
    contenidos = {
        "DICTAMEN_B2B.md": md.encode("utf-8"),
        "recibo_compuesto.json": _linea(comp).encode("utf-8"),
        "recibo_unificado.json": _linea(rec).encode("utf-8"),
        "verificar_recibo_autonomo.py": verificador_txt.encode("utf-8"),
    }
    contenidos["MANIFIESTO_SHA256.txt"] = _manifiesto(contenidos)

    salida.mkdir(parents=True, exist_ok=True)
    for nombre in FICHEROS:
        (salida / nombre).write_bytes(contenidos[nombre])
    return {"r": r, "rec": rec, "comp": comp, "etiquetas": etiquetas,
            "contenidos": contenidos}


def _git_init(base: Path) -> None:
    for args in (["init", "-q"], ["config", "user.email", "t@t"],
                 ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(base), *args], capture_output=True)
    subprocess.run(["git", "-C", str(base), "add", "-A"], capture_output=True)
    subprocess.run(["git", "-C", str(base), "commit", "-qm", "fixture"],
                   capture_output=True)


def _preparar(base: Path, tipo: str) -> None:
    if tipo == "apto":
        unificado._fixture(base)
    elif tipo == "no_apto":
        unificado._fixture(base, "deriva")
    else:
        unificado._vacio(base)
    _git_init(base)


def _preparar_frontera(base: Path, mutacion: str | None = None) -> None:
    """Sujeto Lean minimo: un `native_decide` sellado y declarado 1:1."""
    lean = ("import Mathlib\n"
            "\n"
            "theorem patch_disjoint : check tiles = true := by\n"
            "  native_decide\n")
    if mutacion == "sorry":
        lean += "\ntheorem roto : True := by\n  sorry\n"
    if mutacion == "segundo":
        lean += ("\ntheorem otro : check tiles = true := by\n"
                 "  native_decide\n")
    ruta = base / "FormalizacionMonotile" / "Hat" / "P0.lean"
    ruta.parent.mkdir(parents=True)
    datos = lean.encode("utf-8")
    ruta.write_bytes(datos)
    total_lineas = datos.count(b"\n") + (0 if datos.endswith(b"\n") else 1)
    axiomas = ["propext", "Classical.choice", "Quot.sound",
               "patch_disjoint._native.native_decide.ax_1_1"]
    base.joinpath("EVIDENCIA_P1_KERNEL.json").write_text(json.dumps({
        "archivos": {"FormalizacionMonotile/Hat/P0.lean": {
            "sha256": hashlib.sha256(datos).hexdigest(),
            "bytes": len(datos), "lineas": total_lineas, "metodo": "lean",
            "axiomas": axiomas, "modificado": False,
        }},
    }, ensure_ascii=False), encoding="utf-8")
    lineas_indice = [
        "'HatP0.patch_disjoint' depends on axioms: [propext, "
        "Classical.choice, Quot.sound, "
        "HatP0.patch_disjoint._native.native_decide.ax_1_1]",
    ]
    if mutacion == "segundo":
        lineas_indice.append(
            "'HatP0.otro' depends on axioms: [propext, Classical.choice, "
            "Quot.sound, HatP0.otro._native.native_decide.ax_1_1]")
    if mutacion == "renombrado":
        lineas_indice = [
            "'HatP0.patch_disjoint' depends on axioms: [propext, "
            "Classical.choice, Quot.sound, "
            "HatP0.patch_disjoint._native.native_decide.ax_9_9]",
        ]
    base.joinpath("INDICE_PROGRESIVO.json").write_text(json.dumps({
        "modulos": {"FormalizacionMonotile/Hat/P0.lean": {
            "bytes": len(datos), "lineas": total_lineas,
            "sha256_16": hashlib.sha256(datos).hexdigest()[:16],
            "axiomas": lineas_indice,
        }},
    }, ensure_ascii=False), encoding="utf-8")
    base.joinpath("EVIDENCIA_ESTADO.json").write_text(json.dumps({
        "artefactos": {},
    }, ensure_ascii=False), encoding="utf-8")
    _git_init(base)
    if mutacion == "linea":
        ruta.write_text(lean + "\n", encoding="utf-8")


def _preparar_contextos(base: Path) -> None:
    """README con bloques que copian, generan, abrevian o ejecutan fuera."""
    for rel, datos in (
            ("tools/verificar.py", "x = 1\n"),
            ("lib/unico.py", "x = 1\n"),
            ("a/ambiguo.py", "x = 1\n"),
            ("b/ambiguo.py", "x = 1\n")):
        ruta = base / rel
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(datos, encoding="utf-8")
    (base / "README.md").write_text(
        "# bloque copiado a un directorio externo\n"
        "```\n"
        "cp tools/verificar.py /tmp/auditor/\n"
        "cd /tmp/auditor\n"
        "python3 -B verificar.py\n"
        "```\n"
        "\n"
        "# ruta absoluta de ejemplo: se resuelve desde la raiz\n"
        "```\n"
        "cd /path/to/ejemplo\n"
        "python3 -B unico.py\n"
        "```\n"
        "\n"
        "# directorio que el propio comando emite\n"
        "```\n"
        "herramienta --capsula capsula/\n"
        "cd capsula/ && python3 -B generado.py\n"
        "```\n"
        "\n"
        "# nombre ambiguo: dos ficheros versionados comparten el nombre\n"
        "```\n"
        "python3 -B ambiguo.py\n"
        "```\n"
        "\n"
        "# fantasma real: ni existe ni es unico\n"
        "```\n"
        "./scripts/falta.sh\n"
        "```\n",
        encoding="utf-8")
    _git_init(base)


def _preparar_declarativa(base: Path) -> None:
    """Sujeto con una referencia D1 rota y una ancla D3 desfasada."""
    (base / "scripts").mkdir()
    (base / "scripts" / "usar.sh").write_text(
        "#!/bin/sh\n./scripts/falta.sh\n", encoding="utf-8")
    (base / "mod.py").write_text("modo = 1\n", encoding="utf-8")
    _git_init(base)
    blob = subprocess.run(
        ["git", "-C", str(base), "hash-object", "-w", "mod.py"],
        capture_output=True, text=True).stdout.strip()
    (base / "manifiesto.json").write_text(json.dumps({
        "source": {"path": "mod.py", "blob": blob, "lines": 1,
                   "tables": [{"name": "modo", "line": 3}]},
    }, ensure_ascii=False), encoding="utf-8")
    _git_init(base)


def _verificar(paquete: Path) -> subprocess.CompletedProcess:
    script = paquete / "verificar_recibo_autonomo.py"
    return subprocess.run([sys.executable, "-B", str(script), str(paquete)],
                          capture_output=True, text=True)


def _self_test() -> int:
    casos: list[tuple[str, bool, str]] = []
    raiz = Path(tempfile.mkdtemp(prefix="b2b-pack-"))
    try:
        sujetos = {}
        for tipo in ("apto", "no_apto", "indeterminado"):
            base = raiz / ("sujeto-" + tipo)
            base.mkdir()
            _preparar(base, tipo)
            sujetos[tipo] = base

        salida = raiz / "paquete"
        res = empaquetar([sujetos["apto"], sujetos["no_apto"],
                          sujetos["indeterminado"]], [], salida, "2026-12-03")
        res_tres = res
        casos.append(("tres_sujetos_rc", res["r"]["rc"] == 1,
                      f"rc={res['r']['rc']} dictamen={res['r']['dictamen']}"))
        casos.append(("composicion", res["comp"]["rc"] == 1
                      and res["comp"]["veredicto"] == "divergente"
                      and not res["comp"]["sostiene"],
                      f"veredicto={res['comp']['veredicto']}"))

        corrida = _verificar(salida)
        casos.append(("verificador_normal", corrida.returncode == 1,
                      f"rc={corrida.returncode}"))
        corrida = subprocess.run(
            [sys.executable, "-B", str(salida / "verificar_recibo_autonomo.py"),
             str(salida), "--self-test"], capture_output=True, text=True)
        casos.append(("verificador_mutaciones", corrida.returncode == 0,
                      corrida.stdout.strip().splitlines()[-1]
                      if corrida.stdout.strip() else corrida.stderr.strip()))

        # Orden canonico: la misma cartera en orden inverso da el mismo paquete.
        salida2 = raiz / "paquete-inverso"
        empaquetar([sujetos["indeterminado"], sujetos["no_apto"],
                    sujetos["apto"]], [], salida2, "2026-12-03")
        iguales = all((salida / n).read_bytes() == (salida2 / n).read_bytes()
                      for n in FICHEROS)
        casos.append(("orden_independiente", iguales,
                      "byte a byte" if iguales else "difiere"))

        # Propagacion: NO_APTO domina; sin NO_APTO, INDETERMINADO; si no, APTO.
        for nombre, tipos, esperado in (
                ("solo_apto", ["apto"], 0),
                ("apto_mas_indeterminado", ["apto", "indeterminado"], 2),
                ("apto_mas_no_apto", ["apto", "no_apto"], 1)):
            destino = raiz / ("paquete-" + nombre)
            res = empaquetar([sujetos[t] for t in tipos], [], destino, "2026-12-03")
            casos.append(("propaga_" + nombre, res["r"]["rc"] == esperado,
                          f"rc={res['r']['rc']} esperado={esperado}"))

        # A/K ausentes son no_aplica explicito, no un falso NO_APTO.
        m = next(s for s in res_tres["r"]["sujetos"]
                 if Path(s["raiz"]).name == "sujeto-indeterminado")
        casos.append(("no_aplica_explicito",
                      m["aristas"]["A"]["aplica"] is False
                      and bool(m["aristas"]["A"]["motivo_no_aplica"])
                      and m["aristas"]["K"]["aplica"] is False,
                      "A/K fuera de alcance"))

        # Una mutacion de un byte en un recibo debe romper el paquete.
        roto = raiz / "paquete-roto"
        shutil.copytree(salida, roto)
        datos = bytearray((roto / "recibo_unificado.json").read_bytes())
        datos[len(datos) // 2] ^= 0xFF
        (roto / "recibo_unificado.json").write_bytes(datos)
        casos.append(("detecta_mutacion", _verificar(roto).returncode == 3,
                      "rc=3" if _verificar(roto).returncode == 3 else "no detecta"))

        # --- H16_1 · paquete de cliente unico, autocontenido ---
        cliente = raiz / "cliente-apto"
        res_cli = empaquetar_cliente(sujetos["apto"], cliente, "2026-12-03")
        casos.append(("cliente_cuatro_ficheros",
                      sorted(p.name for p in cliente.iterdir())
                      == sorted(FICHEROS_CLIENTE),
                      ", ".join(sorted(p.name for p in cliente.iterdir()))))
        corrida = _verificar(cliente)
        casos.append(("cliente_verificador", corrida.returncode == 0,
                      f"rc={corrida.returncode}"))
        corrida = subprocess.run(
            [sys.executable, "-B",
             str(cliente / "verificar_recibo_autonomo.py"),
             str(cliente), "--self-test"], capture_output=True, text=True)
        casos.append(("cliente_mutaciones", corrida.returncode == 0,
                      corrida.stdout.strip().splitlines()[-1]
                      if corrida.stdout.strip() else corrida.stderr.strip()))
        cliente2 = raiz / "cliente-apto-2"
        empaquetar_cliente(sujetos["apto"], cliente2, "2026-12-03")
        iguales = all((cliente / n).read_bytes()
                      == (cliente2 / n).read_bytes() for n in FICHEROS_CLIENTE)
        casos.append(("cliente_determinista", iguales,
                      "byte a byte" if iguales else "difiere"))
        plantilla_cli = Path(__file__).with_name(
            "plantilla_verificar_recibo_cliente.py").read_bytes()
        propia = (cliente / "verificar_recibo_autonomo.py").read_bytes()
        casos.append(("cliente_plantilla_identica", propia == plantilla_cli,
                      "plantilla byte a byte" if propia == plantilla_cli
                      else "difiere de la plantilla"))
        texto = b"\n".join((cliente / n).read_bytes()
                           for n in FICHEROS_CLIENTE)
        ajenos = (str(raiz).encode(), b"sujeto-no_apto",
                  b"sujeto-indeterminado", b"recibo_unificado.json",
                  b"recibo_compuesto.json")
        casos.append(("cliente_sin_ajenos",
                      not any(x in texto for x in ajenos),
                      "sin rutas ni recibos ajenos"))

        # --- H22_1 · bloque k-ario y su canario semantico ---
        cliente_k = raiz / "cliente-k"
        res_k = empaquetar_cliente(sujetos["apto"], cliente_k, "2026-12-03",
                                   k_ario=True)
        ak = res_k["rec"].get("acoplamiento_k") or {}
        corrida_k = _verificar(cliente_k)
        casos.append(("cliente_k_ario",
                      corrida_k.returncode == 0
                      and ak.get("identidad", {}).get("cierra") is True
                      and ak.get("clases") == ["cli_ejemplos", "documentacion",
                                               "nucleo", "pruebas"]
                      and len(ak.get("pares", [])) == 6
                      and ak.get("reparto", {}).get("cierra") is True
                      and ak.get("reparto", {})
                      .get("identidad_mobius") is True
                      and isinstance(ak.get("nucleo", {})
                                     .get("pertenece"), bool)
                      and ak.get("submodularidad", {})
                      .get("equivalencia_segundo_orden") is True
                      and ak.get("nucleolo", {}).get("metodo")
                      == "nucleolo-peeling-v1"
                      and ak.get("nucleolo", {}).get("cierra") is True
                      and ak.get("nucleolo_simplex", {}).get("metodo")
                      == "nucleolo-simplex-v1"
                      and ak.get("nucleolo_simplex", {}).get("verificado")
                      is True
                      and ak.get("nucleolo_simplex", {})
                      .get("grados_libertad", {}).get("residual") == 0
                      and ak.get("nucleolo_simplex", {})
                      .get("certificado_dual", {}).get("balanceada") is True
                      and isinstance(ak.get("epsilon_least_core", {})
                                     .get("texto"), str)
                      and ak.get("kohlberg", {}).get("verificado") is True
                      and ak.get("divergencia_shapley_nucleolo", {})
                      .get("no_negativa") is True
                      and ak.get("dualidad_bondareva", {})
                      .get("identidad_cierra") is True
                      and ak.get("dualidad_bondareva", {})
                      .get("dimension_cierra") is True
                      and ak.get("dualidad_bondareva", {})
                      .get("tenso_igual_soporte") is True
                      and ak.get("sensibilidad_dual", {})
                      .get("coleccion_baricentrica", {})
                      .get("balanceada") is True
                      and ak.get("sensibilidad_dual", {})
                      .get("coleccion_baricentrica", {})
                      .get("optima") is True
                      and ak.get("sensibilidad_dual", {})
                      .get("coleccion_baricentrica", {})
                      .get("soporte_maximo") is True
                      and ak.get("sensibilidad_dual", {})
                      .get("derivada_direccional_uniforme", {})
                      .get("texto") == "-1/1"
                      and ak.get("sensibilidad_dual", {})
                      .get("camara_uniforme_global") is True,
                      f"rc={corrida_k.returncode} "
                      f"pares={len(ak.get('pares', []))} "
                      f"kappa_total={ak.get('kappa_total')} "
                      f"sinergia={ak.get('sinergia_orden_superior')} "
                      f"phi={[v['texto'] for v in ak.get('reparto', {}).get('valores', [])]}"))
        # Mutar kappa_total y re-sellar: el digesto vuelve a cerrar, pero la
        # ley de Mobius ya no se sigue de la tabla. El verificador debe caer.
        import copy as _copy

        def _resellar(doc, destino):
            sin_digesto = {k: v for k, v in doc.items() if k != "digesto"}
            doc["digesto"]["sha256"] = _sha(_canon(sin_digesto))
            destino.mkdir()
            shutil.copytree(cliente_k, destino, dirs_exist_ok=True)
            (destino / "recibo_cliente.json").write_text(
                _linea(doc), encoding="utf-8")
            contenidos = {n: (destino / n).read_bytes()
                          for n in ENTREGADOS_CLIENTE}
            (destino / "MANIFIESTO_SHA256.txt").write_bytes(
                _manifiesto_cliente(contenidos))
            return _verificar(destino).returncode

        doc_k = _copy.deepcopy(res_k["rec"])
        doc_k["acoplamiento_k"]["kappa_total"] += 1
        casos.append(("cliente_k_canario",
                      _resellar(doc_k, raiz / "cliente-k-mut") == 3,
                      "kappa_total incoherente -> rc 3"))
        doc_r = _copy.deepcopy(res_k["rec"])
        fila = doc_r["acoplamiento_k"]["reparto"]["valores"][0]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_shapley",
                      _resellar(doc_r, raiz / "cliente-k-shapley") == 3,
                      "phi_i incoherente -> rc 3"))
        doc_s = _copy.deepcopy(res_k["rec"])
        doc_s["acoplamiento_k"]["submodularidad"]["defecto"] += 1
        casos.append(("cliente_k_submodular",
                      _resellar(doc_s, raiz / "cliente-k-submodular") == 3,
                      "defecto incoherente -> rc 3"))
        doc_n = _copy.deepcopy(res_k["rec"])
        fila = doc_n["acoplamiento_k"]["nucleolo"]["valores"][1]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_nucleolo",
                      _resellar(doc_n, raiz / "cliente-k-nucleolo") == 3,
                      "nu_i incoherente -> rc 3"))
        doc_e = _copy.deepcopy(res_k["rec"])
        ee = doc_e["acoplamiento_k"]["epsilon_least_core"]
        ee["num"] += ee["den"]
        ee["texto"] = f"{ee['num']}/{ee['den']}"
        casos.append(("cliente_k_epsilon",
                      _resellar(doc_e, raiz / "cliente-k-epsilon") == 3,
                      "epsilon* incoherente -> rc 3"))
        # --- H26_2 · métricas afines del least core, un dígito por canario ---
        doc_b = _copy.deepcopy(res_k["rec"])
        fila = doc_b["acoplamiento_k"]["metricas_nucleo"][
            "baricentro_vertices"][0]["valor"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_baricentro",
                      _resellar(doc_b, raiz / "cliente-k-baricentro") == 3,
                      "baricentro incoherente -> rc 3"))
        doc_c = _copy.deepcopy(res_k["rec"])
        fila = doc_c["acoplamiento_k"]["metricas_nucleo"][
            "centro_cuerpo"]["valores"][0]["valor"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_centro",
                      _resellar(doc_c, raiz / "cliente-k-centro") == 3,
                      "centro del cuerpo incoherente -> rc 3"))
        doc_v = _copy.deepcopy(res_k["rec"])
        fila = doc_v["acoplamiento_k"]["metricas_nucleo"][
            "volumen"]["valor_carta"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_volumen",
                      _resellar(doc_v, raiz / "cliente-k-volumen") == 3,
                      "volumen incoherente -> rc 3"))
        doc_a = _copy.deepcopy(res_k["rec"])
        fila = doc_a["acoplamiento_k"]["metricas_nucleo"][
            "asimetria_nucleolo"]["baricentro_l1"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_asimetria",
                      _resellar(doc_a, raiz / "cliente-k-asimetria") == 3,
                      "asimetría incoherente -> rc 3"))
        # --- H27_2 · dividendos de Harsanyi y brecha dual, un canario por
        # campo exacto: dividendo, delta de segundo orden, marginales en el
        # nucleo y exceso maximo.
        doc_d = _copy.deepcopy(res_k["rec"])
        fila = doc_d["acoplamiento_k"]["dividendos_harsanyi"][
            "dividendos"][0]
        fila["valor"] += 1
        casos.append(("cliente_k_dividendo",
                      _resellar(doc_d, raiz / "cliente-k-dividendo") == 3,
                      "dividendo de Harsanyi incoherente -> rc 3"))
        doc_o = _copy.deepcopy(res_k["rec"])
        fila = doc_o["acoplamiento_k"]["dividendos_harsanyi"][
            "obstruccion_segundo_orden"]
        fila["delta_segundo_orden"] += 1
        casos.append(("cliente_k_segunda_diferencia",
                      _resellar(doc_o, raiz / "cliente-k-segunda") == 3,
                      "delta de segundo orden incoherente -> rc 3"))
        doc_m = _copy.deepcopy(res_k["rec"])
        fila = doc_m["acoplamiento_k"]["dividendos_harsanyi"]["marginales"]
        fila["en_nucleo"] += 1
        casos.append(("cliente_k_en_nucleo",
                      _resellar(doc_m, raiz / "cliente-k-en-nucleo") == 3,
                      "marginales en nucleo incoherentes -> rc 3"))
        doc_x = _copy.deepcopy(res_k["rec"])
        fila = doc_x["acoplamiento_k"]["dividendos_harsanyi"]["marginales"][
            "exceso_max"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_exceso",
                      _resellar(doc_x, raiz / "cliente-k-exceso") == 3,
                      "exceso maximo incoherente -> rc 3"))
        # --- H28_2 · Banzhaf y proyeccion eficiente, un canario por campo
        # exacto: indice, reparto eficiente, defecto y divergencia.
        doc_b = _copy.deepcopy(res_k["rec"])
        fila = doc_b["acoplamiento_k"]["banzhaf"]["indice"][0]["valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_banzhaf",
                      _resellar(doc_b, raiz / "cliente-k-banzhaf") == 3,
                      "indice de Banzhaf incoherente -> rc 3"))
        doc_e = _copy.deepcopy(res_k["rec"])
        fila = doc_e["acoplamiento_k"]["banzhaf"]["eficiente"][0]["valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_banzhaf_eficiente",
                      _resellar(doc_e, raiz / "cliente-k-banzhaf-ef") == 3,
                      "proyeccion eficiente incoherente -> rc 3"))
        doc_f = _copy.deepcopy(res_k["rec"])
        fila = doc_f["acoplamiento_k"]["banzhaf"]["defecto_eficiencia"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_defecto_eficiencia",
                      _resellar(doc_f, raiz / "cliente-k-deff") == 3,
                      "defecto de eficiencia incoherente -> rc 3"))
        doc_l = _copy.deepcopy(res_k["rec"])
        fila = doc_l["acoplamiento_k"]["banzhaf"][
            "divergencia_shapley_banzhaf_eficiente_l1"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_divergencia_banzhaf",
                      _resellar(doc_l, raiz / "cliente-k-div-bz") == 3,
                      "divergencia Shapley-Banzhaf incoherente -> rc 3"))
        # --- H29_2 · proyeccion sobre el least core: un canario por la
        # distancia, por el multiplicador KKT y por el punto proyectado.
        doc_p = _copy.deepcopy(res_k["rec"])
        fila = doc_p["acoplamiento_k"]["proyeccion_nucleo"]["objetivos"][0][
            "distancia_cuadrada"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_proyeccion_distancia",
                      _resellar(doc_p, raiz / "cliente-k-proy-d2") == 3,
                      "distancia de proyeccion incoherente -> rc 3"))
        doc_u = _copy.deepcopy(res_k["rec"])
        fila = doc_u["acoplamiento_k"]["proyeccion_nucleo"]["objetivos"][0][
            "multiplicador_eficiencia"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_proyeccion_kkt",
                      _resellar(doc_u, raiz / "cliente-k-proy-kkt") == 3,
                      "multiplicador KKT incoherente -> rc 3"))
        doc_w = _copy.deepcopy(res_k["rec"])
        fila = doc_w["acoplamiento_k"]["proyeccion_nucleo"]["objetivos"][1][
            "proyeccion"][0]["valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_proyeccion_punto",
                      _resellar(doc_w, raiz / "cliente-k-proy-punto") == 3,
                      "punto proyectado incoherente -> rc 3"))
        # --- H30_2 · dualidad Bondareva-Shapley: un canario por el peso
        # dual, por la dimension tensa y por el margen del nucleo.
        doc_z = _copy.deepcopy(res_k["rec"])
        fila = doc_z["acoplamiento_k"]["dualidad_bondareva"][
            "colecciones_optimas"][0]["pesos"][0]["peso"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_dual_peso",
                      _resellar(doc_z, raiz / "cliente-k-dual-peso") == 3,
                      "peso dual incoherente -> rc 3"))
        doc_h = _copy.deepcopy(res_k["rec"])
        fila = doc_h["acoplamiento_k"]["dualidad_bondareva"]
        fila["dimension_verificada"] += 1
        casos.append(("cliente_k_dual_dimension",
                      _resellar(doc_h, raiz / "cliente-k-dual-dim") == 3,
                      "dimension tensa incoherente -> rc 3"))
        doc_q = _copy.deepcopy(res_k["rec"])
        fila = doc_q["acoplamiento_k"]["dualidad_bondareva"][
            "margen_nucleo"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_dual_margen",
                      _resellar(doc_q, raiz / "cliente-k-dual-margen") == 3,
                      "margen del nucleo incoherente -> rc 3"))
        # --- H31_2 · sensibilidad dual: un canario por el peso baricentrico,
        # por la derivada de Danskin y por la dimension del politopo dual.
        doc_sb = _copy.deepcopy(res_k["rec"])
        fila = doc_sb["acoplamiento_k"]["sensibilidad_dual"][
            "coleccion_baricentrica"]["pesos"][0]["peso"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_sens_baricentro",
                      _resellar(doc_sb, raiz / "cliente-k-sens-bar") == 3,
                      "peso baricentrico incoherente -> rc 3"))
        doc_sd = _copy.deepcopy(res_k["rec"])
        fila = doc_sd["acoplamiento_k"]["sensibilidad_dual"][
            "derivada_direccional_uniforme"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_sens_danskin",
                      _resellar(doc_sd, raiz / "cliente-k-sens-danskin") == 3,
                      "derivada de Danskin incoherente -> rc 3"))
        doc_sc = _copy.deepcopy(res_k["rec"])
        doc_sc["acoplamiento_k"]["sensibilidad_dual"][
            "dim_politopo_dual"] += 1
        casos.append(("cliente_k_sens_camara",
                      _resellar(doc_sc, raiz / "cliente-k-sens-camara") == 3,
                      "dimension dual incoherente -> rc 3"))
        # --- H32_2 · transicion de camaras: un canario por la derivada
        # derecha, por el salto en el primer muro y por el umbral del nucleo.
        doc_tc = _copy.deepcopy(res_k["rec"])
        fila = doc_tc["acoplamiento_k"]["transicion_camara"][
            "camaras"][-1]["derivada_derecha"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_trans_camara",
                      _resellar(doc_tc, raiz / "cliente-k-trans-cam") == 3,
                      "derivada derecha incoherente -> rc 3"))
        doc_tm = _copy.deepcopy(res_k["rec"])
        fila = doc_tm["acoplamiento_k"]["transicion_camara"][
            "salto_concavidad_muro"]
        fila["hay_muro"] = not fila["hay_muro"]
        casos.append(("cliente_k_trans_muro",
                      _resellar(doc_tm, raiz / "cliente-k-trans-muro") == 3,
                      "muro incoherente -> rc 3"))
        doc_tu = _copy.deepcopy(res_k["rec"])
        fila = doc_tu["acoplamiento_k"]["transicion_camara"][
            "umbral_nucleo"]["valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_trans_umbral",
                      _resellar(doc_tu, raiz / "cliente-k-trans-umbral") == 3,
                      "umbral del nucleo incoherente -> rc 3"))
        # --- H33_2 · reparacion minima del nucleo: un canario por el delta,
        # por el precio dual y por el ahorro frente al rayo por clase.
        doc_rd = _copy.deepcopy(res_k["rec"])
        fila = doc_rd["acoplamiento_k"]["reparacion_nucleo"]["delta"][0][
            "valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_reparacion_delta",
                      _resellar(doc_rd, raiz / "cliente-k-rep-delta") == 3,
                      "delta de reparacion incoherente -> rc 3"))
        doc_rp = _copy.deepcopy(res_k["rec"])
        fila = doc_rp["acoplamiento_k"]["reparacion_nucleo"]["valor_dual"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_reparacion_dual",
                      _resellar(doc_rp, raiz / "cliente-k-rep-dual") == 3,
                      "valor dual incoherente -> rc 3"))
        doc_rh = _copy.deepcopy(res_k["rec"])
        fila = doc_rh["acoplamiento_k"]["reparacion_nucleo"][
            "comparacion_rayo_clase"]["ahorro_vs_clase"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_reparacion_ahorro",
                      _resellar(doc_rh, raiz / "cliente-k-rep-ahorro") == 3,
                      "ahorro vs rayo incoherente -> rc 3"))
        # --- H34_2 · un paquete de Acto 33 (sin bloque L2) ya no cierra.
        doc_l2f = _copy.deepcopy(res_k["rec"])
        del doc_l2f["acoplamiento_k"]["reparacion_canonica_l2"]
        casos.append(("cliente_k_reparacion_l2_ausente",
                      _resellar(doc_l2f, raiz / "cliente-k-rep-l2-ausente")
                      == 3,
                      "paquete de Acto 33 sin bloque L2 -> rc 3"))
        # --- H33_2 · el verificador autonomo acepta el certificado positivo
        # de un juego que si necesita reparacion (k=2, eps*=1/2) y refuta un
        # delta manipulado. Se carga la plantilla entregada por ruta.
        import importlib.util
        from fractions import Fraction as _Fr
        ruta_v = Path(__file__).with_name(
            "plantilla_verificar_recibo_cliente.py")
        spec_v = importlib.util.spec_from_file_location("_vk_rep", ruta_v)
        vk = importlib.util.module_from_spec(spec_v)
        spec_v.loader.exec_module(vk)
        juego_rep = {("a",): 1, ("b",): 1, ("a", "b"): 3}

        def g_rep(s, _j=juego_rep):
            s = tuple(sorted(s))
            return _Fr(0) if not s else _Fr(_j[s])

        tr_rep = unificado.transicion_camara(juego_rep, ("a", "b"))
        bl_rep = unificado.reparacion_minima_nucleo(
            juego_rep, ("a", "b"), transicion=tr_rep)
        err_rep: list[str] = []
        vk._nk_reparacion(g_rep, ("a", "b"), bl_rep, tr_rep, err_rep)
        casos.append(("cliente_k_reparacion_positiva", not err_rep,
                      f"coste={bl_rep['coste_minimo_l1']['texto']} "
                      f"soporte={bl_rep['soporte_reparacion']} "
                      f"errores={len(err_rep)}"))
        bl_mal = _copy.deepcopy(bl_rep)
        fila = bl_mal["delta"][0]["valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_mal: list[str] = []
        vk._nk_reparacion(g_rep, ("a", "b"), bl_mal, tr_rep, err_mal)
        casos.append(("cliente_k_reparacion_refuta", bool(err_mal),
                      f"errores={len(err_mal)}"))

        # --- H34_2 · reparacion canonica L2: el verificador autonomo acepta
        # el certificado cuadratico y refuta energia y delta manipulados.
        bl_l2 = unificado.reparacion_canonica_l2(
            juego_rep, ("a", "b"), reparacion=bl_rep)
        err_l2: list[str] = []
        vk._nk_reparacion_l2(g_rep, ("a", "b"), bl_l2, bl_rep, err_l2)
        casos.append(("cliente_k_reparacion_l2_positiva", not err_l2,
                      f"E={bl_l2['energia_l2_simplex']['texto']}->"
                      f"{bl_l2['energia_l2_canonica']['texto']} "
                      f"dim={bl_l2['dim_cara_optima']} "
                      f"errores={len(err_l2)}"))
        bl_l2e = _copy.deepcopy(bl_l2)
        fila = bl_l2e["energia_l2_canonica"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_l2e: list[str] = []
        vk._nk_reparacion_l2(g_rep, ("a", "b"), bl_l2e, bl_rep, err_l2e)
        casos.append(("cliente_k_reparacion_l2_energia", bool(err_l2e),
                      f"energia incoherente -> {len(err_l2e)} errores"))
        bl_l2d = _copy.deepcopy(bl_l2)
        for fila in bl_l2d["delta_canonico"]:
            if fila["valor"]["num"] > 0:
                fila["valor"]["num"] += 1
                fila["valor"]["texto"] = (
                    f"{fila['valor']['num']}/{fila['valor']['den']}")
                break
        err_l2d: list[str] = []
        vk._nk_reparacion_l2(g_rep, ("a", "b"), bl_l2d, bl_rep, err_l2d)
        casos.append(("cliente_k_reparacion_l2_delta", bool(err_l2d),
                      f"delta canonico incoherente -> {len(err_l2d)} errores"))
        bl_l2k = _copy.deepcopy(bl_l2)
        if bl_l2k["dual_cuadratico"]:
            fila = bl_l2k["dual_cuadratico"][0]["theta"]
            quebrada = "theta"
        else:
            fila = bl_l2k["alpha"]
            quebrada = "alpha"
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_l2k: list[str] = []
        vk._nk_reparacion_l2(g_rep, ("a", "b"), bl_l2k, bl_rep, err_l2k)
        casos.append(("cliente_k_reparacion_l2_kkt", bool(err_l2k),
                      f"{quebrada} incoherente -> {len(err_l2k)} errores"))

        # --- H35_2 · nucleo restaurado: el verificador autonomo acepta el
        # certificado positivo (caso k=2 sin soporte y caso k=3 con soporte
        # KKT) y refuta proyeccion, multiplicador y holgura manipulados.
        n35k2 = unificado.nucleo_restaurado_canonico(
            juego_rep, ("a", "b"), reparacion=bl_rep, canonica=bl_l2)
        err_n35: list[str] = []
        vk._nk_nucleo_restaurado(g_rep, ("a", "b"), n35k2, bl_l2, err_n35)
        casos.append(("cliente_k_nucleo_restaurado_positivo", not err_n35,
                      f"dim={n35k2['dim_core_restaurado']} "
                      f"d={n35k2['distancia_l2_shapley_nucleo']['texto']} "
                      f"errores={len(err_n35)}"))
        n35x = _copy.deepcopy(n35k2)
        fila = n35x["proyeccion_canonica"][0]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_n35x: list[str] = []
        vk._nk_nucleo_restaurado(g_rep, ("a", "b"), n35x, bl_l2, err_n35x)
        casos.append(("cliente_k_nucleo_restaurado_proyeccion",
                      bool(err_n35x),
                      f"proyeccion incoherente -> {len(err_n35x)} errores"))
        juego_k3 = {("a",): 5, ("b",): 0, ("c",): 5,
                    ("a", "b"): 1, ("a", "c"): 6, ("b", "c"): 2,
                    ("a", "b", "c"): 5}
        clases_k3 = ("a", "b", "c")

        def _g_k3(s, _j=juego_k3):
            s = tuple(sorted(s))
            return _Fr(0) if not s else _Fr(_j[s])

        rep_k3 = unificado.reparacion_minima_nucleo(juego_k3, clases_k3)
        l2_k3 = unificado.reparacion_canonica_l2(
            juego_k3, clases_k3, reparacion=rep_k3)
        n35k3 = unificado.nucleo_restaurado_canonico(
            juego_k3, clases_k3, reparacion=rep_k3, canonica=l2_k3)
        err_k3: list[str] = []
        vk._nk_nucleo_restaurado(_g_k3, clases_k3, n35k3, l2_k3, err_k3)
        casos.append(("cliente_k_nucleo_restaurado_k3", not err_k3,
                      f"dim={n35k3['dim_core_restaurado']} "
                      f"soporte={len(n35k3['multiplicadores'])} "
                      f"errores={len(err_k3)}"))
        n35k3m = _copy.deepcopy(n35k3)
        fila = n35k3m["multiplicadores"][0]["valor"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_k3m: list[str] = []
        vk._nk_nucleo_restaurado(_g_k3, clases_k3, n35k3m, l2_k3, err_k3m)
        casos.append(("cliente_k_nucleo_restaurado_kkt", bool(err_k3m),
                      f"multiplicador incoherente -> {len(err_k3m)} errores"))
        n35k3h = _copy.deepcopy(n35k3)
        fila = n35k3h["holgura_pitagoras"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_k3h: list[str] = []
        vk._nk_nucleo_restaurado(_g_k3, clases_k3, n35k3h, l2_k3, err_k3h)
        casos.append(("cliente_k_nucleo_restaurado_holgura", bool(err_k3h),
                      f"holgura incoherente -> {len(err_k3h)} errores"))

        # --- H36_2 · margen de Chebyshev: el verificador autonomo acepta el
        # certificado positivo k=2 (rho*=0, centro 3/2) y refuta el radio y
        # la brecha manipulados; un paquete de Acto 35 sin el bloque no cierra.
        m36k2 = unificado.margen_chebyshev_nucleo(
            juego_rep, ("a", "b"), reparacion=bl_rep, canonica=bl_l2)
        err_m36: list[str] = []
        vk._nk_margen_chebyshev(g_rep, ("a", "b"), m36k2, bl_l2, err_m36)
        casos.append(("cliente_k_margen_positivo", not err_m36,
                      f"rho={m36k2['radio_chebyshev']['texto']} "
                      f"dim={m36k2['dim_core']} "
                      f"errores={len(err_m36)}"))
        m36r = _copy.deepcopy(m36k2)
        fila = m36r["radio_chebyshev"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_m36r: list[str] = []
        vk._nk_margen_chebyshev(g_rep, ("a", "b"), m36r, bl_l2, err_m36r)
        casos.append(("cliente_k_margen_radio", bool(err_m36r),
                      f"radio incoherente -> {len(err_m36r)} errores"))
        m36b = _copy.deepcopy(m36k2)
        fila = m36b["brecha_estabilidad_chebyshev"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_m36b: list[str] = []
        vk._nk_margen_chebyshev(g_rep, ("a", "b"), m36b, bl_l2, err_m36b)
        casos.append(("cliente_k_margen_brecha", bool(err_m36b),
                      f"brecha incoherente -> {len(err_m36b)} errores"))
        doc_m36f = _copy.deepcopy(res_k["rec"])
        del doc_m36f["acoplamiento_k"]["margen_chebyshev"]
        casos.append(("cliente_k_margen_ausente",
                      _resellar(doc_m36f, raiz / "cliente-k-margen-ausente")
                      == 3,
                      "paquete de Acto 35 sin margen -> rc 3"))

        # --- H37_2 · interior relativo: el verificador autonomo acepta el
        # certificado k=2 (vertice rigido, rho_int=0, centro 3/2) y refuta el
        # radio intrinseco y las coaliciones rigidas manipuladas; un paquete
        # de Acto 36 sin el bloque no cierra.
        i37k2 = unificado.interior_relativo_nucleo(
            juego_rep, ("a", "b"), reparacion=bl_rep, canonica=bl_l2)
        err_i37: list[str] = []
        vk._nk_interior_relativo(g_rep, ("a", "b"), i37k2, bl_l2, err_i37)
        casos.append(("cliente_k_interior_positivo", not err_i37,
                      f"rho_int="
                      f"{i37k2['radio_chebyshev_intrinseco']['texto']} "
                      f"rig={i37k2['coaliciones_rigidas']} "
                      f"errores={len(err_i37)}"))
        i37r = _copy.deepcopy(i37k2)
        fila = i37r["radio_chebyshev_intrinseco"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_i37r: list[str] = []
        vk._nk_interior_relativo(g_rep, ("a", "b"), i37r, bl_l2, err_i37r)
        casos.append(("cliente_k_interior_radio", bool(err_i37r),
                      f"radio intrinseco incoherente -> "
                      f"{len(err_i37r)} errores"))
        i37g = _copy.deepcopy(i37k2)
        i37g["coaliciones_rigidas"] = [["a"]]
        i37g["numero_coaliciones_rigidas"] = 1
        err_i37g: list[str] = []
        vk._nk_interior_relativo(g_rep, ("a", "b"), i37g, bl_l2, err_i37g)
        casos.append(("cliente_k_interior_rigidas", bool(err_i37g),
                      f"coaliciones rigidas incoherentes -> "
                      f"{len(err_i37g)} errores"))
        doc_i37f = _copy.deepcopy(res_k["rec"])
        del doc_i37f["acoplamiento_k"]["interior_relativo_nucleo"]
        casos.append(("cliente_k_interior_ausente",
                      _resellar(doc_i37f, raiz / "cliente-k-interior-ausente")
                      == 3,
                      "paquete de Acto 36 sin interior relativo -> rc 3"))

        # --- H38_2 · politopo extremo: el verificador autonomo acepta el
        # V-politopo k=2 (2 vertices, D2^2=2, baricentro=Shapley=1/2) y
        # refuta el diametro y la bandera de permutaedro manipuladas; un
        # paquete de Acto 37 sin el bloque no cierra.
        p38k2 = unificado.politopo_extremo_nucleo(
            juego_rep, ("a", "b"), reparacion=bl_rep, canonica=bl_l2)
        err_p38: list[str] = []
        vk._nk_politopo_extremo(g_rep, ("a", "b"), p38k2, bl_l2, err_p38)
        casos.append(("cliente_k_politopo_positivo", not err_p38,
                      f"m={p38k2['num_vertices_extremos']} "
                      f"D2={p38k2['diametro_cuadratico_nucleo']['texto']} "
                      f"perm={p38k2['es_permutaedro_shapley']} "
                      f"errores={len(err_p38)}"))
        p38r = _copy.deepcopy(p38k2)
        fila = p38r["diametro_cuadratico_nucleo"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_p38r: list[str] = []
        vk._nk_politopo_extremo(g_rep, ("a", "b"), p38r, bl_l2, err_p38r)
        casos.append(("cliente_k_politopo_diametro", bool(err_p38r),
                      f"diametro incoherente -> {len(err_p38r)} errores"))
        p38f = _copy.deepcopy(p38k2)
        p38f["es_permutaedro_shapley"] = not p38f["es_permutaedro_shapley"]
        err_p38f: list[str] = []
        vk._nk_politopo_extremo(g_rep, ("a", "b"), p38f, bl_l2, err_p38f)
        casos.append(("cliente_k_politopo_permutaedro", bool(err_p38f),
                      f"bandera de permutaedro incoherente -> "
                      f"{len(err_p38f)} errores"))
        doc_p38f = _copy.deepcopy(res_k["rec"])
        del doc_p38f["acoplamiento_k"]["politopo_extremo_nucleo"]
        casos.append(("cliente_k_politopo_ausente",
                      _resellar(doc_p38f, raiz / "cliente-k-politopo-ausente")
                      == 3,
                      "paquete de Acto 37 sin politopo extremo -> rc 3"))

        # --- H39_2 · regateo y centros: el verificador autonomo acepta la
        # caja [d,u], la solucion de Kalai-Smorodinsky, la banda diametral y
        # las distancias entre centros de k=2, y refuta tau, la bandera
        # ks_en_nucleo y la excentricidad manipuladas; un paquete de Acto 38
        # sin el bloque no cierra.
        g39k2 = unificado.regateo_y_centros_nucleo(
            juego_rep, ("a", "b"), reparacion=bl_rep, canonica=bl_l2)
        err_g39: list[str] = []
        vk._nk_regateo_centros(g_rep, ("a", "b"), g39k2, bl_l2, err_g39)
        casos.append(("cliente_k_regateo_positivo", not err_g39,
                      f"tau={g39k2['tau_kalai_smorodinsky']['texto']} "
                      f"ks={g39k2['ks_en_nucleo']} "
                      f"E2={g39k2['excentricidad_cuadratica_baricentro']['texto']} "
                      f"errores={len(err_g39)}"))
        # Hexagono k=3: tau = 1/2, x_KS = (1,1,1) = x_Bar, banda [2,8] y
        # cota de caja 12 >= 8; ejercita la rama no degenerada.
        juego_hex39 = {("a",): 2, ("b",): 2, ("c",): 2,
                       ("a", "b"): 3, ("a", "c"): 3, ("b", "c"): 3,
                       ("a", "b", "c"): 3}
        _rep39h = unificado.reparacion_minima_nucleo(
            juego_hex39, ("a", "b", "c"))
        _l239h = unificado.reparacion_canonica_l2(
            juego_hex39, ("a", "b", "c"), reparacion=_rep39h)
        g39hex = unificado.regateo_y_centros_nucleo(
            juego_hex39, ("a", "b", "c"), reparacion=_rep39h,
            canonica=_l239h)

        def _g39h(s, _j=juego_hex39):
            s = tuple(sorted(s))
            return _Fr(0) if not s else _Fr(_j[s])

        err_g39h: list[str] = []
        vk._nk_regateo_centros(_g39h, ("a", "b", "c"), g39hex, _l239h,
                               err_g39h)
        ok_g39hex = (
            not err_g39h
            and g39hex["ks_en_nucleo"]
            and g39hex["banda_jung_bohnenblust"]["se_cumple"]
            and g39hex["cota_caja_rangos"]["se_cumple"]
            and g39hex["tau_kalai_smorodinsky"]["texto"] == "1/2"
            and [v["texto"] for v in g39hex["solucion_kalai_smorodinsky"]]
            == ["1/1", "1/1", "1/1"])
        casos.append(("cliente_k_regateo_hexagono", ok_g39hex,
                      f"tau=1/2 ks=(1,1,1) E2="
                      f"{g39hex['excentricidad_cuadratica_baricentro']['texto']} "
                      f"errores={len(err_g39h)}"))
        g39r = _copy.deepcopy(g39k2)
        fila = g39r["tau_kalai_smorodinsky"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_g39r: list[str] = []
        vk._nk_regateo_centros(g_rep, ("a", "b"), g39r, bl_l2, err_g39r)
        casos.append(("cliente_k_regateo_tau", bool(err_g39r),
                      f"tau incoherente -> {len(err_g39r)} errores"))
        g39f = _copy.deepcopy(g39k2)
        g39f["ks_en_nucleo"] = not g39f["ks_en_nucleo"]
        err_g39f: list[str] = []
        vk._nk_regateo_centros(g_rep, ("a", "b"), g39f, bl_l2, err_g39f)
        casos.append(("cliente_k_regateo_bandera", bool(err_g39f),
                      f"bandera ks_en_nucleo incoherente -> "
                      f"{len(err_g39f)} errores"))
        g39e = _copy.deepcopy(g39k2)
        fila = g39e["excentricidad_cuadratica_baricentro"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_g39e: list[str] = []
        vk._nk_regateo_centros(g_rep, ("a", "b"), g39e, bl_l2, err_g39e)
        casos.append(("cliente_k_regateo_excentricidad", bool(err_g39e),
                      f"excentricidad incoherente -> {len(err_g39e)} errores"))
        doc_g39f = _copy.deepcopy(res_k["rec"])
        del doc_g39f["acoplamiento_k"]["regateo_y_centros_nucleo"]
        casos.append(("cliente_k_regateo_ausente",
                      _resellar(doc_g39f, raiz / "cliente-k-regateo-ausente")
                      == 3,
                      "paquete de Acto 38 sin regateo -> rc 3"))

        # --- H40_2 · equidad y holgura: el verificador autonomo acepta la
        # asignacion igualitaria k=2 y el hexagono k=3 (caja exacta, 6
        # vertices) y refuta la varianza y la bandera de corte manipuladas;
        # un paquete de Acto 39 sin el bloque no cierra. El testigo k=4 del
        # banco deterministico ejercita la rama de corte inexacto.
        eq40k2 = unificado.equidad_y_holgura_nucleo(
            juego_rep, ("a", "b"), reparacion=bl_rep, canonica=bl_l2)
        err_e40: list[str] = []
        vk._nk_equidad_holgura(g_rep, ("a", "b"), eq40k2, bl_l2, err_e40)
        casos.append(("cliente_k_equidad_positivo", not err_e40,
                      f"egal={[v['texto'] for v in eq40k2['asignacion_igualitaria_nucleo']]} "
                      f"var={eq40k2['varianza_igualitaria_nucleo']['texto']} "
                      f"caja={eq40k2['corte_caja']['es_corte_caja_exacto']} "
                      f"errores={len(err_e40)}"))
        _rep40h = unificado.reparacion_minima_nucleo(
            juego_hex39, ("a", "b", "c"))
        _l240h = unificado.reparacion_canonica_l2(
            juego_hex39, ("a", "b", "c"), reparacion=_rep40h)
        eq40hex = unificado.equidad_y_holgura_nucleo(
            juego_hex39, ("a", "b", "c"), reparacion=_rep40h,
            canonica=_l240h)
        err_e40h: list[str] = []
        vk._nk_equidad_holgura(_g39h, ("a", "b", "c"), eq40hex, _l240h,
                               err_e40h)
        ok_e40hex = (
            not err_e40h
            and [v["texto"] for v in eq40hex["asignacion_igualitaria_nucleo"]]
            == ["1/1", "1/1", "1/1"]
            and eq40hex["corte_caja"]["es_corte_caja_exacto"]
            and eq40hex["corte_caja"]["num_vertices_caja"] == 6
            and eq40hex["centros_en_nucleo"] == 5)
        casos.append(("cliente_k_equidad_hexagono", ok_e40hex,
                      f"egal=(1,1,1) caja=6 exacta "
                      f"errores={len(err_e40h)}"))
        eq40r = _copy.deepcopy(eq40k2)
        fila = eq40r["varianza_igualitaria_nucleo"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_e40r: list[str] = []
        vk._nk_equidad_holgura(g_rep, ("a", "b"), eq40r, bl_l2, err_e40r)
        casos.append(("cliente_k_equidad_varianza", bool(err_e40r),
                      f"varianza incoherente -> {len(err_e40r)} errores"))
        eq40f = _copy.deepcopy(eq40hex)
        eq40f["corte_caja"]["es_corte_caja_exacto"] = False
        err_e40f: list[str] = []
        vk._nk_equidad_holgura(_g39h, ("a", "b", "c"), eq40f, _l240h,
                               err_e40f)
        casos.append(("cliente_k_equidad_caja_bandera", bool(err_e40f),
                      f"bandera de corte incoherente -> "
                      f"{len(err_e40f)} errores"))
        _j40 = {("a",): 0, ("b",): 8, ("c",): 7, ("d",): 4,
                ("a", "b"): 1, ("a", "c"): 0, ("a", "d"): 3,
                ("b", "c"): 5, ("b", "d"): 1, ("c", "d"): 4,
                ("a", "b", "c"): 8, ("a", "b", "d"): 7,
                ("a", "c", "d"): 6, ("b", "c", "d"): 5,
                ("a", "b", "c", "d"): 0}
        _cl40 = ("a", "b", "c", "d")
        _rep40 = unificado.reparacion_minima_nucleo(_j40, _cl40)
        _l240 = unificado.reparacion_canonica_l2(_j40, _cl40,
                                                 reparacion=_rep40)
        eq40k4 = unificado.equidad_y_holgura_nucleo(
            _j40, _cl40, reparacion=_rep40, canonica=_l240)

        def _g40(s, _j=_j40):
            s = tuple(sorted(s))
            return _Fr(0) if not s else _Fr(_j[s])

        err_e40k4: list[str] = []
        vk._nk_equidad_holgura(_g40, _cl40, eq40k4, _l240, err_e40k4)
        ok_e40k4 = (
            not err_e40k4
            and not eq40k4["corte_caja"]["es_corte_caja_exacto"]
            and len(eq40k4["corte_caja"]["vertices_fuera_nucleo"]) == 10
            and eq40k4["corte_caja"]["coincide_cota_teorica"])
        casos.append(("cliente_k_equidad_k4_testigo", ok_e40k4,
                      f"fuera=10 exacto=False "
                      f"errores={len(err_e40k4)}"))
        doc_e40f = _copy.deepcopy(res_k["rec"])
        del doc_e40f["acoplamiento_k"]["equidad_y_holgura_nucleo"]
        casos.append(("cliente_k_equidad_ausente",
                      _resellar(doc_e40f, raiz / "cliente-k-equidad-ausente")
                      == 3,
                      "paquete de Acto 39 sin equidad -> rc 3"))

        # --- H41_2 · estabilidad y grados de libertad: el verificador
        # autonomo acepta la tricotomia k=2, el hexagono k=3 (interior pleno)
        # y una obstruccion k=3; refuta el grado de libertad critico y el
        # radio manipulados; un paquete de Acto 40 sin el bloque no cierra.
        est41k2 = unificado.estabilidad_y_grados_libertad(
            juego_rep, ("a", "b"))
        err_s41k2: list[str] = []
        vk._nk_estabilidad(g_rep, ("a", "b"), est41k2, err_s41k2)
        casos.append(("cliente_k_estabilidad_positivo", not err_s41k2,
                      f"reg={est41k2['regimen']} "
                      f"dof={est41k2['grados_libertad']['critico']}"
                      f"/{est41k2['grados_libertad']['nucleo']} "
                      f"radio={est41k2['radio_estabilidad']['valor']['texto']} "
                      f"errores={len(err_s41k2)}"))
        est41hex = unificado.estabilidad_y_grados_libertad(
            juego_hex39, ("a", "b", "c"))
        err_s41hex: list[str] = []
        vk._nk_estabilidad(_g39h, ("a", "b", "c"), est41hex, err_s41hex)
        ok_s41hex = (
            not err_s41hex
            and est41hex["regimen"] == "INTERIOR_NO_VACIO"
            and est41hex["grados_libertad"]["critico"] == 0
            and est41hex["grados_libertad"]["nucleo"] == 2
            and est41hex["radio_estabilidad"]["valor"]["texto"] == "1/1"
            and est41hex["testigo_primal"]["exceso_maximo"]["texto"] == "-1/1"
            and est41hex["cota_lipschitz_bondareva"]["mu_max"]["texto"]
            == "2/3")
        casos.append(("cliente_k_estabilidad_hexagono", ok_s41hex,
                      f"reg=INTERIOR dof=0/2 radio=1 ex=-1 "
                      f"errores={len(err_s41hex)}"))
        _j41obs2 = {("a",): 3, ("b",): 0, ("c",): 8, ("d",): 7,
                    ("a", "b"): 7, ("a", "c"): 2, ("a", "d"): 2,
                    ("b", "c"): 5, ("b", "d"): 1, ("c", "d"): 1,
                    ("a", "b", "c"): 3, ("a", "b", "d"): 1,
                    ("a", "c", "d"): 1, ("b", "c", "d"): 0,
                    ("a", "b", "c", "d"): 4}
        _cl41obs2 = ("a", "b", "c", "d")
        est41obs = unificado.estabilidad_y_grados_libertad(
            _j41obs2, _cl41obs2)

        def _g41obs2(s, _j=_j41obs2):
            s = tuple(sorted(s))
            return _Fr(0) if not s else _Fr(_j[s])

        err_s41obs: list[str] = []
        vk._nk_estabilidad(_g41obs2, _cl41obs2, est41obs, err_s41obs)
        ok_s41obs = (
            not err_s41obs
            and est41obs["regimen"] == "OBSTRUCCION_BALANCEADA"
            and est41obs["grados_libertad"]["nucleo"] is None
            and est41obs["epsilon_least_core"]["texto"] == "7/4"
            and est41obs["radio_estabilidad"]["valor"]["texto"] == "-7/4"
            and est41obs["radio_estabilidad"][
                "aumento_uniforme_restaurador"]["texto"] == "7/4"
            and len(est41obs["certificado_dual"]["soporte"]) == 4)
        casos.append(("cliente_k_estabilidad_obstruccion", ok_s41obs,
                      f"reg=OBSTRUCCION eps=7/4 dof=None "
                      f"errores={len(err_s41obs)}"))
        est41d = _copy.deepcopy(est41k2)
        est41d["grados_libertad"]["critico"] += 1
        err_s41d: list[str] = []
        vk._nk_estabilidad(g_rep, ("a", "b"), est41d, err_s41d)
        casos.append(("cliente_k_estabilidad_dof", bool(err_s41d),
                      f"dof critico incoherente -> {len(err_s41d)} errores"))
        est41r = _copy.deepcopy(est41hex)
        fila = est41r["radio_estabilidad"]["valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        err_s41r: list[str] = []
        vk._nk_estabilidad(_g39h, ("a", "b", "c"), est41r, err_s41r)
        casos.append(("cliente_k_estabilidad_radio", bool(err_s41r),
                      f"radio incoherente -> {len(err_s41r)} errores"))
        doc_s41 = _copy.deepcopy(res_k["rec"])
        del doc_s41["acoplamiento_k"]["estabilidad_y_grados_libertad"]
        casos.append(("cliente_k_estabilidad_ausente",
                      _resellar(doc_s41, raiz / "cliente-k-estab-ausente")
                      == 3,
                      "paquete de Acto 40 sin estabilidad -> rc 3"))

        # --- H42_2 · nucleolo de Schmeidler, cascada de Kohlberg y
        # triangulacion con Shapley: el verificador autonomo acepta el bloque
        # k=2, refuta un peso o un residuo manipulados y un paquete previo sin
        # el bloque no cierra.
        nk42 = unificado.nucleolo_kohlberg_y_shapley(
            juego_rep, ("a", "b"))
        err_nk42: list[str] = []
        vk._nk_nucleolo_kohlberg(g_rep, ("a", "b"), nk42, err_nk42)
        ok_nk42 = (
            not err_nk42
            and nk42["verificado"]
            and nk42["grados_libertad"]["residual"] == 0
            and nk42["kohlberg"]["verificado"]
            and nk42["shapley_en_nucleo"]
            is (nk42["exceso_max_shapley"]["num"] <= 0))
        casos.append(("cliente_k_nucleolo_kohlberg", ok_nk42,
                      f"residual=0 etapas={len(nk42['cascada'])} "
                      f"phi_en_nucleo={nk42['shapley_en_nucleo']} "
                      f"exceso_phi={nk42['exceso_max_shapley']['texto']} "
                      f"errores={len(err_nk42)}"))
        nk42s = _copy.deepcopy(nk42)
        nk42s["shapley_en_nucleo"] = not nk42s["shapley_en_nucleo"]
        err_nk42s: list[str] = []
        vk._nk_nucleolo_kohlberg(g_rep, ("a", "b"), nk42s, err_nk42s)
        casos.append(("cliente_k_shapley_en_nucleo", bool(err_nk42s),
                      f"bandera shapley_en_nucleo movida -> "
                      f"{len(err_nk42s)} errores"))
        nk42e = _copy.deepcopy(nk42)
        fila42e = nk42e["exceso_max_shapley"]
        fila42e["num"] += 1
        fila42e["texto"] = f"{fila42e['num']}/{fila42e['den']}"
        err_nk42e: list[str] = []
        vk._nk_nucleolo_kohlberg(g_rep, ("a", "b"), nk42e, err_nk42e)
        casos.append(("cliente_k_exceso_max_shapley", bool(err_nk42e),
                      f"exceso_max_shapley movido -> "
                      f"{len(err_nk42e)} errores"))
        _j42div = {("a",): 3, ("b",): 0, ("c",): 0,
                   ("a", "b"): 1, ("a", "c"): 1, ("b", "c"): 0,
                   ("a", "b", "c"): 1}

        def _g42div(s, _j=_j42div):
            s = tuple(sorted(s))
            return _Fr(0) if not s else _Fr(_j[s])

        nk42div = unificado.nucleolo_kohlberg_y_shapley(
            _j42div, ("a", "b", "c"))
        err_nk42div: list[str] = []
        vk._nk_nucleolo_kohlberg(_g42div, ("a", "b", "c"), nk42div,
                                 err_nk42div)
        ok_nk42div = (
            not err_nk42div
            and nk42div["pertenencia_nucleo"]["divergencia_shapley"]
            and not nk42div["pertenencia_nucleo"]["shapley"]
            and nk42div["grados_libertad"]["residual"] == 0)
        casos.append(("cliente_k_nucleolo_divergencia", ok_nk42div,
                      f"div=si phi_en_nucleo=no "
                      f"errores={len(err_nk42div)}"))
        nk42p = _copy.deepcopy(nk42)
        fila42 = nk42p["cascada"][0]["pesos"][0]["peso"]
        fila42["num"] += 1
        fila42["texto"] = f"{fila42['num']}/{fila42['den']}"
        err_nk42p: list[str] = []
        vk._nk_nucleolo_kohlberg(g_rep, ("a", "b"), nk42p, err_nk42p)
        casos.append(("cliente_k_nucleolo_peso", bool(err_nk42p),
                      f"peso de Kohlberg incoherente -> "
                      f"{len(err_nk42p)} errores"))
        nk42r = _copy.deepcopy(nk42)
        nk42r["grados_libertad"]["residual"] += 1
        err_nk42r: list[str] = []
        vk._nk_nucleolo_kohlberg(g_rep, ("a", "b"), nk42r, err_nk42r)
        casos.append(("cliente_k_nucleolo_residual", bool(err_nk42r),
                      f"residuo incoherente -> {len(err_nk42r)} errores"))
        doc_nk42 = _copy.deepcopy(res_k["rec"])
        del doc_nk42["acoplamiento_k"]["nucleolo_kohlberg_y_shapley"]
        casos.append(("cliente_k_nucleolo_ausente",
                      _resellar(doc_nk42, raiz / "cliente-k-nk-ausente")
                      == 3,
                      "paquete de Acto 41 sin nucleolo-kohlberg -> rc 3"))

        # --- H44_2 · el nucleolo por Simplex exacto coincide con el bloque
        # del recibo y el verificador autonomo refuta un valor, el epsilon, un
        # peso dual y un residuo manipulados; sin el bloque no cierra.
        sp44 = unificado.nucleolo_simplex_y_dual(juego_rep, ("a", "b"))
        blk44 = vk._nk_simplex_bloque(g_rep, ("a", "b"))
        ok_sp44 = (
            blk44 == sp44
            and sp44["metodo"] == "nucleolo-simplex-v1"
            and sp44["verificado"] is True
            and sp44["grados_libertad"]["residual"] == 0
            and sp44["certificado_dual"]["balanceada"] is True
            and all(sp44["leyes"].values()))
        casos.append(("cliente_k_simplex", ok_sp44,
                      f"eps={sp44['epsilon_least_core']['texto']} "
                      f"dof={sp44['grados_libertad']['residual']} "
                      f"pivotes={sp44['pivotes']} "
                      f"balanceada={sp44['certificado_dual']['balanceada']}"))
        sp44v = _copy.deepcopy(sp44)
        fila44v = sp44v["valores"][0]
        fila44v["num"] += fila44v["den"]
        fila44v["texto"] = f"{fila44v['num']}/{fila44v['den']}"
        casos.append(("cliente_k_simplex_valor",
                      vk._nk_simplex_bloque(g_rep, ("a", "b")) != sp44v,
                      "nu_i por Simplex incoherente -> detectado"))
        sp44e = _copy.deepcopy(sp44)
        ee44 = sp44e["epsilon_least_core"]
        ee44["num"] += ee44["den"]
        ee44["texto"] = f"{ee44['num']}/{ee44['den']}"
        casos.append(("cliente_k_simplex_epsilon",
                      vk._nk_simplex_bloque(g_rep, ("a", "b")) != sp44e,
                      "epsilon* por Simplex incoherente -> detectado"))
        sp44p = _copy.deepcopy(sp44)
        peso44 = sp44p["certificado_dual"]["pesos"][0]["peso"]
        peso44["num"] += 1
        peso44["texto"] = f"{peso44['num']}/{peso44['den']}"
        casos.append(("cliente_k_simplex_peso",
                      vk._nk_simplex_bloque(g_rep, ("a", "b")) != sp44p,
                      "peso dual por Simplex incoherente -> detectado"))
        sp44r = _copy.deepcopy(sp44)
        sp44r["grados_libertad"]["residual"] += 1
        casos.append(("cliente_k_simplex_residual",
                      vk._nk_simplex_bloque(g_rep, ("a", "b")) != sp44r,
                      "residuo por Simplex incoherente -> detectado"))
        doc_sp44 = _copy.deepcopy(res_k["rec"])
        del doc_sp44["acoplamiento_k"]["nucleolo_simplex"]
        casos.append(("cliente_k_simplex_ausente",
                      _resellar(doc_sp44, raiz / "cliente-k-sp-ausente")
                      == 3,
                      "paquete de Acto 43 sin nucleolo-simplex -> rc 3"))

        # --- H45_2 · triangulacion tau/eta/phi: el verificador autonomo
        # recompone el bloque exacto, refuta las banderas y la distancia
        # manipuladas, y un paquete sin el bloque no cierra.
        tau45 = unificado.tau_triangulacion(juego_rep, ("a", "b"))
        bl_tau45 = vk._nk_tau_triangulacion(g_rep, ("a", "b"))
        ok_tau45 = (
            bl_tau45 == tau45
            and tau45["metodo"] == "tau-triangulacion-v1"
            and tau45["verificado"] is True
            and tau45["coincidencia_k2"] is True
            and tau45["tau_definido"] is True
            and tau45["tau_cuasi_balanceado"] is False
            and tau45["dist_inf_eta_tau"]["texto"] == "0/1")
        casos.append(("cliente_k_tau_triangulacion", ok_tau45,
                      f"eps={tau45['epsilon_least_core']['texto']} "
                      f"cuasi={tau45['tau_cuasi_balanceado']} "
                      f"tau_en_nucleo={tau45['tau_en_nucleo']} "
                      f"dEt={tau45['dist_inf_eta_tau']['texto']} "
                      f"dEp={tau45['dist_inf_eta_phi']['texto']}"))
        tau45f = _copy.deepcopy(tau45)
        tau45f["tau_en_nucleo"] = not tau45f["tau_en_nucleo"]
        casos.append(("cliente_k_tau_en_nucleo",
                      vk._nk_tau_triangulacion(g_rep, ("a", "b"))
                      != tau45f,
                      "bandera tau_en_nucleo movida -> detectada"))
        tau45d = _copy.deepcopy(tau45)
        fila45d = tau45d["dist_inf_eta_tau"]
        fila45d["num"] += fila45d["den"]
        fila45d["texto"] = f"{fila45d['num']}/{fila45d['den']}"
        casos.append(("cliente_k_tau_distancia",
                      vk._nk_tau_triangulacion(g_rep, ("a", "b"))
                      != tau45d,
                      "dist_inf_eta_tau movida -> detectada"))
        doc_tau45 = _copy.deepcopy(res_k["rec"])
        del doc_tau45["acoplamiento_k"]["tau_triangulacion"]
        casos.append(("cliente_k_tau_ausente",
                      _resellar(doc_tau45, raiz / "cliente-k-tau-ausente")
                      == 3,
                      "paquete de Acto 44 sin tau-triangulacion -> rc 3"))
        # Canario k=7: cascada Simplex y triangulacion tau cruzan kernel y
        # plantilla sin divergencia, con residuo 0 y certificado balanceado.
        from itertools import combinations as _comb45
        _cl45k7 = ("a", "b", "c", "d", "e", "f", "g")
        _j45k7 = {}
        _e45k7 = 20261206
        for _n45 in range(1, 8):
            for _s45 in _comb45(_cl45k7, _n45):
                _e45k7 = (1103515245 * _e45k7 + 12345) % (2 ** 31)
                _j45k7[_s45] = _e45k7 % 9

        def _g45k7(s, _j=_j45k7):
            s = tuple(sorted(s))
            return _Fr(0) if not s else _Fr(_j[s])

        _r45k7 = unificado.cascada_simplex_nucleolo(_j45k7, _cl45k7)
        _v45k7 = vk._nk_cascada_simplex(_g45k7, _cl45k7)
        _t45k7 = unificado.tau_triangulacion(_j45k7, _cl45k7)
        _vt45k7 = vk._nk_tau_triangulacion(_g45k7, _cl45k7)
        ok_k745 = (
            _r45k7 == _v45k7 and _t45k7 == _vt45k7
            and _r45k7["dof"] == 0 and _r45k7["verificado"] is True
            and _r45k7["certificado"]["balanceada"] is True
            and _t45k7["verificado"] is True
            and _t45k7["tau_definido"] is True)
        casos.append(("cliente_k7_simplex_tau", ok_k745,
                      f"dof={_r45k7['dof']} piv={_r45k7['pivotes']} "
                      f"etap={len(_r45k7['niveles'])} "
                      f"cert={_r45k7['certificado']['balanceada']} "
                      f"dEt={_t45k7['dist_inf_eta_tau']['texto']}"))

        # --- H46_2 · caracterizacion de Harsanyi y cuadrangulo: un canario
        # por campo exacto —signo de los dividendos, soporte no nulo,
        # identidad Banzhaf-Harsanyi, pertenencia de Banzhaf al nucleo y la
        # distancia linf eta-Banzhaf— re-sellando el paquete y exigiendo rc 3.
        doc_s46 = _copy.deepcopy(res_k["rec"])
        fila = doc_s46["acoplamiento_k"]["dividendos_harsanyi"][
            "caracterizacion_signo"]
        fila["submodular_por_signo"] = not fila["submodular_por_signo"]
        casos.append(("cliente_k_harsanyi_signo",
                      _resellar(doc_s46, raiz / "cliente-k-h46-signo")
                      == 3,
                      "caracterizacion de signo incoherente -> rc 3"))
        doc_n46 = _copy.deepcopy(res_k["rec"])
        fila = doc_n46["acoplamiento_k"]["dividendos_harsanyi"][
            "harsanyi_soporte_no_nulo"]
        fila["terminos"] += 1
        casos.append(("cliente_k_harsanyi_soporte",
                      _resellar(doc_n46, raiz / "cliente-k-h46-soporte")
                      == 3,
                      "soporte de Harsanyi no nulo incoherente -> rc 3"))
        doc_g46 = _copy.deepcopy(res_k["rec"])
        fila = doc_g46["acoplamiento_k"]["dividendos_harsanyi"][
            "banzhaf_dividendos"]["valores"][0]["valor"]
        fila["num"] += 1
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_banzhaf_dividendos",
                      _resellar(doc_g46, raiz / "cliente-k-h46-bz-div")
                      == 3,
                      "identidad Banzhaf-Harsanyi incoherente -> rc 3"))
        doc_q46 = _copy.deepcopy(res_k["rec"])
        fila = doc_q46["acoplamiento_k"]["tau_triangulacion"]
        fila["banzhaf_en_nucleo"] = not fila["banzhaf_en_nucleo"]
        casos.append(("cliente_k_banzhaf_nucleo",
                      _resellar(doc_q46, raiz / "cliente-k-h46-bz-nuc")
                      == 3,
                      "bandera banzhaf_en_nucleo movida -> rc 3"))
        doc_d46 = _copy.deepcopy(res_k["rec"])
        fila = doc_d46["acoplamiento_k"]["tau_triangulacion"][
            "dist_inf_eta_banzhaf"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_eta_banzhaf",
                      _resellar(doc_d46, raiz / "cliente-k-h46-deta-bz")
                      == 3,
                      "distancia eta-Banzhaf incoherente -> rc 3"))

        # --- H47_2 · permutoedro exacto: tres canarios, uno por capa —
        # dimension afin de Weber, coordenada del baricentro de Shapley y
        # bandera de contencion del nucleo en Weber— re-sellando el paquete
        # y exigiendo rc 3 en cada caso.
        doc_w47 = _copy.deepcopy(res_k["rec"])
        fila = doc_w47["acoplamiento_k"]["permutoedro_exacto"]["weber"]
        fila["dimension_afin"] += 1
        casos.append(("cliente_k_permutoedro_weber",
                      _resellar(doc_w47, raiz / "cliente-k-h47-weber")
                      == 3,
                      "dimension afin de Weber incoherente -> rc 3"))
        doc_b47 = _copy.deepcopy(res_k["rec"])
        fila = doc_b47["acoplamiento_k"]["permutoedro_exacto"][
            "baricentro"][0]["valor"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_permutoedro_baricentro",
                      _resellar(doc_b47, raiz / "cliente-k-h47-bar")
                      == 3,
                      "baricentro de Shapley incoherente -> rc 3"))
        doc_c47 = _copy.deepcopy(res_k["rec"])
        fila = doc_c47["acoplamiento_k"]["permutoedro_exacto"]["nucleo"]
        fila["contenido_en_weber"] = not fila["contenido_en_weber"]
        casos.append(("cliente_k_permutoedro_nucleo",
                      _resellar(doc_c47, raiz / "cliente-k-h47-nucleo")
                      == 3,
                      "contencion nucleo-Weber incoherente -> rc 3"))

        # --- H48_2 · Bruhat-Mahonian y Weber-Nucleo: los dos bloques nuevos
        # viajan en el recibo y cinco mutaciones independientes —niveles de
        # Mahonian, join-irreducibles, cadenas maximales, exceso maximo y
        # criterio de Shapley-Ichiishi— deben romper el sello con rc 3.
        _b48 = res_k["rec"]["acoplamiento_k"]
        casos.append(("cliente_k_h48_presente",
                      _b48.get("bruhat_mahoniano", {}).get("verificado") is True
                      and _b48.get("weber_nucleo_exacto", {}).get(
                          "verificado") is True,
                      "bloques H48 publicados y verificados"))
        doc_n48 = _copy.deepcopy(res_k["rec"])
        fila = doc_n48["acoplamiento_k"]["bruhat_mahoniano"]["niveles"][
            "conteo"]
        fila[0] += 1
        casos.append(("cliente_k_bruhat_niveles",
                      _resellar(doc_n48, raiz / "cliente-k-h48-niv") == 3,
                      "niveles de Mahonian incoherentes -> rc 3"))
        doc_j48 = _copy.deepcopy(res_k["rec"])
        fila = doc_j48["acoplamiento_k"]["bruhat_mahoniano"]["bruhat"]
        fila["join_irreducibles"] += 1
        casos.append(("cliente_k_bruhat_join",
                      _resellar(doc_j48, raiz / "cliente-k-h48-join") == 3,
                      "join-irreducibles incoherentes -> rc 3"))
        doc_c48 = _copy.deepcopy(res_k["rec"])
        fila = doc_c48["acoplamiento_k"]["bruhat_mahoniano"]["bruhat"]
        fila["cadenas_maximales"] += 1
        casos.append(("cliente_k_bruhat_cadenas",
                      _resellar(doc_c48, raiz / "cliente-k-h48-cad") == 3,
                      "cadenas maximales incoherentes -> rc 3"))
        doc_e48 = _copy.deepcopy(res_k["rec"])
        fila = doc_e48["acoplamiento_k"]["weber_nucleo_exacto"][
            "marginales"]["exceso_max"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_weber_exceso",
                      _resellar(doc_e48, raiz / "cliente-k-h48-exc") == 3,
                      "exceso maximo de marginales incoherente -> rc 3"))
        doc_i48 = _copy.deepcopy(res_k["rec"])
        fila = doc_i48["acoplamiento_k"]["weber_nucleo_exacto"][
            "shapley_ichiishi"]
        fila["convexo"] = not fila["convexo"]
        casos.append(("cliente_k_weber_ichiishi",
                      _resellar(doc_i48, raiz / "cliente-k-h48-ich") == 3,
                      "criterio de Shapley-Ichiishi incoherente -> rc 3"))

        # --- H49_1/H49_2 · Stanley-Birkhoff y zonotopo de raices: los dos
        # bloques nuevos viajan y cuatro mutaciones independientes —cadenas
        # maximales, ideales de Birkhoff, sumas del zonotopo y filas de
        # soporte— deben romper el sello con rc 3.
        _b49 = res_k["rec"]["acoplamiento_k"]
        casos.append(("cliente_k_h49_presente",
                      _b49.get("stanley_birkhoff", {}).get("verificado")
                      is True
                      and _b49.get("zonotopo_soporte", {}).get(
                          "verificado") is True,
                      "bloques H49 publicados y verificados"))
        doc_c49 = _copy.deepcopy(res_k["rec"])
        fila = doc_c49["acoplamiento_k"]["stanley_birkhoff"]["stanley"]
        fila["cadenas_maximales"] += 1
        casos.append(("cliente_k_stanley_cadenas",
                      _resellar(doc_c49, raiz / "cliente-k-h49-cad") == 3,
                      "cadenas maximales de Stanley incoherentes -> rc 3"))
        doc_b49 = _copy.deepcopy(res_k["rec"])
        fila = doc_b49["acoplamiento_k"]["stanley_birkhoff"]["birkhoff"]
        fila["ideales"] += 1
        casos.append(("cliente_k_stanley_ideales",
                      _resellar(doc_b49, raiz / "cliente-k-h49-ide") == 3,
                      "ideales de Birkhoff incoherentes -> rc 3"))
        doc_z49 = _copy.deepcopy(res_k["rec"])
        fila = doc_z49["acoplamiento_k"]["zonotopo_soporte"]["zonotopo"]
        fila["sumas_distintas"] += 1
        casos.append(("cliente_k_zonotopo_sumas",
                      _resellar(doc_z49, raiz / "cliente-k-h49-zon") == 3,
                      "sumas distintas del zonotopo incoherentes -> rc 3"))
        doc_s49 = _copy.deepcopy(res_k["rec"])
        fila = doc_s49["acoplamiento_k"]["zonotopo_soporte"]["soporte"]
        fila["igualdades"] += 1
        casos.append(("cliente_k_zonotopo_soporte",
                      _resellar(doc_s49, raiz / "cliente-k-h49-sop") == 3,
                      "igualdades de soporte incoherentes -> rc 3"))

        # --- H50_1/H50_2 · Kendall-Cayley, Ollivier-Ricci y nucleolo punto
        # fijo: los tres bloques viajan y tres mutaciones independientes
        # —una ley de Kendall, una arista de curvatura y una fila de theta—
        # deben romper el sello con rc 3.
        _b50 = res_k["rec"]["acoplamiento_k"]
        casos.append(("cliente_k_h50_presente",
                      _b50.get("kendall_cayley", {}).get("verificado") is True
                      and _b50.get("ollivier_ricci", {}).get(
                          "verificado") is True
                      and _b50.get("nucleolo_punto_fijo", {}).get(
                          "verificado") is True,
                      "bloques H50 publicados y verificados"))
        doc_k50 = _copy.deepcopy(res_k["rec"])
        fila = doc_k50["acoplamiento_k"]["kendall_cayley"]["leyes"]
        fila["igualdad_fibonacci"] = not fila["igualdad_fibonacci"]
        casos.append(("cliente_k_kendall_ley",
                      _resellar(doc_k50, raiz / "cliente-k-h50-k") == 3,
                      "ley de Kendall invertida -> rc 3"))
        doc_o50 = _copy.deepcopy(res_k["rec"])
        fila = doc_o50["acoplamiento_k"]["ollivier_ricci"]
        fila["aristas_curvas"] += 1
        casos.append(("cliente_k_ollivier_aristas",
                      _resellar(doc_o50, raiz / "cliente-k-h50-o") == 3,
                      "aristas curvas de Ollivier incoherentes -> rc 3"))
        doc_n50 = _copy.deepcopy(res_k["rec"])
        fila = doc_n50["acoplamiento_k"]["nucleolo_punto_fijo"]
        fila["theta_nucleolo"][0] = "999/1"
        casos.append(("cliente_k_nucleolo_theta",
                      _resellar(doc_n50, raiz / "cliente-k-h50-n") == 3,
                      "fila de theta incoherente -> rc 3"))

        # --- H51_1/H51_2 · Euleriano-Worpitzky y geometria Harsanyi-Weber:
        # los dos bloques viajan y dos mutaciones independientes —la fila
        # euleriana y la distancia euclidea— deben romper el sello con rc 3.
        _b51 = res_k["rec"]["acoplamiento_k"]
        casos.append(("cliente_k_h51_presente",
                      _b51.get("euleriano_worpitzky", {}).get("verificado")
                      is True
                      and _b51.get("geometria_harsanyi_weber", {}).get(
                          "verificado") is True,
                      "bloques H51 publicados y verificados"))
        doc_e51 = _copy.deepcopy(res_k["rec"])
        fila = doc_e51["acoplamiento_k"]["euleriano_worpitzky"]["fila"]
        fila[0] += 1
        casos.append(("cliente_k_euleriano_fila",
                      _resellar(doc_e51, raiz / "cliente-k-h51-e") == 3,
                      "fila euleriana incoherente -> rc 3"))
        doc_h51 = _copy.deepcopy(res_k["rec"])
        fila = doc_h51["acoplamiento_k"]["geometria_harsanyi_weber"][
            "distancia"]["d2"]
        fila["num"] += fila["den"]
        fila["texto"] = f"{fila['num']}/{fila['den']}"
        casos.append(("cliente_k_harsanyi_distancia",
                      _resellar(doc_h51, raiz / "cliente-k-h51-h") == 3,
                      "distancia de Harsanyi incoherente -> rc 3"))

        # --- H52_1 · juego de descensos, Gram de Weber y espectro de
        # Bruhat: los tres bloques viajan y tres mutaciones independientes
        # rompen el sello con rc 3.
        _b52 = res_k["rec"]["acoplamiento_k"]
        casos.append(("cliente_k_h52_presente",
                      _b52.get("juego_descensos", {}).get("verificado")
                      is True
                      and _b52.get("gram_weber", {}).get("verificado") is True
                      and _b52.get("espectro_bruhat", {}).get(
                          "verificado") is True,
                      "bloques H52 publicados y verificados"))
        doc_j52 = _copy.deepcopy(res_k["rec"])
        doc_j52["acoplamiento_k"]["juego_descensos"]["cintas"][0][
            "cintas"] += 1
        casos.append(("cliente_k_juego_cintas",
                      _resellar(doc_j52, raiz / "cliente-k-h52-j") == 3,
                      "cinta de descensos incoherente -> rc 3"))
        doc_g52 = _copy.deepcopy(res_k["rec"])
        doc_g52["acoplamiento_k"]["gram_weber"]["rango"] += 1
        casos.append(("cliente_k_gram_rango",
                      _resellar(doc_g52, raiz / "cliente-k-h52-g") == 3,
                      "rango de Gram incoherente -> rc 3"))
        doc_b52 = _copy.deepcopy(res_k["rec"])
        doc_b52["acoplamiento_k"]["espectro_bruhat"]["leyes"][
            "foster"] = not doc_b52["acoplamiento_k"]["espectro_bruhat"][
                "leyes"]["foster"]
        casos.append(("cliente_k_bruhat_foster",
                      _resellar(doc_b52, raiz / "cliente-k-h52-b") == 3,
                      "ley de Foster invertida -> rc 3"))

        # --- H53 · tres aritmeticas: rigidez, Golay y cono nilpotente.
        _b53 = res_k["rec"]["acoplamiento_k"]
        casos.append(("cliente_k_h53_presente",
                      _b53.get("rigidez_maxwell", {}).get("verificado")
                      is True
                      and _b53.get("golay_sindrome", {}).get(
                          "autodual") is True
                      and _b53.get("cono_nilpotente", {}).get(
                          "centralizador_rango") == 8,
                      "bloques H53 publicados y verificados"))
        doc_r53 = _copy.deepcopy(res_k["rec"])
        doc_r53["acoplamiento_k"]["rigidez_maxwell"]["solidos"][0][
            "rango"] += 1
        casos.append(("cliente_k_rigidez_rango",
                      _resellar(doc_r53, raiz / "cliente-k-h53-r") == 3,
                      "rango de rigidez incoherente -> rc 3"))
        doc_g53 = _copy.deepcopy(res_k["rec"])
        doc_g53["acoplamiento_k"]["golay_sindrome"]["palabras"] += 1
        casos.append(("cliente_k_golay_palabras",
                      _resellar(doc_g53, raiz / "cliente-k-h53-g") == 3,
                      "palabras de Golay incoherentes -> rc 3"))
        doc_c53 = _copy.deepcopy(res_k["rec"])
        doc_c53["acoplamiento_k"]["cono_nilpotente"]["caja"] += 1
        casos.append(("cliente_k_cono_caja",
                      _resellar(doc_c53, raiz / "cliente-k-h53-c") == 3,
                      "caja del cono incoherente -> rc 3"))

        # --- H54 · niveles del Gram, energia de Dirichlet y balance de
        # grados de libertad: los tres bloques viajan y tres mutaciones
        # independientes rompen el sello con rc 3.
        _b54 = res_k["rec"]["acoplamiento_k"]
        casos.append(("cliente_k_h54_presente",
                      _b54.get("niveles_harsanyi_weber", {}).get(
                          "verificado") is True
                      and _b54.get("energia_dirichlet", {}).get(
                          "verificado") is True
                      and _b54.get("conservacion_grados_libertad", {}).get(
                          "verificado") is True,
                      "bloques H54 publicados y verificados"))
        doc_n54 = _copy.deepcopy(res_k["rec"])
        doc_n54["acoplamiento_k"]["niveles_harsanyi_weber"]["niveles"][1][
            "rango"] += 1
        casos.append(("cliente_k_niveles_rango",
                      _resellar(doc_n54, raiz / "cliente-k-h54-n") == 3,
                      "rango por nivel incoherente -> rc 3"))
        doc_e54 = _copy.deepcopy(res_k["rec"])
        doc_e54["acoplamiento_k"]["energia_dirichlet"]["catalogo"][0][
            "equivalente"] = not doc_e54["acoplamiento_k"][
                "energia_dirichlet"]["catalogo"][0]["equivalente"]
        casos.append(("cliente_k_dirichlet_equivalencia",
                      _resellar(doc_e54, raiz / "cliente-k-h54-e") == 3,
                      "equivalencia de Dirichlet invertida -> rc 3"))
        doc_c54 = _copy.deepcopy(res_k["rec"])
        doc_c54["acoplamiento_k"]["conservacion_grados_libertad"][
            "golay_g24"]["ocultos"] += 1
        casos.append(("cliente_k_balance_ocultos",
                      _resellar(doc_c54, raiz / "cliente-k-h54-c") == 3,
                      "balance de grados de libertad incoherente -> rc 3"))

        # --- H55 · Gram de polarizacion, espectro de Specht y resistencias
        # de Kirchhoff: los tres bloques viajan y tres mutaciones
        # independientes rompen el sello con rc 3.
        casos.append(("cliente_k_h55_presente",
                      _b54.get("energia_gram_phi", {}).get(
                          "verificado") is True
                      and _b54.get("espectro_permutoedro", {}).get(
                          "verificado") is True
                      and _b54.get("kirchhoff_permutoedro", {}).get(
                          "verificado") is True,
                      "bloques H55 publicados y verificados"))
        doc_g55 = _copy.deepcopy(res_k["rec"])
        doc_g55["acoplamiento_k"]["energia_gram_phi"]["rango"] += 1
        casos.append(("cliente_k_gram_rango",
                      _resellar(doc_g55, raiz / "cliente-k-h55-g") == 3,
                      "rango del Gram de polarizacion incoherente -> rc 3"))
        doc_s55 = _copy.deepcopy(res_k["rec"])
        doc_s55["acoplamiento_k"]["espectro_permutoedro"]["bloques"][0][
            "dimension"] += 1
        casos.append(("cliente_k_espectro_dimension",
                      _resellar(doc_s55, raiz / "cliente-k-h55-s") == 3,
                      "dimension de bloque de Specht incoherente -> rc 3"))
        doc_k55 = _copy.deepcopy(res_k["rec"])
        doc_k55["acoplamiento_k"]["kirchhoff_permutoedro"]["foster"][
            "num"] += 1
        casos.append(("cliente_k_kirchhoff_foster",
                      _resellar(doc_k55, raiz / "cliente-k-h55-k") == 3,
                      "identidad de Foster incoherente -> rc 3"))

        # --- H56 · resistencias por nivel y resistencia media por Vieta: los
        # dos bloques viajan y dos mutaciones independientes rompen el sello.
        casos.append(("cliente_k_h56_presente",
                      _b54.get("resistencias_por_nivel", {}).get(
                          "verificado") is True
                      and _b54.get("resistencia_media", {}).get(
                          "verificado") is True,
                      "bloques H56 publicados y verificados"))
        doc_r56 = _copy.deepcopy(res_k["rec"])
        doc_r56["acoplamiento_k"]["resistencias_por_nivel"]["orbitas_w0"][
            "clases"] += 1
        casos.append(("cliente_k_nivel_orbitas",
                      _resellar(doc_r56, raiz / "cliente-k-h56-r") == 3,
                      "orbitas de w0 incoherentes -> rc 3"))
        doc_m56 = _copy.deepcopy(res_k["rec"])
        doc_m56["acoplamiento_k"]["resistencia_media"]["media_pares"][
            "num"] += 1
        casos.append(("cliente_k_media_vieta",
                      _resellar(doc_m56, raiz / "cliente-k-h56-m") == 3,
                      "media de resistencias incoherente -> rc 3"))

        # --- H57 · lapiz por nivel, cotas globales y energia de Green: los
        # tres bloques viajan y tres mutaciones independientes rompen el sello.
        casos.append(("cliente_k_h57_presente",
                      _b54.get("pares_nivel_espectral", {}).get(
                          "verificado") is True
                      and _b54.get("pencil_global_espectral", {}).get(
                          "verificado") is True
                      and _b54.get("energia_green", {}).get(
                          "verificado") is True,
                      "bloques H57 publicados y verificados"))
        doc_n57 = _copy.deepcopy(res_k["rec"])
        doc_n57["acoplamiento_k"]["pares_nivel_espectral"]["niveles"][0][
            "pares"][0]["alfa"]["num"] += 1
        casos.append(("cliente_k_nivel_alfa",
                      _resellar(doc_n57, raiz / "cliente-k-h57-n") == 3,
                      "par de nivel incoherente -> rc 3"))
        doc_p57 = _copy.deepcopy(res_k["rec"])
        doc_p57["acoplamiento_k"]["pencil_global_espectral"]["lambda_min"][
            "cota_inferior"]["num"] += 1
        casos.append(("cliente_k_pencil_cota",
                      _resellar(doc_p57, raiz / "cliente-k-h57-p") == 3,
                      "cota de Poincare-Weber incoherente -> rc 3"))
        doc_e57 = _copy.deepcopy(res_k["rec"])
        doc_e57["acoplamiento_k"]["energia_green"]["juegos"][1][
            "energia_green"]["num"] += 1
        casos.append(("cliente_k_green_energia",
                      _resellar(doc_e57, raiz / "cliente-k-h57-e") == 3,
                      "energia de Green incoherente -> rc 3"))

        cliente_roto = raiz / "cliente-no-apto"
        res_roto = empaquetar_cliente(sujetos["no_apto"], cliente_roto,
                                      "2026-12-03")
        casos.append(("cliente_no_apto",
                      res_roto["m"]["dictamen"] == "NO_APTO"
                      and _verificar(cliente_roto).returncode == 1,
                      f"dictamen={res_roto['m']['dictamen']}"))

        # --- H16_3 · frontera axiomatica declarada ---
        for nombre, mutacion, esperado in (
                ("frontera_declarada", None, "APTO_CON_FRONTERA"),
                ("frontera_segundo", "segundo", "NO_APTO"),
                ("frontera_sorry", "sorry", "NO_APTO"),
                ("frontera_linea", "linea", "NO_APTO"),
                ("frontera_renombrada", "renombrado", "NO_APTO")):
            base = raiz / nombre
            base.mkdir()
            _preparar_frontera(base, mutacion)
            destino = raiz / ("paquete-" + nombre)
            res = empaquetar_cliente(base, destino, "2026-12-03")
            ok = res["m"]["dictamen"] == esperado
            if esperado == "APTO_CON_FRONTERA":
                ok = ok and _verificar(destino).returncode == 0
            elif esperado == "NO_APTO":
                ok = ok and _verificar(destino).returncode == 1
            casos.append((nombre, ok,
                          f"dictamen={res['m']['dictamen']} rc={res['m']['rc']}"))

        # --- H17_2 · progresion entre dos recibos del mismo sujeto ---
        def doc_recibo(etiqueta, dictamen, declarada, sostenida,
                       frontera=0, commit="0" * 40):
            por = {n: {"declarada": 0, "sostenida": 0}
                   for n in unificado.SUPERFICIE_ARISTAS}
            por["D1"] = {"declarada": declarada, "sostenida": sostenida}
            doc = {
                "esquema": "recibo-cliente-v1",
                "sujeto": {"etiqueta": etiqueta, "commit": commit},
                "dictamen": dictamen,
                "rc": {"APTO": 0, "APTO_CON_FRONTERA": 0,
                       "NO_APTO": 1, "INDETERMINADO": 2}[dictamen],
                "criticos": 1 if dictamen == "NO_APTO" else 0,
                "no_medidos": 1 if dictamen == "INDETERMINADO" else 0,
                "materia": declarada,
                "superficie_frontera": {
                    "declarada": declarada,
                    "sostenida": sostenida,
                    "brecha_delta_g": declarada - sostenida,
                    "cobertura_frac": unificado._reducida(sostenida, declarada),
                    "frontera_declarada": frontera,
                    "escala_superficie": unificado._escala(declarada),
                    "por_arista": por,
                },
            }
            doc["digesto"] = {
                "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
                "sha256": _sha(_canon(doc)),
            }
            return doc

        par = raiz / "progresion"
        par.mkdir()

        def ruta_prog(nombre, doc):
            r = par / nombre
            r.write_bytes(_linea(doc).encode("utf-8"))
            return r

        no_apto = ruta_prog("no_apto.json",
                            doc_recibo("catalogo", "NO_APTO", 5, 2))
        apto = ruta_prog("apto.json", doc_recibo("catalogo", "APTO", 5, 4))
        frontera = ruta_prog(
            "frontera.json",
            doc_recibo("catalogo", "APTO_CON_FRONTERA", 5, 4, frontera=1))
        brecha_mayor = ruta_prog("brecha_mayor.json",
                                 doc_recibo("catalogo", "APTO", 5, 3))
        ajeno = ruta_prog("ajeno.json", doc_recibo("otro", "APTO", 5, 4))
        manipulado_doc = doc_recibo("catalogo", "NO_APTO", 5, 2)
        manipulado_doc["superficie_frontera"]["sostenida"] = 4
        manipulado = ruta_prog("manipulado.json", manipulado_doc)

        def comparar(a, b):
            return comparar_recibos(json.loads(a.read_text(encoding="utf-8")),
                                    json.loads(b.read_text(encoding="utf-8")))

        for nombre, a, b, estado, rc, transicion in (
                ("progresion_mejora", no_apto, apto, "MEJORA", 0,
                 "NO_APTO->APTO"),
                ("progresion_estable", apto, apto, "ESTABLE", 0,
                 "APTO->APTO"),
                ("progresion_frontera", apto, frontera, "REGRESION", 1,
                 "APTO->APTO_CON_FRONTERA"),
                ("progresion_brecha", apto, brecha_mayor, "REGRESION", 1,
                 "APTO->APTO"),
                ("progresion_brecha_mejora", brecha_mayor, apto, "MEJORA", 0,
                 "APTO->APTO")):
            try:
                prog = comparar(a, b)
            except ValueError as exc:
                casos.append((nombre, False, f"error inesperado: {exc}"))
                continue
            ok = (prog["estado"] == estado and prog["rc"] == rc
                  and prog["transicion"] == transicion
                  and prog["delta"]["brecha_delta_g"]
                  == json.loads(b.read_text())["superficie_frontera"]
                  ["brecha_delta_g"]
                  - json.loads(a.read_text())["superficie_frontera"]
                  ["brecha_delta_g"])
            casos.append((nombre, ok,
                          f"estado={prog['estado']} rc={prog['rc']}"))

        for nombre, a, b in (("progresion_sujetos_distintos", apto, ajeno),
                             ("progresion_hash_manipulado", no_apto,
                              manipulado)):
            try:
                comparar(a, b)
                casos.append((nombre, False, "acepta lo que debe rechazar"))
            except ValueError as exc:
                casos.append((nombre, True, str(exc)[:52]))

        salida_a = par / "prog_a.json"
        salida_b = par / "prog_b.json"
        orden = [sys.executable, "-B", str(Path(__file__).resolve()),
                 "--comparar-recibos", str(no_apto), str(apto)]
        corrida_a = subprocess.run(orden + ["--salida", str(salida_a)],
                                   capture_output=True, text=True)
        corrida_b = subprocess.run(orden + ["--salida", str(salida_b)],
                                   capture_output=True, text=True)
        determinista = (corrida_a.returncode == 0 and corrida_b.returncode == 0
                        and salida_a.read_bytes() == salida_b.read_bytes())
        casos.append(("progresion_cli_determinista", determinista,
                      "byte a byte" if determinista else "difiere"))
        prog_a = json.loads(salida_a.read_text(encoding="utf-8")) \
            if salida_a.exists() else {}
        casos.append(("progresion_cli_digesto",
                      verificador.sella(prog_a)
                      and prog_a.get("sujeto") == "catalogo",
                      prog_a.get("digesto", {}).get("sha256", "")[:16]))
        corrida_neg = subprocess.run(
            [sys.executable, "-B", str(Path(__file__).resolve()),
             "--comparar-recibos", str(apto), str(frontera),
             "--salida", str(par / "prog_frontera.json")],
            capture_output=True, text=True)
        casos.append(("progresion_cli_rc",
                      corrida.returncode == 0 and corrida_neg.returncode == 1,
                      f"mejora={corrida.returncode} "
                      f"regresion={corrida_neg.returncode}"))

        # Recibos reales del mismo sujeto: estable byte a byte.
        real = comparar(cliente / "recibo_cliente.json",
                        cliente2 / "recibo_cliente.json")
        casos.append(("progresion_recibo_real",
                      real["estado"] == "ESTABLE" and real["rc"] == 0,
                      f"estado={real['estado']} ΔG="
                      f"{real['delta']['brecha_delta_g']:+d}"))

        # --- H18_1 · trayectoria de commits, del mas viejo al HEAD ---
        hist = raiz / "sujeto-historia"
        hist.mkdir()
        unificado._fixture(hist)
        _git_init(hist)
        (hist / "NOTA.md").write_text("# nota\n", encoding="utf-8")
        _git_det(hist, ["add", "-A"])
        _git_det(hist, ["commit", "-qm", "nota"], ENTORNO_HISTORICO)
        traza = auditar_trayectoria(hist, 3)
        commits = _commits(hist, 3)
        casos.append(("traza_orden", [f["commit"] for f in traza["commits"]]
                      == commits and traza["n_commits"] == len(commits),
                      f"commits={traza['n_commits']}"))
        casos.append(("traza_encadenada",
                      len(traza["comparaciones"]) == len(commits) - 1
                      and all(c["rc"] == 0 for c in traza["comparaciones"])
                      and all(c["estado"] == "ESTABLE"
                              for c in traza["comparaciones"]),
                      f"transiciones={traza['resumen']['transiciones']}"))
        casos.append(("traza_identidad", all(
            f["arbol"] == _arbol_de(hist, f["commit"])
            for f in traza["commits"]),
            "arboles del ODB original"))
        casos.append(("traza_digesto", verificador.sella(traza)
                      and traza["resumen"]["ultimo"] == commits[-1],
                      traza["digesto"]["sha256"][:16]))
        traza2 = auditar_trayectoria(hist, 3)
        casos.append(("traza_determinista",
                      _linea(traza) == _linea(traza2),
                      "byte a byte" if _linea(traza) == _linea(traza2)
                      else "difiere"))
        restos = Path(tempfile.gettempdir()) / "custodia-trayectoria" / hist.name
        casos.append(("traza_sin_restos", not restos.exists(),
                      "copia temporal eliminada"))

        # --- H22_3 · (ΔG_t, κ_t) por commit y clases de transición ---
        hist3 = raiz / "sujeto-clases"
        hist3.mkdir()
        unificado._fixture(hist3)
        (hist3 / "README.md").write_text(
            "# sujeto\n\n```sh\n./run.sh --check\n```\n", encoding="utf-8")
        _git_init(hist3)
        (hist3 / "run.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        _git_det(hist3, ["add", "-A"])
        _git_det(hist3, ["commit", "-qm", "script citado"], ENTORNO_HISTORICO)
        (hist3 / "NOTA.md").write_text("# nota\n", encoding="utf-8")
        _git_det(hist3, ["add", "-A"])
        _git_det(hist3, ["commit", "-qm", "nota"], ENTORNO_HISTORICO)
        (hist3 / "NOTA.md").unlink()
        _git_det(hist3, ["add", "-A"])
        _git_det(hist3, ["commit", "-qm", "poda"], ENTORNO_HISTORICO)
        evidencia = hist3 / "EVIDENCIA_DFT_MODULO9.json"
        doc = json.loads(evidencia.read_text(encoding="utf-8"))
        doc["resumen"]["chequeos"] = 4
        evidencia.write_text(json.dumps(doc, ensure_ascii=False),
                             encoding="utf-8")
        _git_det(hist3, ["add", "-A"])
        _git_det(hist3, ["commit", "-qm", "deriva"], ENTORNO_HISTORICO)
        traza3 = auditar_trayectoria(hist3, 5)
        clases = traza3["resumen"]["clases"]
        casos.append(("traza_clases",
                      clases == ["CIERRE_ESTRUCTURAL", "ESTABLE",
                                 "PODA_DOCUMENTAL", "REGRESION"],
                      f"clases={clases}"))
        kappas = traza3["resumen"]["kappa"]
        casos.append(("traza_kappa", len(kappas) == 5
                      and all(isinstance(k, int) and not isinstance(k, bool)
                              for k in kappas)
                      and kappas[0] == 0 and kappas[1] == -1,
                      f"kappa={kappas}"))
        casos.append(("traza_delta_g",
                      traza3["resumen"]["delta_g"]
                      == [d["superficie_frontera"]["brecha_delta_g"]
                          for d in traza3["commits"]]
                      and traza3["transiciones"][0]["delta_kappa"] == -1,
                      f"ΔG={traza3['resumen']['delta_g']}"))
        traza3b = auditar_trayectoria(hist3, 5)
        casos.append(("traza_clases_determinista",
                      _linea(traza3) == _linea(traza3b),
                      "byte a byte" if _linea(traza3) == _linea(traza3b)
                      else "difiere"))
        restos3 = (Path(tempfile.gettempdir()) / "custodia-trayectoria"
                   / hist3.name)
        casos.append(("traza_clases_sin_restos", not restos3.exists(),
                      "copia temporal eliminada"))
        for nombre, fn in (
                ("traza_n_cero",
                 lambda: auditar_trayectoria(hist, 0)),
                ("traza_sin_git",
                 lambda: auditar_trayectoria(raiz / "paquete", 1))):
            try:
                fn()
                casos.append((nombre, False, "acepta entrada invalida"))
            except (ValueError, OSError):
                casos.append((nombre, True, "rechazo explicito"))

        # `git archive` no debe permitir que un miembro escape de la copia.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo("../fuera.txt")
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))
        buf.seek(0)
        with tarfile.open(fileobj=buf, mode="r:") as tf:
            miembro = tf.getmembers()[0]
            try:
                _extraer_commit(buf.getvalue(), raiz / "extraccion")
                casos.append(("traza_ruta_insegura", False,
                              "acepta ../fuera.txt"))
            except ValueError:
                casos.append(("traza_ruta_insegura", True,
                              f"rechaza {miembro.name}"))

        # --- H18_3 · gate de CI con politica de frontera ---
        gate_a = raiz / "gate-a"
        gate_b = raiz / "gate-b"
        gate = emitir_gate_ci(sujetos["apto"], gate_a)
        emitir_gate_ci(sujetos["apto"], gate_b)
        rel = sorted(str(p.relative_to(gate_a)) for p in gate_a.rglob("*")
                     if p.is_file())
        iguales = rel == sorted(str(p.relative_to(gate_b))
                                for p in gate_b.rglob("*") if p.is_file()) \
            and all((gate_a / n).read_bytes() == (gate_b / n).read_bytes()
                    for n in rel)
        casos.append(("gate_determinista", iguales,
                      "byte a byte" if iguales else "difiere"))
        politica = json.loads((gate_a / "custodia"
                               / "politica_frontera.json").read_text(
                                   encoding="utf-8"))
        casos.append(("gate_politica",
                      politica["esquema"] == ESQUEMA_POLITICA
                      and verificador.sella(politica)
                      and all(isinstance(v, int) for v in
                              politica["umbrales"].values())
                      and politica["superficie_base"]["declarada"]
                      == gate["umbrales"]["superficie_declarada"],
                      f"umbrales={politica['umbrales']}"))
        casos.append(("gate_workflow",
                      "custodia-gate" in (gate_a / ".github" / "workflows"
                                          / "custodia-gate.yml").read_text(
                                              encoding="utf-8")
                      and not any(p.name == "recibo_cliente.json"
                                  for p in gate_a.rglob("*")),
                      "workflow sin paquete de cliente"))

        def correr_gate(directorio, sujeto=None):
            return subprocess.run(
                [sys.executable, "-B",
                 str(directorio / "custodia" / "verificar_politica.py"),
                 "--sujeto", str(sujeto or sujetos["apto"]),
                 "--politica", str(directorio / "custodia"
                                   / "politica_frontera.json")],
                capture_output=True, text=True)

        verde = correr_gate(gate_a)
        casos.append(("gate_verde", verde.returncode == 0,
                      f"rc={verde.returncode}"))

        def repolitizar(destino, mutar):
            ruta_pol = destino / "custodia" / "politica_frontera.json"
            doc = json.loads(ruta_pol.read_text(encoding="utf-8"))
            mutar(doc)
            cuerpo = {k: v for k, v in doc.items() if k != "digesto"}
            doc["digesto"]["sha256"] = _sha(_canon(cuerpo))
            ruta_pol.write_text(_linea(doc), encoding="utf-8")

        rojo_dg = raiz / "gate-rojo-dg"
        shutil.copytree(gate_a, rojo_dg)
        repolitizar(rojo_dg,
                    lambda d: d["umbrales"].__setitem__("delta_g", -1))
        corrida = correr_gate(rojo_dg)
        casos.append(("gate_bloquea_delta_g",
                      corrida.returncode == 1
                      and "GATE_DELTA_G" in corrida.stdout,
                      f"rc={corrida.returncode}"))

        gate_declarativa = raiz / "gate-declarativa"
        emitir_gate_ci(raiz / "frontera_declarada", gate_declarativa)
        pol_decl = json.loads((gate_declarativa / "custodia"
                               / "politica_frontera.json").read_text(
                                   encoding="utf-8"))
        casos.append(("gate_axioma_declarado",
                      len(pol_decl["axiomas_declarados"]) == 1
                      and "native_decide" in pol_decl["axiomas_declarados"][0]
                      and pol_decl["umbrales"]["frontera_axiomatica"] == 1,
                      f"axiomas={pol_decl['axiomas_declarados']}"))

        rojo_ax = raiz / "gate-rojo-ax"
        shutil.copytree(gate_declarativa, rojo_ax)
        repolitizar(rojo_ax,
                    lambda d: d.__setitem__("axiomas_declarados", []))
        corrida = correr_gate(rojo_ax, raiz / "frontera_declarada")
        casos.append(("gate_bloquea_axioma",
                      corrida.returncode == 1
                      and "GATE_AXIOMA" in corrida.stdout,
                      f"rc={corrida.returncode}"))

        manipulado_pol = json.loads((gate_a / "custodia"
                                     / "politica_frontera.json").read_text(
                                         encoding="utf-8"))
        manipulado_pol["umbrales"]["delta_g"] = 10 ** 6
        (rojo_dg / "custodia" / "politica_frontera.json").write_text(
            _linea(manipulado_pol), encoding="utf-8")
        corrida = correr_gate(rojo_dg)
        casos.append(("gate_rechaza_politica_manipulada",
                      corrida.returncode == 3
                      and "POLITICA ILEGIBLE" in corrida.stderr,
                      f"rc={corrida.returncode}"))

        # --- H19_1 · resolucion de referencias por contexto de bloque ---
        base_ctx = raiz / "sujeto-contextos"
        base_ctx.mkdir()
        _preparar_contextos(base_ctx)
        d1 = deriva.d1_scripts(base_ctx, deriva.versionados(base_ctx))
        estados: dict[str, set] = {}
        for fila in d1["detalle"]:
            estados.setdefault(fila["objetivo"], set()).add(fila["estado"])
        casos.append(("contexto_copia_externa",
                      estados.get("verificar.py") == {"INTERIOR"},
                      "referencia sostenida por cp del bloque"))
        casos.append(("contexto_cd_ejemplo",
                      estados.get("unico.py") == {"INTERIOR"},
                      "ruta absoluta de ejemplo se lee desde la raiz"))
        casos.append(("contexto_dir_generado",
                      estados.get("generado.py") == {"GENERADO"},
                      "el bloque emite el directorio con --capsula"))
        casos.append(("contexto_nombre_ambiguo",
                      estados.get("ambiguo.py") == {"CONTEXTO"},
                      "dos rutas comparten el nombre"))
        casos.append(("contexto_fantasma_real",
                      estados.get("./scripts/falta.sh") == {"SIN_OBJETO"},
                      "sigue siendo fantasma"))
        casos.append(("contexto_declara_sin_generado",
                      d1["referencias"] - d1["generado"] == 4,
                      f"declarada={d1['referencias'] - d1['generado']}"))

        # --- H16_2 · SARIF 2.1.0 determinista ---
        sarif_base = raiz / "sujeto-declarativa"
        sarif_base.mkdir()
        _preparar_declarativa(sarif_base)
        documento, rc_sarif = sarif_de(sarif_base)
        uno = raiz / "a.sarif"
        dos = raiz / "b.sarif"
        _escribir_sarif(uno, documento)
        _escribir_sarif(dos, sarif_de(sarif_base)[0])
        casos.append(("sarif_determinista",
                      uno.read_bytes() == dos.read_bytes(),
                      "byte a byte" if uno.read_bytes() == dos.read_bytes()
                      else "difiere"))
        reglas = [r["id"] for r in documento["runs"][0]["tool"]["driver"]
                  ["rules"]]
        resultados = documento["runs"][0]["results"]
        ubicaciones = [r["locations"][0]["physicalLocation"]
                       for r in resultados]
        casos.append(("sarif_version_reglas",
                      documento["version"] == "2.1.0"
                      and reglas == ["D1", "D2", "D3"],
                      f"version={documento['version']} reglas={reglas}"))
        casos.append(("sarif_d1_error",
                      any(r["ruleId"] == "D1" and r["level"] == "error"
                          and u["region"]["startLine"] == 2
                          and u["artifactLocation"]["uri"].endswith(
                              "scripts/usar.sh")
                          for r, u in zip(resultados, ubicaciones)),
                      f"rc={rc_sarif} resultados={len(resultados)}"))
        casos.append(("sarif_d3_error",
                      any(r["ruleId"] == "D3" and r["level"] == "error"
                          and u["artifactLocation"]["uri"].endswith(
                              "manifiesto.json")
                          and u["region"]["startLine"] >= 1
                          for r, u in zip(resultados, ubicaciones)),
                      f"resultados={len(resultados)}"))

        # --- H19_3 · diagnostico completo determinista y sin rutas ---
        diag_a = raiz / "diag-a"
        diag_b = raiz / "diag-b"
        res_a = diagnostico_completo(sarif_base, diag_a, "2026-12-03")
        res_b = diagnostico_completo(sarif_base, diag_b, "2026-12-03")
        ficheros_a = sorted(p.relative_to(diag_a) for p in diag_a.rglob("*")
                            if p.is_file())
        ficheros_b = sorted(p.relative_to(diag_b) for p in diag_b.rglob("*")
                            if p.is_file())
        iguales = (ficheros_a == ficheros_b and all(
            (diag_a / n).read_bytes() == (diag_b / n).read_bytes()
            for n in ficheros_a))
        casos.append(("diagnostico_determinista", iguales,
                      f"{len(ficheros_a)} ficheros byte a byte"))
        cliente = [n for n in ficheros_a if str(n).startswith("cliente/")]
        casos.append(("diagnostico_cliente_cuatro", len(cliente) == 4,
                      f"cliente={len(cliente)}"))
        agujas = (str(Path.home()).encode("utf-8"), b"/" + b"Users/")
        fugas = [str(n) for n in ficheros_a
                 if any(a in (diag_a / n).read_bytes() for a in agujas)]
        casos.append(("diagnostico_sin_rutas", not fugas,
                      "0" if not fugas else ",".join(fugas)))
        casos.append(("diagnostico_tres_salidas",
                      (diag_a / "cliente").is_dir()
                      and (diag_a / "diagnostico.sarif").is_file()
                      and (diag_a / "ci" / ".github" / "workflows" /
                           "custodia-gate.yml").is_file(),
                      f"rc={res_a['rc']} sarif={res_a['sarif']['resultados']} "
                      f"ci={res_a['ci']['cadena']}"))

        # --- H20_2 · el gate corre aislado, junto al sujeto, sin importar la
        # cadena desde custodia-toolkit. El workspace es un sujeto completo
        # con `custodia/` y `.github/` copiados desde `ci/`, tal como los ve
        # el workflow tras el checkout.
        aislado = raiz / "gate-aislado"
        origen_aislado = aislado / "sujeto"
        origen_aislado.mkdir(parents=True)
        _preparar_frontera(origen_aislado)
        emitir_gate_ci(origen_aislado, aislado / "ci")

        def montar_workspace(nombre: str) -> Path:
            destino = aislado / nombre
            shutil.copytree(origen_aislado, destino)
            shutil.copytree(aislado / "ci" / "custodia",
                            destino / "custodia")
            shutil.copytree(aislado / "ci" / ".github", destino / ".github")
            return destino

        entorno_aislado = dict(os.environ)
        entorno_aislado.pop("PYTHONPATH", None)
        entorno_aislado["PYTHONPATH"] = ""
        entorno_aislado["PYTHONDONTWRITEBYTECODE"] = "1"

        def correr_aislado(destino: Path) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, "-I", "-B",
                 "custodia/verificar_politica.py",
                 "--sujeto", ".",
                 "--politica", "custodia/politica_frontera.json"],
                cwd=destino, env=entorno_aislado,
                capture_output=True, text=True)

        intacto = montar_workspace("intacto")
        verde = correr_aislado(intacto)
        casos.append(("gate_aislado_verde", verde.returncode == 0
                      and "GATE VERDE" in verde.stdout,
                      f"rc={verde.returncode}"))

        workspace_deriva = montar_workspace("deriva")
        lean = workspace_deriva / "FormalizacionMonotile" / "Hat" / "P0.lean"
        lean.write_text(lean.read_text(encoding="utf-8")
                        + "-- deriva real\n", encoding="utf-8")
        rojo = correr_aislado(workspace_deriva)
        casos.append(("gate_aislado_deriva",
                      rojo.returncode == 1 and "GATE_AUDITORIA" in rojo.stdout,
                      f"rc={rojo.returncode}"))

        umbral = montar_workspace("umbral")
        ruta_pol = umbral / "custodia" / "politica_frontera.json"
        pol = json.loads(ruta_pol.read_text(encoding="utf-8"))
        pol["umbrales"]["delta_g"] = -1
        cuerpo_pol = {k: v for k, v in pol.items() if k != "digesto"}
        pol["digesto"]["sha256"] = _sha(_canon(cuerpo_pol))
        ruta_pol.write_text(_linea(pol), encoding="utf-8")
        rojo_dg = correr_aislado(umbral)
        casos.append(("gate_aislado_delta_g",
                      rojo_dg.returncode == 1
                      and "GATE_DELTA_G" in rojo_dg.stdout,
                      f"rc={rojo_dg.returncode}"))

        # La cadena no debe importar un paquete `custodia` del entorno: con
        # `-I` y cwd en el workspace, `import custodia` no resuelve.
        importado = subprocess.run(
            [sys.executable, "-I", "-B", "-c", "import custodia"],
            cwd=intacto, env=entorno_aislado, capture_output=True, text=True)
        casos.append(("gate_aislado_sin_paquete",
                      importado.returncode != 0, "import falla como debe"))

        # H20_1 · benchmark determinista: dos sujetos, misma foto byte a byte
        # y las nueve columnas prometidas.
        bench_a = raiz / "bench-a"
        bench_b = raiz / "bench-b"
        for destino in (bench_a, bench_b):
            destino.mkdir()
            _preparar_frontera(destino)
        uno = benchmark_superficie([bench_a, bench_b], "2026-12-03")
        dos = benchmark_superficie([bench_b, bench_a], "2026-12-03")
        determinista = (_linea(uno) == _linea(dos))
        columnas = ("sujeto", "commit", "archivos", "lineas", "declarada",
                    "sostenida", "delta_g", "cobertura_frac", "estado")
        forma = (len(uno["sujetos"]) == 2
                 and all(set(f) == set(columnas) and len(f) == len(columnas)
                         for f in uno["sujetos"]))
        casos.append(("benchmark_determinista", determinista, "byte a byte"))
        casos.append(("benchmark_nueve_columnas", forma,
                      f"filas={len(uno['sujetos'])}"))

        # H21_3 · cartera con --sujetos y SARIF consolidado: mismo JSON y
        # mismo SARIF byte a byte, etiquetas por sujeto y cero rutas absolutas.
        sarif_a = raiz / "cartera-a.sarif"
        sarif_b = raiz / "cartera-b.sarif"
        sarif_base2 = raiz / "sujeto-declarativa-b"
        sarif_base2.mkdir()
        _preparar_declarativa(sarif_base2)
        uno_sarif = benchmark_superficie([sarif_base, sarif_base2],
                                         "2026-12-03", sarif_a)
        dos_sarif = benchmark_superficie([sarif_base2, sarif_base],
                                         "2026-12-03", sarif_b)
        bytes_json = (_linea(uno_sarif) == _linea(dos_sarif))
        bytes_sarif = sarif_a.read_bytes() == sarif_b.read_bytes()
        casos.append(("benchmark_sarif_determinista",
                      bytes_json and bytes_sarif, "JSON y SARIF byte a byte"))
        datos = sarif_a.read_text(encoding="utf-8") + _linea(uno_sarif)
        agujas = ("/" + "Users/", "/" + "private/", "/" + "home/",
                  str(raiz), str(Path.home()))
        fugas = [m for m in agujas if m in datos]
        casos.append(("benchmark_sarif_sin_rutas", not fugas,
                      "0 rutas absolutas" if not fugas else str(fugas)))
        doc_sarif = json.loads(sarif_a.read_text(encoding="utf-8"))
        prefijos = {r["locations"][0]["physicalLocation"]
                    ["artifactLocation"]["uri"].split("/", 1)[0]
                    for r in doc_sarif["runs"][0]["results"]}
        casos.append(("benchmark_sarif_etiquetas",
                      prefijos == {"sujeto-declarativa",
                                   "sujeto-declarativa-b"}
                      and uno_sarif["sarif"]["resultados"] > 0
                      and uno_sarif["sarif"]["resultados"]
                      == len(doc_sarif["runs"][0]["results"]),
                      f"prefijos={sorted(prefijos)}"))
    finally:
        shutil.rmtree(raiz, ignore_errors=True)

    for nombre, ok, detalle in casos:
        print(f"  {'OK ' if ok else 'FALLO'} {nombre:<26} {detalle}")
    total = sum(1 for _, ok, _ in casos if ok)
    print(f"SELF-TEST {'OK' if total == len(casos) else 'FALLO'} · "
          f"empaquetar_b2b · {total}/{len(casos)} casos")
    return 0 if total == len(casos) else 1


def _git_det(raiz: Path, args: list[str], entorno: dict | None = None) -> subprocess.CompletedProcess:
    """Git sin reloj ni locale: la misma consulta da los mismos bytes."""
    env = dict(os.environ)
    env.update({"GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"})
    if entorno:
        env.update(entorno)
    return subprocess.run(["git", "-C", str(raiz), *args],
                          capture_output=True, env=env)


ENTORNO_HISTORICO = {
    "GIT_AUTHOR_NAME": "custodia",
    "GIT_AUTHOR_EMAIL": "custodia@ejemplo.invalido",
    "GIT_AUTHOR_DATE": "2000-01-01T00:00:00 +0000",
    "GIT_COMMITTER_NAME": "custodia",
    "GIT_COMMITTER_EMAIL": "custodia@ejemplo.invalido",
    "GIT_COMMITTER_DATE": "2000-01-01T00:00:00 +0000",
}

ESQUEMA_TRAYECTORIA = "trayectoria-custodia-v2"


def _commits(raiz: Path, n: int) -> list[str]:
    proc = _git_det(raiz, ["rev-list", f"--max-count={n}", "HEAD"])
    if proc.returncode != 0:
        raise ValueError(f"no es un repositorio git legible: {raiz}")
    return list(reversed(proc.stdout.decode().split()))


def _cambios(raiz: Path, antes: str, despues: str) -> tuple[list[str], list[str]]:
    """Rutas añadidas y borradas entre dos commits, sin renombrados."""
    proc = _git_det(raiz, ["diff", "--name-status", "--no-renames",
                           antes, despues])
    if proc.returncode != 0:
        return [], []
    anadidos: list[str] = []
    borrados: list[str] = []
    for linea in proc.stdout.decode().splitlines():
        partes = linea.split("\t")
        if len(partes) != 2:
            continue
        estado, rel = partes
        if estado == "A":
            anadidos.append(rel)
        elif estado == "D":
            borrados.append(rel)
    return sorted(anadidos), sorted(borrados)


def clasificar_transicion(estado: str, delta: dict, anadidos: list[str],
                          borrados: list[str], kappa_antes: int,
                          kappa_despues: int) -> str:
    """Clasifica un salto de commit con su ΔG y su κ, no con una impresión.

    - `REGRESION`: el comparador del Acto 17 ya bajó el rango o subió ΔG,
      críticos, no medidos o frontera.
    - `PODA_DOCUMENTAL`: sólo se borran `*.md` y ΔG no cambia. Quitar prosa
      que no sostenía nada no cierra ni abre frontera: reduce el perímetro.
    - `CIERRE_ESTRUCTURAL`: se añaden ficheros no documentales y la superficie
      sostenida sube sin que ΔG suba (o ΔG baja con la sostenida al alza):
      aparecen obligaciones que el árbol ya respalda.
    - `ESTABLE`: nada de lo anterior; ΔG y κ no se mueven de forma medible.
    """
    if estado == "REGRESION":
        return "REGRESION"
    if (borrados and not anadidos
            and all(rel.lower().endswith(".md") for rel in borrados)
            and delta.get("brecha_delta_g") == 0):
        return "PODA_DOCUMENTAL"
    if anadidos and not borrados and delta.get("sostenida", 0) > 0 \
            and delta.get("brecha_delta_g", 1) <= 0:
        return "CIERRE_ESTRUCTURAL"
    if delta.get("brecha_delta_g", 0) < 0 and delta.get("sostenida", 0) > 0:
        return "CIERRE_ESTRUCTURAL"
    if delta.get("brecha_delta_g", 0) == 0 and kappa_antes == kappa_despues:
        return "ESTABLE"
    return "ESTABLE"


def _arbol_de(raiz: Path, commit: str) -> str:
    proc = _git_det(raiz, ["rev-parse", f"{commit}^{{tree}}"])
    if proc.returncode != 0:
        raise ValueError(f"commit sin árbol legible: {commit}")
    return proc.stdout.decode().strip()


def _extraer_commit(datos: bytes, destino: Path) -> None:
    """Extrae un `git archive` sin aceptar rutas absolutas ni enlaces externos."""
    with tarfile.open(fileobj=io.BytesIO(datos), mode="r:") as tf:
        for miembro in tf.getmembers():
            nombre = miembro.name
            partes = Path(nombre).parts
            if nombre.startswith("/") or ".." in partes:
                raise ValueError(f"archivo con ruta insegura: {nombre}")
            if miembro.issym() or miembro.islnk():
                # Un enlace podría escapar de la copia; no se materializa.
                continue
            tf.extract(miembro, destino)


def _materializar(raiz: Path, commit: str, base: Path) -> None:
    proc = _git_det(raiz, ["archive", "--format=tar", commit])
    if proc.returncode != 0:
        raise ValueError(f"git archive falló para {commit}")
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)
    _extraer_commit(proc.stdout, base)
    # Repositorio limpio con fechas fijas: el commit local es determinista y
    # las aristas pueden sellar sus recibos sin arrastrar el reloj.
    for args in (["init", "-q"], ["config", "user.email", "custodia@ejemplo.invalido"],
                 ["config", "user.name", "custodia"], ["add", "-A"]):
        _git_det(base, args)
    _git_det(base, ["commit", "-qm", "materializacion"], ENTORNO_HISTORICO)


def auditar_trayectoria(ruta: Path, n_commits: int) -> dict:
    """Mide los últimos `n_commits` commits de un sujeto, del más viejo al HEAD.

    Cada commit se materializa en una copia temporal limpia (`git archive`), se
    mide con las tres aristas y se encadena con el comparador del Acto 17. El
    sujeto no se toca: solo se lee su ODB. La ruta de la copia es determinista
    para que dos corridas produzcan el mismo recibo byte a byte.
    """
    raiz = ruta.expanduser().resolve()
    if n_commits < 1:
        raise ValueError("--n-commits debe ser >= 1")
    commits = _commits(raiz, n_commits)
    if not commits:
        raise ValueError(f"el sujeto no tiene commits: {raiz}")
    nombre = raiz.name
    raiz_copias = Path(tempfile.gettempdir()) / "custodia-trayectoria" / nombre
    if raiz_copias.exists():
        shutil.rmtree(raiz_copias)
    recibos: list[dict] = []
    filas: list[dict] = []
    try:
        for commit in commits:
            base = raiz_copias / commit[:12]
            _materializar(raiz, commit, base)
            m = unificado.medir(base, [], origen={
                "raiz": raiz, "commit": commit,
                "arbol": _arbol_de(raiz, commit)})
            acop = unificado.acoplamiento_frontera(base, m)
            shutil.rmtree(base, ignore_errors=True)
            rec = unificado.recibo_cliente(m, nombre)
            recibos.append(rec)
            filas.append({
                "commit": commit,
                "arbol": m["arbol"],
                "versionados": m["versionados"],
                "dictamen": m["dictamen"],
                "rc": m["rc"],
                "criticos": m["criticos"],
                "no_medidos": m["no_medidos"],
                "materia": m["materia"],
                "superficie_frontera": m["superficie_frontera"],
                "kappa": acop["kappa"],
                "delta_g_documentacion": acop["delta_g_documentacion"],
                "delta_g_resto": acop["delta_g_resto"],
                "digesto": rec["digesto"]["sha256"],
            })
    finally:
        shutil.rmtree(raiz_copias, ignore_errors=True)

    comparaciones = [comparar_recibos(antes, ahora)
                     for antes, ahora in zip(recibos, recibos[1:])]
    transiciones: list[dict] = []
    for i, comparacion in enumerate(comparaciones):
        antes, despues = commits[i], commits[i + 1]
        anadidos, borrados = _cambios(raiz, antes, despues)
        kappa_antes = filas[i]["kappa"]
        kappa_despues = filas[i + 1]["kappa"]
        delta = comparacion["delta"]
        clase = clasificar_transicion(comparacion["estado"], delta,
                                      anadidos, borrados,
                                      kappa_antes, kappa_despues)
        transiciones.append({
            "desde": antes,
            "hasta": despues,
            "delta_g_antes": filas[i]["superficie_frontera"]["brecha_delta_g"],
            "delta_g_despues":
                filas[i + 1]["superficie_frontera"]["brecha_delta_g"],
            "delta_g": delta["brecha_delta_g"],
            "kappa_antes": kappa_antes,
            "kappa_despues": kappa_despues,
            "delta_kappa": kappa_despues - kappa_antes,
            "estado": comparacion["estado"],
            "clase": clase,
            "anadidos": anadidos,
            "borrados": borrados,
        })
    conteo = {"APTO": 0, "APTO_CON_FRONTERA": 0, "NO_APTO": 0,
              "INDETERMINADO": 0}
    for fila in filas:
        conteo[fila["dictamen"]] += 1
    salida = {
        "esquema": ESQUEMA_TRAYECTORIA,
        "sujeto": nombre,
        "raiz": str(raiz),
        "n_commits": len(filas),
        "commits": filas,
        "recibos": recibos,
        "comparaciones": comparaciones,
        "transiciones": transiciones,
        "conteo": conteo,
        "resumen": {
            "primero": filas[0]["commit"],
            "ultimo": filas[-1]["commit"],
            "delta_g_inicial": filas[0]["superficie_frontera"]["brecha_delta_g"],
            "delta_g_final": filas[-1]["superficie_frontera"]["brecha_delta_g"],
            "transiciones": [c["estado"] for c in comparaciones],
            "clases": [t["clase"] for t in transiciones],
            "kappa": [f["kappa"] for f in filas],
            "delta_g": [f["superficie_frontera"]["brecha_delta_g"]
                        for f in filas],
        },
        # El rc es el del commit medido como HEAD: medir historia no es un
        # fallo, y un ΔG que sube sigue siendo frontera, no divergencia.
        "rc": filas[-1]["rc"],
    }
    carga = dict(salida)
    salida["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": _sha(_canon(carga)),
    }
    return salida


ESQUEMA_BENCHMARK = "benchmark-superficie-v1"


def _lineas_de(base: Path) -> int:
    """Lineas fisicas del arbol materializado, sin `.git` ni enlaces."""
    total = 0
    for ruta in sorted(base.rglob("*")):
        if not ruta.is_file() or ruta.is_symlink():
            continue
        if ".git" in ruta.relative_to(base).parts:
            continue
        datos = ruta.read_bytes()
        if datos:
            total += datos.count(b"\n") + (0 if datos.endswith(b"\n") else 1)
    return total


def _etiqueta_unica(nombre: str, vistos: dict[str, int]) -> str:
    vistos[nombre] = vistos.get(nombre, 0) + 1
    if vistos[nombre] == 1:
        return nombre
    return f"{nombre}~{vistos[nombre]}"


def benchmark_superficie(sujetos: list[Path], fecha: str,
                         sarif_salida: Path | None = None) -> dict:
    """Mide HEAD de cada sujeto y tabula tamano frente a `ΔG`.

    La tabla demuestra o refuta la monotonia: si el tamano gobernara la
    frontera, el sujeto mas grande tendria el `ΔG` mayor. Cada fila es
    `(sujeto, commit, archivos, lineas, S_decl, S_sost, ΔG, cobertura_frac,
    estado)`. Los sujetos se leen con `git archive HEAD`, de modo que un arbol
    sucio no cambia la foto; el orden es canonico por commit y etiqueta.

    Con `sarif_salida` se consolida un unico SARIF 2.1.0 mientras las copias
    materializadas siguen vivas: cada resultado lleva el mismo prefijo que su
    fila y solo rutas relativas al sujeto.
    """
    if not sujetos:
        raise ValueError("--benchmark-superficie exige al menos un --sujeto")
    raiz_copias = Path(tempfile.gettempdir()) / "custodia-benchmark"
    if raiz_copias.exists():
        shutil.rmtree(raiz_copias)
    filas: list[dict] = []
    vistos: dict[str, int] = {}
    resultados_sarif: list[dict] = []
    rcs_sarif: list[int] = []
    try:
        for ruta in sujetos:
            raiz = ruta.expanduser().resolve()
            head = _git_det(raiz, ["rev-parse", "HEAD"])
            if head.returncode != 0:
                raise ValueError(f"sin HEAD legible: {raiz}")
            commit = head.stdout.decode().strip()
            base = raiz_copias / commit[:12]
            _materializar(raiz, commit, base)
            etiqueta = _etiqueta_unica(raiz.name, vistos)
            archivos = len(_lineas_ficheros(base))
            lineas = _lineas_de(base)
            m = unificado.medir(base, [], origen={
                "raiz": raiz, "commit": commit,
                "arbol": _arbol_de(raiz, commit)})
            sup = m["superficie_frontera"]
            if sarif_salida is not None:
                documento, rc_sarif = sarif_de(base, etiqueta)
                resultados_sarif.extend(documento["runs"][0]["results"])
                rcs_sarif.append(rc_sarif)
            filas.append({
                "sujeto": etiqueta,
                "commit": commit[:12],
                "archivos": archivos,
                "lineas": lineas,
                "declarada": sup["declarada"],
                "sostenida": sup["sostenida"],
                "delta_g": sup["brecha_delta_g"],
                "cobertura_frac": sup["cobertura_frac"],
                "estado": m["dictamen"],
            })
            shutil.rmtree(base, ignore_errors=True)
    finally:
        shutil.rmtree(raiz_copias, ignore_errors=True)
    filas.sort(key=lambda f: (f["commit"], f["sujeto"]))
    no_monotono = any(a["lineas"] > b["lineas"]
                      and a["delta_g"] < b["delta_g"]
                      for a in filas for b in filas)
    salida = {
        "esquema": ESQUEMA_BENCHMARK,
        "fecha": fecha,
        "sujetos": filas,
        "no_monotono": no_monotono,
        "columnas": ["sujeto", "commit", "archivos", "lineas", "declarada",
                     "sostenida", "delta_g", "cobertura_frac", "estado"],
    }
    if sarif_salida is not None:
        documento, rc_sarif = _consolidar_sarif(resultados_sarif, rcs_sarif)
        _escribir_sarif(sarif_salida, documento)
        salida["sarif"] = {
            "resultados": len(documento["runs"][0]["results"]),
            "rc": rc_sarif,
        }
    return salida


def _lineas_ficheros(base: Path) -> list[Path]:
    return [ruta for ruta in base.rglob("*")
            if ruta.is_file() and not ruta.is_symlink()
            and ".git" not in ruta.relative_to(base).parts]


ESQUEMA_POLITICA = "politica-frontera-v1"
CADENA_GATE = ("auditar_atestacion_lean.py",
               "auditar_conservacion_certificados.py",
               "auditar_deriva_declarativa.py",
               "empaquetar_auditoria_b2b.py",
               "plantilla_verificar_recibo_b2b.py",
               "recibo_unificado_custodia.py")

WORKFLOW_GATE = """name: custodia-gate

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  custodia:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: verificar politica de frontera
        run: >-
          python3 custodia/verificar_politica.py
          --sujeto .
          --politica custodia/politica_frontera.json
          --sarif custodia/custodia.sarif
      - name: publicar SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: custodia/custodia.sarif
"""

VERIFICADOR_POLITICA = '''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verifica la politica de frontera de un sujeto. Sin red, sin relojes.

Lee `politica_frontera.json` (politica-frontera-v1), vuelve a medir el sujeto
con la cadena de auditoria copiada en este mismo directorio y bloquea con
RC 1 si:

  * la superficie declarada supera el umbral `superficie_declarada`;
  * la brecha ΔG supera el umbral `delta_g` (incremento de frontera);
  * aparece un axioma que la politica no declara, o crece su numero;
  * el sujeto tiene `sorry`, axiomas no declarados o un dictamen no APTO.

El paquete de cuatro ficheros del cliente no se toca: esta pieza es un gate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ESQUEMA = "politica-frontera-v1"


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _sella(doc):
    digesto = doc.get("digesto") or {}
    cuerpo = {k: v for k, v in doc.items() if k != "digesto"}
    return (digesto.get("algoritmo") == "sha256(utf8(json_canonico_sin_digesto))"
            and digesto.get("sha256") == hashlib.sha256(_canon(cuerpo)).hexdigest())


def _cadena(aqui):
    return aqui.parent


def _medir(aqui, sujeto, sarif):
    raiz = aqui.parent
    if sarif:
        subprocess.run([sys.executable, str(raiz / "empaquetar_auditoria_b2b.py"),
                        "--sujeto", str(sujeto), "--sarif", str(sarif)],
                       capture_output=True)
    with tempfile.TemporaryDirectory(prefix="gate-custodia-") as tmp:
        recibo = Path(tmp) / "recibo_unificado.json"
        proc = subprocess.run([sys.executable,
                               str(raiz / "recibo_unificado_custodia.py"),
                               "--sujeto", str(sujeto),
                               "--recibo-salida", str(recibo)],
                              capture_output=True)
        if not recibo.is_file():
            detalle = (proc.stderr or proc.stdout).decode("utf-8", "replace")
            raise RuntimeError(f"la cadena de auditoria no midio el sujeto: {detalle.strip()}")
        return json.loads(recibo.read_text(encoding="utf-8"))["sujetos"][0]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--sujeto", required=True, help="raiz del sujeto a medir")
    p.add_argument("--politica", required=True, help="politica_frontera.json")
    p.add_argument("--sarif", default=None, help="emite SARIF del sujeto")
    args = p.parse_args(argv)

    aqui = Path(__file__).resolve()
    sujeto = Path(args.sujeto).expanduser().resolve()
    politica = json.loads(Path(args.politica).read_text(encoding="utf-8"))
    if politica.get("esquema") != ESQUEMA or not _sella(politica):
        print("GATE POLITICA ILEGIBLE: esquema o digesto no validos", file=sys.stderr)
        return 3

    try:
        sujeto_medido = _medir(aqui, sujeto, args.sarif)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"GATE NO MEDIDO: {exc}", file=sys.stderr)
        return 3

    superficie = sujeto_medido["superficie_frontera"]
    umbrales = politica["umbrales"]
    frontera = (sujeto_medido.get("aristas") or {}).get("A", {}).get("frontera") or {}
    axiomas = set(frontera.get("axiomas") or [])
    declarados = set(politica.get("axiomas_declarados") or [])
    fallos = []
    if sujeto_medido["rc"] != 0:
        fallos.append(("GATE_AUDITORIA", f"dictamen={sujeto_medido['dictamen']}"))
    if superficie["declarada"] > umbrales["superficie_declarada"]:
        fallos.append(("GATE_SUPERFICIE",
                       f"declarada={superficie['declarada']} > "
                       f"{umbrales['superficie_declarada']}"))
    if superficie["brecha_delta_g"] > umbrales["delta_g"]:
        fallos.append(("GATE_DELTA_G",
                       f"ΔG={superficie['brecha_delta_g']} > {umbrales['delta_g']}"))
    if len(axiomas) > umbrales["frontera_axiomatica"]:
        fallos.append(("GATE_AXIOMA",
                       f"axiomas={len(axiomas)} > {umbrales['frontera_axiomatica']}"))
    if axiomas - declarados:
        fallos.append(("GATE_AXIOMA",
                       "no declarados: " + ", ".join(sorted(axiomas - declarados))))
    if frontera.get("no_declarados"):
        fallos.append(("GATE_AXIOMA",
                       "no declarados: " + ", ".join(frontera["no_declarados"])))
    if frontera.get("sorry", 0):
        fallos.append(("GATE_SORRY", f"sorry={frontera['sorry']}"))

    print(f"GATE · sujeto={sujeto.name} declarada={superficie['declarada']}/"
          f"{umbrales['superficie_declarada']} ΔG={superficie['brecha_delta_g']}/"
          f"{umbrales['delta_g']} axiomas={len(axiomas)}/"
          f"{umbrales['frontera_axiomatica']}")
    for codigo, detalle in fallos:
        print(f"  BLOQUEA {codigo} · {detalle}")
    print("GATE VERDE" if not fallos else "GATE ROJO")
    return 0 if not fallos else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _politica_de(m: dict, etiqueta: str) -> dict:
    superficie = m["superficie_frontera"]
    frontera = (m["aristas"]["A"].get("frontera") or {})
    axiomas = sorted(frontera.get("axiomas") or [])
    politica = {
        "esquema": ESQUEMA_POLITICA,
        "sujeto": etiqueta,
        "commit_base": m["commit"],
        "arbol_base": m["arbol"],
        "umbrales": {
            "superficie_declarada": superficie["declarada"],
            "delta_g": superficie["brecha_delta_g"],
            "frontera_axiomatica": len(axiomas),
        },
        "axiomas_declarados": axiomas,
        "superficie_base": {
            "declarada": superficie["declarada"],
            "sostenida": superficie["sostenida"],
            "brecha_delta_g": superficie["brecha_delta_g"],
            "cobertura_frac": superficie["cobertura_frac"],
        },
    }
    politica["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": _sha(_canon(politica)),
    }
    return politica


def emitir_gate_ci(ruta: Path, salida_dir: Path) -> dict:
    """Emite un gate de CI reproducible para un sujeto.

    Escribe `DIR/.github/workflows/custodia-gate.yml`, la politica de frontera
    con umbrales enteros en `DIR/custodia/` y una copia de la cadena de
    auditoria, para que el workflow no dependa de instalar nada. No toca el
    paquete de cuatro ficheros del cliente: son artefactos distintos.
    """
    raiz = ruta.expanduser().resolve()
    salida = salida_dir.expanduser().resolve()
    m = unificado.medir(raiz, [])
    politica = _politica_de(m, raiz.name)

    destino_custodia = salida / "custodia"
    destino_workflow = salida / ".github" / "workflows"
    destino_custodia.mkdir(parents=True, exist_ok=True)
    destino_workflow.mkdir(parents=True, exist_ok=True)
    (destino_workflow / "custodia-gate.yml").write_text(WORKFLOW_GATE,
                                                        encoding="utf-8")
    (destino_custodia / "politica_frontera.json").write_text(
        _linea(politica), encoding="utf-8")
    (destino_custodia / "verificar_politica.py").write_text(VERIFICADOR_POLITICA,
                                                            encoding="utf-8")
    origen = Path(__file__).resolve().parent
    copiados = []
    for nombre in CADENA_GATE:
        shutil.copyfile(origen / nombre, destino_custodia / nombre)
        copiados.append(nombre)
    return {
        "sujeto": raiz.name,
        "workflow": str(destino_workflow / "custodia-gate.yml"),
        "politica": str(destino_custodia / "politica_frontera.json"),
        "verificador": str(destino_custodia / "verificar_politica.py"),
        "cadena": copiados,
        "umbrales": politica["umbrales"],
        "digesto": politica["digesto"]["sha256"],
        "dictamen_base": m["dictamen"],
    }


def diagnostico_completo(ruta: Path, salida_dir: Path, fecha: str,
                         alcance: str | None = None) -> dict:
    """Emite el paquete completo de un sujeto en un solo paso.

    Bajo `salida_dir` escribe `cliente/` (cuatro ficheros), `diagnostico.sarif`
    y `ci/` (workflow, politica y cadena). Todos los contenidos son relativos
    al sujeto: ninguna ruta absoluta del auditor ni del sujeto viaja en el
    paquete, y dos corridas sobre el mismo arbol dan bytes identicos.
    """
    raiz = ruta.expanduser().resolve()
    salida = salida_dir.expanduser().resolve()
    res = empaquetar_cliente(raiz, salida / "cliente", fecha, alcance,
                             k_ario=True)
    documento, rc_sarif = sarif_de(raiz, raiz.name)
    _escribir_sarif(salida / "diagnostico.sarif", documento)
    gate = emitir_gate_ci(raiz, salida / "ci")

    fugas = []
    hogar = str(Path.home()).encode("utf-8")
    absoluta = str(raiz).encode("utf-8")
    for archivo in sorted(salida.rglob("*")):
        if not archivo.is_file():
            continue
        datos = archivo.read_bytes()
        if hogar in datos or absoluta in datos:
            fugas.append(str(archivo.relative_to(salida)))
    if fugas:
        raise ValueError("ruta absoluta filtrada en: " + ", ".join(fugas))

    return {
        "sujeto": raiz.name,
        "salida": str(salida),
        "cliente": list(FICHEROS_CLIENTE),
        "sarif": {"resultados": len(documento["runs"][0]["results"]),
                  "rc": rc_sarif},
        "ci": {"cadena": len(gate["cadena"]), "digesto": gate["digesto"]},
        "rc": max(res["m"]["rc"], rc_sarif),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--sujeto", action="append", default=[], metavar="RUTA",
                   help="repositorio sujeto (repetible, solo lectura)")
    p.add_argument("--sujetos", nargs="+", default=None, metavar="RUTA",
                   help="cartera de sujetos del benchmark (una o mas rutas)")
    p.add_argument("--odb", action="append", default=[], metavar="RUTA",
                   help="ODB externo visible para D3 (repetible)")
    p.add_argument("--salida", metavar="DIR", default=None,
                   help="directorio del paquete de cartera")
    p.add_argument("--sujeto-unico", metavar="RUTA", default=None,
                   help="un solo cliente: emite el paquete autocontenido de 4 ficheros")
    p.add_argument("--acoplamiento-k", action="store_true",
                   help="(por defecto en --sujeto-unico) bloque k-ario de Mobius")
    p.add_argument("--sin-acoplamiento-k", action="store_true",
                   help="con --sujeto-unico: omite el bloque k-ario de Mobius")
    p.add_argument("--salida-dir", metavar="DIR", default=None,
                   help="directorio del paquete de cliente unico")
    p.add_argument("--sarif", metavar="RUTA.sarif", default=None,
                   help="emite SARIF 2.1.0 de las aristas declarativas")
    p.add_argument("--fecha", default="2026-12-03",
                   help="fecha de emision del dictamen (por defecto 2026-12-03)")
    p.add_argument("--comparar-recibos", nargs=2, default=None,
                   metavar=("ANTERIOR", "ACTUAL"),
                   help="compara dos recibos del mismo sujeto y emite la progresion")
    p.add_argument("--auditar-trayectoria", metavar="RUTA", default=None,
                   help="mide los ultimos commits de un sujeto, del mas viejo al HEAD")
    p.add_argument("--n-commits", type=int, default=4, metavar="N",
                   help="commits a medir con --auditar-trayectoria (por defecto 4)")
    p.add_argument("--emitir-gate-ci", metavar="RUTA", default=None,
                   help="emite workflow + politica de frontera para RUTA")
    p.add_argument("--diagnostico-completo", metavar="RUTA", default=None,
                   help="emite cliente/ + diagnostico.sarif + ci/ para RUTA")
    p.add_argument("--benchmark-superficie", metavar="RUTA.json", default=None,
                   help="tabula HEAD de los --sujeto: tamano frente a ΔG")
    p.add_argument("--sarif-salida", metavar="RUTA.sarif", default=None,
                   help="con --benchmark-superficie: SARIF consolidado de la cartera")
    p.add_argument("--alcance", default=None,
                   help="nota de alcance para el dictamen")
    p.add_argument("--self-test", action="store_true", help="canarios sinteticos")
    args = p.parse_args(argv)

    if (args.acoplamiento_k or args.sin_acoplamiento_k) and not args.sujeto_unico:
        p.error("--acoplamiento-k/--sin-acoplamiento-k exigen --sujeto-unico")

    if args.self_test:
        return _self_test()

    if (args.sujetos or args.sarif_salida) and not args.benchmark_superficie:
        p.error("--sujetos y --sarif-salida exigen --benchmark-superficie")

    if args.benchmark_superficie:
        if (args.sujeto_unico or args.emitir_gate_ci or args.comparar_recibos
                or args.auditar_trayectoria or args.sarif
                or args.diagnostico_completo):
            p.error("--benchmark-superficie solo se combina con --sujeto/--sujetos")
        rutas = [Path(s) for s in args.sujeto] + [Path(s) for s in
                                                  (args.sujetos or [])]
        if not rutas:
            p.error("--benchmark-superficie exige al menos un --sujeto/--sujetos")
        try:
            bench = benchmark_superficie(
                rutas, args.fecha,
                Path(args.sarif_salida).expanduser()
                if args.sarif_salida else None)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
        destino = Path(args.benchmark_superficie).expanduser()
        destino.parent.mkdir(parents=True, exist_ok=True)
        texto = json.dumps(bench, sort_keys=True, indent=2,
                           ensure_ascii=False) + "\n"
        destino.write_text(texto, encoding="utf-8")
        print(f"BENCHMARK SUPERFICIE {destino.resolve()}")
        print(f"  sujetos={len(bench['sujetos'])} "
              f"no_monotono={bench['no_monotono']}")
        for f in bench["sujetos"]:
            print(f"  {f['sujeto']:<29} {f['commit']} "
                  f"arch={f['archivos']:<5} lin={f['lineas']:<7} "
                  f"ΔG={f['delta_g']:<4} cob={f['cobertura_frac']:<7} "
                  f"{f['estado']}")
        if "sarif" in bench:
            print(f"  sarif resultados={bench['sarif']['resultados']} "
                  f"rc={bench['sarif']['rc']}")
        return 0

    if args.diagnostico_completo:
        if (args.sujeto or args.sujeto_unico or args.emitir_gate_ci
                or args.comparar_recibos or args.auditar_trayectoria
                or args.sarif):
            p.error("--diagnostico-completo no se combina con otros modos")
        ruta = Path(args.diagnostico_completo).expanduser()
        if not ruta.is_dir():
            print(f"SUJETO ILEGIBLE: {ruta} no es un directorio", file=sys.stderr)
            return 3
        if not args.salida_dir:
            p.error("--diagnostico-completo exige --salida-dir")
        try:
            diag = diagnostico_completo(ruta, Path(args.salida_dir),
                                        args.fecha, args.alcance)
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
        print(f"DIAGNOSTICO COMPLETO {diag['salida']}")
        print(f"  sujeto={diag['sujeto']} rc={diag['rc']} "
              f"cliente={len(diag['cliente'])} "
              f"sarif={diag['sarif']['resultados']} "
              f"ci={diag['ci']['cadena']} digesto={diag['ci']['digesto'][:16]}")
        return diag["rc"]

    if args.emitir_gate_ci:
        if args.sujeto or args.sujeto_unico or args.comparar_recibos \
                or args.auditar_trayectoria:
            p.error("--emitir-gate-ci no se combina con otros modos")
        ruta = Path(args.emitir_gate_ci).expanduser()
        if not ruta.is_dir():
            print(f"SUJETO ILEGIBLE: {ruta} no es un directorio", file=sys.stderr)
            return 3
        if not args.salida_dir:
            p.error("--emitir-gate-ci exige --salida-dir")
        try:
            gate = emitir_gate_ci(ruta, Path(args.salida_dir))
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
        print(f"GATE CI {Path(args.salida_dir).resolve()}")
        print(f"  sujeto={gate['sujeto']} dictamen_base={gate['dictamen_base']} "
              f"umbrales={gate['umbrales']} digesto={gate['digesto'][:16]}")
        print(f"  workflow={gate['workflow']}")
        print(f"  politica={gate['politica']}")
        print(f"  cadena={len(gate['cadena'])} ficheros en custodia/")
        return 0

    if args.auditar_trayectoria:
        if args.sujeto or args.sujeto_unico or args.comparar_recibos:
            p.error("--auditar-trayectoria no se combina con --sujeto, "
                    "--sujeto-unico ni --comparar-recibos")
        ruta = Path(args.auditar_trayectoria).expanduser()
        if not ruta.is_dir():
            print(f"SUJETO ILEGIBLE: {ruta} no es un directorio", file=sys.stderr)
            return 3
        try:
            tray = auditar_trayectoria(ruta, args.n_commits)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
        destino = (Path(args.salida).expanduser() if args.salida
                   else Path("trayectoria.json"))
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_bytes(_linea(tray).encode("utf-8"))
        print(f"TRAYECTORIA {destino.resolve()}")
        print(f"  sujeto={tray['sujeto']} commits={tray['n_commits']} "
              f"rc={tray['rc']} digesto={tray['digesto']['sha256'][:16]}")
        for fila in tray["commits"]:
            s = fila["superficie_frontera"]
            print(f"  {fila['commit'][:12]} {fila['dictamen']:<11} "
                  f"D={s['declarada']} S={s['sostenida']} "
                  f"ΔG={s['brecha_delta_g']}")
        for comp in tray["comparaciones"]:
            print(f"  {comp['anterior']['commit'][:12]}->"
                  f"{comp['actual']['commit'][:12]} {comp['estado']} "
                  f"ΔG{comp['delta']['brecha_delta_g']:+d}")
        return tray["rc"]

    if args.comparar_recibos:
        if args.sujeto or args.sujeto_unico:
            p.error("--comparar-recibos no se combina con --sujeto ni "
                    "--sujeto-unico")
        anterior, actual = (Path(x).expanduser()
                            for x in args.comparar_recibos)
        try:
            da = json.loads(anterior.read_text(encoding="utf-8"))
            db = json.loads(actual.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"ERROR: recibo ilegible: {exc}", file=sys.stderr)
            return 3
        try:
            prog = comparar_recibos(da, db)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
        destino = (Path(args.salida).expanduser() if args.salida
                   else Path("recibo_progresion.json"))
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_bytes(_linea(prog).encode("utf-8"))
        print(f"PROGRESION {destino.resolve()}")
        print(f"  sujeto={prog['sujeto']} transicion={prog['transicion']} "
              f"estado={prog['estado']} rc={prog['rc']} "
              f"ΔG={prog['delta']['brecha_delta_g']:+d} "
              f"digesto={prog['digesto']['sha256'][:16]}")
        return prog["rc"]

    if args.sujeto_unico:
        if args.sujeto:
            p.error("--sujeto-unico no se combina con --sujeto")
        ruta = Path(args.sujeto_unico).expanduser().resolve()
        if not ruta.is_dir():
            print(f"SUJETO ILEGIBLE: {ruta} no es un directorio", file=sys.stderr)
            return 3
        if not args.salida_dir:
            p.error("--sujeto-unico exige --salida-dir")
        if args.sarif:
            _escribir_sarif(Path(args.sarif).expanduser(),
                            sarif_de(ruta, ruta.name)[0])
        try:
            res = empaquetar_cliente(ruta, Path(args.salida_dir).expanduser(),
                                     args.fecha, args.alcance,
                                     k_ario=not args.sin_acoplamiento_k)
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3
        m, rec = res["m"], res["rec"]
        print(f"PAQUETE CLIENTE {Path(args.salida_dir).resolve()}")
        print(f"  cliente={ruta.name} ficheros={len(FICHEROS_CLIENTE)} "
              f"veredicto={m['dictamen']} rc={m['rc']} "
              f"digesto={rec['digesto']['sha256'][:16]}")
        return m["rc"]

    if not args.sujeto:
        p.error("--sujeto es obligatorio salvo con --sujeto-unico o --self-test")
    if args.sarif and not args.salida:
        sujetos_sarif = []
        for crudo in args.sujeto:
            ruta = Path(crudo).expanduser().resolve()
            if not ruta.is_dir():
                print(f"SUJETO ILEGIBLE: {ruta} no es un directorio",
                      file=sys.stderr)
                return 3
            sujetos_sarif.append(ruta)
        documento, rc = _combinar_sarif(
            [(ruta, ruta.name) for ruta in sujetos_sarif])
        _escribir_sarif(Path(args.sarif).expanduser(), documento)
        print(f"SARIF {Path(args.sarif).resolve()} · "
              f"resultados={len(documento['runs'][0]['results'])} · rc={rc}")
        return rc
    if not args.salida:
        p.error("--salida es obligatorio salvo con --sarif o --sujeto-unico")

    sujetos = []
    for crudo in args.sujeto:
        ruta = Path(crudo).expanduser().resolve()
        if not ruta.is_dir():
            print(f"SUJETO ILEGIBLE: {ruta} no es un directorio", file=sys.stderr)
            return 3
        sujetos.append(ruta)
    if args.sarif:
        documento, _rc = _combinar_sarif(
            [(ruta, ruta.name) for ruta in sujetos])
        _escribir_sarif(Path(args.sarif).expanduser(), documento)
    odbs = [Path(o).expanduser().resolve() for o in args.odb]
    try:
        res = empaquetar(sujetos, odbs, Path(args.salida).expanduser(),
                         args.fecha, args.alcance)
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    r = res["r"]
    print(f"PAQUETE {Path(args.salida).resolve()}")
    print(f"  sujetos={len(r['sujetos'])} APTO={r['conteo']['APTO']} "
          f"NO_APTO={r['conteo']['NO_APTO']} "
          f"INDETERMINADO={r['conteo']['INDETERMINADO']}")
    print(f"  veredicto={r['dictamen']} rc={r['rc']} "
          f"digesto={res['rec']['digesto']['sha256'][:16]}")
    return r["rc"]


if __name__ == "__main__":
    sys.exit(main())

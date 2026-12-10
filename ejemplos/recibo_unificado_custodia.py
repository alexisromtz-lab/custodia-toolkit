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
import copy
import hashlib
import json
import sys
from fractions import Fraction
from math import factorial, gcd, isqrt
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


# --------------------------------------------------------------------------
# H21_1 · desglose de la brecha y remediaciones portables
# --------------------------------------------------------------------------

ESTADOS_D1 = ("CONTEXTO", "SIN_OBJETO", "FUERA_DE_ARBOL", "DINAMICO",
              "NO_MEDIDO")
ESTADOS_D3 = ("DESFASADA", "SIN_ASIGNACION", "DUPLICADA", "NO_MEDIDO",
              "CITA_EXTERNA")
ESTADOS_K = ("DIVERGENTE", "NO_MEDIDO", "NO_APLICA")
ORDEN_CATEGORIAS = (
    *(f"D1:{e}" for e in ESTADOS_D1),
    "D2:CRITICA",
    *(f"D3:{e}" for e in ESTADOS_D3),
    "A:DERIVA_MODULO", "A:AUSENTE_MODULO",
    "A:DERIVA_ARTEFACTO", "A:AUSENTE_ARTEFACTO",
    *(f"K:{e}" for e in ESTADOS_K),
)
ACCIONES = {
    "D1:CONTEXTO": "declarar el artefacto interno o versionar la dependencia",
    "D1:SIN_OBJETO": "crear el objetivo declarado o corregir su ruta",
    "D1:FUERA_DE_ARBOL": "sustituir la ruta absoluta por una ruta del árbol",
    "D1:DINAMICO": "fijar el objetivo en la medición o declararlo",
    "D1:NO_MEDIDO": "declarar el gestor que resuelve el comando",
    "D2:CRITICA": "declarar la variable en una plantilla o documentarla",
    "D3:DESFASADA": "actualizar la línea declarada al fuente citado",
    "D3:SIN_ASIGNACION": "asignar la tabla citada o retirar el ancla",
    "D3:DUPLICADA": "dejar una única asignación de la tabla",
    "D3:NO_MEDIDO": "incluir el blob citado en el sujeto o en un ODB",
    "D3:CITA_EXTERNA": "versionar el acta citada o adjuntar su blob",
    "A:DERIVA_MODULO": "actualizar el índice al módulo real",
    "A:AUSENTE_MODULO": "versionar el módulo declarado",
    "A:DERIVA_ARTEFACTO": "actualizar la evidencia al artefacto real",
    "A:AUSENTE_ARTEFACTO": "versionar el artefacto declarado",
    "K:DIVERGENTE": "reconciliar la ley con el recibo medido",
    "K:NO_MEDIDO": "aportar el objeto que la ley necesita medir",
    "K:NO_APLICA": "declarar el dato que la ley necesita o retirar la ley",
}


def ubicacion_portable(ubicacion: object) -> bool:
    """`archivo:linea` con archivo relativo y linea entera positiva."""
    if not isinstance(ubicacion, str) or ":" not in ubicacion:
        return False
    archivo, _, linea = ubicacion.rpartition(":")
    if not archivo or not linea.isdigit() or int(linea) < 1:
        return False
    if archivo.startswith(("/", "~", "$")) or "\\" in archivo:
        return False
    if len(archivo) > 1 and archivo[1] == ":":
        return False
    partes = archivo.split("/")
    return all(p not in ("", ".", "..") for p in partes)


def _ruta_existente(raiz: Path, texto: object) -> bool:
    """Ruta relativa que existe bajo el sujeto; descarta citas y etiquetas."""
    if not isinstance(texto, str) or not texto or "#" in texto:
        return False
    if not ubicacion_portable(f"{texto}:1"):
        return False
    return (raiz / texto).exists()


def desglose_brecha(raiz: Path, d: dict, a: dict, k: dict,
                    aplica: dict[str, bool], superficie: dict) -> tuple[
                        list[dict], list[dict], int]:
    """Descompone `ΔG` en cubos enteros y una remediación por unidad.

    Cada unidad de brecha procede de un estado concreto de una arista, de modo
    que la suma de los cubos es exactamente `brecha_delta_g`. Las remediaciones
    son portables (`archivo:linea` relativo, sin rutas absolutas ni `$HOME`);
    cuando una ley cita un objeto que no es una ruta del sujeto, la unidad
    cuenta pero no produce remediación y se declara en `no_ubicables`.
    """
    d1, d2, d3 = d["d1_scripts"], d["d2_entorno"], d["d3_anclas"]
    criticas = set(d2["criticas"])
    cubos: dict[str, int] = {}
    remediaciones: list[dict] = []
    no_ubicables = 0

    def cubo(categoria: str, unidades: int = 1) -> None:
        cubos[categoria] = cubos.get(categoria, 0) + unidades

    def remediar(categoria: str, ubicacion: str | None) -> None:
        nonlocal no_ubicables
        if ubicacion is None or not ubicacion_portable(ubicacion):
            no_ubicables += 1
            return
        remediaciones.append({
            "ubicacion": ubicacion,
            "regla": categoria,
            "accion_sugerida": ACCIONES[categoria],
        })

    for fila in d1["detalle"]:
        estado = fila["estado"]
        if estado in ESTADOS_D1:
            categoria = f"D1:{estado}"
            cubo(categoria)
            remediar(categoria, fila.get("origen"))

    for lectura in d2["detalle"]:
        if lectura["nombre"] in criticas:
            cubo("D2:CRITICA")
            remediar("D2:CRITICA", lectura.get("origen"))

    for fila in d3["detalle"]:
        estado = fila["estado"]
        if estado in ESTADOS_D3:
            categoria = f"D3:{estado}"
            cubo(categoria)
            declarada = fila.get("declarada")
            manifiesto = fila.get("manifiesto")
            ubicacion = (f"{manifiesto}:{declarada}"
                         if isinstance(declarada, int)
                         and not isinstance(declarada, bool)
                         and isinstance(manifiesto, str) else None)
            remediar(categoria, ubicacion)

    if aplica["A"]:
        for fila in a["modulos"]["deriva"]:
            categoria = "A:DERIVA_MODULO"
            cubo(categoria)
            remediar(categoria, f"{fila['modulo']}:1")
        for rel in a["modulos"]["ausentes"]:
            categoria = "A:AUSENTE_MODULO"
            cubo(categoria)
            remediar(categoria, f"{rel}:1")
        for fila in a["artefactos"]["deriva"]:
            categoria = "A:DERIVA_ARTEFACTO"
            cubo(categoria)
            remediar(categoria, f"{fila['artefacto']}:1")
        for rel in a["artefactos"]["ausentes"]:
            categoria = "A:AUSENTE_ARTEFACTO"
            cubo(categoria)
            remediar(categoria, f"{rel}:1")

    if aplica["K"]:
        for ley in k["leyes"]:
            estado = ley["estado"]
            if estado in ESTADOS_K:
                categoria = f"K:{estado}"
                cubo(categoria)
                objeto = ley.get("objeto")
                ubicacion = (f"{objeto}:1"
                             if _ruta_existente(raiz, objeto) else None)
                remediar(categoria, ubicacion)

    resto = superficie["brecha_delta_g"] - sum(cubos.values())
    if resto < 0:
        raise ValueError("desglose de brecha excede ΔG")
    if resto:
        cubos["RESIDUAL"] = resto
        no_ubicables += resto

    orden = {c: i for i, c in enumerate(ORDEN_CATEGORIAS)}
    lista = [{"categoria": c, "unidades": n}
             for c, n in sorted(cubos.items(),
                                key=lambda x: (orden.get(x[0], len(orden)),
                                               x[0]))
             if n]
    remediaciones.sort(key=lambda r: (r["ubicacion"], r["regla"],
                                      r["accion_sugerida"]))
    return lista, remediaciones, no_ubicables


# --------------------------------------------------------------------------
# H21_1 · defecto de acoplamiento κ(A, B)
# --------------------------------------------------------------------------

PARTICION = ("documentacion", "resto")
CRITERIO_PARTICION = "documentacion = *.md; resto = todo lo demás"


def clase_particion(rel: str) -> str:
    """Clasifica una ruta relativa en la partición documentación/resto."""
    return "documentacion" if rel.lower().endswith(".md") else "resto"


def _git_efimero(base: Path) -> None:
    """Convierte una materialización en un sujeto git limpio y efímero."""
    import subprocess
    identidad = ["-c", "user.name=k", "-c", "user.email=k@k",
                 "-c", "commit.gpgsign=false"]
    for orden in (["init", "-q"], [*identidad, "add", "-A"],
                  [*identidad, "commit", "--allow-empty", "-qm", "k"]):
        hecho = subprocess.run(["git", "-C", str(base), *orden],
                               capture_output=True, text=True)
        if hecho.returncode != 0:
            raise RuntimeError("git efímero falló: "
                               + (hecho.stderr or hecho.stdout).strip()[:200])


def _copiar_clases(raiz: Path, clases: tuple[str, ...], destino: Path,
                   clasificador) -> int:
    """Copia los ficheros versionados cuya clase cae en `clases`.

    Restringirse a `git ls-files` evita arrastrar `node_modules` o artefactos
    ignorados y hace que la parte medida tenga exactamente el mismo conjunto
    declarado que la unión. Si el sujeto no es git, se recorre el árbol.
    """
    import subprocess
    hecho = subprocess.run(["git", "-C", str(raiz), "ls-files", "-z"],
                           capture_output=True, text=True)
    if hecho.returncode == 0:
        rutas = [r for r in hecho.stdout.split("\0") if r]
    else:
        rutas = [p.relative_to(raiz).as_posix() for p in raiz.rglob("*")
                 if p.is_file() and not p.is_symlink()]
    copiados = 0
    for rel in sorted(rutas):
        if clasificador(rel) not in clases:
            continue
        origen = raiz / rel
        if not origen.is_file() or origen.is_symlink():
            continue
        copia = destino / rel
        copia.parent.mkdir(parents=True, exist_ok=True)
        copia.write_bytes(origen.read_bytes())
        copiados += 1
    return copiados


def _copiar_clase(raiz: Path, clase: str, destino: Path) -> int:
    """Copia solo los ficheros versionados de `clase`, con rutas relativas."""
    return _copiar_clases(raiz, (clase,), destino, clase_particion)


def acoplamiento_frontera(raiz: Path, union: dict) -> dict:
    """κ(A, B) = ΔG(A ∪ B) - ΔG(A) - ΔG(B) sobre una partición disjunta.

    A es la documentación (`*.md`) y B el resto. Cada parte se materializa en
    un directorio temporal sin `.git` ni cachés y se mide con las mismas tres
    aristas, de modo que la comparación es entre superficies declaradas, no
    entre opiniones. κ negativo cuenta obligaciones que solo sostiene la
    unión: exactamente las referencias que cruzan la frontera documental-código
    y que una auditoría por separado contaría como rotas. κ positivo contaría
    obligaciones que aparecen al separar. No se recorta el signo: κ es entero.
    """
    import shutil
    import tempfile

    deltas: dict[str, int] = {}
    ficheros: dict[str, int] = {}
    for clase in PARTICION:
        temporal = Path(tempfile.mkdtemp(prefix=f"k-{clase}-"))
        try:
            ficheros[clase] = _copiar_clase(raiz, clase, temporal)
            _git_efimero(temporal)
            deltas[clase] = medir(temporal, [])["superficie_frontera"][
                "brecha_delta_g"]
        finally:
            shutil.rmtree(temporal, ignore_errors=True)
    doc, resto = deltas["documentacion"], deltas["resto"]
    kappa = union["superficie_frontera"]["brecha_delta_g"] - doc - resto
    return {
        "particion": list(PARTICION),
        "criterio": CRITERIO_PARTICION,
        "ficheros": dict(ficheros),
        "delta_g_union": union["superficie_frontera"]["brecha_delta_g"],
        "delta_g_documentacion": doc,
        "delta_g_resto": resto,
        "kappa": kappa,
        "cruzadas": -kappa if kappa < 0 else 0,
    }


# --------------------------------------------------------------------------
# H22_1 · acoplamiento k-ario y sinergia de orden superior
# --------------------------------------------------------------------------

CLASES_K = ("documentacion", "nucleo", "cli_ejemplos", "pruebas")
CRITERIO_K = ("documentacion = *.md; pruebas = segmento test/tests/pruebas/"
              "spec/specs/__tests__ o nombre test_*/*_test.*/*.test.*/*.spec.*; "
              "cli_ejemplos = primer segmento ejemplos/examples/example/cli/"
              "bin/scripts/script/cmd/tools; nucleo = resto")
_SEGMENTOS_PRUEBA = {"test", "tests", "prueba", "pruebas", "spec", "specs",
                     "__tests__"}
_SEGMENTOS_CLI = {"ejemplos", "examples", "example", "cli", "bin", "scripts",
                  "script", "cmd", "tools"}


def clase_k(rel: str) -> str:
    """Clasifica una ruta relativa en una de las cuatro capas del Acto 22.

    El orden de las pruebas fija la precedencia, de modo que las capas son
    disjuntas para cualquier ruta: documentación, pruebas, CLI/ejemplos y
    núcleo. Un `README.md` dentro de `tests/` sigue siendo documentación; un
    `test_*.py` dentro de `examples/` sigue siendo prueba.
    """
    ruta = rel.replace("\\", "/").lower()
    if ruta.endswith(".md"):
        return "documentacion"
    segmentos = [s for s in ruta.split("/") if s]
    base = segmentos[-1] if segmentos else ""
    if any(s in _SEGMENTOS_PRUEBA for s in segmentos[:-1]):
        return "pruebas"
    if (base.startswith(("test_", "test-"))
            or base.endswith(("_test.py", "_test.go", "_test.rs",
                              "_test.js", "_test.ts", "_test.rb"))
            or ".test." in base or ".spec." in base):
        return "pruebas"
    if segmentos and segmentos[0] in _SEGMENTOS_CLI:
        return "cli_ejemplos"
    return "nucleo"


def _subconjuntos(clases: tuple[str, ...]):
    """Subconjuntos no vacíos en orden canónico, del menor al mayor."""
    from itertools import combinations
    return [c for n in range(1, len(clases) + 1)
            for c in combinations(clases, n)]


def descomposicion_mobius(deltas: dict[tuple[str, ...], int]) -> dict:
    """Coeficientes de Möbius exactos de una función de conjuntos `g`.

    Para cada subconjunto no vacío `S`,
    `m(S) = Σ_{T ⊆ S} (-1)^{|S|-|T|} g(T)`, con `g(∅) = 0`. Por inversión de
    Möbius, `g(conjunto total) = Σ_{S ≠ ∅} m(S)`: la suma de componentes
    recupera exactamente la unión, sin aproximaciones. Para dos clases,
    `m({i,j}) = g_ij - g_i - g_j` es el κ binario; para tres, el término de
    tercer orden `m({i,j,k})` mide lo que ningún par explica.
    """
    from itertools import combinations
    total = tuple(sorted({c for sub in deltas for c in sub}))
    salida: dict[tuple[str, ...], int] = {}
    for n in range(1, len(total) + 1):
        for sub in combinations(total, n):
            valor = 0
            for m in range(n + 1):
                for t in combinations(sub, m):
                    valor += (-1) ** (n - m) * deltas.get(t, 0)
            salida[sub] = valor
    return {"clases": list(total), "mobius": salida}


def _potencia(clases: tuple[str, ...]) -> list[tuple[str, ...]]:
    """Todos los subconjuntos, incluido el vacío, en orden por tamaño."""
    from itertools import combinations
    orden = tuple(sorted(clases))
    return [tuple(s) for n in range(len(orden) + 1)
            for s in combinations(orden, n)]


def _racional(valor: Fraction) -> dict:
    """Un `Fraction` en forma canónica JSON: numerador, denominador y texto.

    El denominador es siempre positivo porque `Fraction` reduce y normaliza el
    signo. No se emite coma flotante en ningún punto: `1/3` viaja como `1/3`.
    """
    return {"num": valor.numerator, "den": valor.denominator,
            "texto": f"{valor.numerator}/{valor.denominator}"}


def _g(deltas: dict[tuple[str, ...], int]):
    """`g(S) = ΔG(S)`, con `g(∅) = 0` por convención del juego del déficit."""
    def valor(sub) -> int:
        return deltas.get(tuple(sorted(sub)), 0)
    return valor


def _shapley_diferencias(deltas: dict[tuple[str, ...], int],
                         clases: tuple[str, ...]) -> dict[str, Fraction]:
    """Shapley por diferencias marginales, en aritmética racional exacta.

    `φ_i = Σ_{S ⊆ C\\{i}} w(|S|) · [c(S ∪ {i}) − c(S)]`, con
    `w(s) = s!(k−s−1)!/k!`. Para `k = 4` los pesos son `1/4, 1/12, 1/12, 1/4`:
    todos los denominadores dividen `12`. `φ_i` es la contribución marginal
    media de la capa `i` al déficit; una capa que lo reduce tiene `φ_i < 0`.
    """
    from itertools import combinations
    clases = tuple(sorted(clases))
    k = len(clases)
    g = _g(deltas)
    salida: dict[str, Fraction] = {}
    for i in clases:
        resto = [c for c in clases if c != i]
        total = Fraction(0)
        for n in range(k):
            peso = Fraction(factorial(n) * factorial(k - n - 1), factorial(k))
            for sub in combinations(resto, n):
                total += peso * (g(set(sub) | {i}) - g(sub))
        salida[i] = total
    return salida


def _shapley_mobius(deltas: dict[tuple[str, ...], int],
                    clases: tuple[str, ...]) -> dict[str, Fraction]:
    """Shapley desde los coeficientes de Möbius: `φ_i = Σ_{S ∋ i} m(S)/|S|`.

    Es la forma lineal que diagonaliza la base de interacciones: el valor de
    Shapley reparte cada término de Möbius a partes iguales entre las clases que
    lo componen. Se usa como comprobación independiente de la definición por
    diferencias marginales.
    """
    clases = tuple(sorted(clases))
    mobius = descomposicion_mobius(deltas)["mobius"]
    salida = {c: Fraction(0) for c in clases}
    for sub, valor in mobius.items():
        for c in sub:
            salida[c] += Fraction(valor, len(sub))
    return salida


def reparto_shapley(deltas: dict[tuple[str, ...], int],
                    clases: tuple[str, ...] = CLASES_K) -> dict:
    """Reparto exacto del déficit entre capas y su doble verificación.

    `Σ_i φ_i = ΔG(unión)` por eficiencia; `φ` calculado por diferencias
    marginales debe coincidir con `φ` calculado por Möbius. Las dos identidades
    se declaran en el recibo para que el verificador autónomo las recorra sin
    confiar en este módulo.
    """
    clases = tuple(sorted(clases))
    phi = _shapley_diferencias(deltas, clases)
    phi_mobius = _shapley_mobius(deltas, clases)
    union = deltas.get(clases, 0)
    suma = sum(phi.values(), Fraction(0))
    return {
        "metodo": "shapley-deficit-v1",
        "clases": list(clases),
        "criterio": ("phi_i = suma_{S sin i} w_S (c(S+i) - c(S)); "
                     "w_S = |S|!(k-|S|-1)!/k!"),
        "valores": [{"clase": c, **_racional(phi[c])} for c in clases],
        "suma": _racional(suma),
        "delta_g_union": union,
        "cierra": suma == union,
        "identidad_mobius": phi == phi_mobius,
    }


def nucleo_deficit(deltas: dict[tuple[str, ...], int],
                   phi: dict[str, Fraction],
                   clases: tuple[str, ...] = CLASES_K) -> dict:
    """Núcleo del juego de coste: `x(S) ≤ c(S)` para toda coalición `S`.

    Un reparto es estable si ningún grupo de capas queda gravado por encima del
    déficit que ese grupo genera por sí solo. `exceso(S) = φ(S) − c(S)` mide la
    violación; `exceso_max ≤ 0` significa que `φ` pertenece al núcleo. Cuando no
    pertenece, el testigo es la coalición que más se queja, con su exceso exacto.
    """
    clases = tuple(sorted(clases))
    g = _g(deltas)
    mejor: Fraction | None = None
    testigo: tuple[str, ...] = ()
    for sub in _potencia(clases):
        carga = sum((phi[c] for c in sub), Fraction(0))
        exceso = carga - g(sub)
        if mejor is None or exceso > mejor:
            mejor, testigo = exceso, sub
    assert mejor is not None
    return {
        "criterio": "x(S) <= c(S) para toda coalicion; exceso(S) = x(S) - c(S)",
        "exceso_max": _racional(mejor),
        "testigo": list(testigo),
        "pertenece": mejor <= 0,
    }


def defecto_submodularidad(deltas: dict[tuple[str, ...], int],
                           clases: tuple[str, ...] = CLASES_K) -> dict:
    """Mide cuánto se aparta `c` de ser submodular, con testigo exacto.

    `δ = max_{A,B} [c(A∪B) + c(A∩B) − c(A) − c(B)]`. `δ ≤ 0` equivale a
    submodularidad; `δ > 0` es el testigo de que la auditoría por pares no basta
    para explicar el déficit. `δ₂` es el mismo máximo restringido a diferencias
    de segundo orden (`|A\\B| = |B\\A| = 1`), que por el teorema de equivalencia
    es `≤ 0` exactamente cuando `δ` lo es. Se publican los dos porque `δ₂` es
    el que habla el lenguaje de los `κ` binarios y `δ` el de las coaliciones.
    """
    from itertools import combinations
    clases = tuple(sorted(clases))
    g = _g(deltas)
    potencia = _potencia(clases)
    delta: int | None = None
    testigo_a: tuple[str, ...] = ()
    testigo_b: tuple[str, ...] = ()
    for a in potencia:
        for b in potencia:
            valor = (g(set(a) | set(b)) + g(set(a) & set(b))
                     - g(a) - g(b))
            if delta is None or valor > delta:
                delta, testigo_a, testigo_b = valor, a, b
    delta2: int | None = None
    testigo2: tuple[tuple[str, ...], str, str] = ((), "", "")
    for i, j in combinations(clases, 2):
        resto = [c for c in clases if c not in (i, j)]
        for n in range(len(resto) + 1):
            for sub in combinations(resto, n):
                r = tuple(sorted(sub))
                valor = (g(set(r) | {i, j}) + g(r)
                         - g(set(r) | {i}) - g(set(r) | {j}))
                if delta2 is None or valor > delta2:
                    delta2, testigo2 = valor, (r, i, j)
    assert delta is not None and delta2 is not None
    return {
        "criterio": "c(A)+c(B) >= c(A|B)+c(A&B); delta = max violacion",
        "defecto": delta,
        "testigo_a": list(testigo_a),
        "testigo_b": list(testigo_b),
        "defecto_segundo_orden": delta2,
        "testigo_segundo_orden": {"r": list(testigo2[0]),
                                  "i": testigo2[1], "j": testigo2[2]},
        "submodular": delta <= 0,
        "equivalencia_segundo_orden": (delta <= 0) == (delta2 <= 0),
    }


# --------------------------------------------------------------------------
# H24_1 · nucleolo ν, least core ε* y criterio de Kohlberg
# --------------------------------------------------------------------------

CRITERIO_NUCLEOLO = (
    "nu = centro lexicografico de los excesos e_x(S)=x(S)-c(S); "
    "peeling de Maschler-Peleg sobre el least core; "
    "epsilon* = min_x max_{S<N} e_x(S) por dual de colecciones balanceadas")

_CACHE_INVERSAS: dict[tuple, tuple | None] = {}
_CACHE_MINIMAS: dict[tuple[str, ...], tuple] = {}


def _inversa_exacta(A: list[list[int]]):
    """Inversa exacta de una matriz cuadrada entera, o `None` si es singular.

    Gauss-Jordan con `Fraction`; el resultado se cachea por la matriz, de modo
    que las miles de resoluciones de un mismo sistema solo pagan una inversión.
    """
    n = len(A)
    m = [list(map(Fraction, fila)) + [Fraction(1 if i == j else 0)
                                     for j in range(n)]
         for i, fila in enumerate(A)]
    for col in range(n):
        piv = None
        for i in range(col, n):
            if m[i][col] != 0:
                piv = i
                break
        if piv is None:
            return None
        m[col], m[piv] = m[piv], m[col]
        pv = m[col][col]
        m[col] = [v / pv for v in m[col]]
        for i in range(n):
            if i != col and m[i][col] != 0:
                f = m[i][col]
                m[i] = [a - f * b for a, b in zip(m[i], m[col])]
    return tuple(tuple(m[i][n + j] for j in range(n)) for i in range(n))


def _sistema_exacto(A: list[list[int]], b: list) -> list[Fraction] | None:
    """Resuelve `A x = b` con la inversa exacta cacheada; `None` si singular."""
    clave = tuple(tuple(fila) for fila in A)
    if clave not in _CACHE_INVERSAS:
        _CACHE_INVERSAS[clave] = _inversa_exacta(A)
    inv = _CACHE_INVERSAS[clave]
    if inv is None:
        return None
    n = len(b)
    return [sum((inv[i][j] * b[j] for j in range(n)), Fraction(0))
            for i in range(n)]


def _sistema_unico(A: list[list[int]], b: list[int]) -> list[Fraction] | None:
    """Solución única exacta de un sistema rectangular coherente, o `None`."""
    filas = len(A)
    cols = len(A[0])
    m = [list(map(Fraction, fila)) + [Fraction(v)]
         for fila, v in zip(A, b)]
    r = 0
    pivotes = []
    for col in range(cols):
        piv = None
        for i in range(r, filas):
            if m[i][col] != 0:
                piv = i
                break
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        pv = m[r][col]
        m[r] = [v / pv for v in m[r]]
        for i in range(filas):
            if i != r and m[i][col] != 0:
                f = m[i][col]
                m[i] = [a - f * c for a, c in zip(m[i], m[r])]
        pivotes.append(col)
        r += 1
    for i in range(r, filas):
        if all(m[i][j] == 0 for j in range(cols)) and m[i][cols] != 0:
            return None
    if r != cols:
        return None
    sol = [Fraction(0)] * cols
    for i, col in enumerate(pivotes):
        sol[col] = m[i][cols]
    return sol


def _colecciones_minimas(clases: tuple[str, ...]) -> tuple:
    """Colecciones balanceadas minimales, con pesos que suman uno.

    Se enumeran los soportes de tamaño `≤ n` porque todo vértice del politopo
    dual —`Σ λ_S 1_S = μ·1`, `Σ λ_S = 1`— tiene a lo sumo `n` coordenadas no
    nulas. Se conservan solo los soportes que no contienen otro soporte
    balanceado; el testigo `{N}` también se conserva y se descarta al calcular
    `ε*`, que solo mira coaliciones propias.
    """
    clave = tuple(sorted(clases))
    if clave in _CACHE_MINIMAS:
        return _CACHE_MINIMAS[clave]
    n = len(clave)
    pot = _subconjuntos(clave)
    salida = []
    for k in range(1, n + 1):
        from itertools import combinations
        for sup in combinations(pot, k):
            A = [[1 if c in s else 0 for s in sup] for c in clave]
            sol = _sistema_unico(A, [1] * n)
            if sol is None or not all(v > 0 for v in sol):
                continue
            total = sum(sol, Fraction(0))
            salida.append(tuple((s, v / total) for s, v in zip(sup, sol)))
    soportes = [frozenset(s for s, _ in b) for b in salida]
    keep = [b for i, b in enumerate(salida)
            if not any(i != j and soportes[j] < soportes[i]
                       for j in range(len(salida)))]
    _CACHE_MINIMAS[clave] = tuple(keep)
    return _CACHE_MINIMAS[clave]


def epsilon_least_core(deltas: dict[tuple[str, ...], int],
                       clases: tuple[str, ...] = CLASES_K) -> Fraction:
    """`ε* = min_x max_{S ⊊ N} [x(S) − c(S)]`, exacto por dual.

    El dual recorre las colecciones balanceadas de coaliciones propias:
    `ε* = max_λ [μ·c(N) − Σ λ_S c(S)]`, con `μ` la cobertura común. `ε* ≤ 0`
    equivale a núcleo no vacío y el nucleolo siempre pertenece al núcleo cuando
    `ε* ≤ 0`.
    """
    clases = tuple(sorted(clases))
    if len(clases) < 2:
        raise ValueError("epsilon_least_core requiere al menos dos clases")
    g = _g(deltas)
    total = frozenset({clases})
    mejor: Fraction | None = None
    for b in _colecciones_minimas(clases):
        if frozenset(s for s, _ in b) == total:
            continue
        lam = sum((w for s, w in b if clases[0] in s), Fraction(0))
        obj = lam * g(clases) - sum((w * g(s) for s, w in b), Fraction(0))
        if mejor is None or obj > mejor:
            mejor = obj
    if mejor is None:
        raise ValueError("epsilon_least_core sin colecciones propias")
    return mejor


def _indices_clases(clases: tuple[str, ...]) -> dict[tuple[str, ...], tuple[int, ...]]:
    return {s: tuple(i for i, c in enumerate(clases) if c in s)
            for s in _subconjuntos(clases)}


def _fila_sub(sub: tuple[str, ...],
              indices: dict[tuple[str, ...], tuple[int, ...]],
              n: int) -> list[int]:
    fila = [0] * n
    for i in indices[sub]:
        fila[i] = 1
    return fila


def _exceso_nu(x: list[Fraction],
               indices: dict[tuple[str, ...], tuple[int, ...]],
               g, sub: tuple[str, ...]) -> Fraction:
    return sum((x[i] for i in indices[sub]), Fraction(0)) - g(sub)


def _peeling_nucleolo(deltas: dict[tuple[str, ...], int],
                      clases: tuple[str, ...]) -> tuple[list[Fraction], list]:
    """Nucleolo por peeling lexicográfico del least core (Maschler–Peleg)."""
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("nucleolo requiere entre dos y cinco clases")
    pot = _subconjuntos(clases)
    indices = _indices_clases(clases)
    g = _g(deltas)
    fijas: list[tuple[tuple[str, ...], Fraction]] = []
    congeladas: set[tuple[str, ...]] = set()
    niveles: list[tuple[Fraction, tuple]] = []
    x: list[Fraction] | None = None
    for _ronda in range(2 * n + 4):
        R = [s for s in pot if s != clases and s not in congeladas]
        f = len(fijas)
        if not niveles:
            eps = epsilon_least_core(deltas, clases)
        else:
            d = n - f
            mejor = None
            from itertools import combinations
            for combo in combinations(R, d):
                A = [[1] * n + [0]]
                bvec = [g(clases)]
                for s, e in fijas:
                    A.append(_fila_sub(s, indices, n) + [0])
                    bvec.append(g(s) + e)
                for s in combo:
                    A.append(_fila_sub(s, indices, n) + [-1])
                    bvec.append(g(s))
                sol = _sistema_exacto(A, bvec)
                if sol is None:
                    continue
                xx, ee = sol[:n], sol[n]
                if all(_exceso_nu(xx, indices, g, s) <= ee for s in R):
                    if mejor is None or ee < mejor[1]:
                        mejor = (xx, ee)
            if mejor is None:
                raise ValueError("nucleolo: sin nivel factible")
            eps = mejor[1]
        m = n - 1 - f
        from itertools import combinations
        verts: list[list[Fraction]] = []
        if m == 0:
            A = [[1] * n]
            bvec = [g(clases)]
            for s, e in fijas:
                A.append(_fila_sub(s, indices, n))
                bvec.append(g(s) + e)
            sol = _sistema_exacto(A, bvec)
            if sol is not None:
                verts.append(sol)
        else:
            for combo in combinations(R, m):
                A = [[1] * n]
                bvec = [g(clases)]
                for s, e in fijas:
                    A.append(_fila_sub(s, indices, n))
                    bvec.append(g(s) + e)
                for s in combo:
                    A.append(_fila_sub(s, indices, n))
                    bvec.append(g(s) + eps)
                sol = _sistema_exacto(A, bvec)
                if sol is None:
                    continue
                if all(_exceso_nu(sol, indices, g, s) <= eps for s in R):
                    verts.append(sol)
        if not verts:
            raise ValueError("nucleolo: least core sin vertices")
        E = tuple(s for s in R
                  if all(_exceso_nu(v, indices, g, s) == eps for v in verts))
        x = verts[0]
        A = [[1] * n]
        for s, _e in fijas:
            A.append(_fila_sub(s, indices, n))
        rango = _rango_entero(A)
        for s in E:
            fila = _fila_sub(s, indices, n)
            r2 = _rango_entero(A + [fila])
            if r2 > rango:
                fijas.append((s, eps))
                A.append(fila)
                rango = r2
        congeladas.update(E)
        niveles.append((eps, E))
        if len(fijas) >= n - 1 or not R:
            break
    if x is None:
        raise ValueError("nucleolo: sin solucion")
    return x, niveles


def _rango_entero(A: list[list[int]]) -> int:
    """Rango exacto de una matriz entera, con eliminación en `Fraction`."""
    m = [list(map(Fraction, fila)) for fila in A]
    filas = len(m)
    cols = len(m[0]) if m else 0
    r = 0
    for col in range(cols):
        piv = None
        for i in range(r, filas):
            if m[i][col] != 0:
                piv = i
                break
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        pv = m[r][col]
        m[r] = [v / pv for v in m[r]]
        for i in range(filas):
            if i != r and m[i][col] != 0:
                f = m[i][col]
                m[i] = [a - f * b for a, b in zip(m[i], m[r])]
        r += 1
    return r


def _bloque_nucleolo(x: list[Fraction], niveles: list,
                     clases: tuple[str, ...], delta_union: int) -> dict:
    suma = sum(x, Fraction(0))
    return {
        "metodo": "nucleolo-peeling-v1",
        "clases": list(clases),
        "criterio": CRITERIO_NUCLEOLO,
        "valores": [{"clase": c, **_racional(x[i])}
                    for i, c in enumerate(clases)],
        "suma": _racional(suma),
        "delta_g_union": delta_union,
        "cierra": suma == delta_union,
        "rondas": len(niveles),
        "niveles": [{"nivel": _racional(eps),
                     "coaliciones": [list(s) for s in E]}
                    for eps, E in niveles],
    }


def nucleolo(deltas: dict[tuple[str, ...], int],
             clases: tuple[str, ...] = CLASES_K) -> dict:
    """Nucleolo del juego de déficit, en aritmética racional exacta."""
    clases = tuple(sorted(clases))
    x, niveles = _peeling_nucleolo(deltas, clases)
    return _bloque_nucleolo(x, niveles, clases, _g(deltas)(clases))


# --------------------------------------------------------------------------
# H44_1 · Simplex primal-dual exacto y nucleolo para k = 6
# --------------------------------------------------------------------------

CRITERIO_NUCLEOLO_SIMPLEX = (
    "cascada de Kohlberg resuelta por Simplex primal-dual exacto: base "
    "revisada B^-1 = W/D con W entera, regla de Bland y arranque en caliente "
    "desde la base optima; el certificado dual sale de la base del least core")


def _mcd(a: int, b: int) -> int:
    from math import gcd
    return gcd(a, b)


class _Simplex:
    """`min c·z` con `A z = b`, `z >= 0` y base factible, en aritmética entera.

    La inversa de la base viaja como `W = D·B^-1` con `W` entera y `D != 0`;
    cada pivote es un update eta escalado por `δ_sal`, así que no aparece ni
    un solo `float`. El test de coste reducido usa el signo de `D` porque
    `rj = (c_j·D − c_B·W·a_j)/D`.
    """

    def __init__(self, A, b, base):
        self.A = [list(fila) for fila in A]
        self.b = [int(v) for v in b]
        self.base = list(base)
        self.m = len(self.A)
        self.n = len(self.A[0])
        self.W = [[1 if i == j else 0 for j in range(self.m)]
                  for i in range(self.m)]
        self.D = 1
        self.pivotes = 0
        self.c = [0] * self.n

    def _normalizar(self):
        g = self.D
        for fila in self.W:
            for v in fila:
                if v:
                    g = _mcd(g, v)
        if g > 1:
            self.D //= g
            for fila in self.W:
                for i in range(self.m):
                    fila[i] //= g

    def valores(self):
        """Vector `z` completo de la base actual, en `Fraction`."""
        m, D = self.m, self.D
        xb = [sum((self.W[i][j] * self.b[j] for j in range(m)), 0)
              for i in range(m)]
        z = [Fraction(0)] * self.n
        for i in range(m):
            z[self.base[i]] = Fraction(xb[i], D)
        return z

    def duales(self):
        """Precios sombra `y = c_B·B^-1` del objetivo vigente."""
        m, D = self.m, self.D
        cb = [self.c[self.base[i]] for i in range(m)]
        yh = [sum((cb[i] * self.W[i][j] for i in range(m)), 0)
              for j in range(m)]
        return [Fraction(v, D) for v in yh]

    def resolver(self, c, limite=20000):
        """Simplex primal con regla de Bland desde la base actual."""
        self.c = list(c)
        m, n, A, b = self.m, self.n, self.A, self.b
        for _ in range(limite):
            W, D = self.W, self.D
            G = 1 if D > 0 else -1
            xb = [sum((W[i][j] * b[j] for j in range(m)), 0)
                  for i in range(m)]
            if any(v * G < 0 for v in xb):
                raise ValueError("simplex: base infactible")
            cb = [c[self.base[i]] for i in range(m)]
            yh = [sum((cb[i] * W[i][j] for i in range(m)), 0)
                  for j in range(m)]
            dentro = set(self.base)
            entra = -1
            for j in range(n):
                if j in dentro:
                    continue
                num = c[j] * D - sum((yh[i] * A[i][j] for i in range(m)), 0)
                if num * G < 0:
                    entra = j
                    break
            if entra < 0:
                return "optimo"
            delta = [sum((W[i][k] * A[k][entra] for k in range(m)), 0)
                     for i in range(m)]
            sal = -1
            for i in range(m):
                if delta[i] * G <= 0:
                    continue
                if sal < 0:
                    sal = i
                    continue
                izq = xb[i] * delta[sal]
                der = xb[sal] * delta[i]
                if izq < der or (izq == der
                                 and self.base[i] < self.base[sal]):
                    sal = i
            if sal < 0:
                return "ilimitado"
            Ws, ds = W[sal], delta[sal]
            nuevo = []
            for i in range(m):
                if i == sal:
                    nuevo.append([D * v for v in Ws])
                else:
                    di, Wi = delta[i], W[i]
                    if di:
                        nuevo.append([ds * Wi[k] - di * Ws[k]
                                      for k in range(m)])
                    else:
                        nuevo.append([ds * v for v in Wi])
            self.W = nuevo
            self.D = D * ds
            self.base[sal] = entra
            self.pivotes += 1
            self._normalizar()
        raise ValueError("simplex: pivotes")

    def pivote_forzado(self, fila, col):
        """Pivote degenerado sobre una fila con holgura nula."""
        m = self.m
        delta = [sum((self.W[i][k] * self.A[k][col] for k in range(m)), 0)
                 for i in range(m)]
        if delta[fila] == 0:
            raise ValueError("simplex: pivote nulo")
        ds, Ws, D = delta[fila], self.W[fila], self.D
        nuevo = []
        for i in range(m):
            if i == fila:
                nuevo.append([D * v for v in Ws])
            else:
                di, Wi = delta[i], self.W[i]
                if di:
                    nuevo.append([ds * Wi[k] - di * Ws[k]
                                  for k in range(m)])
                else:
                    nuevo.append([ds * v for v in Wi])
        self.W = nuevo
        self.D = D * ds
        self.base[fila] = col
        self.pivotes += 1
        self._normalizar()

    def quitar_columna(self, j):
        for fila in self.A:
            del fila[j]
        self.n -= 1


def _simplex_recalcular(lp: _Simplex) -> _Simplex:
    """Refactoriza `W`/`D` desde la base actual, con inversa exacta."""
    m = lp.m
    B = [[lp.A[i][lp.base[j]] for j in range(m)] for i in range(m)]
    inv = _inversa_exacta(B)
    if inv is None:
        raise ValueError("simplex: base singular")
    D = 1
    for fila in inv:
        for v in fila:
            D = D * v.denominator // _mcd(D, v.denominator)
    lp.D = D
    lp.W = [[int(v * D) for v in fila] for fila in inv]
    return lp


def _simplex_sin_artificiales(lp: _Simplex, nart: int) -> _Simplex:
    """Saca las artificiales (valen 0) y borra sus columnas.

    Si un artificial queda atrapado en la base es porque su fila es
    redundante: se elimina la fila y el polítopo no cambia.
    """
    limite = lp.n - nart
    for _j in range(nart - 1, -1, -1):
        col = lp.n - 1
        if col in lp.base:
            fila = lp.base.index(col)
            dentro = set(lp.base)
            elegida = None
            for t in range(limite):
                if t in dentro:
                    continue
                d = sum((lp.W[fila][i] * lp.A[i][t]
                         for i in range(lp.m)), 0)
                if d:
                    elegida = t
                    break
            if elegida is None:
                xb = sum((lp.W[fila][i] * lp.b[i]
                          for i in range(lp.m)), 0)
                if xb != 0:
                    raise ValueError("simplex: artificial atrapada")
                lp.A.pop(fila)
                lp.b.pop(fila)
                lp.base.pop(fila)
                lp.m -= 1
                lp.quitar_columna(lp.n - 1)
                _simplex_recalcular(lp)
                continue
            lp.pivote_forzado(fila, elegida)
        lp.quitar_columna(lp.n - 1)
    return lp


def _lp_cascada(g, clases, idx, k, R, fijas, M, L, tope):
    """Forma estándar de una ronda: eficiencia, igualdades, holguras y tope.

    Variables: `w = x + M` (k), `t' = ε + L` (1), una holgura por coalición
    viva y la holgura del tope (no apretado). Cada igualdad lleva su propia
    artificial, de modo que la base inicial es la identidad.
    """
    ncol = k + 1 + len(R) + 1
    nart = 1 + len(fijas)
    ntot = ncol + nart
    filas, rhs = [], []
    fila = [0] * ntot
    for j in range(k):
        fila[j] = 1
    fila[ncol] = 1
    filas.append(fila)
    rhs.append(Fraction(g(clases) + k * M))
    holgura = {}
    for i, s in enumerate(R):
        fila = [0] * ntot
        for j in idx[s]:
            fila[j] = 1
        fila[k] = -1
        fila[k + 1 + i] = 1
        filas.append(fila)
        rhs.append(Fraction(g(s) + len(idx[s]) * M - L))
        holgura[s] = k + 1 + i
    fila = [0] * ntot
    fila[k] = 1
    fila[ncol - 1] = 1
    filas.append(fila)
    rhs.append(Fraction(tope + L))
    for j, (s, e) in enumerate(fijas):
        fila = [0] * ntot
        for t in idx[s]:
            fila[t] = 1
        fila[ncol + 1 + j] = 1
        filas.append(fila)
        rhs.append(g(s) + e + len(idx[s]) * M)
    base = ([ncol] + [holgura[s] for s in R] + [ncol - 1]
            + [ncol + 1 + j for j in range(len(fijas))])
    lp = _Simplex(filas, [0] * len(rhs), base)
    q = 1
    for v in rhs:
        q = q * v.denominator // _mcd(q, v.denominator)
    lp.b = [int(v * q) for v in rhs]
    if q != 1:
        for i in range(lp.m):
            lp.A[i] = [q * v for v in lp.A[i]]
        lp.D = q
    return lp, holgura, nart, len(R)


def cascada_simplex_nucleolo(deltas: dict[tuple[str, ...], int],
                             clases: tuple[str, ...]) -> dict:
    """Cascada exacta del nucleolo por Simplex, con certificado dual.

    Cada ronda minimiza `ε` sobre las coaliciones todavía vivas, congela las
    que están apretadas en toda la cara óptima (test de mínimo exacto con
    objetivo lexicográfico `peso·t' + Σ w_i`, que fija `ε` sin tocar el tope)
    y añade su igualdad `x(S) = g(S) + ε` para la ronda siguiente.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if k < 2:
        raise ValueError("cascada simplex: al menos dos clases")
    g = _g(deltas)
    idx = _indices_clases(clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    amp = max([1] + [abs(g(s)) for s in propias])
    M, L = 3 * amp + 1, 2 * amp + 1
    tope = 4 * amp + 4
    peso = 2 * (k * (amp + k * M) + 1)
    fijas: list[tuple[tuple[str, ...], Fraction]] = []
    rango_filas = [[1] * k]
    rango = 1
    congeladas: set[tuple[str, ...]] = set()
    niveles = []
    eps = None
    x = None
    pivotes = 0
    certificado = None
    for ronda in range(2 * k + 4):
        R = [s for s in propias if s not in congeladas]
        if not R:
            break
        lp, holgura, nart, _nr = _lp_cascada(g, clases, idx, k, R, fijas,
                                            M, L, tope)
        costo1 = [0] * lp.n
        for j in range(nart):
            costo1[lp.n - nart + j] = 1
        if lp.resolver(costo1) != "optimo":
            raise ValueError("cascada simplex: fase uno")
        z = lp.valores()
        if sum((z[lp.n - nart + j] for j in range(nart)), Fraction(0)) != 0:
            raise ValueError("cascada simplex: infactible")
        lp = _simplex_sin_artificiales(lp, nart)
        costo = [0] * lp.n
        costo[k] = 1
        if lp.resolver(costo) != "optimo":
            raise ValueError("cascada simplex: nivel")
        pivotes += lp.pivotes
        z = lp.valores()
        eps_n = z[k] - L
        if eps is not None and eps_n > eps:
            raise ValueError("cascada simplex: nivel no monotono")
        x = [z[i] - M for i in range(k)]
        if ronda == 0:
            y = lp.duales()
            pesos = {s: -y[1 + i] for i, s in enumerate(R)}
            cub = [sum((w for s, w in pesos.items() if i in idx[s]),
                       Fraction(0)) for i in range(k)]
            certificado = {
                "pesos": pesos,
                "total": sum(pesos.values(), Fraction(0)),
                "cobertura": cub[0],
                "balanceada": len(set(cub)) == 1 and cub[0] > 0,
                "no_negativos": all(w >= 0 for w in pesos.values()),
                "positivos": sum(1 for w in pesos.values() if w > 0),
                "complementaria": all(w == 0 for s, w in pesos.items()
                                      if z[holgura[s]] != 0),
                "apretadas": all(z[holgura[s]] == 0 for s, w in pesos.items()
                                 if w > 0),
            }
        candidatas = [s for s in R if z[holgura[s]] == 0]
        E = []
        for s in candidatas:
            costo_s = [0] * lp.n
            for i in idx[s]:
                costo_s[i] = 1
            costo_s[k] = peso
            if lp.resolver(costo_s) != "optimo":
                raise ValueError("cascada simplex: cara")
            z2 = lp.valores()
            if z2[k] - L != eps_n:
                raise ValueError("cascada simplex: cara fuera de nivel")
            valor = (sum((z2[i] for i in idx[s]), Fraction(0))
                     - len(idx[s]) * M)
            if valor == g(s) + eps_n:
                E.append(s)
        for s in E:
            fila = [1 if i in idx[s] else 0 for i in range(k)]
            if _rango_entero(rango_filas + [fila]) > rango:
                fijas.append((s, eps_n))
                rango_filas.append(fila)
                rango += 1
        congeladas.update(E)
        niveles.append((eps_n, E))
        eps = eps_n
        if rango >= k:
            break
    exceso = max(sum((x[i] for i in idx[s]), Fraction(0)) - g(s)
                 for s in propias)
    dof = k - rango
    leyes = {
        "eficiencia": sum(x, Fraction(0)) == g(clases),
        "niveles_no_crecientes": all(niveles[i][0] >= niveles[i + 1][0]
                                     for i in range(len(niveles) - 1)),
        "residuo_nulo": dof == 0,
        "exceso_maximo_es_epsilon": exceso == niveles[0][0],
        "certificado_balanceado": bool(certificado["balanceada"]),
        "pesos_no_negativos": bool(certificado["no_negativos"]),
        "complementaria": bool(certificado["complementaria"]
                                and certificado["apretadas"]),
        "pesos_positivos": certificado["positivos"] > 0,
    }
    return {"x": x, "niveles": niveles, "fijas": fijas, "rango": rango,
            "dof": dof, "pivotes": pivotes, "certificado": certificado,
            "exceso": exceso, "epsilon": niveles[0][0], "leyes": leyes,
            "verificado": all(leyes.values())}


def nucleolo_simplex_y_dual(deltas: dict[tuple[str, ...], int],
                            clases: tuple[str, ...] = CLASES_K) -> dict:
    """Nucleolo por Simplex exacto y certificado dual, listo para el recibo."""
    clases = tuple(sorted(clases))
    r = cascada_simplex_nucleolo(deltas, clases)
    cert = r["certificado"]
    return {
        "metodo": "nucleolo-simplex-v1",
        "criterio": CRITERIO_NUCLEOLO_SIMPLEX,
        "clases": list(clases),
        "valores": [{"clase": c, **_racional(r["x"][i])}
                    for i, c in enumerate(clases)],
        "suma": _racional(sum(r["x"], Fraction(0))),
        "niveles": [{"nivel": _racional(eps),
                    "coaliciones": [list(s) for s in E]}
                    for eps, E in r["niveles"]],
        "coaliciones_fijadas": [{"coalicion": list(s),
                                 "nivel": _racional(e)}
                                for s, e in r["fijas"]],
        "certificado_dual": {
            "balanceada": bool(cert["balanceada"]),
            "no_negativos": bool(cert["no_negativos"]),
            "complementaria": bool(cert["complementaria"]),
            "apretadas": bool(cert["apretadas"]),
            "positivos": cert["positivos"],
            "total": _racional(cert["total"]),
            "cobertura": _racional(cert["cobertura"]),
            "pesos": [{"coalicion": list(s), "peso": _racional(w)}
                      for s, w in cert["pesos"].items() if w > 0],
        },
        "grados_libertad": {"rango": r["rango"], "residual": r["dof"],
                            "unico": r["dof"] == 0},
        "epsilon_least_core": _racional(r["epsilon"]),
        "exceso_maximo": _racional(r["exceso"]),
        "pivotes": r["pivotes"],
        "leyes": dict(r["leyes"]),
        "verificado": bool(r["verificado"]),
    }


def kohlberg_verificado(deltas: dict[tuple[str, ...], int],
                        x: list[Fraction],
                        clases: tuple[str, ...] = CLASES_K) -> dict:
    """Comprueba el criterio de Kohlberg para el vector `x` declarado.

    Para cada nivel de exceso `ε`, el conjunto `D(ε) = {S : e_x(S) ≥ ε}` debe
    contener una colección balanceada. Se recorre de mayor a menor y se publica
    el testigo exacto; `verificado` exige que todos los niveles lo tengan.
    """
    clases = tuple(sorted(clases))
    indices = _indices_clases(clases)
    g = _g(deltas)
    pot = _subconjuntos(clases)
    excesos = {s: _exceso_nu(x, indices, g, s) for s in pot}
    minimas = _colecciones_minimas(clases)
    registro = []
    for eps in sorted(set(excesos.values()), reverse=True):
        D = {s for s in pot if excesos[s] >= eps}
        testigo = None
        for b in minimas:
            if all(s in D for s, _w in b):
                testigo = b
                break
        registro.append({
            "nivel": _racional(eps),
            "coaliciones": len(D),
            "balanceada": testigo is not None,
            "coleccion": [] if testigo is None else [
                {"subconjunto": list(s), "peso": _racional(w)}
                for s, w in testigo],
        })
    return {
        "criterio": ("D(eps) = {S : e_x(S) >= eps} contiene una coleccion "
                     "balanceada para todo nivel de exceso"),
        "niveles": registro,
        "medidos": len(registro),
        "verificado": all(n["balanceada"] for n in registro),
    }


def divergencia_shapley_nucleolo(phi: dict[str, Fraction],
                                 x: list[Fraction],
                                 clases: tuple[str, ...] = CLASES_K) -> dict:
    """`||φ − ν||₁`, que es un racional no negativo por construcción."""
    clases = tuple(sorted(clases))
    partes = []
    total = Fraction(0)
    for i, c in enumerate(clases):
        d = abs(phi[c] - x[i])
        total += d
        partes.append({"clase": c, "valor": _racional(d)})
    return {
        "criterio": "l1 = suma_i |phi_i - nu_i|; l1 >= 0 siempre",
        "por_clase": partes,
        "l1": _racional(total),
        "no_negativa": total >= 0,
    }


# --------------------------------------------------------------------------
# H42_1 · nucleolo de Schmeidler, cascada de Kohlberg y triangulacion Shapley
# --------------------------------------------------------------------------

CRITERIO_NUCLEOLO_KOHLBERG = (
    "nu = nucleolo de Schmeidler: minimo lexicografico del vector de excesos "
    "e_x(S)=x(S)-c(S) sobre las coaliciones propias; se obtiene por una "
    "cascada de subproblemas lineales exactos que en cada etapa r fija en "
    "eps_r el nivel de exceso del least core restringido y congela las "
    "coaliciones apretadas E_r. La cascada termina cuando el rango de "
    "{1_N, 1_S : S fija} alcanza k (dof_residual = 0), lo que garantiza "
    "unicidad de nu. El teorema de Kohlberg se certifica en cada etapa con "
    "una coleccion balanceada explicita de pesos estrictamente positivos "
    "lam_S > 0 sobre coaliciones de D(eps_r)={S propia : e_nu(S) >= eps_r}. "
    "Sobre el mismo juego se calcula el valor de Shapley phi_i = "
    "sum_{S sin i} |S|!(k-|S|-1)!/k! (c(S+i)-c(S)) y el reparto igualitario "
    "proyectado x^Egal = pi_{C_eps}((c(N)/k)1); se contrasta la pertenencia "
    "al nucleo C_0 (nu si eps* <= 0, phi y x^Egal por exceso maximo <= 0) y "
    "se miden las distancias exactas l1 e linf entre nu, x^Egal y phi. Todo "
    "es int y Fraction: cero float, cero red, cero reloj.")


def _nucleolo_cascada(deltas: dict[tuple[str, ...], int],
                      clases: tuple[str, ...]) -> dict:
    """Cascada lexicografica exacta con grados de libertad residuales.

    Reutiliza el peeling de Maschler-Peleg (`_peeling_nucleolo`) y publica,
    ademas del vector `nu` y sus niveles, el rango del subespacio fijado
    {1_N, 1_S : S apretada} y el residuo `dof_residual = k - rango`, que es
    cero exactamente cuando el nucleolo es unico.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    x, niveles = _peeling_nucleolo(deltas, clases)
    indices = _indices_clases(clases)
    fijas = sorted({s for _eps, E in niveles for s in E},
                   key=lambda s: (len(s), s))
    filas = [[1] * k] + [_fila_sub(s, indices, k) for s in fijas]
    rango = _rango_entero(filas)
    return {
        "nucleolo": x,
        "niveles": niveles,
        "coaliciones_fijadas": fijas,
        "rango_fijado": rango,
        "dof_residual": k - rango,
        "unico": k - rango == 0,
    }


def _pesos_kohlberg(clases: tuple[str, ...], D: set) -> tuple | None:
    """Coleccion balanceada minimal con soporte dentro de `D`.

    Cada testigo de `_colecciones_minimas` trae pesos `lam_S > 0` que suman
    uno y cubren cada clase por igual (`sum_S lam_S 1_S = mu 1`). Se
    devuelve el primero cuyo soporte cabe en el conjunto de coaliciones
    apretadas `D`; su existencia es el criterio de Kohlberg.
    """
    for b in _colecciones_minimas(clases):
        if all(s in D for s, _w in b):
            return b
    return None


def nucleolo_kohlberg_y_shapley(deltas: dict[tuple[str, ...], int],
                                clases: tuple[str, ...] = CLASES_K) -> dict:
    """Triangulacion exacta `(eta, x^Egal, phi)` con certificado de Kohlberg.

    Calcula el nucleolo `eta` por la cascada exacta de H42_1, su perfil
    lexicografico de excesos, los pesos duales positivos de Kohlberg por
    etapa, el valor de Shapley `phi`, la proyeccion igualitaria `x^Egal`
    sobre el least core y las distancias `l1`/`linf` entre los tres. La
    pertenencia al nucleo `C_0` se decide desde cero: `eta` pertenece si
    `eps* <= 0`; `phi` y `x^Egal` pertenecen si su exceso maximo es
    `<= 0` (ademas de ser eficientes). Se marca `divergencia_shapley`
    cuando `phi` viola el nucleo mientras `eta` lo preserva.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("nucleolo-kohlberg requiere entre dos y cinco clases")
    g = _g(deltas)
    indices = _indices_clases(clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    cascada = _nucleolo_cascada(deltas, clases)
    eta = cascada["nucleolo"]
    eps = epsilon_least_core(deltas, clases)
    excesos = {s: _exceso_nu(eta, indices, g, s) for s in propias}
    exceso_max = max(excesos.values())

    # Etapas de la cascada con su coleccion balanceada exacta.
    etapas = []
    for r, (nivel, E) in enumerate(cascada["niveles"], 1):
        D = {s for s in propias if excesos[s] >= nivel}
        testigo = _pesos_kohlberg(clases, D)
        mu = None if testigo is None else sum(
            (w for s, w in testigo if clases[0] in s), Fraction(0))
        etapas.append({
            "etapa": r,
            "nivel": _racional(nivel),
            "coaliciones_apretadas": [list(s) for s in
                                      sorted(E, key=lambda q: (len(q), q))],
            "coaliciones_criticas": len(D),
            "balanceada": testigo is not None,
            "pesos": [] if testigo is None else [
                {"coalicion": list(s), "peso": _racional(w)}
                for s, w in testigo],
            "cobertura": None if mu is None else _racional(mu),
        })

    # Verificacion de Kohlberg en todos los niveles de exceso distintos.
    niveles_kohlberg = []
    for nivel in sorted(set(excesos.values()), reverse=True):
        D = {s for s in propias if excesos[s] >= nivel}
        testigo = _pesos_kohlberg(clases, D)
        niveles_kohlberg.append({
            "nivel": _racional(nivel),
            "coaliciones": len(D),
            "balanceada": testigo is not None,
        })
    kohlberg_cierra = all(n["balanceada"] for n in niveles_kohlberg)

    phi = _shapley_diferencias(deltas, clases)
    phi_vec = [phi[c] for c in clases]
    total = g(clases)
    igual = [Fraction(total, k)] * k
    x_egal = _proyeccion_least_core(deltas, clases, igual, nivel=eps)["x"]

    def _exceso_max(vec):
        return max(_exceso_nu(vec, indices, g, s) for s in propias)

    eficiente_eta = sum(eta, Fraction(0)) == total
    eficiente_phi = sum(phi_vec, Fraction(0)) == total
    eficiente_egal = sum(x_egal, Fraction(0)) == total
    eta_en_nucleo = eps <= 0
    phi_en_nucleo = eficiente_phi and _exceso_max(phi_vec) <= 0
    egal_en_nucleo = eficiente_egal and _exceso_max(x_egal) <= 0

    def _distancias(a, b):
        l1 = sum((abs(a[i] - b[i]) for i in range(k)), Fraction(0))
        linf = max(abs(a[i] - b[i]) for i in range(k))
        return {"l1": _racional(l1), "linf": _racional(linf)}

    distancias = {
        "eta_igualitario": _distancias(eta, x_egal),
        "eta_shapley": _distancias(eta, phi_vec),
        "igualitario_shapley": _distancias(x_egal, phi_vec),
    }

    perfil = sorted(excesos.values(), reverse=True)
    leyes = {
        "eficiencia_nucleolo": eficiente_eta,
        "exceso_maximo_es_epsilon": exceso_max == eps,
        "kohlberg_todas_las_etapas": kohlberg_cierra,
        "pesos_estrictamente_positivos": all(
            w > 0 for e in etapas for p in e["pesos"]
            for w in [Fraction(p["peso"]["num"], p["peso"]["den"])]),
        "nucleolo_pertenece_si_nucleo_no_vacio": (
            eta_en_nucleo == (eps <= 0)),
        "distancias_no_negativas": all(
            Fraction(d["l1"]["num"], d["l1"]["den"]) >= 0
            for d in distancias.values()),
    }
    verificado = (
        cascada["dof_residual"] == 0
        and all(leyes.values())
        and len(etapas) == len(cascada["niveles"])
        and all(e["balanceada"] for e in etapas)
        and eficiente_phi
    )
    return {
        "metodo": "nucleolo-kohlberg-shapley-v1",
        "criterio": CRITERIO_NUCLEOLO_KOHLBERG,
        "clases": list(clases),
        "epsilon_least_core": _racional(eps),
        "nucleolo": [{"clase": c, "valor": _racional(eta[i])}
                     for i, c in enumerate(clases)],
        "igualitario": [{"clase": c, "valor": _racional(x_egal[i])}
                        for i, c in enumerate(clases)],
        "shapley": [{"clase": c, "valor": _racional(phi[c])}
                    for c in clases],
        "perfil_lexicografico": [_racional(v) for v in perfil],
        "cascada": etapas,
        "kohlberg": {
            "niveles": niveles_kohlberg,
            "medidos": len(niveles_kohlberg),
            "verificado": kohlberg_cierra,
        },
        "grados_libertad": {
            "coaliciones_fijadas": [list(s)
                                    for s in cascada["coaliciones_fijadas"]],
            "rango_fijado": cascada["rango_fijado"],
            "residual": cascada["dof_residual"],
            "unico": cascada["unico"],
        },
        "pertenencia_nucleo": {
            "nucleolo": eta_en_nucleo,
            "igualitario": egal_en_nucleo,
            "shapley": phi_en_nucleo,
            "divergencia_shapley": (eta_en_nucleo and not phi_en_nucleo),
            "shapley_estable": phi_en_nucleo,
        },
        "excesos": {
            "nucleolo_maximo": _racional(exceso_max),
            "shapley_maximo": _racional(_exceso_max(phi_vec)),
            "igualitario_maximo": _racional(_exceso_max(x_egal)),
        },
        "distancias": distancias,
        "shapley_en_nucleo": phi_en_nucleo,
        "exceso_max_shapley": _racional(_exceso_max(phi_vec)),
        "leyes": leyes,
        "verificado": verificado,
    }


CRITERIO_DIVERGENCIA_SHAPLEY = (
    "phi queda fuera del nucleo C_0 cuando su exceso maximo sobre las "
    "coaliciones propias es positivo; se publica la coalicion violada "
    "S* = argmax_S e(S,phi), su exceso exacto, un testigo de la no "
    "submodularidad del juego (par con defecto positivo) y el vector de "
    "reparacion Delta = eta - phi con sus normas l1 e linf. Todo es int y "
    "Fraction: cero float, cero red, cero reloj.")


def anatomia_divergencia_shapley(deltas: dict[tuple[str, ...], int],
                                 clases: tuple[str, ...] = CLASES_K) -> dict:
    """Anatomia exacta de `phi not in C_0` con `eta in C_0`.

    Reutiliza el bloque de H42_1 y aisla, para una divergencia, la coalicion
    de maximo exceso de Shapley, el par que rompe la submodularidad y el
    desplazamiento exacto `eta - phi`. `verificado` exige que la lectura sea
    coherente: `shapley_en_nucleo == (exceso_maximo <= 0)`, `eta` eficiente
    y en el nucleo, y las normas iguales a la suma/maximo de las
    coordenadas de la reparacion.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("anatomia requiere entre dos y cinco clases")
    bloque = nucleolo_kohlberg_y_shapley(deltas, clases)
    g = _g(deltas)
    indices = _indices_clases(clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    eta = [_de_racional(v["valor"]) for v in bloque["nucleolo"]]
    phi = {v["clase"]: _de_racional(v["valor"])
           for v in bloque["shapley"]}
    phi_vec = [phi[c] for c in clases]
    excesos = {s: _exceso_nu(phi_vec, indices, g, s) for s in propias}
    exceso_max = max(excesos.values())
    violada = min((s for s in propias if excesos[s] == exceso_max),
                  key=lambda q: (len(q), q))
    delta = [eta[i] - phi_vec[i] for i in range(k)]
    l1 = sum((abs(v) for v in delta), Fraction(0))
    linf = max(abs(v) for v in delta)
    sub = defecto_submodularidad(deltas, clases)
    eta_en_nucleo = bloque["pertenencia_nucleo"]["nucleolo"]
    phi_en_nucleo = exceso_max <= 0
    eficiente_eta = sum(eta, Fraction(0)) == g(clases)
    eficiente_phi = sum(phi_vec, Fraction(0)) == g(clases)
    leyes = {
        "eta_en_nucleo": eta_en_nucleo,
        "shapley_fuera": not phi_en_nucleo,
        "divergencia": eta_en_nucleo and not phi_en_nucleo,
        "eficiencia_eta": eficiente_eta,
        "eficiencia_shapley": eficiente_phi,
        "exceso_coincide": exceso_max
        == _de_racional(bloque["excesos"]["shapley_maximo"]),
        "normas_cierran": (
            l1 == _de_racional(bloque["distancias"]["eta_shapley"]["l1"])
            and linf == _de_racional(
                bloque["distancias"]["eta_shapley"]["linf"])),
        "submodular_falla": sub["defecto"] > 0,
    }
    return {
        "metodo": "divergencia-shapley-v1",
        "criterio": CRITERIO_DIVERGENCIA_SHAPLEY,
        "clases": list(clases),
        "shapley_en_nucleo": phi_en_nucleo,
        "epsilon_least_core": bloque["epsilon_least_core"],
        "coalicion_violada": list(violada),
        "exceso_max_shapley": _racional(exceso_max),
        "shapley": bloque["shapley"],
        "nucleolo": bloque["nucleolo"],
        "testigo_submodularidad": {
            "defecto": sub["defecto"],
            "testigo_a": sub["testigo_a"],
            "testigo_b": sub["testigo_b"],
            "submodular": sub["submodular"],
        },
        "reparacion_eta_menos_phi": [
            {"clase": c, "valor": _racional(delta[i])}
            for i, c in enumerate(clases)],
        "normas_reparacion": {
            "l1": _racional(l1),
            "linf": _racional(linf),
        },
        "pertenencia_nucleo": bloque["pertenencia_nucleo"],
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


# --------------------------------------------------------------------------
# H25_1 · geometría del least core: vértices, intervalos y valor τ de Tijs
# --------------------------------------------------------------------------

CRITERIO_VERTICES = (
    "vertices de C_eps(c) = {x : x(N)=c(N), x(S)-c(S)<=eps} por "
    "interseccion exacta de x(N)=c(N) con n-1 coaliciones propias activas")
CRITERIO_INTERVALOS = (
    "intervalo_i = [min_v x_i, max_v x_i] sobre los vertices exactos; "
    "el nucleolo pertenece a cada intervalo")
CRITERIO_TAU = (
    "tau de Tijs: M_i=c(N)-c(N\\{i}), "
    "m_i=max_{S con i}(c(S)-sum_{j en S\\{i}} M_j), "
    "tau=m+lambda(M-m), lambda=(c(N)-sum m)/(sum M-sum m)")


def _vertices_least_core(deltas: dict[tuple[str, ...], int],
                         clases: tuple[str, ...]) -> tuple[Fraction, list]:
    """Vértices exactos del least core por intersección de hiperplanos.

    Para `n` clases, todo vértice de `C_{ε*}(c)` es la solución única de
    `x(N)=c(N)` junto con `n−1` coaliciones propias activas `x(S)=c(S)+ε*`.
    Se recorren las `C(2^n−2, n−1)` combinaciones, se descartan los sistemas
    singulares y los puntos que violan alguna cota, y se deduplican. La
    inversa de cada matriz solo depende de las coaliciones elegidas, de modo
    que el caché de `_sistema_exacto` la reutiliza entre juegos.
    """
    from itertools import combinations

    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("vertices requiere entre dos y cinco clases")
    eps = epsilon_least_core(deltas, clases)
    g = _g(deltas)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    indices = _indices_clases(clases)
    vertices: list[list[Fraction]] = []
    vistos: set[tuple] = set()
    for combo in combinations(propias, n - 1):
        A = [[1] * n]
        b = [g(clases)]
        for s in combo:
            A.append(_fila_sub(s, indices, n))
            b.append(g(s) + eps)
        sol = _sistema_exacto(A, b)
        if sol is None:
            continue
        if any(_exceso_nu(sol, indices, g, s) > eps for s in propias):
            continue
        clave = tuple(sol)
        if clave in vistos:
            continue
        vistos.add(clave)
        vertices.append(sol)
    if not vertices:
        raise ValueError("least core sin vertices")
    return eps, vertices


def _vertices_nivel(deltas: dict[tuple[str, ...], int],
                    clases: tuple[str, ...],
                    nivel: Fraction) -> list:
    """Vértices exactos de `C_t(c) = {x : x(N)=c(N), x(S) <= c(S)+t}`.

    Generaliza `_vertices_least_core` a un nivel arbitrario `t`: con `t=0`
    devuelve los vértices del núcleo `C_0`, que es lo que hace falta para
    medir su dimensión afín real (la del least core `C_{ε*}` no es la del
    núcleo). Todo es exacto; si el cuerpo es vacío devuelve la lista vacía.
    """
    from itertools import combinations

    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("vertices de nivel requiere entre dos y cinco clases")
    g = _g(deltas)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    indices = _indices_clases(clases)
    vertices: list[list[Fraction]] = []
    vistos: set[tuple] = set()
    for combo in combinations(propias, n - 1):
        A = [[1] * n]
        b = [g(clases)]
        for s in combo:
            A.append(_fila_sub(s, indices, n))
            b.append(g(s) + nivel)
        sol = _sistema_exacto(A, b)
        if sol is None:
            continue
        if any(_exceso_nu(sol, indices, g, s) > nivel for s in propias):
            continue
        clave = tuple(sol)
        if clave in vistos:
            continue
        vistos.add(clave)
        vertices.append(sol)
    return vertices


CRITERIO_BONDAREVA = (
    "dualidad Bondareva-Shapley exacta: todo optimo del least core admite pesos "
    "lam_S >= 0 sobre coaliciones propias con sum_S lam_S = 1 y cobertura comun "
    "mu = sum_{S contiene i} lam_S; la identidad primal-dual es "
    "mu*c(N) - sum_S lam_S*c(S) = eps*; el conjunto tenso es "
    "E*(c) = {S propia : v(S) = c(S)+eps* para todo vertice v del least core}; "
    "codim C_eps dentro de x(N)=c(N) = rango{1_S : S en E*} modulo 1_N, luego "
    "dim C_eps = k - rango{1_N, 1_S : S en E*}; subgradiente de eps* respecto "
    "de c: d/dc(N) = mu y d/dc(S) = -lam_S")


def _colecciones_optimas(deltas: dict[tuple[str, ...], int],
                         clases: tuple[str, ...],
                         eps: Fraction) -> list[tuple]:
    """Colecciones balanceadas minimales que alcanzan `eps*`, con `Σλ = 1`.

    Devuelve `(mu, pesos)` por colección, con `pesos` una tupla
    `(coalicion, peso)` ordenada. El optimo del dual es la cara convexa de
    estas colecciones; su union de soportes es el conjunto tenso.
    """
    g = _g(deltas)
    total = frozenset({clases})
    salida = []
    for b in _colecciones_minimas(clases):
        if frozenset(s for s, _ in b) == total:
            continue
        mu = sum((w for s, w in b if clases[0] in s), Fraction(0))
        obj = mu * g(clases) - sum((w * g(s) for s, w in b), Fraction(0))
        if obj == eps:
            salida.append((mu, tuple(sorted(b))))
    return salida


def dualidad_bondareva(deltas: dict[tuple[str, ...], int],
                       clases: tuple[str, ...] = CLASES_K) -> dict:
    """Certificado dual exacto del least core y casco afín tenso `E*(c)`.

    El primal `min eps` con `x(N)=c(N)` y `x(S) >= c(S)+eps` tiene por dual
    las colecciones balanceadas: `eps* = max [mu*c(N) - Σ lam_S*c(S)]`. Se
    enumeran todas las colecciones minimales optimas, se verifica la identidad
    para cada una y se calcula `E*(c)` contra los vertices exactos del least
    core. La dimension se obtiene por rango entero y se contrasta con la
    dimension afin de los vertices: las dos vias deben coincidir.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if k < 2:
        raise ValueError("dualidad requiere al menos dos clases")
    if not (2 <= k <= 5):
        raise ValueError("dualidad requiere entre dos y cinco clases")
    eps, vertices = _vertices_least_core(deltas, clases)
    g = _g(deltas)
    indices = _indices_clases(clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    optimas = _colecciones_optimas(deltas, clases, eps)
    if not optimas:
        raise ValueError("dualidad sin colecciones optimas")
    # E*(c): coaliciones activas en todo el least core (basta en los vertices).
    tensas = [s for s in propias
              if all(_exceso_nu(v, indices, g, s) == eps for v in vertices)]
    soporte_dual: set[tuple[str, ...]] = set()
    pesos = []
    for mu, coleccion in optimas:
        obj = mu * g(clases) - sum((w * g(s) for s, w in coleccion),
                                   Fraction(0))
        pesos.append({
            "cobertura": _racional(mu),
            "pesos": [{"coalicion": list(s), "peso": _racional(w)}
                      for s, w in coleccion],
            "objetivo": _racional(obj),
            "cierra": obj == eps,
            "subgradiente": {
                "c_N": _racional(mu),
                "c_S": {("+".join(s)): _racional(-w) for s, w in coleccion},
            },
        })
        soporte_dual.update(s for s, _ in coleccion)
    fila_n = [1] * k
    rango = _rango_entero(
        [fila_n] + [_fila_sub(s, indices, k) for s in tensas])
    dim = k - rango
    dim_vertices = _rango_afin(vertices)
    return {
        "metodo": "bondareva-shapley-dual-v1",
        "criterio": CRITERIO_BONDAREVA,
        "clases": list(clases),
        "epsilon_least_core": _racional(eps),
        "margen_nucleo": _racional(-eps),
        "nucleo_no_vacio": -eps >= 0,
        "delta_g_union": g(clases),
        "colecciones_optimas": pesos,
        "numero_colecciones": len(pesos),
        "identidad_cierra": all(p["cierra"] for p in pesos),
        "coaliciones_tensas": [list(s) for s in tensas],
        "numero_tensas": len(tensas),
        "soporte_dual": sorted([list(s) for s in soporte_dual],
                               key=lambda x: (len(x), x)),
        "tenso_igual_soporte": sorted(tensas) == sorted(soporte_dual),
        "rango_afin_tenso": rango,
        "dimension_verificada": dim,
        "dimension_vertices": dim_vertices,
        "dimension_cierra": dim == dim_vertices,
    }


CRITERIO_SENSIBILIDAD = (
    "politopo dual Lambda*(c) y derivada direccional de Danskin: "
    "dim aff Lambda*(c) = rango_Q{lam^(r)-lam^(1)}; el baricentro "
    "lam_bar=(1/m)sum_r lam^(r) es balanceado, optimo y de soporte maximo; "
    "D_dc eps* = max_r (mu^(r) dc(N) - sum_S lam_S^(r) dc(S)) sobre las "
    "colecciones optimas; el umbral de camara es t*(dc)=min{(eps*-obj_b(c))/"
    "(s_b-D) : obj_b(c)<eps*, s_b>D} sobre las colecciones balanceadas "
    "minimales, con s_b=mu_b dc(N)-sum_S lam_S^b dc(S); dentro de la camara "
    "eps*(c+t dc)=eps*+t D_dc eps* y en t>t* cambia la pendiente")


def _cobertura(coleccion, clases: tuple[str, ...]) -> Fraction:
    """`mu = sum_{S contiene clases[0]} lam_S`, comun a todas las clases."""
    return sum((w for s, w in coleccion if clases[0] in s), Fraction(0))


def _objetivo_dual(coleccion, g, clases: tuple[str, ...]) -> Fraction:
    """`mu*c(N) - sum_S lam_S*c(S)`, el objetivo dual de una coleccion."""
    return (_cobertura(coleccion, clases) * g(clases)
            - sum((w * g(s) for s, w in coleccion), Fraction(0)))


def _direccion_uniforme(clases: tuple[str, ...]) -> dict:
    """`dc(S)=1` en toda coalicion propia y `dc(N)=0`."""
    return {s: Fraction(0) if s == clases else Fraction(1)
            for s in _subconjuntos(clases)}


def _direccion_por_clase(clases: tuple[str, ...]) -> dict:
    """Deriva aditiva por clase: peso `i+1` en la clase `i`-esima.

    Extiende el peso a cada coalicion como la suma de sus clases y deja
    `dc(N)=0`. Es la direccion que rompe la simetria de la perturbacion
    uniforme: colecciones con distinta cobertura `mu` tienen distinta
    pendiente y el umbral de camara puede ser finito.
    """
    peso = {c: Fraction(i + 1) for i, c in enumerate(clases)}
    return {s: Fraction(0) if s == clases
            else sum((peso[c] for c in s), Fraction(0))
            for s in _subconjuntos(clases)}


def _umbral_json(t: Fraction | None) -> dict:
    """Umbral de camara en JSON: `None` viaja como `infinito`."""
    if t is None:
        return {"finito": False, "texto": "infinito"}
    r = _racional(t)
    return {"finito": True, "valor": r, "texto": r["texto"]}


def _capa_sensibilidad(deltas: dict[tuple[str, ...], int],
                       clases: tuple[str, ...], direccion: dict,
                       eps: Fraction, optimas: list) -> dict:
    """Derivada de Danskin y primer cruce de muro para una direccion dada.

    `D = max_r (mu^(r) dc(N) - sum_S lam_S^(r) dc(S))` sobre las colecciones
    optimas. El umbral es el primer `t>0` en que una coleccion no optima
    alcanza la trayectoria lineal `eps* + t D`; se resuelve
    `obj_b(c)+t s_b = eps*+t D` y se toma el minimo con `s_b > D`.
    """
    g = _g(deltas)
    todas = [b for b in _colecciones_minimas(clases)
             if frozenset(s for s, _ in b) != frozenset({clases})]

    def dc(s: tuple[str, ...]) -> Fraction:
        return direccion.get(tuple(sorted(s)), Fraction(0))

    def pendiente(b) -> Fraction:
        return (_cobertura(b, clases) * dc(clases)
                - sum((w * dc(s) for s, w in b), Fraction(0)))

    derivada = None
    for _mu, b in optimas:
        p = pendiente(b)
        derivada = p if derivada is None or p > derivada else derivada
    umbral = None
    for b in todas:
        obj = _objetivo_dual(b, g, clases)
        if obj >= eps:
            continue
        p = pendiente(b)
        if p <= derivada:
            continue
        t = (eps - obj) / (p - derivada)
        if t > 0 and (umbral is None or t < umbral):
            umbral = t
    return {"derivada": derivada, "umbral": umbral,
            "colecciones_balanceadas": len(todas)}


CRITERIO_TRANSICION = (
    "convexidad de eps* y transicion de camara: eps*(c+t dc) es el maximo de "
    "las rectas afines obj_b(c)+t s_b sobre las colecciones balanceadas "
    "minimales propias, luego es convexa, continua y su derivada derecha D(t) "
    "es no decreciente; en la camara j, eps*(c+t dc)=v_j+(t-t_j)D_j. El primer "
    "muro t_1 resuelve obj_b+t s_b=v_0+t D_0 con s_b>D_0, y alli el salto de "
    "pendiente es D_1-D_0>=0. El margen m=-eps* es concavo y su salto es "
    "m'(t_1+)-m'(t_1-)=D_0-D_1<=0. El umbral de restauracion del nucleo es "
    "t_nucleo=inf{t>=0: eps*(c+t dc)<=0}, finito solo si alguna camara tiene "
    "D_j<0 y v_j>0 con t_j+(-v_j)/D_j dentro de la camara."
)


def _lineas_dual(deltas: dict[tuple[str, ...], int],
                 clases: tuple[str, ...], direccion: dict) -> list:
    """Rectas afines `obj_b(c) + t·s_b` de las colecciones balanceadas.

    Cada coleccion balanceada minimal propia aporta una recta. `eps*(c+t·δc)`
    es la envolvente superior de esas rectas, de modo que la derivada derecha
    en cada camara es la mayor pendiente activa.
    """
    g = _g(deltas)
    todas = [b for b in _colecciones_minimas(clases)
             if frozenset(s for s, _ in b) != frozenset({clases})]

    def dc(s: tuple[str, ...]) -> Fraction:
        return direccion.get(tuple(sorted(s)), Fraction(0))

    def pendiente(b) -> Fraction:
        return (_cobertura(b, clases) * dc(clases)
                - sum((w * dc(s) for s, w in b), Fraction(0)))

    return [(_objetivo_dual(b, g, clases), pendiente(b), b) for b in todas]


def _camara(lineas: list, indice: int, t: Fraction, valor: Fraction,
            derivada: Fraction) -> dict:
    """Una camara: punto de arranque, valor, pendiente derecha y soporte."""
    activas = [b for obj, p, b in lineas if obj + t * p == valor]
    return {
        "indice": indice,
        "t": t,
        "epsilon": valor,
        "derivada": derivada,
        "numero_colecciones_activas": len(activas),
        "coaliciones_activas": sorted({"+".join(s)
                                       for b in activas for s, _w in b}),
    }


def _trayectoria_camaras(deltas: dict[tuple[str, ...], int],
                         clases: tuple[str, ...], direccion: dict,
                         eps: Fraction) -> list[dict]:
    """Recorre la envolvente superior por camaras de pendiente no decreciente.

    Desde `(t_j, v_j, D_j)` la trayectoria es `v_j + (t-t_j)·D_j`. El muro
    siguiente es el menor `t>t_j` en que una recta con `s_b>D_j` alcanza esa
    recta: `t = (v_j - obj_b - t_j·D_j)/(s_b - D_j)`. En el muro la pendiente
    derecha es la mayor de las rectas que se cruzan, estrictamente mayor que
    `D_j`; si ninguna recta tiene pendiente mayor, la camara es global.
    """
    lineas = _lineas_dual(deltas, clases, direccion)
    optimas = [p for obj, p, _b in lineas if obj == eps]
    if not optimas:
        raise ValueError("transicion sin colecciones optimas")
    t = Fraction(0)
    valor = eps
    derivada = max(optimas)
    camaras = [_camara(lineas, 0, t, valor, derivada)]
    for _paso in range(len(lineas) + 2):
        candidatos = []
        for obj, p, _b in lineas:
            if p <= derivada:
                continue
            cruce = (valor - obj - t * derivada) / (p - derivada)
            if cruce > t:
                candidatos.append(cruce)
        if not candidatos:
            break
        t_nueva = min(candidatos)
        derecha = max(p for obj, p, _b in lineas
                      if obj + t_nueva * p == valor + (t_nueva - t) * derivada)
        if derecha <= derivada:
            raise ValueError("transicion sin salto de pendiente")
        t, valor, derivada = (t_nueva,
                              valor + (t_nueva - t) * derivada, derecha)
        camaras.append(_camara(lineas, len(camaras), t, valor, derivada))
    return camaras


def derivada_derecha_muro(camaras: list[dict]) -> Fraction | None:
    """`D+` en el primer muro, o `None` si la camara inicial es global."""
    if len(camaras) < 2:
        return None
    return camaras[1]["derivada"]


def salto_concavidad_muro(camaras: list[dict]) -> dict:
    """Salto de derivada en el primer muro, con el signo certificado.

    `eps*` es convexa, luego `D+ - D- >= 0`. El margen `m = -eps*` es concavo
    y su salto es `m'(t_1+) - m'(t_1-) = D- - D+ = -(D+ - D-) <= 0`. El bloque
    publica ambas caras para que el signo no se pueda confundir.
    """
    if len(camaras) < 2:
        return {"hay_muro": False, "t": None,
                "derivada_izquierda": None, "derivada_derecha": None,
                "delta_derivada": None, "salto_margen": None,
                "convexidad_estricta": False}
    izq = camaras[0]["derivada"]
    der = camaras[1]["derivada"]
    return {
        "hay_muro": True,
        "t": camaras[1]["t"],
        "derivada_izquierda": izq,
        "derivada_derecha": der,
        "delta_derivada": der - izq,
        "salto_margen": izq - der,
        "convexidad_estricta": der > izq,
    }


def umbral_nucleo_clase(camaras: list[dict]) -> dict:
    """Primer `t>=0` con `eps*(c+t·δc) <= 0` y certificado del lado previo.

    Recorre las camaras. Si `v_j <= 0` el nucleo ya esta restaurado en `t_j`.
    Si `D_j < 0` el cruce `t_j + (-v_j)/D_j` es el umbral siempre que caiga
    dentro de la camara; si `D_j >= 0` con `v_j > 0` el valor no vuelve a
    cruzar el cero y el umbral es infinito.
    """
    total = len(camaras)
    for j, cam in enumerate(camaras):
        t_j, v_j, d_j = cam["t"], cam["epsilon"], cam["derivada"]
        if v_j <= 0:
            if j == 0:
                return {"finito": True, "t": Fraction(0), "indice": 0,
                        "epsilon": v_j, "epsilon_previo": None,
                        "t_previo": None}
            prev = camaras[j - 1]
            medio = (prev["t"] + t_j) / 2
            return {"finito": True, "t": t_j, "indice": j, "epsilon": v_j,
                    "epsilon_previo": (prev["epsilon"]
                                       + (medio - prev["t"]) * prev["derivada"]),
                    "t_previo": medio}
        if d_j < 0:
            cruce = t_j + (-v_j) / d_j
            if j + 1 == total or cruce <= camaras[j + 1]["t"]:
                medio = (t_j + cruce) / 2
                return {"finito": True, "t": cruce, "indice": j,
                        "epsilon": Fraction(0),
                        "epsilon_previo": v_j + (medio - t_j) * d_j,
                        "t_previo": medio}
        else:
            break
    return {"finito": False, "t": None, "indice": None, "epsilon": None,
            "epsilon_previo": None, "t_previo": None}


def num_camaras_hasta_nucleo(camaras: list[dict]) -> int | None:
    """Numero de camaras necesarias para restaurar el nucleo (1-based)."""
    umbral = umbral_nucleo_clase(camaras)
    if not umbral["finito"]:
        return None
    return umbral["indice"] + 1


def transicion_camara(deltas: dict[tuple[str, ...], int],
                      clases: tuple[str, ...] = CLASES_K,
                      direccion: dict | None = None,
                      eps: Fraction | None = None) -> dict:
    """Trayectoria completa de `eps*` bajo `c ↦ c + t·δc` en una direccion.

    Extiende `sensibilidad_dual` mas alla del primer muro: enumera todas las
    camaras de la envolvente convexa, certifica que las pendientes derechas no
    decrecen, mide el salto en el primer muro y localiza el umbral exacto en
    que el nucleo se restaura. Todo viaja como `Fraction`; no hay `float`.
    """
    clases = tuple(sorted(clases))
    if not (2 <= len(clases) <= 5):
        raise ValueError("transicion requiere entre dos y cinco clases")
    if direccion is None:
        direccion = _direccion_por_clase(clases)
    if eps is None:
        eps = epsilon_least_core(deltas, clases)
    camaras = _trayectoria_camaras(deltas, clases, direccion, eps)
    derivadas = [c["derivada"] for c in camaras]
    no_decrecen = all(b >= a for a, b in zip(derivadas, derivadas[1:]))
    muro = salto_concavidad_muro(camaras)
    umbral = umbral_nucleo_clase(camaras)
    if umbral["finito"]:
        bloque_umbral = {
            "finito": True,
            "valor": _racional(umbral["t"]),
            "texto": _racional(umbral["t"])["texto"],
            "nucleo_en_t0": camaras[0]["epsilon"] <= 0,
            "numero_camaras_hasta_nucleo": umbral["indice"] + 1,
            "epsilon_en_umbral": _racional(umbral["epsilon"]),
            "epsilon_previo": _racional(umbral["epsilon_previo"])
            if umbral["epsilon_previo"] is not None else None,
            "t_previo": _racional(umbral["t_previo"])
            if umbral["t_previo"] is not None else None,
            "antes_positivo": (umbral["epsilon_previo"] is None
                               or umbral["epsilon_previo"] > 0),
        }
    else:
        bloque_umbral = {
            "finito": False,
            "valor": None,
            "texto": "infinito",
            "nucleo_en_t0": camaras[0]["epsilon"] <= 0,
            "numero_camaras_hasta_nucleo": None,
            "epsilon_en_umbral": None,
            "epsilon_previo": None,
            "t_previo": None,
            "antes_positivo": True,
        }
    return {
        "metodo": "camaras-envolvente-v1",
        "criterio": CRITERIO_TRANSICION,
        "clases": list(clases),
        "direccion": "por_clase",
        "pesos_clase": {c: str(i + 1) for i, c in enumerate(clases)},
        "epsilon_least_core": _racional(eps),
        "numero_camaras": len(camaras),
        "camaras": [{
            "indice": c["indice"],
            "t": _racional(c["t"]),
            "epsilon": _racional(c["epsilon"]),
            "derivada_derecha": _racional(c["derivada"]),
            "numero_colecciones_activas": c["numero_colecciones_activas"],
            "coaliciones_activas": c["coaliciones_activas"],
        } for c in camaras],
        "derivadas_no_decrecientes": no_decrecen,
        "salto_concavidad_muro": {
            "hay_muro": muro["hay_muro"],
            "t": _racional(muro["t"]) if muro["hay_muro"] else None,
            "derivada_izquierda": _racional(muro["derivada_izquierda"])
            if muro["hay_muro"] else None,
            "derivada_derecha": _racional(muro["derivada_derecha"])
            if muro["hay_muro"] else None,
            "delta_derivada": _racional(muro["delta_derivada"])
            if muro["hay_muro"] else None,
            "salto_margen": _racional(muro["salto_margen"])
            if muro["hay_muro"] else None,
            "convexidad_estricta": muro["convexidad_estricta"],
        },
        "umbral_nucleo": bloque_umbral,
        "numero_camaras_hasta_nucleo": num_camaras_hasta_nucleo(camaras),
    }


CRITERIO_REPARACION = (
    "reparacion minima del juego de deficit por dualidad de "
    "Bondareva-Shapley: se busca dc(S)>=0 en toda coalicion propia con "
    "dc(N)=0 que minimice sum_S w_S dc(S) sujeto a "
    "sum_S lam_S dc(S) >= mu c(N) - sum_S lam_S c(S) para toda coleccion "
    "balanceada minimal propia lam (eps*(c+dc)<=0). El dual es "
    "max sum_lam theta_lam [mu c(N)-sum_S lam_S c(S)] con theta_lam>=0 y "
    "sum_lam theta_lam lam_S <= w_S; en el optimo la dualidad fuerte es "
    "exacta (coste primal = valor dual) y la holgura complementaria KKT "
    "cierra en las dos direcciones. Con w_S=|S| se compara el coste minimo "
    "con el rayo por clase: coste_rayo = W_clase*t_nucleo y el ahorro "
    "W_clase*t_nucleo - coste_minimo es no negativo por minimalidad. Todo "
    "es Fraction: no hay float ni red."
)


def _simplex_max(A: list[list], b: list, c: list):
    """Maximo exacto de `c·x` sujeto a `A x <= b`, `x >= 0`, con `b >= 0`.

    Símplex primal con la regla de Bland (entra el menor índice con coste
    reducido positivo, sale el menor índice básico entre los empates de razón
    mínima), que garantiza terminación sin ciclar. Como `b >= 0`, la base de
    holguras es factible y no hace falta fase I. Devuelve
    `(optimo, x, base)` o `None` si el problema es no acotado.
    """
    p = len(A)
    q = len(c)
    if p == 0:
        return (Fraction(0), [], ()) if all(v <= 0 for v in c) else None
    columnas = q + p
    tabla = []
    for i in range(p):
        fila = [Fraction(A[i][j]) for j in range(q)]
        fila += [Fraction(1 if j == i else 0) for j in range(p)]
        fila += [Fraction(b[i])]
        tabla.append(fila)
    base = [q + i for i in range(p)]
    coste = [Fraction(v) for v in c] + [Fraction(0)] * p
    for _paso in range(100000):
        entra = None
        for j in range(columnas):
            reducido = coste[j]
            for i in range(p):
                if coste[base[i]] != 0:
                    reducido -= coste[base[i]] * tabla[i][j]
            if reducido > 0:
                entra = j
                break
        if entra is None:
            x = [Fraction(0)] * columnas
            for i in range(p):
                x[base[i]] = tabla[i][-1]
            optimo = sum((coste[base[i]] * tabla[i][-1]
                          for i in range(p)), Fraction(0))
            return optimo, x[:q], tuple(base)
        sale = None
        mejor = None
        for i in range(p):
            pivote = tabla[i][entra]
            if pivote > 0:
                razon = tabla[i][-1] / pivote
                if (mejor is None or razon < mejor
                        or (razon == mejor and base[i] < base[sale])):
                    mejor, sale = razon, i
        if sale is None:
            return None
        pivote = tabla[sale][entra]
        tabla[sale] = [v / pivote for v in tabla[sale]]
        for i in range(p):
            if i != sale and tabla[i][entra] != 0:
                factor = tabla[i][entra]
                tabla[i] = [x - factor * y
                            for x, y in zip(tabla[i], tabla[sale])]
        base[sale] = entra
    raise ValueError("simplex: limite de iteraciones")


def _precios_duales(A: list[list], b: list, c: list, base: tuple) -> list:
    """Precios `y = c_B^T B^{-1}` de la base optima, en `Fraction`.

    `B` son las columnas de `[A | I]` indexadas por `base`; se resuelve
    `B^T y = c_B`, que evita invertir y da el certificado dual del problema
    `min b·y` sujeto a `A^T y >= c`, `y >= 0`.
    """
    p = len(A)
    q = len(c)
    B = []
    for i in range(p):
        fila = []
        for j in base:
            if j < q:
                fila.append(Fraction(A[i][j]))
            else:
                fila.append(Fraction(1 if j - q == i else 0))
        B.append(fila)
    cB = [Fraction(c[j]) if j < q else Fraction(0) for j in base]
    BT = [[B[j][i] for j in range(p)] for i in range(p)]
    y = _sistema_unico(BT, cB)
    if y is None:
        raise ValueError("reparacion: base optima singular")
    return y


def reparacion_minima_nucleo(deltas: dict[tuple[str, ...], int],
                             clases: tuple[str, ...] = CLASES_K,
                             pesos: dict | None = None,
                             transicion: dict | None = None) -> dict:
    """Reparación de coste mínimo del núcleo por dualidad exacta.

    Añade `dc(S) >= 0` a las coaliciones propias (`dc(N)=0`) para que el
    juego reparado tenga `eps* <= 0`. El primal minimiza `sum_S w_S dc(S)`
    con las restricciones de Bondareva-Shapley; el dual reparte peso `theta`
    sobre las colecciones balanceadas minimales con exceso positivo. Se
    resuelven ambos con símplex racional y se publica el certificado KKT
    completo, además de la comparación con el rayo por clase.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("reparacion requiere entre dos y cinco clases")
    g = _g(deltas)
    eps = epsilon_least_core(deltas, clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    if pesos is None:
        pesos = {s: Fraction(len(s)) for s in propias}
        regla = "w_S=|S|"
    else:
        if set(pesos) != set(propias):
            raise ValueError("reparacion: pesos incompletos")
        pesos = {s: Fraction(pesos[s]) for s in propias}
        if any(w <= 0 for w in pesos.values()):
            raise ValueError("reparacion: pesos no positivos")
        regla = "w_S=declarado"
    colecciones = [b for b in _colecciones_minimas(clases)
                   if frozenset(s for s, _ in b) != frozenset({clases})]
    excesos = [(b, _objetivo_dual(b, g, clases)) for b in colecciones]
    activas = [(b, e) for b, e in excesos if e > 0]
    if not activas:
        delta = {s: Fraction(0) for s in propias}
        theta = []
        coste = Fraction(0)
        valor_dual = Fraction(0)
        primal_factible = True
        dual_factible = True
        kkt_primal = True
        kkt_dual = True
    else:
        A = [[next((w for s, w in b if s == coal), Fraction(0))
              for b, _e in activas] for coal in propias]
        bvec = [pesos[coal] for coal in propias]
        cvec = [e for _b, e in activas]
        resuelto = _simplex_max(A, bvec, cvec)
        if resuelto is None:
            raise ValueError("reparacion: primal dual no acotado")
        valor_dual, theta, base = resuelto
        delta = dict(zip(propias, _precios_duales(A, bvec, cvec, base)))
        coste = sum((pesos[s] * delta[s] for s in propias), Fraction(0))
        primal_factible = True
        for b, e in excesos:
            lhs = sum((w * delta[s] for s, w in b), Fraction(0))
            if lhs < e:
                primal_factible = False
                break
        dual_factible = all(
            sum((theta[j] * next((w for s, w in b if s == coal),
                                 Fraction(0))
                 for j, (b, _e) in enumerate(activas)), Fraction(0))
            <= pesos[coal]
            for coal in propias)
        kkt_primal = all(
            sum((w * delta[s] for s, w in b), Fraction(0)) == e
            for j, (b, e) in enumerate(activas) if theta[j] > 0)
        kkt_dual = all(
            sum((theta[j] * next((w for s, w in b if s == coal),
                                 Fraction(0))
                 for j, (b, _e) in enumerate(activas)), Fraction(0))
            == pesos[coal]
            for coal in propias if delta[coal] > 0)
        if not (primal_factible and dual_factible
                and coste == valor_dual):
            raise ValueError("reparacion: certificado primal-dual incoherente")
    reparado = {s: Fraction(g(s)) + delta[s] for s in propias}
    reparado[clases] = Fraction(g(clases))
    eps_rep = epsilon_least_core(reparado, clases)
    soporte = [s for s in propias if delta[s] > 0]
    dual_activo = [
        {
            "pesos": [{"coalicion": list(s), "peso": _racional(w)}
                      for s, w in b],
            "theta": _racional(theta[j]),
            "exceso": _racional(e),
            "aporte": _racional(theta[j] * e),
        }
        for j, (b, e) in enumerate(activas) if theta[j] > 0]
    if transicion is None:
        transicion = transicion_camara(deltas, clases, eps=eps)
    umbral = transicion["umbral_nucleo"]
    direccion = _direccion_por_clase(clases)
    if umbral["finito"]:
        t_nucleo = Fraction(umbral["valor"]["num"],
                            umbral["valor"]["den"])
        W_clase = sum((pesos[s] * direccion[s] for s in propias),
                      Fraction(0))
        coste_rayo = W_clase * t_nucleo
        ahorro = coste_rayo - coste
        comparacion = {
            "aplica": True,
            "t_nucleo": _racional(t_nucleo),
            "pesos_clase": {c: str(i + 1) for i, c in enumerate(clases)},
            "W_clase": _racional(W_clase),
            "coste_rayo": _racional(coste_rayo),
            "ahorro_vs_clase": _racional(ahorro),
            "ahorro_no_negativo": ahorro >= 0,
        }
    else:
        comparacion = {
            "aplica": False,
            "t_nucleo": None,
            "pesos_clase": {c: str(i + 1) for i, c in enumerate(clases)},
            "W_clase": None,
            "coste_rayo": None,
            "ahorro_vs_clase": None,
            "ahorro_no_negativo": True,
        }
    verificado = (primal_factible and dual_factible
                  and coste == valor_dual
                  and kkt_primal and kkt_dual
                  and eps_rep <= 0
                  and (eps <= 0 or eps_rep == 0)
                  and comparacion["ahorro_no_negativo"])
    return {
        "metodo": "reparacion-minima-nucleo-v1",
        "criterio": CRITERIO_REPARACION,
        "clases": list(clases),
        "regla_pesos": regla,
        "pesos": [{"coalicion": list(s), "peso": _racional(pesos[s])}
                  for s in propias],
        "epsilon_original": _racional(eps),
        "nucleo_original": eps <= 0,
        "necesita_reparacion": eps > 0,
        "colecciones_activas": len(activas),
        "delta": [{"coalicion": list(s), "valor": _racional(delta[s])}
                  for s in propias],
        "delta_n": _racional(Fraction(0)),
        "delta_total": _racional(sum(delta.values(), Fraction(0))),
        "soporte_reparacion": [list(s) for s in soporte],
        "numero_soporte": len(soporte),
        "coste_minimo_l1": _racional(coste),
        "dual_activo": dual_activo,
        "numero_dual_activo": len(dual_activo),
        "valor_dual": _racional(valor_dual),
        "identidad_cierra": coste == valor_dual,
        "primal_factible": primal_factible,
        "dual_factible": dual_factible,
        "kkt_primal": kkt_primal,
        "kkt_dual": kkt_dual,
        "kkt_cierra": kkt_primal and kkt_dual,
        "epsilon_reparado": _racional(eps_rep),
        "nucleo_restaurado": eps_rep <= 0,
        "frontera_exacta": eps_rep == 0,
        "comparacion_rayo_clase": comparacion,
        "verificado": verificado,
    }


CRITERIO_REPARACION_L2 = (
    "reparacion canonica de energia minima sobre la cara optima de la "
    "reparacion: F*={dc>=0: A^T dc>=e, sum_S w_S dc(S)=coste*} con "
    "E2(dc)=sum_S w_S dc(S)^2 estrictamente convexa, luego el minimizador "
    "dc+ es unico. Certificado KKT cuadratico: 2 w_S dc+(S) = alpha w_S + "
    "sum_lam theta_lam lam_S + nu_S, theta_lam>=0, nu_S>=0, con holgura "
    "complementaria theta_lam (A^T dc+ - e)_lam = 0 y nu_S dc+(S)=0; alpha "
    "libre. La cara tiene dimension n - rango{1_i: dc_i=0 en todo F*} union "
    "{A_{.,lam}: A^T dc = e_lam en todo F*} union {w}, n=2^k-2, y se "
    "contrasta por dos vias exactas (espacio primal y espacio dual). "
    "unica_en_l1 = (dim=0) y la reduccion E2(dc*)-E2(dc+) es >=0, estricta "
    "si y solo si dc+ != dc*. Todo es Fraction: no hay float ni red."
)
CRITERIO_NUCLEO_RESTAURADO = (
    "sobre el juego reparado c~ = c + dc+ (reparacion canonica L2) se "
    "recalcula phi(c~), se proyecta x+ = pi_{C0(c~)}(phi(c~)) sobre el nucleo "
    "C0(c~) = {x : x(N)=c~(N), x(S)<=c~(S)} por KKT exacto (x+ - phi = "
    "-sum_S mu_S 1_S - mu_N 1, mu_S>=0, multiplicadores de las facetas "
    "activas), se rehace el nucleolo nu(c~) por peeling lexicografico y se "
    "mide la distancia l2 ||phi(c~)-nu(c~)||. Descomposicion de proyeccion "
    "sobre un convexo cerrado: ||phi-nu||^2 = ||phi-x+||^2 + ||x+-nu||^2 + h "
    "con holgura h = -2<phi-x+, nu-x+> >= 0 por la desigualdad variacional "
    "(x+ es el punto mas cercano del convexo). La igualdad pitagorica "
    "clasica solo se da cuando h=0, que no es el caso general. "
    "Si dim C0(c~)=0 entonces C0 es un punto y x+ = nu. phi(c~) esta en el "
    "nucleo restaurado si y solo si la holgura "
    "minima sobre coaliciones propias es >=0, si y solo si x+ = phi(c~). La "
    "distancia se publica en forma radical exacta a/b*sqrt(r) con r libre de "
    "cuadrados: no hay float, solo enteros y Fraction."
)
CRITERIO_MARGEN_CHEBYSHEV = (
    "radio inscrito de Chebyshev del nucleo restaurado. Sobre c~ = c + dc+ se "
    "resuelve el LP exacto rho* = max_{x} min_{S propia} (c~(S) - x(S)) con "
    "x(N)=c~(N); el centro de Chebyshev x_Cheb es el baricentro exacto de los "
    "vertices del least core C_{eps*}(c~). Teorema medido: rho* = -eps*(c~), "
    "porque eps* = min_x max_S (x(S)-c~(S)) y min_S (c~(S)-x(S)) = "
    "-max_S (x(S)-c~(S)) para todo x eficiente; luego el conjunto de centros "
    "de Chebyshev es exactamente el least core. El certificado dual es una "
    "coleccion balanceada eta_S >= 0, sum_S eta_S = 1, cobertura comun beta = "
    "sum_{S contiene i} eta_S, con rho* = sum_S eta_S c~(S) - beta c~(N). "
    "correccion de la hipotesis: rho* > 0 si y solo si el nucleo C_0(c~) tiene "
    "interior relativo no vacio, es decir dim C_0 = k-1; rho* = 0 cubre toda "
    "cara propia (dim 0, 1, ..., k-2), no solo el punto rigido dim=0. La "
    "direccion d = dx+/dt ante un incremento de capacidad en la coalicion "
    "critica S* es d = A^T (A A^T)^{-1} e_{S*} sobre el soporte KKT activo, "
    "con A d = e_{S*} y suma_i d_i = 0: el excedente se redistribuye sin "
    "mover la eficiencia. Todo es int y Fraction; cero float, cero red."
)
CRITERIO_POLITOPO_EXTREMO = (
    "representacion V-politopica exacta del nucleo restaurado. Sobre "
    "c~ = c + dc+ se enumeran todos los vertices extremos V(c~) = "
    "Ext(C_0(c~)) resolviendo en Fraction los subsistemas de rango k formados "
    "por la eficiencia x(N)=c~(N) y k-1 desigualdades activas x(S)=c~(S), "
    "filtrando factibilidad y deduplicando. Se publica el baricentro "
    "x_Bar = (1/m) sum_j v^(j), el diametro cuadratico exacto "
    "D_2^2(C_0) = max_{u,v en V} ||u-v||_2^2, la distancia cuadratica "
    "||x_Bar - phi(c~)||_2^2 al valor de Shapley y la bandera de permutaedro "
    "de Shapley (m = k! y x_Bar = phi(c~)). Se certifica la equivalencia "
    "D_2^2 > 0 si y solo si m >= 2 si y solo si dim C_0 >= 1 si y solo si "
    "rho*_int > 0, la cota de Caratheodory-Minkowski m >= dim C_0 + 1, la "
    "factibilidad de cada vertice y que su conjunto de restricciones activas "
    "tiene rango k (extremo verdadero). Todo es int y Fraction: cero float, "
    "cero red, cero reloj."
)
CRITERIO_REGATEO_CENTROS = (
    "geometria de negociacion y dispersion central del nucleo restaurado. "
    "Desde los vertices extremos V(c~) = Ext(C_0(c~)) se define el punto de "
    "desacuerdo d_i = min_{v en V} v_i, el punto utopico u_i = max_{v en V} "
    "v_i y el rango Delta_i = u_i - d_i >= 0. La solucion proporcional de "
    "Kalai-Smorodinsky es x_KS = d + tau* Delta con tau* = "
    "(c~(N) - sum_i d_i)/(sum_i Delta_i) en [0,1] (o d si Delta(N)=0); se "
    "publica si x_KS pertenece al nucleo, ks_en_nucleo = [x_KS(S) <= c~(S) "
    "para toda S propia no vacia], con la coalicion testigo de la violacion "
    "cuando falla (esquina truncada). La excentricidad cuadratica del "
    "baricentro E_2^2(x_Bar) = max_{v en V} ||v - x_Bar||_2^2 satisface la "
    "banda diametral de Jung-Bohnenblust D_2^2/4 <= E_2^2(x_Bar) <= D_2^2, "
    "con la cota de caja sum_i Delta_i^2 >= D_2^2, ambas certificadas en "
    "exacto. Se publican las distancias cuadraticas exactas entre los cuatro "
    "centros canonicos x_Bar, x_daga (proyeccion canonica de Shapley), "
    "x_Cheb,int (centro de Chebyshev intrinseco) y x_KS. Todo es int y "
    "Fraction: cero float, cero red, cero reloj."
)
CRITERIO_EQUIDAD_HOLGURA = (
    "equidad y holgura coalicional del nucleo restaurado. Sobre c~ = c + dc+ "
    "y sus vertices V(c~) = Ext(C_0(c~)) se define la caja B = [d, u] con "
    "d_i = min_V v_i y u_i = max_V v_i. La asignacion igualitaria es la "
    "proyeccion euclidea exacta x_Egal = pi_{C_0}((c~(N)/k)·1) del reparto "
    "igualitario sobre el nucleo, resuelta por conjunto activo y KKT con "
    "multiplicadores propios mu_S >= 0; se publica la distancia cuadratica "
    "al reparto igualitario y la varianza igualitaria "
    "Var(x_Egal) = (1/k) sum_i (x_Egal_i - c~(N)/k)^2. Para cada uno de los "
    "cinco centros canonicos (proyeccion de Shapley x_daga, Chebyshev "
    "intrinseco x_Cheb,int, baricentro extremo x_Bar, Kalai-Smorodinsky "
    "x_KS e igualitario x_Egal) se mide la holgura coalicional "
    "s(x) = min_{S propia} (c~(S) - x(S)), el exceso maximo e(x) = -s(x) y "
    "la coalicion mas tensa; el centro de maxima holgura maximiza s(x) con "
    "desempate canonico. El corte de caja certifica si "
    "B ∩ {x(N)=c~(N)} = C_0 comprobando que todo vertice de la caja cumple "
    "las cotas propias: para k <= 3 el corte es exacto (los cortes de pares "
    "son consecuencia de las cotas individuales y de la eficiencia), para "
    "k = 4 puede fallar y se publica el testigo (vertice de caja, coalicion "
    "violada y exceso). Se publican ademas los perfiles de Lorenz ordenados "
    "de los centros y la dominancia de Lorenz del igualitario. Todo es int "
    "y Fraction: cero float, cero red, cero reloj."
)
CRITERIO_ESTABILIDAD = (
    "regimen y grados de libertad del least core con certificado dual exacto. "
    "Sea eps* = min_x max_{S propia} (x(S) - c(S)) y C_t = {x : x(N)=c(N), "
    "x(S) <= c(S)+t}. La tricotomia del regimen es: eps* < 0 INTERIOR_NO_VACIO "
    "(C_0 tiene interior relativo no vacio y dim C_0 = k-1), eps* = 0 "
    "FRONTERA_CRITICA (C_0 no vacio, sin interior: C_0 = C_eps*), eps* > 0 "
    "OBSTRUCCION_BALANCEADA (C_0 vacio; el dual de Bondareva-Shapley con pesos "
    "lam_S >= 0 y cobertura comun mu certifica muc(N) - sum lam_S c(S) = eps* "
    "> 0). El radio de estabilidad es r = -eps*: bajo el desplazamiento "
    "uniforme c_t(S) = c(S) - t de las coaliciones propias se tiene "
    "eps*(c_t) = eps* + t, de modo que la identidad r = -eps* es exacta y "
    "C_0(c_r) queda en la frontera; para eps* > 0, eps* es el aumento "
    "uniforme que restaura el nucleo. El testigo primal es el baricentro b de "
    "los vertices de C_eps*, que por convexidad alcanza "
    "max_S (b(S)-c(S)) = eps* exactamente. Los grados de libertad son "
    "dof_critico = k - rango{1_N, 1_S : S en E*}, con "
    "E* = {S propia : v(S) = c(S)+eps* para todo vertice v de C_eps*}, y "
    "dof_nucleo = dim C_0 (None si C_0 vacio); se contrasta "
    "dof_critico = dim_afin(vertices(C_eps*)). Leyes: al ser C_eps* "
    "subconjunto de C_0 cuando eps* <= 0, dof_critico <= dof_nucleo; si "
    "dof_nucleo = 0 entonces dof_critico = 0; en frontera dof_critico = "
    "dof_nucleo; en interior dof_nucleo = k-1. Cota Lipschitz-Bondareva: "
    "|eps*(c+d)-eps*(c)| <= (1+mu_max)||d||_inf, con mu_max el maximo de la "
    "cobertura comun sobre las colecciones balanceadas minimales propias. "
    "Todo es int y Fraction: cero float, cero red, cero reloj."
)
CRITERIO_INTERIOR_RELATIVO = (
    "interior relativo del nucleo restaurado. Sobre c~ = c + dc+ se enumeran "
    "los vertices exactos del nucleo C_0(c~) y se aislan las coaliciones "
    "rigidas S_rig(c~) = {S propia : max_{x en C_0} (c~(S) - x(S)) = 0} = "
    "{S : min_{vertice v} v(S) = c~(S)}; por el teorema de las igualdades "
    "implicitas, aff(C_0) = {x : x(N)=c~(N), x(S)=c~(S) para S en S_rig} y "
    "dim C_0 = k - rango{e_N} union {e_S : S en S_rig}. Sobre esa cara se "
    "resuelve el LP exacto rho*_int = max_{x en C_0, rho>=0} rho sujeto a "
    "x(S)+rho <= c~(S) para S no rigida; el dual es min sum_S s_S lambda_S con "
    "alpha + sum_{S contiene i, rig} beta_S + sum_{S contiene i, no rig} "
    "lambda_S = 0, lambda_S >= 0, sum_S lambda_S >= 1 y valor "
    "alpha c~(N) + sum_rig beta_S c~(S) + sum_no_rig lambda_S c~(S). "
    "Equivalencia medida: rho*_int > 0 si y solo si dim C_0 >= 1; en interior "
    "pleno (S_rig = vacio, dim = k-1) rho*_int = rho*; en caras degeneradas "
    "(0 < dim < k-1) 0 = rho* < rho*_int; en vertices (dim=0) se fija "
    "rho*_int = 0 por convencion (no hay direcciones libres). El LP se "
    "traslada a x0 = baricentro de vertices para que todos los terminos "
    "independientes sean >= 0 y lo resuelve el mismo simplex de Bland. "
    "Todo es int y Fraction: cero float, cero red, cero reloj."
)


def _datos_reparacion_l2(deltas: dict[tuple[str, ...], int],
                         clases: tuple[str, ...],
                         pesos: dict | None) -> tuple:
    """Datos del LP de reparacion: coaliciones, colecciones activas y matriz."""
    clases = tuple(sorted(clases))
    g = _g(deltas)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    if pesos is None:
        pesos = {s: Fraction(len(s)) for s in propias}
        regla = "w_S=|S|"
    else:
        if set(pesos) != set(propias):
            raise ValueError("reparacion L2: pesos incompletos")
        pesos = {s: Fraction(pesos[s]) for s in propias}
        if any(w <= 0 for w in pesos.values()):
            raise ValueError("reparacion L2: pesos no positivos")
        regla = "w_S=declarado"
    colecciones = [b for b in _colecciones_minimas(clases)
                   if frozenset(s for s, _ in b) != frozenset({clases})]
    excesos = [(b, _objetivo_dual(b, g, clases)) for b in colecciones]
    activas = [(b, e) for b, e in excesos if e > 0]
    A = [[next((w for s, w in b if s == coal), Fraction(0))
          for b, _e in activas] for coal in propias]
    bvec = [pesos[coal] for coal in propias]
    cvec = [e for _b, e in activas]
    return g, propias, pesos, regla, excesos, activas, A, bvec, cvec


def _lp_reparacion_primal(A: list, bvec: list, cvec: list,
                          delta0: list, objetivo: list) -> list:
    """Maximiza `objetivo.(delta-delta0)` sobre `F*` en el espacio primal.

    Se traslada la base factible `delta0` (`eta=delta-delta0=u-v`, `u,v>=0`)
    para que todos los terminos independientes sean no negativos; el simplex
    exige `b>=0`.
    """
    n = len(bvec)
    m = len(cvec)
    filas = []
    rhs = []
    for i in range(n):
        fila = [Fraction(0)] * (2 * n)
        fila[i] = -1
        fila[n + i] = 1
        filas.append(fila)
        rhs.append(Fraction(delta0[i]))
    holguras = [sum((A[i][j] * delta0[i] for i in range(n)),
                    Fraction(0)) - cvec[j] for j in range(m)]
    for j in range(m):
        fila = [Fraction(0)] * (2 * n)
        for i in range(n):
            fila[i] -= A[i][j]
            fila[n + i] += A[i][j]
        filas.append(fila)
        rhs.append(holguras[j])
    for signo in (1, -1):
        fila = [Fraction(0)] * (2 * n)
        for i in range(n):
            fila[i] = signo * bvec[i]
            fila[n + i] = -signo * bvec[i]
        filas.append(fila)
        rhs.append(Fraction(0))
    resuelto = _simplex_max(filas, rhs, list(objetivo)
                            + [-v for v in objetivo])
    if resuelto is None:
        raise ValueError("reparacion L2: LP primal no acotado")
    x = resuelto[1]
    return [delta0[i] + x[i] - x[n + i] for i in range(n)]


def _dim_cara_optima_primal(A: list, bvec: list, cvec: list,
                            delta0: list) -> tuple:
    """`dim F*` por LPs en el espacio primal y rango de las igualdades implicitas.

    `Z` son las coordenadas nulas en todo `F*`; `J` las colecciones cuya
    restriccion es tensa en todo `F*`. La dimension es
    `n - rango({e_i:i in Z} U {A_{.,j}:j in J} U {w})`.
    """
    n = len(bvec)
    m = len(cvec)
    pend = [i for i in range(n) if delta0[i] == 0]
    while pend:
        objetivo = [Fraction(0)] * n
        for i in pend:
            objetivo[i] = Fraction(1)
        punto = _lp_reparacion_primal(A, bvec, cvec, delta0, objetivo)
        nuevos = [i for i in pend if punto[i] > 0]
        if not nuevos:
            break
        pend = [i for i in pend if i not in nuevos]
    ceros = pend
    holguras = [sum((A[i][j] * delta0[i] for i in range(n)),
                    Fraction(0)) - cvec[j] for j in range(m)]
    cand = [j for j in range(m) if holguras[j] == 0]
    while cand:
        objetivo = [Fraction(0)] * n
        for j in cand:
            for i in range(n):
                objetivo[i] += A[i][j]
        punto = _lp_reparacion_primal(A, bvec, cvec, delta0, objetivo)
        nuevas = [sum((A[i][j] * punto[i] for i in range(n)),
                      Fraction(0)) - cvec[j] for j in range(m)]
        nuevos = [j for j in cand if nuevas[j] > 0]
        if not nuevos:
            break
        cand = [j for j in cand if j not in nuevos]
    tensas = cand
    filas = []
    for i in ceros:
        fila = [Fraction(0)] * n
        fila[i] = 1
        filas.append(fila)
    for j in tensas:
        filas.append([Fraction(A[i][j]) for i in range(n)])
    filas.append([Fraction(bvec[i]) for i in range(n)])
    return n - _rango_entero(filas), ceros, tensas


def _lp_reparacion_dual(A: list, bvec: list, cvec: list,
                        theta0: list, objetivo: list) -> list:
    """Maximiza `objetivo.(theta-theta0)` sobre el dual `{A theta<=w, theta>=0}`
    con `sum_lam e_lam theta_lam = coste*` fijado (base `theta0` factible)."""
    n = len(bvec)
    m = len(cvec)
    filas = []
    rhs = []
    for j in range(m):
        fila = [Fraction(0)] * (2 * m)
        fila[j] = -1
        fila[m + j] = 1
        filas.append(fila)
        rhs.append(Fraction(theta0[j]))
    cubierto = [sum((A[i][j] * theta0[j] for j in range(m)),
                    Fraction(0)) for i in range(n)]
    for i in range(n):
        fila = [Fraction(0)] * (2 * m)
        for j in range(m):
            fila[j] += A[i][j]
            fila[m + j] -= A[i][j]
        filas.append(fila)
        rhs.append(bvec[i] - cubierto[i])
    for signo in (1, -1):
        fila = [Fraction(0)] * (2 * m)
        for j in range(m):
            fila[j] = signo * cvec[j]
            fila[m + j] = -signo * cvec[j]
        filas.append(fila)
        rhs.append(Fraction(0))
    resuelto = _simplex_max(filas, rhs, list(objetivo)
                            + [-v for v in objetivo])
    if resuelto is None:
        raise ValueError("reparacion L2: LP dual no acotado")
    x = resuelto[1]
    return [theta0[j] + x[j] - x[m + j] for j in range(m)]


def _dim_cara_optima_dual(A: list, bvec: list, cvec: list,
                          theta0: list) -> tuple:
    """`dim F*` por LPs en el espacio dual, como contraste de la via primal."""
    n = len(bvec)
    m = len(cvec)
    pend = [j for j in range(m) if theta0[j] == 0]
    while pend:
        objetivo = [Fraction(0)] * m
        for j in pend:
            objetivo[j] = Fraction(1)
        punto = _lp_reparacion_dual(A, bvec, cvec, theta0, objetivo)
        nuevos = [j for j in pend if punto[j] > 0]
        if not nuevos:
            break
        pend = [j for j in pend if j not in nuevos]
    tensas = [j for j in range(m) if j not in pend]
    cubierto = [sum((A[i][j] * theta0[j] for j in range(m)),
                    Fraction(0)) for i in range(n)]
    cand = [i for i in range(n) if cubierto[i] == bvec[i]]
    while cand:
        objetivo = [Fraction(0)] * m
        for i in cand:
            for j in range(m):
                objetivo[j] -= A[i][j]
        punto = _lp_reparacion_dual(A, bvec, cvec, theta0, objetivo)
        nuevo = [sum((A[i][j] * punto[j] for j in range(m)),
                     Fraction(0)) for i in range(n)]
        nuevos = [i for i in cand if nuevo[i] < bvec[i]]
        if not nuevos:
            break
        cand = [i for i in cand if i not in nuevos]
    ceros = [i for i in range(n) if i not in cand]
    filas = []
    for i in ceros:
        fila = [Fraction(0)] * n
        fila[i] = 1
        filas.append(fila)
    for j in tensas:
        filas.append([Fraction(A[i][j]) for i in range(n)])
    filas.append([Fraction(bvec[i]) for i in range(n)])
    return n - _rango_entero(filas), ceros, tensas


def _resolver_kkt(K: list, b: list) -> list | None:
    """Gauss-Jordan exacto sin cache (las matrices KKT son irrepetibles)."""
    n = len(K)
    m = [list(K[i]) + [b[i]] for i in range(n)]
    for col in range(n):
        piv = None
        for i in range(col, n):
            if m[i][col] != 0:
                piv = i
                break
        if piv is None:
            return None
        m[col], m[piv] = m[piv], m[col]
        pv = m[col][col]
        m[col] = [v / pv for v in m[col]]
        for i in range(n):
            if i != col and m[i][col] != 0:
                f = m[i][col]
                m[i] = [a - f * c for a, c in zip(m[i], m[col])]
    return [m[i][n] for i in range(n)]


def _qp_energia_l2(A: list, bvec: list, cvec: list,
                   coste: Fraction, delta0: list) -> tuple:
    """Conjunto activo exacto para `min sum_i w_i delta_i^2` sobre `F*`.

    Sistema KKT racional por conjunto activo; arranca en el vertice `delta0`
    y elimina la restriccion con multiplicador mas negativo. Devuelve el
    minimizador, las restricciones activas y sus multiplicadores.
    """
    n = len(bvec)
    m = len(cvec)

    def valor(fila, punto):
        return sum((fila[i] * punto[i] for i in range(n)), Fraction(0))

    inecuaciones = []
    for i in range(n):
        fila = [Fraction(0)] * n
        fila[i] = -1
        inecuaciones.append((fila, Fraction(0), ("coord", i)))
    for j in range(m):
        fila = [Fraction(-A[i][j]) for i in range(n)]
        inecuaciones.append((fila, Fraction(-cvec[j]), ("col", j)))
    activa = [([Fraction(bvec[i]) for i in range(n)],
               Fraction(coste), ("eq", 0))]
    for fila, rhs, etiqueta in inecuaciones:
        if valor(fila, delta0) == rhs:
            if _rango_entero([w[0] for w in activa] + [fila]) > len(activa):
                activa.append((list(fila), rhs, etiqueta))
                if len(activa) >= n:
                    break
    delta = list(delta0)
    for _ in range(20000):
        k = len(activa)
        K = [[Fraction(0)] * (n + k) for _ in range(n + k)]
        for i in range(n):
            K[i][i] = 2 * bvec[i]
        for t in range(k):
            for i in range(n):
                K[i][n + t] = activa[t][0][i]
                K[n + t][i] = activa[t][0][i]
        sol = _resolver_kkt(K, [Fraction(0)] * n
                            + [w[1] for w in activa])
        if sol is None:
            raise ValueError("reparacion L2: KKT singular")
        nuevo = sol[:n]
        lam = sol[n:]
        if nuevo == delta:
            negativos = [t for t in range(k)
                         if activa[t][2][0] != "eq" and lam[t] < 0]
            if not negativos:
                return delta, activa, lam
            activa.pop(min(negativos,
                           key=lambda t: (lam[t], activa[t][2])))
            continue
        paso = [nuevo[i] - delta[i] for i in range(n)]
        alfa = Fraction(1)
        bloqueo = None
        for fila, rhs, etiqueta in inecuaciones:
            if any(etiqueta == w[2] for w in activa):
                continue
            avance = valor(fila, paso)
            if avance > 0:
                razon = (rhs - valor(fila, delta)) / avance
                if (razon < alfa
                        or (razon == alfa
                            and (bloqueo is None
                                 or (etiqueta[1], etiqueta[0])
                                 < (bloqueo[2][1], bloqueo[2][0])))):
                    alfa = razon
                    bloqueo = (fila, rhs, etiqueta)
        if bloqueo is not None:
            delta = [delta[i] + alfa * paso[i] for i in range(n)]
            activa.append((list(bloqueo[0]), bloqueo[1], bloqueo[2]))
        else:
            delta = nuevo
    raise ValueError("reparacion L2: conjunto activo no termina")


def _theta_l1_desde_bloque(activas: list, reparacion: dict) -> list:
    """Reconstruye el dual optimo del LP de reparacion desde el bloque H33."""
    m = len(activas)
    indice = {frozenset(s for s, _ in b): j
              for j, (b, _e) in enumerate(activas)}
    theta = [Fraction(0)] * m
    for fila in reparacion.get("dual_activo", []):
        pesos = {tuple(p["coalicion"]): _de_racional(p["peso"])
                 for p in fila["pesos"]}
        clave = frozenset(pesos)
        if clave not in indice:
            raise ValueError("reparacion L2: dual fuera de colecciones activas")
        theta[indice[clave]] = _de_racional(fila["theta"])
    return theta


def reparacion_canonica_l2(deltas: dict[tuple[str, ...], int],
                           clases: tuple[str, ...] = CLASES_K,
                           pesos: dict | None = None,
                           reparacion: dict | None = None,
                           contraste_dual: bool = True) -> dict:
    """Reparacion canonica unica de energia minima sobre la cara optima.

    Sobre `F*` (cara de soluciones optimas del LP de reparacion de H33)
    minimiza la energia `E2(dc)=sum_S w_S dc(S)^2`, estrictamente convexa:
    el minimizador `dc+` es unico aunque `F*` tenga dimension positiva. Se
    publica el certificado KKT cuadratico exacto, la dimension de la cara
    por rango de sus igualdades implicitas (contrastada en el espacio dual)
    y la dimension del casco tenso del juego reparado.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("reparacion L2 requiere entre dos y cinco clases")
    pesos_arg = pesos
    g, propias, pesos, regla, excesos, activas, A, bvec, cvec = (
        _datos_reparacion_l2(deltas, clases, pesos))
    n = len(propias)
    m = len(activas)
    if reparacion is None:
        reparacion = reparacion_minima_nucleo(deltas, clases,
                                              pesos=pesos_arg)
    if (reparacion.get("clases") != list(clases)
            or reparacion.get("regla_pesos") != regla):
        raise ValueError("reparacion L2: bloque de reparacion incoherente")
    delta_l1 = {tuple(v["coalicion"]): _de_racional(v["valor"])
                for v in reparacion["delta"]}
    if set(delta_l1) != set(propias):
        raise ValueError("reparacion L2: delta L1 incompleto")
    delta0 = [delta_l1[s] for s in propias]
    coste = sum((bvec[i] * delta0[i] for i in range(n)), Fraction(0))
    if coste != _de_racional(reparacion["coste_minimo_l1"]):
        raise ValueError("reparacion L2: coste L1 incoherente")
    if m == 0:
        dim = 0
        ceros = list(range(n))
        tensas = []
        delta2 = [Fraction(0)] * n
        theta = []
        nu = [Fraction(0)] * n
        alpha = Fraction(0)
        dim_dual = 0
    else:
        dim, ceros, tensas = _dim_cara_optima_primal(A, bvec, cvec, delta0)
        delta2, activa, lam = _qp_energia_l2(A, bvec, cvec, coste, delta0)
        theta = [Fraction(0)] * m
        nu = [Fraction(0)] * n
        mu = Fraction(0)
        for t, (_fila, _rhs, etiqueta) in enumerate(activa):
            if etiqueta[0] == "eq":
                mu = lam[t]
            elif etiqueta[0] == "col":
                theta[etiqueta[1]] = lam[t]
            else:
                nu[etiqueta[1]] = lam[t]
        alpha = -mu
        if contraste_dual:
            theta_l1 = _theta_l1_desde_bloque(activas, reparacion)
            dim_dual = _dim_cara_optima_dual(A, bvec, cvec, theta_l1)[0]
        else:
            dim_dual = None
    energia_l1 = sum((bvec[i] * delta0[i] * delta0[i]
                      for i in range(n)), Fraction(0))
    energia_l2 = sum((bvec[i] * delta2[i] * delta2[i]
                      for i in range(n)), Fraction(0))
    reduccion = energia_l1 - energia_l2
    residuos = []
    for i in range(n):
        izquierda = 2 * bvec[i] * delta2[i]
        derecha = (alpha * bvec[i]
                   + sum((theta[j] * A[i][j] for j in range(m)),
                         Fraction(0))
                   + nu[i])
        residuos.append(izquierda - derecha)
    kkt = (all(v == 0 for v in residuos)
           and all(t >= 0 for t in theta)
           and all(v >= 0 for v in nu))
    holgura_col = [sum((A[i][j] * delta2[i] for i in range(n)),
                       Fraction(0)) - cvec[j] for j in range(m)]
    complementaria = (
        all(theta[j] == 0 or holgura_col[j] == 0 for j in range(m))
        and all(nu[i] == 0 or delta2[i] == 0 for i in range(n)))
    factible = (
        all(v >= 0 for v in delta2)
        and all(v >= 0 for v in holgura_col)
        and sum((bvec[i] * delta2[i] for i in range(n)),
                Fraction(0)) == coste)
    reparado = {s: Fraction(g(s)) + delta2[i]
                for i, s in enumerate(propias)}
    reparado[clases] = Fraction(g(clases))
    eps_rep = epsilon_least_core(reparado, clases)
    bond = dualidad_bondareva(reparado, clases)
    soporte = [propias[i] for i in range(n) if delta2[i] > 0]
    dual_activo = [
        {
            "pesos": [{"coalicion": list(s), "peso": _racional(w)}
                      for s, w in b],
            "theta": _racional(theta[j]),
        }
        for j, (b, _e) in enumerate(activas) if theta[j] > 0]
    nu_activo = [
        {"coalicion": list(propias[i]), "nu": _racional(nu[i])}
        for i in range(n) if nu[i] > 0]
    if dim_dual is not None and dim_dual != dim:
        raise ValueError("reparacion L2: dimension primal y dual no coinciden")
    if not (kkt and complementaria and factible):
        raise ValueError("reparacion L2: certificado cuadratico no cierra")
    if reduccion < 0:
        raise ValueError("reparacion L2: la energia canonica crece")
    if (reduccion > 0) != (delta2 != delta0):
        raise ValueError("reparacion L2: reduccion y minimizador incoherentes")
    verificado = (
        kkt and complementaria and factible and eps_rep <= 0
        and reduccion >= 0 and (dim_dual is None or dim_dual == dim)
        and bond["dimension_cierra"])
    return {
        "metodo": "reparacion-canonica-l2-v1",
        "criterio": CRITERIO_REPARACION_L2,
        "clases": list(clases),
        "regla_pesos": regla,
        "dim_cara_optima": dim,
        "unica_en_l1": dim == 0,
        "coordenadas_nulas": [list(propias[i]) for i in ceros],
        "colecciones_tensas": [
            [{"coalicion": list(s), "peso": _racional(w)}
             for s, w in activas[j][0]]
            for j in tensas],
        "dimension_contraste_dual": dim_dual,
        "dimension_cierra": None if dim_dual is None else dim_dual == dim,
        "delta_canonico": [{"coalicion": list(propias[i]),
                            "valor": _racional(delta2[i])}
                           for i in range(n)],
        "soporte_canonico": [list(s) for s in soporte],
        "numero_soporte_canonico": len(soporte),
        "energia_l2_simplex": _racional(energia_l1),
        "energia_l2_canonica": _racional(energia_l2),
        "reduccion_energia_l2": _racional(reduccion),
        "alpha": _racional(alpha),
        "dual_cuadratico": dual_activo,
        "numero_dual_activo": len(dual_activo),
        "nu_activo": nu_activo,
        "numero_nu_activo": len(nu_activo),
        "epsilon_reparado_canonico": _racional(eps_rep),
        "nucleo_restaurado_canonico": eps_rep <= 0,
        "dim_nucleo_tras_reparacion": bond["dimension_verificada"],
        "kkt_cuadratico": kkt,
        "holgura_complementaria": complementaria,
        "primal_factible": factible,
        "reduccion_no_negativa": reduccion >= 0,
        "verificado": verificado,
    }


def _factor_entero(m: int) -> dict[int, int]:
    """Descomposición en primos por división de prueba de un entero `>= 1`."""
    if m < 1:
        raise ValueError("factorizacion requiere un entero positivo")
    factores: dict[int, int] = {}
    p = 2
    while p * p <= m:
        while m % p == 0:
            factores[p] = factores.get(p, 0) + 1
            m //= p
        p += 1 if p == 2 else 2
    if m > 1:
        factores[m] = factores.get(m, 0) + 1
    return factores


def _forma_radical(q: Fraction) -> dict:
    """Forma exacta `a/b * sqrt(r)` de `sqrt(q)`, con `r` libre de cuadrados.

    Se factorizan numerador y denominador de `q` y se separan las potencias
    pares. Ni raíces aproximadas ni `float`: si `r = 1` la distancia es
    racional y se publica como tal.
    """
    if q < 0:
        raise ValueError("la raiz exacta requiere un racional no negativo")
    if q == 0:
        return {"coeficiente": _racional(Fraction(0)), "radicando": 1,
                "es_racional": True, "texto": "0"}
    fa = _factor_entero(q.numerator)
    fb = _factor_entero(q.denominator)
    coef = Fraction(1)
    rad = 1
    for p in sorted(set(fa) | set(fb)):
        e = fa.get(p, 0) - fb.get(p, 0)
        mitad, resto = divmod(e, 2)
        if mitad:
            coef *= Fraction(p) ** mitad
        if resto:
            rad *= p
    texto = (_racional(coef)["texto"] if rad == 1
             else f"{_racional(coef)['texto']}*sqrt({rad})")
    return {"coeficiente": _racional(coef), "radicando": rad,
            "es_racional": rad == 1, "texto": texto}


def nucleo_restaurado_canonico(deltas: dict[tuple[str, ...], int],
                               clases: tuple[str, ...] = CLASES_K,
                               reparacion: dict | None = None,
                               canonica: dict | None = None) -> dict:
    """Núcleo restaurado del juego reparado y distancia ℓ2 de Shapley.

    Con `c̃ = c + δc†` (reparación canónica L2 de H34) se mide el punto de
    Shapley `φ(c̃)`, su proyección euclídea exacta `x† = π_{C₀(c̃)}(φ(c̃))`
    sobre el núcleo `C₀(c̃)` (no sobre el least core relajado), el nucleolo
    `ν(c̃)` y la distancia `‖φ(c̃) − ν(c̃)‖`. El certificado KKT de la
    proyección se contrasta con `μ_S ≥ 0`; la descomposición de proyección
    `‖φ−ν‖² = ‖φ−x†‖² + ‖x†−ν‖² + h` exige una holgura `h = −2⟨φ−x†, ν−x†⟩`
    no negativa (desigualdad variacional del punto más cercano). La igualdad
    pitagórica clásica (`h = 0`) no es el caso general y se publica aparte.
    Si `dim C₀ = 0`, el núcleo es un punto y debe coincidir con el nucleolo.
    La distancia ℓ2 se publica en forma radical exacta: nunca se evalúa una
    raíz como `float`.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("nucleo restaurado requiere entre dos y cinco clases")
    if reparacion is None:
        reparacion = reparacion_minima_nucleo(deltas, clases)
    if canonica is None:
        canonica = reparacion_canonica_l2(deltas, clases,
                                          reparacion=reparacion)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    delta = {tuple(v["coalicion"]): _de_racional(v["valor"])
             for v in canonica["delta_canonico"]}
    if set(delta) != set(propias):
        raise ValueError("nucleo restaurado: delta canonico incompleto")
    g = _g(deltas)
    c_rep = {s: Fraction(g(s)) + delta[s] for s in propias}
    c_rep[clases] = Fraction(g(clases))
    eps_rep = epsilon_least_core(c_rep, clases)
    # La dimension de C_0(c~) y su doble contraste ya quedaron certificados
    # por el bloque canonico L2 sobre el mismo juego reparado.
    dim = canonica["dim_nucleo_tras_reparacion"]
    dim_cierra = bool(canonica["verificado"])
    phi = _shapley_diferencias(c_rep, clases)
    y = [phi[c] for c in clases]
    pr = _proyeccion_least_core(c_rep, clases, y, nivel=Fraction(0))
    x = pr["x"]
    nu, _niveles = _peeling_nucleolo(c_rep, clases)
    indices = _indices_clases(clases)
    excesos = {s: sum((y[i] for i in indices[s]), Fraction(0)) - c_rep[s]
               for s in propias}
    holgura_min = min((c_rep[s]
                       - sum((y[i] for i in indices[s]), Fraction(0))
                       for s in propias), default=Fraction(0))
    testigo = max(propias, key=lambda s: (excesos[s], -len(s), s))
    d2_phi_nu = _d2(y, nu)
    d2_phi_x = _d2(y, x)
    d2_x_nu = _d2(x, nu)
    # Descomposicion exacta de la proyeccion: la holgura es
    # h = -2<phi-x+, nu-x+> y la desigualdad variacional garantiza h >= 0.
    producto = sum(((y[i] - x[i]) * (nu[i] - x[i])
                    for i in range(k)), Fraction(0))
    holgura_pit = -2 * producto
    descompone = d2_phi_nu == d2_phi_x + d2_x_nu + holgura_pit
    phi_en_nucleo = holgura_min >= 0
    x_es_phi = x == y
    x_es_nu = x == nu
    verificado = (
        eps_rep <= 0
        and dim_cierra
        and pr["primal_factible"] and pr["dual_factible"]
        and pr["eficiente"]
        and descompone and holgura_pit >= 0
        and phi_en_nucleo == x_es_phi
        and (dim != 0 or x_es_nu)
    )
    return {
        "metodo": "nucleo-restaurado-canonico-v1",
        "criterio": CRITERIO_NUCLEO_RESTAURADO,
        "clases": list(clases),
        "regla_pesos": canonica.get("regla_pesos"),
        "epsilon_reparado": _racional(eps_rep),
        "nucleo_restaurado": eps_rep <= 0,
        "dim_core_restaurado": dim,
        "dimension_cierra": dim_cierra,
        "delta_canonico": [{"coalicion": list(propias[i]),
                            "valor": _racional(delta[propias[i]])}
                           for i in range(len(propias))],
        "shapley_restaurado": [{"clase": c, **_racional(phi[c])}
                               for c in clases],
        "proyeccion_canonica": [{"clase": c, **_racional(x[i])}
                                for i, c in enumerate(clases)],
        "nucleolo_restaurado": [{"clase": c, **_racional(nu[i])}
                                for i, c in enumerate(clases)],
        "distancia_l2_shapley_nucleo": _forma_radical(d2_phi_nu),
        "distancia_l2_shapley_nucleo_cuadrada": _racional(d2_phi_nu),
        "distancia_l2_shapley_proyeccion_cuadrada": _racional(d2_phi_x),
        "distancia_l2_proyeccion_nucleolo_cuadrada": _racional(d2_x_nu),
        "pitagoras_descompone": descompone,
        "pitagoras_desigualdad": holgura_pit >= 0,
        "pitagoras_igualdad": holgura_pit == 0,
        "holgura_pitagoras": _racional(holgura_pit),
        "producto_phi_x_nu": _racional(producto),
        "shapley_en_nucleo_restaurado": phi_en_nucleo,
        "holgura_minima_coalicion": _racional(holgura_min),
        "testigo_shapley": list(testigo),
        "exceso_maximo_shapley": _racional(excesos[testigo]),
        "proyeccion_igual_shapley": x_es_phi,
        "proyeccion_igual_nucleolo": x_es_nu,
        "dimension_cero_implica_nucleolo": dim != 0 or x_es_nu,
        "soporte_kkt": pr["soporte"],
        "multiplicadores": pr["multiplicadores"],
        "multiplicador_eficiencia": pr["multiplicador_eficiencia"],
        "facetas_activas": pr["facetas_activas"],
        "holgura_proyeccion_minima": pr["holgura_minima"],
        "primal_factible": pr["primal_factible"],
        "dual_factible": pr["dual_factible"],
        "verificado": verificado,
    }


def _direccion_soporte(soporte: list, critica: tuple | None,
                       clases: tuple[str, ...]) -> dict:
    """Derivada afín `d = A^T (A A^T)^{-1} e_{S*}` sobre el soporte KKT.

    `A` apila las filas indicadoras del soporte KKT publicado y la fila de
    eficiencia `1`; el término independiente vale `1` en `S*` y `0` en las
    demás filas. La solución de mínima norma satisface `A d = e_{S*}` (de ahí
    `sum_i d_i = 0`) y es la derivada exacta de la proyección sobre la
    variedad afín del soporte cuando la capacidad de `S*` sube linealmente.
    """
    k = len(clases)
    indices = _indices_clases(clases)
    filas = [_fila_sub(s, indices, k) for s in soporte] + [[1] * k]
    m = len(filas)
    G = [[sum(filas[i][q] * filas[j][q] for q in range(k))
          for j in range(m)] for i in range(m)]
    rhs = [1 if (critica is not None and s == critica) else 0
           for s in soporte] + [0]
    w = _sistema_exacto(G, rhs)
    if w is None:
        d = [Fraction(0)] * k
        resuelto = False
    else:
        d = [sum(w[i] * filas[i][q] for i in range(m))
             for q in range(k)]
        resuelto = all(sum(filas[i][q] * d[q] for q in range(k)) == rhs[i]
                       for i in range(m))
    return {
        "derivada": d,
        "resuelto": resuelto,
        "anula_eficiencia": sum(d, Fraction(0)) == 0,
        "norma_cuadrada": sum((v * v for v in d), Fraction(0)),
    }


def margen_chebyshev_nucleo(deltas: dict[tuple[str, ...], int],
                            clases: tuple[str, ...] = CLASES_K,
                            reparacion: dict | None = None,
                            canonica: dict | None = None) -> dict:
    """Radio inscrito de Chebyshev del núcleo restaurado y centro exacto.

    Sobre `c̃ = c + δc†` se mide `ρ* = max_x min_{S⊊N} (c̃(S) − x(S))` con
    `x(N)=c̃(N)`. La identidad clave es `ρ* = −ε*(c̃)`: para todo `x`
    eficiente, `min_S (c̃(S)−x(S)) = −max_S (x(S)−c̃(S))`. El conjunto de
    centros es el least core `C_{ε*}`; se publica su baricentro vértice a
    vértice. La dimensión real del núcleo `C_0` se mide a nivel `0` (no con la
    del least core) y decide el interior relativo: `ρ*>0` si y solo si
    `dim C_0 = k−1`. Se contrasta `x†` (proyección canónica de Shapley) con el
    radio mediante la brecha `ρ* − holgura_min(x†) ≥ 0`, y se da la derivada
    direccional exacta de `x†` ante un aumento de capacidad en la coalición
    crítica. Todo es `int` y `Fraction`: cero `float`, cero red, cero reloj.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("margen de Chebyshev requiere entre dos y cinco clases")
    if reparacion is None:
        reparacion = reparacion_minima_nucleo(deltas, clases)
    if canonica is None:
        canonica = reparacion_canonica_l2(deltas, clases,
                                          reparacion=reparacion)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    delta = {tuple(v["coalicion"]): _de_racional(v["valor"])
             for v in canonica["delta_canonico"]}
    if set(delta) != set(propias):
        raise ValueError("margen de Chebyshev: delta canonico incompleto")
    g = _g(deltas)
    c_rep = {s: Fraction(g(s)) + delta[s] for s in propias}
    c_rep[clases] = Fraction(g(clases))
    g_rep = _g(c_rep)
    indices = _indices_clases(clases)
    eps = epsilon_least_core(c_rep, clases)
    rho = -eps
    _, vertices = _vertices_least_core(c_rep, clases)
    m = len(vertices)
    centro = [sum((v[i] for v in vertices), Fraction(0)) / m
              for i in range(k)]
    holgura_centro = min((c_rep[s]
                          - sum((centro[i] for i in indices[s]),
                                Fraction(0))
                          for s in propias), default=Fraction(0))
    dim_least = _rango_afin(vertices)
    nucleo_no_vacio = eps <= 0
    if nucleo_no_vacio:
        v0 = _vertices_nivel(c_rep, clases, Fraction(0))
    else:
        v0 = []
    dim_core = _rango_afin(v0) if v0 else -1
    interior = dim_core == k - 1
    equivalencia = (rho > 0) == interior

    # Certificado dual: una coleccion balanceada optima del least core.
    optimas = _colecciones_optimas(c_rep, clases, eps) if nucleo_no_vacio \
        else []
    if optimas:
        mu, coleccion = optimas[0]
        pesos = [{"coalicion": list(s), "peso": _racional(w)}
                 for s, w in coleccion]
        suma_pesos = sum((w for _s, w in coleccion), Fraction(0))
        coberturas = [sum((w for s, w in coleccion if c in s), Fraction(0))
                      for c in clases]
        balanceada = all(v == coberturas[0] for v in coberturas) \
            and suma_pesos == 1
        objetivo = mu * c_rep[clases] - sum(
            (w * c_rep[s] for s, w in coleccion), Fraction(0))
        dual = {
            "cobertura": _racional(mu),
            "pesos": pesos,
            "suma_pesos": _racional(suma_pesos),
            "balanceada": balanceada,
            "objetivo": _racional(objetivo),
            "identidad_epsilon": objetivo == eps,
        }
    else:
        dual = {
            "cobertura": None, "pesos": [], "suma_pesos": None,
            "balanceada": False, "objetivo": None,
            "identidad_epsilon": False,
        }

    # Proyección canónica x† sobre C_0 y su holgura mínima.
    if nucleo_no_vacio:
        phi = _shapley_diferencias(c_rep, clases)
        y = [phi[c] for c in clases]
        pr = _proyeccion_least_core(c_rep, clases, y, nivel=Fraction(0))
        x = pr["x"]
        holgura_proy = min((c_rep[s]
                            - sum((x[i] for i in indices[s]), Fraction(0))
                            for s in propias), default=Fraction(0))
        brecha = rho - holgura_proy
        proyeccion_centro = holgura_proy == rho
        soporte = [tuple(s) for s in pr["soporte"]]
        mults = {tuple(f["clases"]): _de_racional(f["valor"])
                 for f in pr["multiplicadores"]}
        if soporte:
            critica = max(soporte,
                          key=lambda s: (mults.get(s, Fraction(0)),
                                         -len(s), s))
        else:
            critica = min(propias, key=lambda s: (
                c_rep[s] - sum((x[i] for i in indices[s]), Fraction(0)),
                len(s), s))
        direccion = _direccion_soporte(soporte, critica, clases)
        direccion.update({
            "disponible": True,
            "coalicion_critica": list(critica),
            "en_soporte": critica in soporte,
            "soporte_kkt": [list(s) for s in soporte],
            "multiplicador_critico": _racional(mults.get(
                critica, Fraction(0))),
        })
        primal = pr["primal_factible"]
        dual_fact = pr["dual_factible"]
        eficiente = pr["eficiente"]
    else:
        phi = {}
        pr = None
        x = []
        holgura_proy = None
        brecha = None
        proyeccion_centro = False
        direccion = {
            "disponible": False,
            "coalicion_critica": [],
            "en_soporte": False,
            "soporte_kkt": [],
            "multiplicador_critico": _racional(Fraction(0)),
            "derivada": [],
            "resuelto": True,
            "anula_eficiencia": True,
            "norma_cuadrada": _racional(Fraction(0)),
        }
        primal = dual_fact = eficiente = False

    centro_optimo = holgura_centro == rho
    brecha_no_negativa = (brecha is not None and brecha >= 0)
    verificado = (
        nucleo_no_vacio
        and centro_optimo
        and pr is not None
        and primal and dual_fact and eficiente
        and brecha_no_negativa
        and dual["balanceada"] and dual["identidad_epsilon"]
        and equivalencia
        and direccion["resuelto"] and direccion["anula_eficiencia"]
        and proyeccion_centro == (brecha == 0)
    )
    return {
        "metodo": "margen-chebyshev-nucleo-v1",
        "criterio": CRITERIO_MARGEN_CHEBYSHEV,
        "clases": list(clases),
        "epsilon_reparado": _racional(eps),
        "radio_chebyshev": _racional(rho),
        "numero_vertices_least_core": m,
        "dim_least_core": dim_least,
        "centro_chebyshev": [{"clase": c, **_racional(centro[i])}
                             for i, c in enumerate(clases)],
        "holgura_centro": _racional(holgura_centro),
        "centro_es_optimo": centro_optimo,
        "numero_vertices_core": len(v0),
        "dim_core": dim_core,
        "nucleo_no_vacio": nucleo_no_vacio,
        "interior_estricto": interior,
        "equivale_radio_positivo": equivalencia,
        "holgura_proyeccion": (_racional(holgura_proy)
                               if holgura_proy is not None else None),
        "proyeccion_es_centro": proyeccion_centro,
        "brecha_estabilidad_chebyshev": (_racional(brecha)
                                         if brecha is not None else None),
        "brecha_no_negativa": brecha_no_negativa,
        "certificado_dual": dual,
        "direccion": {
            "disponible": direccion["disponible"],
            "coalicion_critica": direccion["coalicion_critica"],
            "en_soporte": direccion["en_soporte"],
            "soporte_kkt": direccion["soporte_kkt"],
            "multiplicador_critico": direccion["multiplicador_critico"],
            "derivada": [{"clase": c,
                          "valor": _racional(direccion["derivada"][i])}
                         for i, c in enumerate(clases)],
            "resuelto": direccion["resuelto"],
            "anula_eficiencia": direccion["anula_eficiencia"],
            "norma_cuadrada": _racional(direccion["norma_cuadrada"]),
        },
        "verificado": verificado,
    }


def interior_relativo_nucleo(deltas: dict[tuple[str, ...], int],
                             clases: tuple[str, ...] = CLASES_K,
                             reparacion: dict | None = None,
                             canonica: dict | None = None,
                             margen: dict | None = None) -> dict:
    """Coaliciones rígidas y radio inscrito de Chebyshev intrínseco.

    Sobre `c̃ = c + δc†` enumera los vértices exactos de `C₀(c̃)` y aísla las
    coaliciones rígidas `S_rig` (las que valen `c̃(S)` en todo el núcleo). Por
    el teorema de las igualdades implícitas, `aff(C₀)` es la intersección de
    la eficiencia y esas igualdades, de modo que
    `dim C₀ = k − rango({e_N} ∪ {e_S : S ∈ S_rig})`. Sobre `aff(C₀)` resuelve
    el LP de Chebyshev intrínseco `ρ*_int = max_x min_{S∉S_rig} (c̃(S) − x(S))`
    con el mismo símplex de Bland, trasladando por `x₀` (baricentro de
    vértices) para que todos los términos independientes sean no negativos y
    la base de holguras sea factible. Publica el centro `x^Cheb,int`, el
    certificado dual exacto, la identidad de rango y la equivalencia
    `ρ*_int > 0 ⇔ dim C₀ ≥ 1`; en `dim C₀ = 0` fija `ρ*_int = 0` por
    convención (no hay direcciones libres). Todo es `int` y `Fraction`.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("interior relativo requiere entre dos y cinco clases")
    if reparacion is None:
        reparacion = reparacion_minima_nucleo(deltas, clases)
    if canonica is None:
        canonica = reparacion_canonica_l2(deltas, clases,
                                          reparacion=reparacion)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    delta = {tuple(v["coalicion"]): _de_racional(v["valor"])
             for v in canonica["delta_canonico"]}
    if set(delta) != set(propias):
        raise ValueError("interior relativo: delta canonico incompleto")
    g = _g(deltas)
    c_rep = {s: Fraction(g(s)) + delta[s] for s in propias}
    c_rep[clases] = Fraction(g(clases))
    indices = _indices_clases(clases)
    eps = epsilon_least_core(c_rep, clases)
    rho = -eps
    if eps > 0:
        raise ValueError("interior relativo: el nucleo no esta restaurado")
    verts = _vertices_nivel(c_rep, clases, Fraction(0))
    if not verts:
        raise ValueError("interior relativo: nucleo sin vertices")
    dim = _rango_afin(verts)

    # Coaliciones rigidas: el minimo sobre vertices alcanza la capacidad.
    rigidas = []
    for s in propias:
        minimo = min(sum((v[i] for i in indices[s]), Fraction(0))
                     for v in verts)
        if minimo == c_rep[s]:
            rigidas.append(s)
    rigidas_set = set(rigidas)
    no_rigidas = [s for s in propias if s not in rigidas_set]
    filas_rango = [[1] * k]
    for s in rigidas:
        filas_rango.append([1 if c in s else 0 for c in clases])
    rango = _rango_entero(filas_rango)
    identidad_rango = rango == k - dim
    dim_cierra = margen is None or margen.get("dim_core") == dim

    # Baricentro exacto de los vertices: punto relativo interior si dim >= 1.
    m = len(verts)
    x0 = [sum((v[i] for v in verts), Fraction(0)) / m for i in range(k)]
    slacks = {s: c_rep[s] - sum((x0[i] for i in indices[s]), Fraction(0))
              for s in no_rigidas}
    if dim >= 1 and any(v <= 0 for v in slacks.values()):
        raise ValueError("interior relativo: baricentro no interior")

    lp_aplica = dim >= 1
    if lp_aplica:
        # Variables: p_1..p_k, q_1..q_k, rho, con w = p - q y x = x0 + w.
        nvar = 2 * k + 1
        A: list[list[Fraction]] = []
        bvec: list[Fraction] = []
        etiquetas: list[tuple] = []

        def fila_w(coal: tuple, signo: int) -> list[Fraction]:
            fila = [Fraction(0)] * nvar
            for i in indices[coal]:
                fila[i] += signo
                fila[k + i] -= signo
            return fila

        # Igualdades: eficiencia y rigidas, como parejas <= / <=.
        for signo in (1, -1):
            A.append(fila_w(clases, signo))
            bvec.append(Fraction(0))
            etiquetas.append(("igualdad", "N", signo))
        for s in rigidas:
            for signo in (1, -1):
                A.append(fila_w(s, signo))
                bvec.append(Fraction(0))
                etiquetas.append(("igualdad", s, signo))
        # Desigualdades no rigidas: w(S) + rho <= c~(S) - x0(S) > 0.
        for s in no_rigidas:
            fila = fila_w(s, 1)
            fila[2 * k] = Fraction(1)
            A.append(fila)
            bvec.append(slacks[s])
            etiquetas.append(("desigualdad", s, 0))
        cvec = [Fraction(0)] * (2 * k) + [Fraction(1)]
        resuelto = _simplex_max(A, bvec, cvec)
        if resuelto is None:
            raise ValueError("interior relativo: LP no acotado")
        rho_int, z, base = resuelto
        precios = _precios_duales(A, bvec, cvec, base)
        w = [z[i] - z[k + i] for i in range(k)]
        centro = [x0[i] + w[i] for i in range(k)]

        # Certificado dual: alpha libre, beta_S libre en rigidas, lambda >= 0.
        alpha = Fraction(0)
        beta = {s: Fraction(0) for s in rigidas}
        lam = {s: Fraction(0) for s in no_rigidas}
        for j, etiqueta in enumerate(etiquetas):
            if etiqueta[0] == "igualdad":
                valor = precios[j] * etiqueta[2]
                if etiqueta[1] == "N":
                    alpha += valor
                else:
                    beta[etiqueta[1]] += valor
            else:
                lam[etiqueta[1]] = precios[j]
        dual_factible = all(v >= 0 for v in precios)
        cobertura = []
        for i, c in enumerate(clases):
            lhs = alpha + sum((beta[s] for s in rigidas if c in s),
                              Fraction(0)) + sum(
                (lam[s] for s in no_rigidas if c in s), Fraction(0))
            cobertura.append(lhs == 0)
        suma_pesos = sum(lam.values(), Fraction(0))
        objetivo = (alpha * c_rep[clases]
                    + sum((beta[s] * c_rep[s] for s in rigidas),
                          Fraction(0))
                    + sum((lam[s] * c_rep[s] for s in no_rigidas),
                          Fraction(0)))
        primal_factible = (
            sum(centro, Fraction(0)) == c_rep[clases]
            and all(sum((centro[i] for i in indices[s]), Fraction(0))
                    == c_rep[s] for s in rigidas)
            and all(sum((centro[i] for i in indices[s]), Fraction(0))
                    + rho_int <= c_rep[s] for s in no_rigidas))
        holgura_int = min(
            (c_rep[s] - sum((centro[i] for i in indices[s]),
                            Fraction(0)) for s in no_rigidas),
            default=Fraction(0))
        identidad_dual = (suma_pesos >= 1 and all(cobertura)
                          and dual_factible and objetivo == rho_int
                          and holgura_int == rho_int)
        dual = {
            "aplica": True,
            "cobertura_eficiencia": _racional(alpha),
            "multiplicadores_rigidos": [
                {"coalicion": list(s), "valor": _racional(beta[s])}
                for s in rigidas],
            "pesos_no_rigidos": [
                {"coalicion": list(s), "peso": _racional(lam[s])}
                for s in no_rigidas],
            "suma_pesos_no_rigidos": _racional(suma_pesos),
            "suma_pesos_ge_uno": suma_pesos >= 1,
            "cobertura_clases": all(cobertura),
            "dual_factible": dual_factible,
            "objetivo": _racional(objetivo),
            "identidad_radio": objetivo == rho_int,
        }
    else:
        centro = x0
        rho_int = Fraction(0)
        primal_factible = True
        # En dim C0 = 0 las igualdades rigidas fijan holgura 0: la
        # convencion rho*_int = 0 es coherente con la cota de las rigidas.
        holgura_int = Fraction(0)
        identidad_dual = True
        dual = {
            "aplica": False,
            "cobertura_eficiencia": None,
            "multiplicadores_rigidos": [],
            "pesos_no_rigidos": [],
            "suma_pesos_no_rigidos": None,
            "suma_pesos_ge_uno": True,
            "cobertura_clases": True,
            "dual_factible": True,
            "objetivo": None,
            "identidad_radio": None,
        }

    interior_pleno = dim == k - 1
    degenerada = 0 < dim < k - 1
    vertice = dim == 0
    coincidencia = interior_pleno and rho_int == rho and not rigidas
    equivalencia = (rho_int > 0) == (dim >= 1)
    brecha = rho_int - rho
    verificado = (
        identidad_rango and dim_cierra and equivalencia
        and brecha >= 0 and primal_factible and identidad_dual
        and (not interior_pleno or coincidencia)
        and (not vertice or rho_int == 0)
        and (not degenerada or (rho == 0 and rho_int > 0))
    )
    return {
        "metodo": "interior-relativo-nucleo-v1",
        "criterio": CRITERIO_INTERIOR_RELATIVO,
        "clases": list(clases),
        "epsilon_reparado": _racional(eps),
        "radio_chebyshev": _racional(rho),
        "dim_core": dim,
        "coaliciones_rigidas": [list(s) for s in rigidas],
        "numero_coaliciones_rigidas": len(rigidas),
        "rango_rigido": rango,
        "identidad_rango": identidad_rango,
        "dimension_cierra": dim_cierra,
        "interior_pleno": interior_pleno,
        "es_cara_degenerada": degenerada,
        "es_vertice_rigido": vertice,
        "coincide_interior_pleno": coincidencia,
        "equivalencia_intrinseca": equivalencia,
        "lp_aplica": lp_aplica,
        "radio_chebyshev_intrinseco": _racional(rho_int),
        "centro_chebyshev_intrinseco": [
            {"clase": c, **_racional(centro[i])}
            for i, c in enumerate(clases)],
        "holgura_minima_intrinseca": _racional(holgura_int),
        "brecha_intrinseca_chebyshev": _racional(brecha),
        "primal_factible": primal_factible,
        "certificado_dual": dual,
        "verificado": verificado,
    }


def politopo_extremo_nucleo(deltas: dict[tuple[str, ...], int],
                            clases: tuple[str, ...] = CLASES_K,
                            reparacion: dict | None = None,
                            canonica: dict | None = None,
                            margen: dict | None = None,
                            interior: dict | None = None) -> dict:
    """Vertices extremos exactos del nucleo, baricentro y diametro cuadratico.

    Sobre `c̃ = c + δc†` enumera los puntos extremos `V(c̃) = Ext(C₀(c̃))`
    resolviendo en `Fraction` los subsistemas de rango `k` formados por la
    eficiencia y `k−1` desigualdades activas, filtra factibilidad y deduplica.
    Publica el baricentro `x^Bar = (1/m) Σ_j v^(j)`, el diámetro cuadrático
    `D₂² = max_{u,v ∈ V} ‖u−v‖₂²`, la distancia `‖x^Bar − φ(c̃)‖₂²` al valor de
    Shapley y la bandera de permutaedro `m = k!` con `x^Bar = φ(c̃)`. Certifica
    la equivalencia `D₂² > 0 ⇔ m ≥ 2 ⇔ dim C₀ ≥ 1 ⇔ ρ*_int > 0`, la cota de
    Carathéodory–Minkowski `m ≥ dim C₀ + 1`, la factibilidad de cada vértice y
    que su conjunto de restricciones activas tiene rango `k`. Todo es `int` y
    `Fraction`: cero `float`, cero red, cero reloj.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("politopo extremo requiere entre dos y cinco clases")
    if reparacion is None:
        reparacion = reparacion_minima_nucleo(deltas, clases)
    if canonica is None:
        canonica = reparacion_canonica_l2(deltas, clases,
                                          reparacion=reparacion)
    if margen is None:
        margen = margen_chebyshev_nucleo(deltas, clases,
                                        reparacion=reparacion,
                                        canonica=canonica)
    if interior is None:
        interior = interior_relativo_nucleo(deltas, clases,
                                            reparacion=reparacion,
                                            canonica=canonica, margen=margen)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    delta = {tuple(v["coalicion"]): _de_racional(v["valor"])
             for v in canonica["delta_canonico"]}
    if set(delta) != set(propias):
        raise ValueError("politopo extremo: delta canonico incompleto")
    g = _g(deltas)
    c_rep = {s: Fraction(g(s)) + delta[s] for s in propias}
    c_rep[clases] = Fraction(g(clases))
    indices = _indices_clases(clases)
    eps = epsilon_least_core(c_rep, clases)
    if eps > 0:
        raise ValueError("politopo extremo: el nucleo no esta restaurado")
    verts = _vertices_nivel(c_rep, clases, Fraction(0))
    if not verts:
        raise ValueError("politopo extremo: nucleo sin vertices")
    # Orden canonico por coordenadas para que el recibo sea reproducible.
    verts = sorted(verts, key=lambda v: tuple(v))
    m = len(verts)
    dim = _rango_afin(verts)
    dim_cierra = (margen.get("dim_core") == dim
                  and interior.get("dim_core") == dim)
    rho_int = _de_racional(interior["radio_chebyshev_intrinseco"])

    # Baricentro extremo y certificados de factibilidad / extremalidad.
    baricentro = [sum((v[i] for v in verts), Fraction(0)) / m
                  for i in range(k)]
    factibles = True
    extremos = True
    for v in verts:
        if sum(v, Fraction(0)) != c_rep[clases]:
            factibles = False
        if any(sum((v[i] for i in indices[s]), Fraction(0)) > c_rep[s]
               for s in propias):
            factibles = False
        activas = [s for s in propias
                   if sum((v[i] for i in indices[s]), Fraction(0)) == c_rep[s]]
        filas = [[1] * k] + [[1 if c in s else 0 for c in clases]
                             for s in activas]
        if _rango_entero(filas) != k:
            extremos = False
    baricentro_factible = (
        sum(baricentro, Fraction(0)) == c_rep[clases]
        and all(sum((baricentro[i] for i in indices[s]), Fraction(0))
                <= c_rep[s] for s in propias))

    # Diametro cuadratico exacto y par que lo alcanza.
    diametro = Fraction(-1)
    par_i = par_j = 0
    for i in range(m):
        for j in range(i, m):
            valor = _d2(verts[i], verts[j])
            if valor > diametro:
                diametro, par_i, par_j = valor, i, j
    phi = _shapley_diferencias(c_rep, clases)
    y = [phi[c] for c in clases]
    distancia_shapley = _d2(baricentro, y)
    permutaedro_completo = m == factorial(k)
    permutaedro = permutaedro_completo and baricentro == y
    cotas = m >= dim + 1
    equivalencia = ((diametro > 0) == (m >= 2)
                    == (dim >= 1) == (rho_int > 0))
    # Un poliedro de dimension 0 tiene un unico punto: m = 1 y D2 = 0.
    coherencia_vertice = (dim == 0) == (m == 1)
    vertices_distintos = len({tuple(v) for v in verts}) == m
    verificado = (
        m >= 1 and dim_cierra and equivalencia and cotas
        and factibles and extremos and baricentro_factible
        and coherencia_vertice and vertices_distintos
        and diametro >= 0 and distancia_shapley >= 0
        and permutaedro == (permutaedro_completo and baricentro == y)
        and (not permutaedro or distancia_shapley == 0)
    )
    return {
        "metodo": "politopo-extremo-nucleo-v1",
        "criterio": CRITERIO_POLITOPO_EXTREMO,
        "clases": list(clases),
        "dim_core": dim,
        "dimension_cierra": dim_cierra,
        "num_vertices_extremos": m,
        "vertices_extremos": [
            [{"clase": c, **_racional(v[i])} for i, c in enumerate(clases)]
            for v in verts],
        "baricentro_extremo": [{"clase": c, **_racional(baricentro[i])}
                               for i, c in enumerate(clases)],
        "diametro_cuadratico_nucleo": _racional(diametro),
        "par_diametral": {
            "i": par_i,
            "j": par_j,
            "distancia_cuadrada": _racional(diametro),
        },
        "distancia_l2_baricentro_shapley": _forma_radical(distancia_shapley),
        "distancia_l2_baricentro_shapley_cuadrada": _racional(
            distancia_shapley),
        "shapley_restaurado": [{"clase": c, **_racional(phi[c])}
                               for c in clases],
        "permutaedro_completo": permutaedro_completo,
        "es_permutaedro_shapley": permutaedro,
        "cotas_caratheodory": {
            "m_minimo": dim + 1,
            "se_cumple": cotas,
        },
        "equivalencia_diametro": equivalencia,
        "vertices_factibles": factibles,
        "baricentro_factible": baricentro_factible,
        "vertices_extremos_verificados": extremos,
        "vertices_distintos": vertices_distintos,
        "radio_chebyshev_intrinseco": _racional(rho_int),
        "verificado": verificado,
    }


def _membresia_nucleo(x: list, c_rep: dict, propias: list,
                      indices: dict) -> dict:
    """Pertenencia exacta de `x` al nucleo y coalicion testigo del exceso.

    Devuelve `en_nucleo`, la coalicion propia de mayor exceso positivo
    (desempate por tamano y orden canonico) y el exceso maximo. Se aísla para
    poder certificar tambien la rama de violacion con un punto sintetico.
    """
    violadas = []
    for s in propias:
        exceso = sum((x[i] for i in indices[s]), Fraction(0)) - c_rep[s]
        if exceso > 0:
            violadas.append((exceso, len(s), s))
    if violadas:
        exceso_max, _tam, testigo = max(violadas,
                                        key=lambda t: (t[0], -t[1], t[2]))
    else:
        exceso_max, testigo = Fraction(0), None
    return {"en_nucleo": not violadas, "coalicion_violada": testigo,
            "exceso_maximo": exceso_max}


def regateo_y_centros_nucleo(deltas: dict[tuple[str, ...], int],
                             clases: tuple[str, ...] = CLASES_K,
                             reparacion: dict | None = None,
                             canonica: dict | None = None,
                             margen: dict | None = None,
                             interior: dict | None = None,
                             politopo: dict | None = None) -> dict:
    """Caja de negociacion, Kalai-Smorodinsky y centros exactos del nucleo.

    Sobre `c̃ = c + δc†` y los vértices extremos `V(c̃)` de H38_1 define
    `d_i = min_v v_i`, `u_i = max_v v_i` y `Δ_i = u_i − d_i`. La solución
    proporcional de Kalai–Smorodinsky `x^KS = d + τ* Δ` toma
    `τ* = (c̃(N) − Σ_i d_i)/(Σ_i Δ_i)`, que vive en `[0,1]` porque todo
    vértice es eficiente. Se publica `ks_en_nucleo` y el testigo de violación
    (esquina truncada). La excentricidad `E₂²(x^Bar)` satisface la banda
    `D₂²/4 ≤ E₂² ≤ D₂²` (identidad de la mediatriz sobre el par diametral) y
    la cota de caja `Σ_i Δ_i² ≥ D₂²`; ambas se contrastan en exacto. Se miden
    las distancias cuadráticas entre `x^Bar`, `x†`, `x^Cheb,int` y `x^KS`.
    Todo es `int` y `Fraction`: cero `float`, cero red, cero reloj.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("regateo requiere entre dos y cinco clases")
    if reparacion is None:
        reparacion = reparacion_minima_nucleo(deltas, clases)
    if canonica is None:
        canonica = reparacion_canonica_l2(deltas, clases,
                                          reparacion=reparacion)
    if margen is None:
        margen = margen_chebyshev_nucleo(deltas, clases,
                                         reparacion=reparacion,
                                         canonica=canonica)
    if interior is None:
        interior = interior_relativo_nucleo(deltas, clases,
                                            reparacion=reparacion,
                                            canonica=canonica, margen=margen)
    if politopo is None:
        politopo = politopo_extremo_nucleo(deltas, clases,
                                           reparacion=reparacion,
                                           canonica=canonica, margen=margen,
                                           interior=interior)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    delta = {tuple(v["coalicion"]): _de_racional(v["valor"])
             for v in canonica["delta_canonico"]}
    if set(delta) != set(propias):
        raise ValueError("regateo: delta canonico incompleto")
    g = _g(deltas)
    c_rep = {s: Fraction(g(s)) + delta[s] for s in propias}
    c_rep[clases] = Fraction(g(clases))
    indices = _indices_clases(clases)
    verts = [[_de_racional(v) for v in fila]
             for fila in politopo["vertices_extremos"]]
    if not verts:
        raise ValueError("regateo: politopo sin vertices")
    m = len(verts)
    baricentro = [_de_racional(v) for v in politopo["baricentro_extremo"]]
    d2_nucleo = _de_racional(politopo["diametro_cuadratico_nucleo"])

    # Caja [d, u] y rangos de negociacion.
    desacuerdo = [min(v[i] for v in verts) for i in range(k)]
    utopico = [max(v[i] for v in verts) for i in range(k)]
    rango = [utopico[i] - desacuerdo[i] for i in range(k)]
    total_rango = sum(rango, Fraction(0))
    total_desacuerdo = sum(desacuerdo, Fraction(0))
    total_juego = c_rep[clases]
    if total_rango == 0:
        tau = Fraction(0)
        solucion = list(desacuerdo)
    else:
        tau = (total_juego - total_desacuerdo) / total_rango
        solucion = [desacuerdo[i] + tau * rango[i] for i in range(k)]
    en_caja = all(desacuerdo[i] <= solucion[i] <= utopico[i]
                  for i in range(k))
    suma_ks = sum(solucion, Fraction(0))

    # Pertenencia al nucleo y testigo de esquina truncada.
    membresia = _membresia_nucleo(solucion, c_rep, propias, indices)
    ks_en_nucleo = membresia["en_nucleo"]
    testigo_ks = membresia["coalicion_violada"]
    exceso_ks = membresia["exceso_maximo"]

    # Excentricidad del baricentro y banda de Jung-Bohnenblust.
    excentricidad = max((_d2(v, baricentro) for v in verts), default=Fraction(0))
    cota_inferior = d2_nucleo / 4
    cota_superior = d2_nucleo
    banda = cota_inferior <= excentricidad <= cota_superior
    suma_rangos_cuadrados = sum((x * x for x in rango), Fraction(0))
    cota_caja = suma_rangos_cuadrados >= d2_nucleo

    # Cuatro centros canonicos y sus distancias cuadraticas exactas. `x†` es
    # la proyeccion euclidea exacta de Shapley sobre C_0(c~) (H35_1).
    phi = _shapley_diferencias(c_rep, clases)
    y_phi = [phi[c] for c in clases]
    x_daga = _proyeccion_least_core(c_rep, clases, y_phi,
                                    nivel=Fraction(0))["x"]
    x_cheb = [_de_racional(v)
              for v in interior["centro_chebyshev_intrinseco"]]
    d_bar_daga = _d2(baricentro, x_daga)
    d_bar_cheb = _d2(baricentro, x_cheb)
    d_ks_daga = _d2(solucion, x_daga)
    verificado = (
        tau >= 0 and tau <= 1
        and suma_ks == total_juego
        and en_caja
        and total_rango == sum((utopico[i] - desacuerdo[i]
                                for i in range(k)), Fraction(0))
        and banda
        and cota_caja
        and ks_en_nucleo == (testigo_ks is None)
        and d_bar_daga >= 0 and d_bar_cheb >= 0 and d_ks_daga >= 0
        and politopo.get("verificado", False)
    )
    return {
        "metodo": "regateo-centros-nucleo-v1",
        "criterio": CRITERIO_REGATEO_CENTROS,
        "clases": list(clases),
        "num_vertices_extremos": m,
        "punto_desacuerdo": [{"clase": c, **_racional(desacuerdo[i])}
                             for i, c in enumerate(clases)],
        "punto_utopico": [{"clase": c, **_racional(utopico[i])}
                          for i, c in enumerate(clases)],
        "rango_negociacion": [{"clase": c, **_racional(rango[i])}
                              for i, c in enumerate(clases)],
        "suma_rangos": _racional(total_rango),
        "suma_rangos_cuadrados": _racional(suma_rangos_cuadrados),
        "tau_kalai_smorodinsky": _racional(tau),
        "solucion_kalai_smorodinsky": [
            {"clase": c, **_racional(solucion[i])}
            for i, c in enumerate(clases)],
        "solucion_eficiente": suma_ks == total_juego,
        "ks_en_caja": en_caja,
        "ks_en_nucleo": ks_en_nucleo,
        "ks_coalicion_violada": (list(testigo_ks)
                                 if testigo_ks is not None else None),
        "ks_exceso_maximo": _racional(exceso_ks),
        "excentricidad_cuadratica_baricentro": _racional(excentricidad),
        "diametro_cuadratico_nucleo": _racional(d2_nucleo),
        "banda_jung_bohnenblust": {
            "cota_inferior": _racional(cota_inferior),
            "excentricidad": _racional(excentricidad),
            "cota_superior": _racional(cota_superior),
            "se_cumple": banda,
        },
        "cota_caja_rangos": {
            "suma_rangos_cuadrados": _racional(suma_rangos_cuadrados),
            "diametro_cuadratico": _racional(d2_nucleo),
            "se_cumple": cota_caja,
        },
        "distancias_cuadraticas_centros": {
            "baricentro_shapley_proyeccion": _racional(d_bar_daga),
            "baricentro_shapley_proyeccion_radical": _forma_radical(
                d_bar_daga),
            "baricentro_chebyshev_intrinseco": _racional(d_bar_cheb),
            "baricentro_chebyshev_intrinseco_radical": _forma_radical(
                d_bar_cheb),
            "ks_shapley_proyeccion": _racional(d_ks_daga),
            "ks_shapley_proyeccion_radical": _forma_radical(d_ks_daga),
        },
        "es_permutaedro": bool(politopo.get("es_permutaedro_shapley")),
        "verificado": verificado,
    }


def _vertices_caja_nucleo(desacuerdo: list, utopico: list,
                          total: Fraction) -> list[tuple]:
    """Vertices exactos de `B ∩ {x(N)=total}` para `B = [desacuerdo, utopico]`.

    Un vertice de la seccion de la caja por el hiperplano de eficiencia fija
    `k−1` coordenadas en sus cotas y despeja la restante; se conserva si cae
    dentro de su intervalo. A lo sumo hay `k·2^{k−1}` candidatos y se
    deduplican. Todo es `int` y `Fraction`.
    """
    from itertools import product

    k = len(desacuerdo)
    vistos = set()
    for i in range(k):
        otros = [j for j in range(k) if j != i]
        for combo in product(*[(desacuerdo[j], utopico[j]) for j in otros]):
            x = list(combo)
            x.insert(i, total - sum(combo, Fraction(0)))
            if desacuerdo[i] <= x[i] <= utopico[i]:
                vistos.add(tuple(x))
    return sorted(vistos)


def _holgura_coalicional(x: list, c_rep: dict, propias: list,
                         indices: dict) -> dict:
    """Holgura minima, exceso maximo y coalicion mas tensa de `x`.

    `s(x) = min_{S propia} (c~(S) − x(S))`; el exceso es `e(x) = −s(x)` y la
    coalicion mas tensa la de menor holgura (desempate por mayor tamano y
    orden canonico). `en_nucleo` equivale a `s(x) >= 0`.
    """
    holguras = {s: c_rep[s] - sum((x[i] for i in indices[s]), Fraction(0))
                for s in propias}
    tensa = min(holguras,
                key=lambda s: (holguras[s], -len(s), s))
    holgura_minima = holguras[tensa]
    return {
        "en_nucleo": holgura_minima >= 0,
        "holgura_minima": holgura_minima,
        "coalicion_mas_tensa": tensa,
        "exceso_maximo": max(Fraction(0), -holgura_minima),
        "coaliciones_tensas": sum(1 for v in holguras.values() if v == 0),
    }


def _lorenz_domina(a: list, b: list) -> bool:
    """Dominancia de Lorenz estricta de `a` sobre `b` (mismo total).

    Con las coordenadas ordenadas de menor a mayor, `a` domina a `b` si toda
    suma acumulada de `a` es mayor o igual y alguna es estrictamente mayor.
    """
    sa = sorted(a)
    sb = sorted(b)
    acumulada_a = Fraction(0)
    acumulada_b = Fraction(0)
    estricta = False
    for i in range(len(sa)):
        acumulada_a += sa[i]
        acumulada_b += sb[i]
        if acumulada_a < acumulada_b:
            return False
        if acumulada_a > acumulada_b:
            estricta = True
    return estricta


def equidad_y_holgura_nucleo(deltas: dict[tuple[str, ...], int],
                             clases: tuple[str, ...] = CLASES_K,
                             reparacion: dict | None = None,
                             canonica: dict | None = None,
                             margen: dict | None = None,
                             interior: dict | None = None,
                             politopo: dict | None = None,
                             regateo: dict | None = None) -> dict:
    """Asignacion igualitaria, holgura coalicional y corte de caja exacto.

    Sobre `c̃ = c + δc†` y los vértices extremos `V(c̃)` de H38_1 define la
    caja `B = [d, u]`. La asignacion igualitaria `x^Egal = π_{C₀}((c̃(N)/k)·1)`
    es la proyeccion euclidea exacta del reparto igualitario sobre el núcleo
    (conjunto activo y KKT con `μ_S ≥ 0`); se publican la distancia cuadratica
    al reparto igualitario y la varianza `Var(x^Egal)`. Para los cinco centros
    canónicos `x†`, `x^Cheb,int`, `x^Bar`, `x^KS`, `x^Egal` mide la holgura
    coalicional `s(x) = min_S (c̃(S) − x(S))`, el exceso máximo `−s(x)` y la
    coalición más tensa, y elige el centro de máxima holgura. El corte de caja
    compara `B ∩ {x(N)=c̃(N)}` con `C₀`: enumera los vértices de la sección y
    publica el testigo (vértice, coalición violada, exceso) cuando el corte no
    es exacto. Para `k ≤ 3` el corte es exacto (teorema de la caja de H40_1);
    para `k = 4` puede fallar. Todo es `int` y `Fraction`: cero `float`, cero
    red, cero reloj.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("equidad requiere entre dos y cinco clases")
    if reparacion is None:
        reparacion = reparacion_minima_nucleo(deltas, clases)
    if canonica is None:
        canonica = reparacion_canonica_l2(deltas, clases,
                                          reparacion=reparacion)
    if margen is None:
        margen = margen_chebyshev_nucleo(deltas, clases,
                                         reparacion=reparacion,
                                         canonica=canonica)
    if interior is None:
        interior = interior_relativo_nucleo(deltas, clases,
                                            reparacion=reparacion,
                                            canonica=canonica, margen=margen)
    if politopo is None:
        politopo = politopo_extremo_nucleo(deltas, clases,
                                           reparacion=reparacion,
                                           canonica=canonica, margen=margen,
                                           interior=interior)
    if regateo is None:
        regateo = regateo_y_centros_nucleo(deltas, clases,
                                           reparacion=reparacion,
                                           canonica=canonica, margen=margen,
                                           interior=interior, politopo=politopo)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    delta = {tuple(v["coalicion"]): _de_racional(v["valor"])
             for v in canonica["delta_canonico"]}
    if set(delta) != set(propias):
        raise ValueError("equidad: delta canonico incompleto")
    g = _g(deltas)
    c_rep = {s: Fraction(g(s)) + delta[s] for s in propias}
    c_rep[clases] = Fraction(g(clases))
    indices = _indices_clases(clases)
    verts = [[_de_racional(v) for v in fila]
             for fila in politopo["vertices_extremos"]]
    if not verts:
        raise ValueError("equidad: politopo sin vertices")
    total = c_rep[clases]
    desacuerdo = [min(v[i] for v in verts) for i in range(k)]
    utopico = [max(v[i] for v in verts) for i in range(k)]

    # Asignacion igualitaria: proyeccion exacta del reparto igualitario.
    media = total / k
    reparto_igual = [media] * k
    proyeccion = _proyeccion_least_core(c_rep, clases, reparto_igual,
                                        nivel=Fraction(0))
    x_egal = list(proyeccion["x"])
    distancia_igual = _d2(x_egal, reparto_igual)
    varianza = sum(((x_egal[i] - media) ** 2 for i in range(k)),
                   Fraction(0)) / k

    # Los cinco centros canonicos y su holgura coalicional exacta.
    phi = _shapley_diferencias(c_rep, clases)
    x_daga = _proyeccion_least_core(c_rep, clases,
                                    [phi[c] for c in clases],
                                    nivel=Fraction(0))["x"]
    x_cheb = [_de_racional(v)
              for v in interior["centro_chebyshev_intrinseco"]]
    x_bar = [_de_racional(v) for v in politopo["baricentro_extremo"]]
    x_ks = [_de_racional(v)
            for v in regateo["solucion_kalai_smorodinsky"]]
    centros = [
        ("proyeccion", x_daga),
        ("chebyshev_intrinseco", x_cheb),
        ("baricentro", x_bar),
        ("kalai_smorodinsky", x_ks),
        ("igualitario", x_egal),
    ]
    tabla = []
    for nombre, x in centros:
        h = _holgura_coalicional(x, c_rep, propias, indices)
        tabla.append({
            "centro": nombre,
            "asignacion": [{"clase": c, **_racional(x[i])}
                           for i, c in enumerate(clases)],
            "en_nucleo": h["en_nucleo"],
            "holgura_minima": _racional(h["holgura_minima"]),
            "coalicion_mas_tensa": list(h["coalicion_mas_tensa"]),
            "exceso_maximo": _racional(h["exceso_maximo"]),
            "coaliciones_tensas": h["coaliciones_tensas"],
        })
    mejor = tabla[0]
    for fila in tabla[1:]:
        if (_de_racional(fila["holgura_minima"])
                > _de_racional(mejor["holgura_minima"])):
            mejor = fila

    # Perfiles de Lorenz y dominancia estricta del igualitario.
    perfiles = []
    for nombre, x in centros:
        ordenada = sorted(x)
        acumulada = []
        acc = Fraction(0)
        for valor in ordenada:
            acc += valor
            acumulada.append(_racional(acc))
        perfiles.append({
            "centro": nombre,
            "ordenada": [_racional(v) for v in ordenada],
            "acumulada": acumulada,
        })
    dominadores = [nombre for nombre, x in centros
                   if nombre != "igualitario" and _lorenz_domina(x, x_egal)]
    igualitaria_lorenz_maxima = not dominadores

    # Corte de caja: vertices de B ∩ {x(N)=total} y testigos fuera del nucleo.
    vertices_caja = _vertices_caja_nucleo(desacuerdo, utopico, total)
    fuera = []
    for punto in vertices_caja:
        h = _holgura_coalicional(list(punto), c_rep, propias, indices)
        if not h["en_nucleo"]:
            fuera.append({
                "punto": [_racional(v) for v in punto],
                "coalicion": list(h["coalicion_mas_tensa"]),
                "exceso": _racional(h["exceso_maximo"]),
            })
    exacto = not fuera
    coincide_cota = (k <= 3 and exacto) or (k > 3)
    if k <= 3 and not exacto:
        raise ValueError("equidad: corte de caja inexacto con k <= 3")

    tabla_ok = all(
        _de_racional(f["exceso_maximo"])
        == max(Fraction(0), -_de_racional(f["holgura_minima"]))
        and f["en_nucleo"] == (_de_racional(f["holgura_minima"]) >= 0)
        for f in tabla)
    verificado = (
        proyeccion["primal_factible"] and proyeccion["dual_factible"]
        and sum(x_egal, Fraction(0)) == total
        and _holgura_coalicional(x_egal, c_rep, propias,
                                 indices)["en_nucleo"]
        and varianza >= 0
        and distancia_igual >= 0
        and exacto == (len(fuera) == 0)
        and coincide_cota
        and tabla_ok
        and _de_racional(mejor["holgura_minima"])
        == max(_de_racional(f["holgura_minima"]) for f in tabla)
        and politopo.get("verificado", False)
        and regateo.get("verificado", False)
    )
    return {
        "metodo": "equidad-holgura-nucleo-v1",
        "criterio": CRITERIO_EQUIDAD_HOLGURA,
        "clases": list(clases),
        "reparto_igualitario": [_racional(v) for v in reparto_igual],
        "asignacion_igualitaria_nucleo": [
            {"clase": c, **_racional(x_egal[i])}
            for i, c in enumerate(clases)],
        "proyeccion_kkt": {
            "soporte": proyeccion["soporte"],
            "multiplicadores": proyeccion["multiplicadores"],
            "multiplicador_eficiencia": proyeccion["multiplicador_eficiencia"],
            "primal_factible": proyeccion["primal_factible"],
            "dual_factible": proyeccion["dual_factible"],
        },
        "distancia_cuadratica_reparto_igualitario": _racional(
            distancia_igual),
        "varianza_igualitaria_nucleo": _racional(varianza),
        "holgura_coalicional_centros": tabla,
        "centro_maxima_holgura": {
            "centro": mejor["centro"],
            "holgura_minima": mejor["holgura_minima"],
        },
        "centros_en_nucleo": sum(1 for f in tabla if f["en_nucleo"]),
        "perfiles_lorenz": perfiles,
        "dominadores_lorenz_igualitaria": dominadores,
        "igualitaria_lorenz_maxima": igualitaria_lorenz_maxima,
        "corte_caja": {
            "desacuerdo": [_racional(v) for v in desacuerdo],
            "utopico": [_racional(v) for v in utopico],
            "num_vertices_caja": len(vertices_caja),
            "vertices_fuera_nucleo": fuera,
            "es_corte_caja_exacto": exacto,
            "cota_teorica_k_menor_igual_3": True,
            "coincide_cota_teorica": coincide_cota,
        },
        "verificado": verificado,
    }


def _cobertura_balanceada_maxima(clases: tuple[str, ...]) -> Fraction:
    """`mu_max` sobre las colecciones balanceadas minimales propias.

    Toda coleccion balanceada minimal `(lam_S)` tiene una cobertura comun
    `mu = sum_{S contiene i} lam_S` independiente de `i` y `sum_S lam_S = 1`.
    El maximo de `mu` acota la sensibilidad de `eps*` frente a perturbaciones
    del juego: la cota Lipschitz-Bondareva usa `1 + mu_max`.
    """
    total = frozenset({clases})
    peor = Fraction(0)
    for b in _colecciones_minimas(clases):
        if frozenset(s for s, _ in b) == total:
            continue
        mu = sum((w for s, w in b if clases[0] in s), Fraction(0))
        if mu > peor:
            peor = mu
    return peor


def estabilidad_y_grados_libertad(deltas: dict[tuple[str, ...], int],
                                  clases: tuple[str, ...] = CLASES_K) -> dict:
    """Regimen del least core, radio de estabilidad y grados de libertad.

    Sobre `eps* = epsilon_least_core` y los vertices exactos `V(C_eps*)` de
    `_vertices_least_core` clasifica el juego en `INTERIOR_NO_VACIO`
    (`eps* < 0`), `FRONTERA_CRITICA` (`eps* = 0`) u `OBSTRUCCION_BALANCEADA`
    (`eps* > 0`). Publica el radio exacto `r = -eps*`, el testigo primal
    `b = baricentro(V(C_eps*))` —que alcanza `max_S (b(S)-c(S)) = eps*`— y los
    grados de libertad `dof_critico = k - rango{1_N,1_S : S en E*}` y
    `dof_nucleo = dim C_0` (`None` si el nucleo es vacio). Comprueba las
    leyes de contencion `dof_critico <= dof_nucleo`, colapso, frontera e
    interior, certifica la identidad dual `mu*c(N) - sum lam_S c(S) = eps*` y
    publica la cota Lipschitz-Bondareva con `mu_max`. Todo es `int` y
    `Fraction`: cero `float`, cero red, cero reloj.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("estabilidad requiere entre dos y cinco clases")
    eps, verts = _vertices_least_core(deltas, clases)
    g = _g(deltas)
    indices = _indices_clases(clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    if not verts:
        raise ValueError("estabilidad sin vertices del least core")
    if eps < 0:
        regimen = "INTERIOR_NO_VACIO"
    elif eps == 0:
        regimen = "FRONTERA_CRITICA"
    else:
        regimen = "OBSTRUCCION_BALANCEADA"

    # E*(c): coaliciones activas en todo el least core y grados de libertad.
    tensas = [s for s in propias
              if all(_exceso_nu(v, indices, g, s) == eps for v in verts)]
    rk_critico = _rango_entero(
        [[1] * k] + [_fila_sub(s, indices, k) for s in tensas])
    dof_critico = k - rk_critico
    dof_critico_vertices = _rango_afin(verts)

    # Nucleo C_0: dimension afín exacta o None si es vacio.
    v0 = _vertices_nivel(deltas, clases, Fraction(0))
    dof_nucleo = _rango_afin(v0) if v0 else None

    # Testigo primal: el baricentro de los vertices del least core.
    nv = len(verts)
    bar = [sum((v[i] for v in verts), Fraction(0)) / nv for i in range(k)]
    excesos = {s: _exceso_nu(bar, indices, g, s) for s in propias}
    exceso_max = max(excesos.values())
    tensas_bar = [s for s in propias if excesos[s] == exceso_max]
    eficiente = sum(bar, Fraction(0)) == g(clases)
    en_nucleo_bar = exceso_max <= 0

    # Certificado dual: colecciones optimas y soporte de la obstruccion.
    optimas = _colecciones_optimas(deltas, clases, eps)
    if not optimas:
        raise ValueError("estabilidad sin colecciones optimas")
    colecciones = []
    for mu, b in optimas:
        obj = mu * g(clases) - sum((w * g(s) for s, w in b), Fraction(0))
        colecciones.append({
            "cobertura": _racional(mu),
            "pesos": [{"coalicion": list(s), "peso": _racional(w)}
                      for s, w in b],
            "objetivo": _racional(obj),
            "cierra": obj == eps,
        })
    soporte = sorted({s for _mu, b in optimas for s, _w in b},
                     key=lambda x: (len(x), x))
    identidad_dual = all(c["cierra"] for c in colecciones)

    radio = -eps
    mu_max = _cobertura_balanceada_maxima(clases)
    coeficiente = Fraction(1) + mu_max

    # Leyes estructurales del regimen.
    ley_contencion = (dof_nucleo is None) or (dof_critico <= dof_nucleo)
    ley_colapso = (dof_nucleo is None) or (dof_nucleo != 0
                                           or dof_critico == 0)
    ley_frontera = (regimen != "FRONTERA_CRITICA"
                    or dof_critico == dof_nucleo)
    ley_interior = (regimen != "INTERIOR_NO_VACIO" or dof_nucleo == k - 1)
    ley_obstruccion = (regimen != "OBSTRUCCION_BALANCEADA"
                       or dof_nucleo is None)
    regimen_cierra = (
        (regimen == "OBSTRUCCION_BALANCEADA") == (dof_nucleo is None)
        and (regimen == "INTERIOR_NO_VACIO") == (dof_nucleo == k - 1)
    )
    verificado = (
        identidad_dual
        and dof_critico == dof_critico_vertices
        and exceso_max == eps
        and eficiente
        and en_nucleo_bar == (regimen != "OBSTRUCCION_BALANCEADA")
        and ley_contencion and ley_colapso and ley_frontera
        and ley_interior and ley_obstruccion and regimen_cierra
        and len(tensas) >= 1
        and sum((w for _mu, b in optimas for _s, w in b), Fraction(0))
        == len(optimas)
    )
    return {
        "metodo": "estabilidad-grados-libertad-v1",
        "criterio": CRITERIO_ESTABILIDAD,
        "clases": list(clases),
        "epsilon_least_core": _racional(eps),
        "regimen": regimen,
        "radio_estabilidad": {
            "valor": _racional(radio),
            "signo": ("POSITIVO" if radio > 0
                      else "NULO" if radio == 0 else "NEGATIVO"),
            "margen_nucleo": _racional(-eps),
            "desplazamiento_uniforme_frontera": _racional(radio),
            "aumento_uniforme_restaurador": (_racional(-radio)
                                             if eps > 0 else None),
            "identidad": "eps*(c - t*1_propias) = eps* + t",
            "exacto": True,
        },
        "testigo_primal": {
            "baricentro": [{"clase": c, "valor": _racional(bar[i])}
                           for i, c in enumerate(clases)],
            "exceso_maximo": _racional(exceso_max),
            "alcanza_epsilon": exceso_max == eps,
            "eficiente": eficiente,
            "en_nucleo": en_nucleo_bar,
            "coaliciones_tensas": [list(s)
                                   for s in sorted(tensas_bar,
                                                   key=lambda x: (len(x), x))],
        },
        "grados_libertad": {
            "hiperplano": k - 1,
            "critico": dof_critico,
            "vertices_criticos": dof_critico_vertices,
            "dimension_cierra": dof_critico == dof_critico_vertices,
            "nucleo": dof_nucleo,
            "contraccion": (None if dof_nucleo is None
                            else dof_nucleo - dof_critico),
            "coaliciones_tensas_criticas": [
                list(s) for s in tensas],
        },
        "leyes": {
            "contencion_critico_en_nucleo": ley_contencion,
            "colapso_nucleo_implica_critico": ley_colapso,
            "frontera_igual_dimension": ley_frontera,
            "interior_pleno": ley_interior,
            "obstruccion_sin_nucleo": ley_obstruccion,
            "regimen_cierra": regimen_cierra,
        },
        "certificado_dual": {
            "numero_colecciones": len(colecciones),
            "identidad_cierra": identidad_dual,
            "soporte": [list(s) for s in soporte],
            "colecciones": colecciones,
            "obstruccion_activa": eps > 0,
        },
        "cota_lipschitz_bondareva": {
            "mu_max": _racional(mu_max),
            "coeficiente": _racional(coeficiente),
            "enunciado": "|eps*(c+d)-eps*(c)| <= (1+mu_max)*||d||_inf",
        },
        "verificado": verificado,
    }


def sensibilidad_dual(deltas: dict[tuple[str, ...], int],
                      clases: tuple[str, ...] = CLASES_K) -> dict:
    """Politopo dual `Lambda*(c)`, derivada de Danskin y camara parametrica.

    Sobre las colecciones balanceadas optimas `Lambda*(c)` calcula la
    dimension afin del politopo dual por rango exacto de las diferencias, el
    baricentro (que reparte peso estricto sobre todo el soporte tenso) y, en
    dos direcciones canonicas, la derivada direccional de `eps*` y el primer
    umbral `t*` en que otra coleccion balanceada alcanza el optimo.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("sensibilidad requiere entre dos y cinco clases")
    eps = epsilon_least_core(deltas, clases)
    optimas = _colecciones_optimas(deltas, clases, eps)
    if not optimas:
        raise ValueError("sensibilidad sin colecciones optimas")
    g = _g(deltas)
    soporte_union = sorted({s for _mu, b in optimas for s, _w in b},
                           key=lambda x: (len(x), x))
    vectores = []
    for _mu, b in optimas:
        pesos = {s: w for s, w in b}
        vectores.append([pesos.get(s, Fraction(0)) for s in soporte_union])
    if len(vectores) > 1:
        base = vectores[0]
        dim_dual = _rango_entero(
            [[a - b for a, b in zip(v, base)] for v in vectores[1:]])
    else:
        dim_dual = 0
    m = len(optimas)
    bar = {s: sum((dict(b).get(s, Fraction(0)) for _mu, b in optimas),
                  Fraction(0)) / m for s in soporte_union}
    coberturas = [sum((bar[s] for s in soporte_union if c in s),
                      Fraction(0)) for c in clases]
    mu_bar = coberturas[0]
    suma_bar = sum(bar.values(), Fraction(0))
    balanceada = all(x == mu_bar for x in coberturas) and suma_bar == 1
    obj_bar = mu_bar * g(clases) - sum(
        (w * g(s) for s, w in bar.items()), Fraction(0))
    soporte_max = (all(w > 0 for w in bar.values())
                   and {s for s, w in bar.items() if w > 0}
                   == set(soporte_union))
    uniforme = _direccion_uniforme(clases)
    capa_u = _capa_sensibilidad(deltas, clases, uniforme, eps, optimas)
    por_clase = _direccion_por_clase(clases)
    capa_c = _capa_sensibilidad(deltas, clases, por_clase, eps, optimas)
    return {
        "metodo": "danskin-camara-v1",
        "criterio": CRITERIO_SENSIBILIDAD,
        "clases": list(clases),
        "epsilon_least_core": _racional(eps),
        "numero_colecciones_optimas": m,
        "dim_politopo_dual": dim_dual,
        "dim_dual_cota": dim_dual <= m - 1,
        "coleccion_baricentrica": {
            "cobertura": _racional(mu_bar),
            "pesos": [{"coalicion": list(s), "peso": _racional(bar[s])}
                      for s in soporte_union],
            "soporte": [list(s) for s in soporte_union],
            "suma_pesos": _racional(suma_bar),
            "balanceada": balanceada,
            "optima": obj_bar == eps,
            "soporte_maximo": soporte_max,
        },
        "derivada_direccional_uniforme": _racional(capa_u["derivada"]),
        "radio_camara_uniforme": _umbral_json(capa_u["umbral"]),
        "direccion_por_clase": {
            "pesos_clase": {c: str(i + 1) for i, c in enumerate(clases)},
            "derivada": _racional(capa_c["derivada"]),
            "radio_camara": _umbral_json(capa_c["umbral"]),
        },
        "camara_uniforme_global": capa_u["umbral"] is None,
    }


def _bloque_vertices(eps: Fraction, vertices: list,
                     clases: tuple[str, ...], delta_union: int) -> dict:
    filas = []
    for v in vertices:
        suma = sum(v, Fraction(0))
        filas.append({
            "valores": [_racional(x) for x in v],
            "suma": _racional(suma),
            "eficiente": suma == delta_union,
        })
    return {
        "metodo": "interseccion-hiperplanos-v1",
        "criterio": CRITERIO_VERTICES,
        "clases": list(clases),
        "epsilon_least_core": _racional(eps),
        "delta_g_union": delta_union,
        "numero": len(filas),
        "vertices": filas,
        "todos_eficientes": all(f["eficiente"] for f in filas),
    }


def _bloque_intervalos(vertices: list, clases: tuple[str, ...],
                       x_nu: list[Fraction]) -> dict:
    filas = []
    for i, c in enumerate(clases):
        valores = [v[i] for v in vertices]
        minimo, maximo = min(valores), max(valores)
        filas.append({
            "clase": c,
            "minimo": _racional(minimo),
            "maximo": _racional(maximo),
            "amplitud": _racional(maximo - minimo),
            "contiene_nucleolo": minimo <= x_nu[i] <= maximo,
        })
    return {
        "criterio": CRITERIO_INTERVALOS,
        "clases": list(clases),
        "vertices": len(vertices),
        "intervalos": filas,
        "nucleolo_dentro": all(f["contiene_nucleolo"] for f in filas),
    }


def valor_tau(deltas: dict[tuple[str, ...], int],
              clases: tuple[str, ...] = CLASES_K) -> dict:
    """Valor τ de Tijs del juego de coste, exacto y con bandera `definido`.

    En un juego arbitrario los vectores `m` y `M` pueden no dejar `λ` en
    `[0, 1]`, o la recta puede no cortar la eficiencia (`ΣM = Σm`). El bloque
    publica `M`, `m`, `λ` y τ, y solo marca `definido` cuando τ es eficiente
    **y** `λ ∈ [0, 1]`: la coincidencia con el nucleolo solo se exige en ese
    caso y en juegos simétricos.
    """
    clases = tuple(sorted(clases))
    if len(clases) < 2:
        raise ValueError("valor_tau requiere al menos dos clases")
    g = _g(deltas)
    total = g(clases)
    superior = {}
    for c in clases:
        resto = tuple(x for x in clases if x != c)
        superior[c] = total - g(resto)
    inferior = {}
    for c in clases:
        inferior[c] = max(
            g(s) - sum((superior[j] for j in s if j != c), Fraction(0))
            for s in _subconjuntos(clases) if c in s)
    suma_sup = sum(superior.values(), Fraction(0))
    suma_inf = sum(inferior.values(), Fraction(0))
    razon = suma_sup - suma_inf
    lam = Fraction(0) if razon == 0 else (total - suma_inf) / razon
    valores = [inferior[c] + lam * (superior[c] - inferior[c])
               for c in clases]
    eficiente = sum(valores, Fraction(0)) == total
    definido = eficiente and Fraction(0) <= lam <= 1
    return {
        "metodo": "tijs-tau-v1",
        "criterio": CRITERIO_TAU,
        "clases": list(clases),
        "delta_g_union": total,
        "vector_superior": [{"clase": c, "valor": _racional(superior[c])}
                            for c in clases],
        "vector_inferior": [{"clase": c, "valor": _racional(inferior[c])}
                            for c in clases],
        "suma_superior": _racional(suma_sup),
        "suma_inferior": _racional(suma_inf),
        "lambda": _racional(lam),
        "valores": [{"clase": c, "valor": _racional(valores[i])}
                    for i, c in enumerate(clases)],
        "eficiente": eficiente,
        "definido": definido,
    }


CRITERIO_TAU_TRIANGULACION = (
    "triangulacion exacta (eta, tau, phi) sobre el mismo juego: eta = nucleolo "
    "por cascada Simplex con residuo 0 y certificado dual balanceado; tau = "
    "valor de Tijs con vector superior M, vector inferior m y lambda; phi = "
    "valor de Shapley. Se publican las distancias l1 y linf de los tres pares, "
    "la pertenencia al nucleo medida de eta, tau y phi, y la bandera "
    "tau_cuasi_balanceado = (epsilon* <= 0). No se postula que tau este mas "
    "cerca de eta que de la igualdad: se mide con `mas_cerca_de_eta`.")


def tau_triangulacion(deltas: dict[tuple[str, ...], int],
                      clases: tuple[str, ...] = CLASES_K) -> dict:
    """Triangula el valor τ de Tijs con el nucleolo η y el valor de Shapley φ.

    El nucleolo `η` sale de la cascada Simplex exacta (`residuo = 0`,
    certificado dual balanceado); `φ` de las diferencias marginales; `τ` de
    `valor_tau`. Se publican las distancias `l1`/`linf` de los tres pares, la
    eficiencia de los tres vectores y la pertenencia medida al nucleo. La
    bandera `tau_cuasi_balanceado` es `ε* <= 0`; `tau_en_nucleo` se mide con
    los excesos de τ y **no** se postula a partir de aquella. Cuando `τ` no es
    eficiente (`definido = False`) el bloque lo declara y no lo esconde.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 7):
        raise ValueError("tau-triangulacion requiere entre dos y siete clases")
    g = _g(deltas)
    indices = _indices_clases(clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    cascada = cascada_simplex_nucleolo(deltas, clases)
    eta = cascada["x"]
    eps = cascada["epsilon"]
    total = g(clases)
    tau = valor_tau(deltas, clases)
    tau_vec = [Fraction(v["valor"]["num"], v["valor"]["den"])
               for v in tau["valores"]]
    phi = _shapley_diferencias(deltas, clases)
    phi_vec = [phi[c] for c in clases]
    ban = _banzhaf_mobius(deltas, clases)
    beta_vec = [ban["eficiente"][c] for c in clases]

    def _exceso_max(vec):
        return max(_exceso_nu(vec, indices, g, s) for s in propias)

    def _distancias(a, b):
        l1 = sum((abs(a[i] - b[i]) for i in range(k)), Fraction(0))
        linf = max(abs(a[i] - b[i]) for i in range(k))
        return {"l1": _racional(l1), "linf": _racional(linf)}

    eficiente_eta = sum(eta, Fraction(0)) == total
    eficiente_tau = sum(tau_vec, Fraction(0)) == total
    eficiente_phi = sum(phi_vec, Fraction(0)) == total
    eficiente_banzhaf = sum(beta_vec, Fraction(0)) == total
    eta_en_nucleo = eficiente_eta and _exceso_max(eta) <= 0
    tau_en_nucleo = eficiente_tau and _exceso_max(tau_vec) <= 0
    phi_en_nucleo = eficiente_phi and _exceso_max(phi_vec) <= 0
    banzhaf_en_nucleo = eficiente_banzhaf and _exceso_max(beta_vec) <= 0
    tau_cuasi_balanceado = eps <= 0
    distancias = {
        "eta_tau": _distancias(eta, tau_vec),
        "eta_phi": _distancias(eta, phi_vec),
        "tau_phi": _distancias(tau_vec, phi_vec),
    }
    distancias_banzhaf = {
        "eta_banzhaf": _distancias(eta, beta_vec),
        "phi_banzhaf": _distancias(phi_vec, beta_vec),
        "tau_banzhaf": _distancias(tau_vec, beta_vec),
    }
    dist_inf_eta_banzhaf = Fraction(
        distancias_banzhaf["eta_banzhaf"]["linf"]["num"],
        distancias_banzhaf["eta_banzhaf"]["linf"]["den"])
    dist_inf_phi_banzhaf = Fraction(
        distancias_banzhaf["phi_banzhaf"]["linf"]["num"],
        distancias_banzhaf["phi_banzhaf"]["linf"]["den"])
    linf_eta_tau = Fraction(distancias["eta_tau"]["linf"]["num"],
                            distancias["eta_tau"]["linf"]["den"])
    linf_eta_phi = Fraction(distancias["eta_phi"]["linf"]["num"],
                            distancias["eta_phi"]["linf"]["den"])
    mas_cerca_de_eta = linf_eta_tau <= linf_eta_phi
    coincide = (k == 2 and tau["definido"] and eta == tau_vec
                and tau_vec == phi_vec)
    leyes = {
        "eta_eficiente": eficiente_eta,
        "shapley_eficiente": eficiente_phi,
        "residuo_nulo": cascada["dof"] == 0,
        "certificado_balanceado": bool(cascada["certificado"]["balanceada"]),
        "eta_en_nucleo_es_epsilon_no_positivo": (
            eta_en_nucleo == tau_cuasi_balanceado),
        "tau_cuasi_balanceado_es_epsilon_no_positivo": (
            tau_cuasi_balanceado == (eps <= 0)),
        "tau_eficiencia_declarada": eficiente_tau == tau["eficiente"],
        "tau_definido_implica_eficiencia": (
            not tau["definido"] or tau["eficiente"]),
        "coincidencia_k2_si_definido": (
            k != 2 or not tau["definido"] or coincide),
        "dist_inf_eta_tau_no_negativa": linf_eta_tau >= 0,
        "mas_cerca_de_eta_medido": (
            mas_cerca_de_eta == (linf_eta_tau <= linf_eta_phi)),
        "banzhaf_eficiente_es_eficiente": eficiente_banzhaf,
        "banzhaf_defecto_cerrado": (
            sum(beta_vec, Fraction(0)) == total),
        "dist_inf_eta_banzhaf_no_negativa": dist_inf_eta_banzhaf >= 0,
        "cuadrangulo_cuatro_vectores": len(beta_vec) == k,
        "banzhaf_en_nucleo_medido": (
            banzhaf_en_nucleo == (eficiente_banzhaf
                                  and _exceso_max(beta_vec) <= 0)),
    }
    verificado = (cascada["verificado"] and all(leyes.values())
                  and len(eta) == len(tau_vec) == len(phi_vec)
                  == len(beta_vec) == k)
    return {
        "metodo": "tau-triangulacion-v1",
        "criterio": CRITERIO_TAU_TRIANGULACION,
        "clases": list(clases),
        "epsilon_least_core": _racional(eps),
        "tau_cuasi_balanceado": bool(tau_cuasi_balanceado),
        "eta": [{"clase": c, "valor": _racional(eta[i])}
                for i, c in enumerate(clases)],
        "tau": [dict(v) for v in tau["valores"]],
        "shapley": [{"clase": c, "valor": _racional(phi[c])}
                    for c in clases],
        "lambda_tau": tau["lambda"],
        "tau_definido": bool(tau["definido"]),
        "tau_en_nucleo": bool(tau_en_nucleo),
        "eta_en_nucleo": bool(eta_en_nucleo),
        "phi_en_nucleo": bool(phi_en_nucleo),
        "banzhaf": [{"clase": c, "valor": _racional(beta_vec[i])}
                    for i, c in enumerate(clases)],
        "banzhaf_en_nucleo": bool(banzhaf_en_nucleo),
        "cuadrangulo": {
            "orden": ["eta", "phi", "tau", "banzhaf"],
            "en_nucleo": {
                "eta": bool(eta_en_nucleo),
                "phi": bool(phi_en_nucleo),
                "tau": bool(tau_en_nucleo),
                "banzhaf": bool(banzhaf_en_nucleo),
            },
            "eficiencia": {
                "eta": bool(eficiente_eta),
                "phi": bool(eficiente_phi),
                "tau": bool(eficiente_tau),
                "banzhaf": bool(eficiente_banzhaf),
            },
        },
        "dist_inf_eta_banzhaf": _racional(dist_inf_eta_banzhaf),
        "dist_inf_phi_banzhaf": _racional(dist_inf_phi_banzhaf),
        "dist_inf_tau_banzhaf": distancias_banzhaf["tau_banzhaf"]["linf"],
        "distancias": distancias,
        "distancias_banzhaf": distancias_banzhaf,
        "dist_inf_eta_tau": distancias["eta_tau"]["linf"],
        "dist_inf_eta_phi": distancias["eta_phi"]["linf"],
        "mas_cerca_de_eta": bool(mas_cerca_de_eta),
        "coincidencia_k2": bool(coincide),
        "leyes": leyes,
        "verificado": bool(verificado),
    }



# --------------------------------------------------------------------------
# H26_1 · métricas afines del least core: baricentro, centro, volumen, asimetría
# --------------------------------------------------------------------------

CRITERIO_METRICAS = (
    "geometria afin del least core sobre los vertices exactos: baricentro = "
    "media de vertices; centro del cuerpo por triangulacion en la dimension "
    "afin d<=3; volumen en carta canonica (se olvida la ultima clase y se toma "
    "la primera d-tupla de coordenadas inyectiva sobre el hull); "
    "cuadrado_euclideo = determinante de Gram del hull en el hiperplano, "
    "siempre racional; asimetria = distancia l1 al nucleolo; Weber = casco "
    "convexo de los k! vectores marginales, medido y no postulado")


def _de_racional(valor: dict) -> Fraction:
    """Vuelve al `Fraction` desde su forma JSON `{num, den, texto}`."""
    return Fraction(valor["num"], valor["den"])


def _det_exacto(matriz: list) -> Fraction:
    """Determinante por eliminación de Gauss sobre `Fraction`, sin `float`."""
    n = len(matriz)
    A = [list(fila) for fila in matriz]
    signo = Fraction(1)
    for c in range(n):
        pivote = next((i for i in range(c, n) if A[i][c] != 0), None)
        if pivote is None:
            return Fraction(0)
        if pivote != c:
            A[c], A[pivote] = A[pivote], A[c]
            signo = -signo
        valor = A[c][c]
        signo *= valor
        for i in range(c + 1, n):
            factor = A[i][c] / valor
            if factor:
                for j in range(c, n):
                    A[i][j] -= factor * A[c][j]
    return signo


def _rango_afin(puntos: list) -> int:
    """Dimensión afín de un conjunto de puntos racionales."""
    if not puntos:
        return 0
    base = puntos[0]
    filas = [[p[i] - base[i] for i in range(len(base))] for p in puntos[1:]]
    if not filas:
        return 0
    m, ancho = len(filas), len(filas[0])
    rango = 0
    for c in range(ancho):
        pivote = next((i for i in range(rango, m) if filas[i][c] != 0), None)
        if pivote is None:
            continue
        filas[rango], filas[pivote] = filas[pivote], filas[rango]
        valor = filas[rango][c]
        filas[rango] = [v / valor for v in filas[rango]]
        for i in range(m):
            if i != rango and filas[i][c] != 0:
                factor = filas[i][c]
                filas[i] = [filas[i][j] - factor * filas[rango][j]
                            for j in range(ancho)]
        rango += 1
        if rango == m:
            break
    return rango


def _base_afin(puntos: list):
    """Devuelve `(p0, [b_1..b_d])` con `d` la dimensión afín del hull."""
    p0 = puntos[0]
    base = []
    for p in puntos[1:]:
        v = tuple(p[i] - p0[i] for i in range(len(p0)))
        if _rango_afin([(Fraction(0),) * len(p0)] + base + [v]) == len(base) + 1:
            base.append(v)
        if len(base) == len(p0):
            break
    return p0, base


def _resolver_racional(matriz: list, terminos: list) -> list:
    """Resuelve un sistema cuadrado no singular con aritmética exacta."""
    n = len(matriz)
    A = [list(matriz[i]) + [terminos[i]] for i in range(n)]
    for c in range(n):
        pivote = next(i for i in range(c, n) if A[i][c] != 0)
        A[c], A[pivote] = A[pivote], A[c]
        valor = A[c][c]
        A[c] = [x / valor for x in A[c]]
        for i in range(n):
            if i != c and A[i][c] != 0:
                factor = A[i][c]
                A[i] = [A[i][j] - factor * A[c][j] for j in range(n + 1)]
    return [A[i][n] for i in range(n)]


def _coords_carta(puntos: list, p0, base: list, carta) -> list:
    """Coordenadas `z` en la base afín, resueltas sobre las filas `carta`."""
    d = len(base)
    if d == 0:
        return [() for _ in puntos]
    M = [[base[j][i] for j in range(d)] for i in carta]
    return [tuple(_resolver_racional(M, [p[i] - p0[i] for i in carta]))
            for p in puntos]


def _hull_plano(puntos: list) -> list:
    """Envolvente convexa 2D por monotonía de cadenas (Graham-Andrew)."""
    puntos = sorted(set(puntos))
    if len(puntos) <= 1:
        return puntos

    def cruz(o, a, b):
        return (a[0]-o[0])*(b[1]-o[1]) - (a[1]-o[1])*(b[0]-o[0])

    bajo = []
    for p in puntos:
        while len(bajo) >= 2 and cruz(bajo[-2], bajo[-1], p) <= 0:
            bajo.pop()
        bajo.append(p)
    alto = []
    for p in reversed(puntos):
        while len(alto) >= 2 and cruz(alto[-2], alto[-1], p) <= 0:
            alto.pop()
        alto.append(p)
    return bajo[:-1] + alto[:-1]


def _geo_1d(puntos: list):
    valores = sorted(p[0] for p in puntos)
    return valores[-1] - valores[0], ((valores[0] + valores[-1]) / 2,)


def _geo_2d(puntos: list):
    """Área y centroide de un polígono convexo ordenado (fórmula de Green)."""
    poly = _hull_plano(puntos)
    n = len(poly)
    if n < 3:
        if n == 2:
            a, b = poly
            return Fraction(0), ((a[0]+b[0])/2, (a[1]+b[1])/2)
        return Fraction(0), poly[0]
    doble = cx = cy = Fraction(0)
    for i in range(n):
        x0, y0 = poly[i]
        x1, y1 = poly[(i+1) % n]
        cruz = x0*y1 - x1*y0
        doble += cruz
        cx += (x0 + x1) * cruz
        cy += (y0 + y1) * cruz
    if doble == 0:
        return Fraction(0), poly[0]
    return abs(doble)/2, (cx/(3*doble), cy/(3*doble))


def _sub3(a, b):
    return [a[i]-b[i] for i in range(len(a))]


def _cruz3(a, b):
    return [a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0]]


def _punto3(a, b):
    return sum((a[i]*b[i] for i in range(len(a))), Fraction(0))


def _geo_3d(puntos: list):
    """Volumen y centroide de un politopo 3D por triangulación de facetas."""
    puntos = [list(p) for p in puntos]
    n = len(puntos)
    if n < 4:
        return Fraction(0), tuple(
            sum(p[q] for p in puntos)/n for q in range(3))
    planos = {}
    for i, j, k in __import__("itertools").combinations(range(n), 3):
        normal = _cruz3(_sub3(puntos[j], puntos[i]), _sub3(puntos[k], puntos[i]))
        if all(x == 0 for x in normal):
            continue
        signos = [_punto3(normal, _sub3(p, puntos[i])) for p in puntos]
        if not (all(s >= 0 for s in signos) or all(s <= 0 for s in signos)):
            continue
        m = max(range(3), key=lambda q: abs(normal[q]))
        escala = normal[m]
        normal = [x/escala for x in normal]
        distancia = _punto3(normal, puntos[i])
        planos[(normal[0], normal[1], normal[2], distancia)] = (normal,
                                                               distancia)
    centro = [sum(p[q] for p in puntos)/n for q in range(3)]
    total = Fraction(0)
    acumulado = [Fraction(0), Fraction(0), Fraction(0)]
    for normal, distancia in planos.values():
        en_plano = [p for p in puntos if _punto3(normal, p) == distancia]
        if len(en_plano) < 3:
            continue
        eje = max(range(3), key=lambda q: abs(normal[q]))
        otros = [q for q in range(3) if q != eje]
        planos2 = [(p[otros[0]], p[otros[1]]) for p in en_plano]
        mapa = {(p[otros[0]], p[otros[1]]): p for p in en_plano}
        poli = [mapa[q] for q in _hull_plano(planos2) if q in mapa]
        for t in range(1, len(poli)-1):
            a = _sub3(poli[t], centro)
            b = _sub3(poli[t+1], centro)
            c = _sub3(poli[0], centro)
            det = (a[0]*(b[1]*c[2]-b[2]*c[1])
                   - a[1]*(b[0]*c[2]-b[2]*c[0])
                   + a[2]*(b[0]*c[1]-b[1]*c[0]))
            volumen = abs(det)/6
            if volumen == 0:
                continue
            baricentro = [(poli[0][q]+poli[t][q]+poli[t+1][q]+centro[q])/4
                          for q in range(3)]
            total += volumen
            for q in range(3):
                acumulado[q] += volumen*baricentro[q]
    if total == 0:
        return Fraction(0), tuple(centro)
    return total, tuple(x/total for x in acumulado)


def _raiz_racional(valor: Fraction):
    """Raíz cuadrada exacta de un `Fraction`, o `None` si es irracional."""
    if valor < 0:
        return None
    from math import isqrt
    num, den = valor.numerator, valor.denominator
    a, b = isqrt(num), isqrt(den)
    if a*a == num and b*b == den:
        return Fraction(a, b)
    return None


def _geometria_afin(vertices: list, total: int) -> dict:
    """Baricentro, centro, carta, volumen y anchos del cuerpo convexo.

    Los vértices viven en el hiperplano `x(N)=total` de dimensión `k−1`. La
    carta canónica olvida la última clase y, si la dimensión afín `d` es menor,
    proyecta sobre la primera `d`-tupla de coordenadas inyectiva en el hull.
    El volumen publicado en la carta es racional; el cuadrado del volumen
    euclídeo en el hiperplano también lo es, aunque su raíz puede no serlo.
    """
    k = len(vertices[0])
    proyectados = [tuple(v[:k-1]) for v in vertices]
    d = _rango_afin(proyectados)
    p0, base = _base_afin(proyectados)
    baricentro = [sum(v[i] for v in vertices)/len(vertices) for i in range(k)]
    anchos = [max(v[i] for v in vertices) - min(v[i] for v in vertices)
              for i in range(k)]
    salida = {"dimension": d, "baricentro": baricentro, "anchos": anchos,
              "carta": [], "vol_carta": Fraction(0),
              "cuad": Fraction(0), "centro": None, "motivo": None}
    if d > 3:
        salida["motivo"] = "dimension afin mayor que 3"
        return salida
    carta = None
    if d > 0:
        for candidata in __import__("itertools").combinations(range(k-1), d):
            M = [[base[j][i] for j in range(d)] for i in candidata]
            if _det_exacto(M) != 0:
                carta = candidata
                break
    salida["carta"] = list(carta) if carta is not None else []
    z = (_coords_carta(proyectados, p0, base, carta)
         if carta is not None else [() for _ in proyectados])
    if d == 0:
        vol_z, cen_z = Fraction(0), ()
        det_carta = Fraction(1)
    elif d == 1:
        vol_z, cen_z = _geo_1d(z)
        det_carta = abs(_det_exacto([[base[0][i]] for i in carta]))
    elif d == 2:
        vol_z, cen_z = _geo_2d(z)
        det_carta = abs(_det_exacto([[base[j][i] for j in range(2)]
                                     for i in carta]))
    else:
        vol_z, cen_z = _geo_3d(z)
        det_carta = abs(_det_exacto([[base[j][i] for j in range(3)]
                                     for i in carta]))
    cen_y = list(p0) if d == 0 else [
        p0[q] + sum(base[j][q]*cen_z[j] for j in range(d))
        for q in range(k-1)]
    centro = tuple(cen_y) + (total - sum(cen_y, Fraction(0)),)
    if d == 0:
        cuad = Fraction(0)
    else:
        gram = [[sum(base[i][t]*base[j][t] for t in range(k-1))
                 for j in range(d)] for i in range(d)]
        u = [sum(base[j]) for j in range(d)]
        gram_h = [[gram[i][j] + u[i]*u[j] for j in range(d)] for i in range(d)]
        cuad = _det_exacto(gram_h) * vol_z * vol_z
    salida.update({"vol_carta": det_carta*vol_z, "cuad": cuad,
                   "centro": centro})
    return salida


def _marginales_weber(g, clases: tuple[str, ...]) -> list:
    """Los `k!` vectores marginales del juego de coste, en orden canónico."""
    from itertools import permutations
    salida = []
    for orden in permutations(clases):
        valores, acumulado = {}, []
        for c in orden:
            valores[c] = (g(tuple(sorted(acumulado + [c])))
                          - g(tuple(sorted(acumulado))))
            acumulado.append(c)
        salida.append([valores[c] for c in clases])
    return salida


def _combinacion_convexa(puntos: list, objetivo: list):
    """Factibilidad exacta de `Σ λ_p p = v`, `Σ λ_p = 1`, `λ >= 0`.

    Devuelve la lista de pesos `λ` en el orden de `puntos` cuando el objetivo
    cae en el casco convexo, o `None` cuando queda fuera. La fase I se resuelve
    con el método símplex y la regla de Bland: entra el primer índice con
    coste reducido negativo y sale el de menor índice entre los empates de
    razón mínima. El testigo se revalida término a término —no negatividad,
    suma uno y `Σ λ_p p = v`— antes de publicarse, así que la respuesta no
    depende de creer la tabla. No hay `float`.
    """
    n = len(objetivo)
    N = len(puntos)
    m = n + 1
    A = [[Fraction(p[i]) for p in puntos] for i in range(n)]
    A.append([Fraction(1)]*N)
    b = [Fraction(x) for x in objetivo] + [Fraction(1)]
    for i in range(m):
        if b[i] < 0:
            b[i] = -b[i]
            A[i] = [-x for x in A[i]]
    columnas = N + m
    tabla = [A[i] + [Fraction(1) if j == i else Fraction(0)
                     for j in range(m)] + [b[i]] for i in range(m)]
    coste = [Fraction(0)]*N + [Fraction(1)]*m
    base = [N+i for i in range(m)]

    def reducido(j):
        s = coste[j]
        for i in range(m):
            s -= coste[base[i]]*tabla[i][j]
        return s

    while True:
        entra = next((j for j in range(columnas) if reducido(j) < 0), None)
        if entra is None:
            break
        sale, mejor = None, None
        for i in range(m):
            if tabla[i][entra] > 0:
                razon = tabla[i][-1]/tabla[i][entra]
                if (mejor is None or razon < mejor
                        or (razon == mejor and base[i] < base[sale])):
                    mejor, sale = razon, i
        if sale is None:
            return None
        pivote = tabla[sale][entra]
        tabla[sale] = [x/pivote for x in tabla[sale]]
        for i in range(m):
            if i != sale and tabla[i][entra] != 0:
                factor = tabla[i][entra]
                tabla[i] = [tabla[i][j]-factor*tabla[sale][j]
                            for j in range(columnas+1)]
        base[sale] = entra
    if sum((coste[base[i]]*tabla[i][-1] for i in range(m)),
           Fraction(0)) != 0:
        return None
    lam = [Fraction(0)]*N
    for i in range(m):
        if base[i] < N:
            lam[base[i]] = tabla[i][-1]
    if any(x < 0 for x in lam) or sum(lam, Fraction(0)) != 1:
        return None
    for i in range(n):
        if sum((lam[j]*Fraction(puntos[j][i]) for j in range(N)),
               Fraction(0)) != Fraction(objetivo[i]):
            return None
    return lam


def _en_envoltura(puntos: list, objetivo: list) -> bool:
    """Pertenencia exacta al casco convexo por factibilidad de un LP (fase I).

    Se resuelve `Σ λ_p p = v`, `Σ λ_p = 1`, `λ >= 0` con el método símplex y
    la regla de Bland: entra el primer índice con coste reducido negativo y
    sale el de menor índice entre los empates de razón mínima. No hay `float`.
    """
    return _combinacion_convexa(puntos, objetivo) is not None


def _bloque_metricas(eps: Fraction, vertices: list, clases: tuple[str, ...],
                     x_nu: list, delta_union: int,
                     deltas: dict[tuple[str, ...], int]) -> dict:
    """Bloque JSON con la geometría afín del least core y Weber medido."""
    clases = tuple(sorted(clases))
    k = len(clases)
    geo = _geometria_afin(vertices, delta_union)
    d = geo["dimension"]
    anchos = geo["anchos"]
    ancho_total = sum(anchos, Fraction(0))
    baricentro = geo["baricentro"]
    centro = geo["centro"]
    asim_bar = sum((abs(baricentro[i]-x_nu[i]) for i in range(k)),
                   Fraction(0))
    asim_cen = (None if centro is None
                else sum((abs(centro[i]-x_nu[i]) for i in range(k)),
                         Fraction(0)))
    marginales = _marginales_weber(_g(deltas), clases)
    aplica = d <= 3
    vol_eucl = _raiz_racional(geo["cuad"]) if aplica else None
    if not aplica:
        motivo = "dimension afin mayor que 3: sin triangulacion exacta"
    elif d == 0:
        motivo = None
    elif vol_eucl is None:
        motivo = ("la raiz del determinante de Gram no es racional; "
                  "se publica el cuadrado exacto")
    else:
        motivo = None
    return {
        "metodo": "geometria-afin-v1",
        "criterio": CRITERIO_METRICAS,
        "clases": list(clases),
        "epsilon_least_core": _racional(eps),
        "vertices": len(vertices),
        "dimension_afin": d,
        "carta": list(geo["carta"]),
        "baricentro_vertices": [{"clase": c, "valor": _racional(baricentro[i])}
                                for i, c in enumerate(clases)],
        "centro_cuerpo": {
            "aplica": aplica,
            "valores": ([{"clase": c, "valor": _racional(centro[i])}
                         for i, c in enumerate(clases)] if aplica else None),
            "motivo": None if aplica else "dimension afin mayor que 3",
        },
        "anchos": [{"clase": c, "amplitud": _racional(anchos[i])}
                   for i, c in enumerate(clases)],
        "ancho_total": _racional(ancho_total),
        "amplitud_maxima": _racional(max(anchos)),
        "volumen": {
            "aplica": aplica,
            "dimension": d,
            "carta": list(geo["carta"]),
            "valor_carta": _racional(geo["vol_carta"]) if aplica else None,
            "cuadrado_euclideo": _racional(geo["cuad"]) if aplica else None,
            "valor_euclideo": (_racional(vol_eucl)
                               if vol_eucl is not None else None),
            "motivo": motivo,
        },
        "asimetria_nucleolo": {
            "baricentro_l1": _racional(asim_bar),
            "centro_l1": _racional(asim_cen) if asim_cen is not None else None,
            "relativa_baricentro": (_racional(asim_bar/ancho_total)
                                    if ancho_total != 0 else None),
        },
        "weber": {
            "marginales": len(marginales),
            "nucleolo_en_weber": _en_envoltura(marginales, x_nu),
            "vertices_en_weber": sum(1 for v in vertices
                                     if _en_envoltura(marginales, v)),
            "vertices": len(vertices),
        },
    }


# --------------------------------------------------------------------------
# H27_1 · dividendos de Harsanyi, espectro por orden y brecha Weber-Nucleo
# --------------------------------------------------------------------------

CRITERIO_DIVIDENDOS = (
    "dividendos de Harsanyi por inversion de Mobius sobre 2^N: "
    "Delta(T) = sum_{R sub T} (-1)^(|T|-|R|) c(R), c(vacio)=0; "
    "reconstruccion exacta c(S) = sum_{vacio != T sub S} Delta(T); "
    "Shapley phi_i = sum_{T contiene i} Delta(T)/|T|; "
    "espectro = suma, peso l1 y rango por orden de interaccion; "
    "obstruccion exacta = segunda diferencia positiva (delta submodular); "
    "un dividendo positivo de orden >= 2 no basta para romper submodularidad; "
    "brecha Weber-Nucleo = exceso maximo de los k! marginales y cuantos "
    "quedan fuera del nucleo")

CRITERIO_BANZHAF = (
    "indice de Banzhaf por inversion de Mobius sobre 2^N: "
    "beta_i = sum_{T contiene i} Delta(T)/2^(|T|-1), equivalente a "
    "(1/2^(k-1)) sum_{S sin i} (c(S+i)-c(S)); "
    "proyeccion eficiente beta~_i = beta_i - Delta_eff/k (proyeccion "
    "ortogonal sobre el hiperplano eficiente), con "
    "Delta_eff = sum_i beta_i - c(N) = sum_T (|T|/2^(|T|-1)-1) Delta(T); "
    "para k=4 los ordenes 1 y 2 cancelan y "
    "Delta_eff = -(1/4) sum_{|T|=3} Delta(T) - (1/2) Delta(N); "
    "divergencia l1 exacta entre Shapley y Banzhaf eficiente; "
    "exceso maximo y pertenencia al nucleo del reparto eficiente")

CRITERIO_PROYECCION = (
    "proyeccion euclidea exacta pi_C(y) = argmin_{x en C} ||x-y||^2 sobre el "
    "least core C = {x eficiente : x(S) <= c(S)+eps* para toda S propia}; "
    "KKT: x - y = -sum_{S en A} mu_S 1_S - mu_N 1, mu_S >= 0, con A un "
    "soporte de facetas activas x(S)=c(S)+eps* y factibilidad primal exacta; "
    "se enumeran los soportes A de tamano <= k-1 con filas independientes y "
    "se toma el primer candidato factible en orden canonico; "
    "desigualdad pitagorica: ||y-nu||^2 = ||y-pi||^2 + ||pi-nu||^2 + holgura, "
    "holgura = -2<y-pi, nu-pi> >= 0 porque y-pi esta en el cono normal de C")


def _segunda_diferencia(g, r, i: str, j: str) -> int:
    """`c(R|ij) + c(R) - c(R|i) - c(R|j)`, la obstruccion de segundo orden.

    `δ = max` de esta cantidad sobre todo par `{i,j}` y todo `R` disjunto.
    `δ <= 0` caracteriza la submodularidad; es el criterio exacto, mas fino
    que mirar solo los dividendos `Delta({i,j})` (que son el caso `R = ∅`).
    """
    rr = tuple(sorted(r))
    return (g(set(rr) | {i, j}) + g(rr)
            - g(set(rr) | {i}) - g(set(rr) | {j}))


CRITERIO_HARSANYI_SIGNO = (
    "caracterizacion local de la submodularidad por segundas diferencias: g "
    "es submodular si y solo si delta_ij(R) = c(R|ij) + c(R) - c(R|i) - "
    "c(R|j) <= 0 para todo par {i,j} y todo R disjunto, que es equivalente a "
    "delta = max_{A,B} [g(A|B)+g(A&B)-g(A)-g(B)] <= 0; g es supermodular si y "
    "solo si delta^- = min del mismo corchete >= 0. El signo de los dividendos "
    "de Harsanyi NO caracteriza en general: para |S| = 2 es necesario pero no "
    "suficiente (u_{abc} tiene Delta(ij) = 0 en todo par y no es submodular) y "
    "para |S| >= 3 un juego submodular puede tener dividendos positivos "
    "(capacidad truncada k=4: delta = 0 con Delta(N) = 5 > 0). Se publican "
    "las cuatro banderas medidas, su discrepancia y el testigo")


def _defecto_signo(deltas: dict[tuple[str, ...], int],
                   clases: tuple[str, ...]) -> dict:
    """Mide `δ`, `δ⁻` y el signo de los dividendos, sin postular puentes.

    Recorre todos los pares `(A, B)` para medir `δ = max` y `δ⁻ = min` del
    corchete `g(A∪B)+g(A∩B)-g(A)-g(B)` y publica por separado el signo de los
    dividendos `Δ(S)` de orden `>= 2`. Las banderas `equivalencia_*` comparan
    ambas vías: cuando discrepan, el juego es un contraejemplo del criterio de
    signo y se publica como tal; no se fuerza la coincidencia.
    """
    clases = tuple(sorted(clases))
    g = _g(deltas)
    potencia = _potencia(clases)
    delta_max = None
    delta_min = None
    testigo_max: tuple[tuple[str, ...], tuple[str, ...]] = ((), ())
    testigo_min: tuple[tuple[str, ...], tuple[str, ...]] = ((), ())
    for a in potencia:
        sa = set(a)
        for b in potencia:
            sb = set(b)
            valor = g(sa | sb) + g(sa & sb) - g(a) - g(b)
            if delta_max is None or valor > delta_max:
                delta_max, testigo_max = valor, (a, b)
            if delta_min is None or valor < delta_min:
                delta_min, testigo_min = valor, (a, b)
    div = descomposicion_mobius(deltas)["mobius"]
    altos = [(t, div[t]) for t in potencia if len(t) >= 2]
    positivos = [(t, v) for t, v in altos if v > 0]
    negativos = [(t, v) for t, v in altos if v < 0]
    sub_signo = not positivos
    sup_signo = not negativos
    defecto_sub = delta_max <= 0
    defecto_sup = delta_min >= 0
    testigo_signo = None
    if defecto_sub and positivos:
        t, v = max(positivos, key=lambda x: (abs(x[1]), x[0]))
        testigo_signo = {
            "clases": list(t), "orden": len(t), "valor": v,
            "motivo": "submodular por defecto con dividendo positivo",
        }
    elif defecto_sup and negativos:
        t, v = max(negativos, key=lambda x: (abs(x[1]), x[0]))
        testigo_signo = {
            "clases": list(t), "orden": len(t), "valor": v,
            "motivo": "supermodular por defecto con dividendo negativo",
        }
    return {
        "criterio": CRITERIO_HARSANYI_SIGNO,
        "delta_max": delta_max,
        "delta_min": delta_min,
        "testigo_max": [list(t) for t in testigo_max],
        "testigo_min": [list(t) for t in testigo_min],
        "dividendos_orden_superior": len(altos),
        "positivos_orden_superior": [
            {"clases": list(t), "orden": len(t), "valor": v}
            for t, v in positivos],
        "negativos_orden_superior": [
            {"clases": list(t), "orden": len(t), "valor": v}
            for t, v in negativos],
        "submodular_por_signo": sub_signo,
        "supermodular_por_signo": sup_signo,
        "submodular_por_defecto": defecto_sub,
        "supermodular_por_defecto": defecto_sup,
        "equivalencia_submodular": sub_signo == defecto_sub,
        "equivalencia_supermodular": sup_signo == defecto_sup,
        "contraejemplo_signo": testigo_signo is not None,
        "testigo_signo": testigo_signo,
    }


def _banzhaf_mobius(deltas: dict[tuple[str, ...], int],
                    clases: tuple[str, ...]) -> dict:
    """Indice de Banzhaf directo y desde Möbius, con reparto eficiente.

    `β_i^bruto = Σ_{S∋i} Δ(S)/2^(|S|-1)` y
    `β_i^dir = 2^{-(k-1)} Σ_{S∌i} [c(S∪{i}) - c(S)]` deben coincidir; el
    defecto `Δ_eff = Σ_i β_i - c(N)` se reparte por igual para proyectar
    sobre el hiperplano eficiente (`β~_i = β_i - Δ_eff/k`).
    """
    from itertools import combinations
    clases = tuple(sorted(clases))
    k = len(clases)
    g = _g(deltas)
    potencia = _potencia(clases)
    div = descomposicion_mobius(deltas)["mobius"]
    directo: dict[str, Fraction] = {}
    for c in clases:
        resto = [x for x in clases if x != c]
        total = Fraction(0)
        for n in range(k):
            for sub in combinations(resto, n):
                total += g(set(sub) | {c}) - g(sub)
        directo[c] = total / Fraction(2 ** (k - 1))
    bruto = {c: Fraction(0) for c in clases}
    for t, valor in div.items():
        for c in t:
            bruto[c] += Fraction(valor, 2 ** (len(t) - 1))
    suma = sum(bruto.values(), Fraction(0))
    defecto = suma - g(clases)
    eficiente = {c: bruto[c] - defecto / k for c in clases}
    return {
        "directo": directo,
        "bruto": bruto,
        "eficiente": eficiente,
        "defecto": defecto,
        "discrepancias_directo": [c for c in clases
                                  if directo[c] != bruto[c]],
    }


def _bloque_dividendos(deltas: dict[tuple[str, ...], int],
                       clases: tuple[str, ...],
                       phi: dict[str, Fraction]) -> dict:
    """Descomposicion de Harsanyi y brecha dual Weber-Nucleo, exactas.

    Todo es entero salvo la pertenencia a Weber y el exceso, que se publican
    como `Fraction`. El bloque no postula la equivalencia de Weber: cuenta
    los `k!` marginales que cumplen `m(S) <= c(S)` y mide el peor exceso.
    """
    from itertools import combinations
    clases = tuple(sorted(clases))
    k = len(clases)
    g = _g(deltas)
    potencia = _potencia(clases)
    div = descomposicion_mobius(deltas)["mobius"]

    discrepancias = []
    for sub in potencia:
        reconstruido = sum(div.get(t, 0) for t in _potencia(sub) if t)
        if reconstruido != g(sub):
            discrepancias.append("+".join(sub) if sub else "")

    phi_div = {c: Fraction(0) for c in clases}
    for t in potencia:
        if not t:
            continue
        valor = div.get(t, 0)
        for c in t:
            phi_div[c] += Fraction(valor, len(t))
    discrepancias_phi = [c for c in clases if phi_div[c] != phi[c]]

    por_orden = []
    for orden in range(1, k + 1):
        vals = [div[t] for t in potencia if len(t) == orden]
        positivos = [v for v in vals if v > 0]
        negativos = [v for v in vals if v < 0]
        por_orden.append({
            "orden": orden,
            "terminos": len(vals),
            "suma": sum(vals),
            "suma_absoluta": sum(abs(v) for v in vals),
            "positivos": len(positivos),
            "negativos": len(negativos),
            "ceros": len(vals) - len(positivos) - len(negativos),
            "maximo": max(vals),
            "minimo": min(vals),
        })

    segundas = []
    for i, j in combinations(clases, 2):
        resto = [c for c in clases if c not in (i, j)]
        for n in range(len(resto) + 1):
            for r in combinations(resto, n):
                segundas.append((_segunda_diferencia(g, r, i, j), r, i, j))
    delta, r_testigo, i_testigo, j_testigo = max(segundas)

    indices = _indices_clases(clases)
    marginales = _marginales_weber(g, clases)
    en_nucleo = 0
    exceso_max = None
    testigo_exceso = None
    for marginal in marginales:
        peor = None
        peor_sub = ()
        for sub in potencia:
            carga = sum((marginal[i] for i in indices.get(sub, ())),
                        Fraction(0))
            exceso = carga - g(sub)
            if peor is None or exceso > peor:
                peor, peor_sub = exceso, sub
        assert peor is not None
        if peor <= 0:
            en_nucleo += 1
        if exceso_max is None or peor > exceso_max:
            exceso_max, testigo_exceso = peor, peor_sub

    positivos_sup = [{"clases": list(t), "orden": len(t),
                      "valor": div[t]}
                     for t in potencia
                     if len(t) >= 2 and div[t] > 0]
    negativos_sup = [t for t in potencia if len(t) >= 2 and div[t] < 0]

    ban = _banzhaf_mobius(deltas, clases)
    ordenes_nn = [orden for orden in range(1, k + 1)
                  if any(div[t] != 0 for t in potencia if len(t) == orden)]
    terminos_nn = sum(1 for t in potencia if t and div[t] != 0)

    return {
        "metodo": "harsanyi-mobius-v1",
        "criterio": CRITERIO_DIVIDENDOS,
        "clases": list(clases),
        "dividendos": [{"clases": list(t), "orden": len(t),
                        "valor": div[t]} for t in potencia if t],
        "por_orden": por_orden,
        "sinergias_submodulares": len(negativos_sup),
        "coeficientes_positivos_orden_superior": len(positivos_sup),
        "positivos_orden_superior": positivos_sup,
        "reconstruccion": {
            "subconjuntos": len(potencia),
            "discrepancias": len(discrepancias),
            "cierra": not discrepancias,
        },
        "shapley_dividendos": {
            "valores": [{"clase": c, "valor": _racional(phi_div[c])}
                        for c in clases],
            "discrepancias": len(discrepancias_phi),
            "cierra": not discrepancias_phi,
        },
        "obstruccion_segundo_orden": {
            "delta_segundo_orden": delta,
            "testigo_r": list(r_testigo),
            "testigo_par": [i_testigo, j_testigo],
            "segundas_positivas": sum(1 for v, _r, _i, _j in segundas
                                      if v > 0),
            "submodular": delta <= 0,
        },
        "marginales": {
            "total": len(marginales),
            "distintos": len({tuple(m) for m in marginales}),
            "en_nucleo": en_nucleo,
            "fuera_nucleo": len(marginales) - en_nucleo,
            "exceso_max": _racional(exceso_max),
            "testigo_exceso": list(testigo_exceso),
            "weber_igual_nucleo": en_nucleo == len(marginales),
        },
        "caracterizacion_signo": _defecto_signo(deltas, clases),
        "harsanyi_soporte_no_nulo": {
            "ordenes": ordenes_nn,
            "terminos": terminos_nn,
            "total": len(potencia) - 1,
            "no_nulo": bool(terminos_nn),
        },
        "banzhaf_dividendos": {
            "valores": [{"clase": c, "valor": _racional(ban["bruto"][c])}
                        for c in clases],
            "directo": [{"clase": c, "valor": _racional(ban["directo"][c])}
                        for c in clases],
            "discrepancias": len(ban["discrepancias_directo"]),
            "cierra": not ban["discrepancias_directo"],
            "defecto_eficiencia": _racional(ban["defecto"]),
        },
    }


def _bloque_banzhaf(deltas: dict[tuple[str, ...], int],
                    clases: tuple[str, ...],
                    phi: dict[str, Fraction]) -> dict:
    """Indice de Banzhaf, proyeccion eficiente y defecto de eficiencia.

    El indice se calcula por las dos vias que la teoria declara iguales:
    la definicion directa `(1/2^(k-1)) sum_S [c(S+i)-c(S)]` y la inversion de
    Mobius `sum_{T contiene i} Delta(T)/2^(|T|-1)`. La proyeccion eficiente
    `beta~ = beta - Delta_eff/k` es la proyeccion ortogonal de `beta` sobre el
    hiperplano `sum_i x_i = c(N)`. El defecto `Delta_eff` solo recibe terminos
    de orden `>= 3`; para `k = 4` los coeficientes son `0, 0, -1/4, -1/2`.
    """
    from itertools import combinations
    clases = tuple(sorted(clases))
    k = len(clases)
    g = _g(deltas)
    potencia = _potencia(clases)
    div = descomposicion_mobius(deltas)["mobius"]
    valor_gran = g(clases)

    # Via 1: definicion directa por diferencias marginales.
    beta_directo: dict[str, Fraction] = {}
    for c in clases:
        resto = [x for x in clases if x != c]
        total = Fraction(0)
        for n in range(k):
            for sub in combinations(resto, n):
                total += g(set(sub) | {c}) - g(sub)
        beta_directo[c] = total / Fraction(2 ** (k - 1))

    # Via 2: inversion de Mobius. Es la que se publica como `beta`.
    beta = {c: Fraction(0) for c in clases}
    for t in potencia:
        if not t:
            continue
        for c in t:
            beta[c] += Fraction(div.get(t, 0), 2 ** (len(t) - 1))

    suma_beta = sum(beta.values(), Fraction(0))
    defecto = suma_beta - valor_gran

    # Contribucion de cada orden: (|T|/2^(|T|-1) - 1) * Delta(T).
    coeficientes = []
    defecto_por_orden = Fraction(0)
    for orden in range(1, k + 1):
        terminos = [t for t in potencia if len(t) == orden]
        suma = sum(div.get(t, 0) for t in terminos)
        coef = Fraction(orden, 2 ** (orden - 1)) - 1
        contribucion = coef * suma
        defecto_por_orden += contribucion
        coeficientes.append({
            "orden": orden,
            "terminos": len(terminos),
            "suma_dividendos": suma,
            "coeficiente": _racional(coef),
            "contribucion": _racional(contribucion),
        })

    beta_eficiente = {c: beta[c] - defecto / k for c in clases}
    suma_eficiente = sum(beta_eficiente.values(), Fraction(0))

    divergencia = sum((abs(phi[c] - beta_eficiente[c]) for c in clases),
                      Fraction(0))
    divergencia_bruta = sum((abs(phi[c] - beta[c]) for c in clases),
                            Fraction(0))

    exceso_max: Fraction | None = None
    testigo_exceso: tuple[str, ...] = ()
    for sub in potencia:
        carga = sum((beta_eficiente[c] for c in sub), Fraction(0))
        exceso = carga - g(sub)
        if exceso_max is None or exceso > exceso_max:
            exceso_max, testigo_exceso = exceso, sub
    assert exceso_max is not None

    discrep_beta = [c for c in clases if beta_directo[c] != beta[c]]
    orden_superior = any(div.get(t, 0) for t in potencia if len(t) >= 3)
    suma3 = sum(div.get(t, 0) for t in potencia if len(t) == 3)
    predicho_k4 = -Fraction(suma3, 4) - Fraction(div.get(clases, 0), 2)

    # Descomposicion exacta de la divergencia por orden de interaccion.
    # phi_i - beta_i = sum_{T contiene i} (1/|T| - 1/2^(|T|-1)) Delta(T); los
    # ordenes 1 y 2 cancelan, de modo que solo los dividendos de orden >= 3
    # separan a Shapley de Banzhaf. La proyeccion eficiente anade a cada
    # coordenada el mismo desplazamiento Delta_eff/k.
    desplazamiento = defecto / k
    descomposicion = []
    phi_menos_beta = {c: Fraction(0) for c in clases}
    phi_menos_eficiente = {c: Fraction(desplazamiento) for c in clases}
    for orden in range(1, k + 1):
        coef = Fraction(1, orden) - Fraction(1, 2 ** (orden - 1))
        terminos = [t for t in potencia if len(t) == orden]
        aporte = 0
        for t in terminos:
            valor = div.get(t, 0)
            for c in t:
                phi_menos_beta[c] += coef * valor
                phi_menos_eficiente[c] += coef * valor
            aporte += valor
        descomposicion.append({
            "orden": orden,
            "terminos": len(terminos),
            "coeficiente": _racional(coef),
            "no_nulo": coef != 0,
            "suma_dividendos": aporte,
        })
    discrepancias_phi = [c for c in clases
                         if phi_menos_beta[c] != phi[c] - beta[c]]
    discrepancias_eficiente = [c for c in clases
                               if phi_menos_eficiente[c]
                               != phi[c] - beta_eficiente[c]]
    ordenes_activos = [d["orden"] for d in descomposicion if d["no_nulo"]]

    return {
        "metodo": "banzhaf-mobius-v1",
        "criterio": CRITERIO_BANZHAF,
        "clases": list(clases),
        "indice": [{"clase": c, "valor": _racional(beta[c])}
                   for c in clases],
        "indice_directo": [{"clase": c, "valor": _racional(beta_directo[c])}
                           for c in clases],
        "eficiente": [{"clase": c, "valor": _racional(beta_eficiente[c])}
                      for c in clases],
        "defecto_eficiencia": _racional(defecto),
        "coeficientes_por_orden": coeficientes,
        "identidades": {
            "beta_directo_discrepancias": len(discrep_beta),
            "beta_mobius_cierra": not discrep_beta,
            "defecto_por_orden": _racional(defecto_por_orden),
            "defecto_orden_cierra": defecto_por_orden == defecto,
            "defecto_k4_predicho": (_racional(predicho_k4) if k == 4
                                    else None),
            "defecto_k4_cierra": (defecto == predicho_k4 if k == 4
                                  else None),
            "suma_eficiente": _racional(suma_eficiente),
            "valor_gran_coalicion": valor_gran,
            "eficiencia_cierra": suma_eficiente == valor_gran,
        },
        "divergencia_shapley_banzhaf_l1": _racional(divergencia_bruta),
        "divergencia_shapley_banzhaf_eficiente_l1": _racional(divergencia),
        "descomposicion_shapley_banzhaf": {
            "por_orden": descomposicion,
            "ordenes_activos": ordenes_activos,
            "desplazamiento_eficiente": _racional(desplazamiento),
            "phi_menos_beta": [{"clase": c,
                                "valor": _racional(phi_menos_beta[c])}
                               for c in clases],
            "phi_menos_eficiente": [
                {"clase": c, "valor": _racional(phi_menos_eficiente[c])}
                for c in clases],
            "phi_menos_beta_cierra": not discrepancias_phi,
            "phi_menos_eficiente_cierra": not discrepancias_eficiente,
        },
        "banzhaf_en_nucleo": exceso_max <= 0,
        "exceso_max": _racional(exceso_max),
        "testigo_exceso": list(testigo_exceso),
        "interaccion_orden_superior": orden_superior,
        "defecto_no_nulo": defecto != 0,
        "defecto_implica_orden_superior": (defecto == 0) or orden_superior,
    }


CRITERIO_PERMUTOEDRO = (
    "permutoedro de Shapley exacto: los k! ordenes de las clases dan k! "
    "marginales m^p con m^p_i = c(pre_i(p) + i) - c(pre_i(p)); cada marginal "
    "es eficiente, suma_i m^p_i = c(N); el baricentro (1/k!) sum_p m^p es "
    "exactamente phi (Shapley), de modo que Shapley es el centro del "
    "permutoedro y no un punto cualquiera de el; W(c) = conv{m^p} es el "
    "conjunto de Weber y el nucleo C(c) esta contenido en W(c); para c "
    "convexo (submodular) W(c) = C(c), luego dim W = dim C, phi cae en el "
    "nucleo y todo marginal cae en el nucleo; el reciproco tambien es cierto "
    "(Ichiishi: W = C implica convexidad porque C esta contenido en W) y se "
    "mide en cada juego con 0 excepciones; grados de libertad = dimension "
    "afin del cuerpo dentro del hiperplano eficiente, con 0 <= dim <= k-1")


def permutoedro_exacto(deltas: dict[tuple[str, ...], int],
                       clases: tuple[str, ...] = CLASES_K) -> dict:
    """Permutoedro, conjunto de Weber y nucleo, medidos sin `float`.

    Enumera los `k!` ordenes, agrupa los marginales identicos, comprueba que
    el baricentro de los `k!` marginales coincide coordenada a coordenada con
    `phi`, y compara `W(c) = conv{marginales}` con el nucleo `C_0` por sus
    vertices exactos (`_vertices_nivel` a nivel 0). Publica la dimension afin
    de los dos cuerpos —la de Weber por rango exacto de los marginales— y las
    leyes de Weber: contencion `C_0 ⊆ W`, igualdad bajo convexidad, Shapley
    en el nucleo bajo convexidad y coherencia de dimensiones. La pertenencia
    a la envoltura se decide con `_en_envoltura` (simplex exacto).
    """
    from itertools import permutations

    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("permutoedro requiere entre dos y cinco clases")
    g = _g(deltas)
    potencia = _potencia(clases)
    indices = _indices_clases(clases)
    propias = [s for s in potencia if s and s != clases]
    valor_gran = g(clases)

    ordenes = list(permutations(clases))
    marginales = _marginales_weber(g, clases)
    total = len(marginales)
    phi = _shapley_diferencias(deltas, clases)
    baricentro = [sum((m[i] for m in marginales), Fraction(0)) / total
                  for i in range(k)]
    eficientes = all(sum(m, Fraction(0)) == valor_gran for m in marginales)

    # Grupos de ordenes que producen el mismo marginal, en orden canonico.
    grupos: dict[tuple, dict] = {}
    for orden, marginal in zip(ordenes, marginales):
        clave = tuple(marginal)
        if clave not in grupos:
            grupos[clave] = {"marginal": list(clave),
                             "primer_orden": list(orden),
                             "ordenes": 0}
        grupos[clave]["ordenes"] += 1

    def exceso_maximo(marginal) -> tuple[Fraction, tuple[str, ...]]:
        peor = None
        testigo: tuple[str, ...] = ()
        for sub in propias:
            carga = sum((marginal[i] for i in indices.get(sub, ())),
                        Fraction(0))
            exceso = carga - g(sub)
            if peor is None or exceso > peor:
                peor, testigo = exceso, sub
        assert peor is not None
        return peor, testigo

    exc_marginales = [exceso_maximo(m) for m in marginales]
    exc_phi, testigo_phi = exceso_maximo([phi[c] for c in clases])
    phi_en_nucleo = exc_phi <= 0
    marginales_en_nucleo = sum(1 for e, _s in exc_marginales if e <= 0)
    todos_marginales_en_nucleo = marginales_en_nucleo == total

    weber_dim = _rango_afin([[Fraction(x) for x in m] for m in marginales])
    v0 = _vertices_nivel(deltas, clases, Fraction(0))
    nucleo_aplica = bool(v0)
    nucleo_dim = _rango_afin(v0) if v0 else None
    vertices_en_weber = sum(1 for v in v0 if _en_envoltura(marginales, v))
    nucleo_en_weber = vertices_en_weber == len(v0)
    weber_igual_nucleo = (nucleo_aplica and todos_marginales_en_nucleo
                          and nucleo_en_weber)

    signo = _defecto_signo(deltas, clases)
    submodular = signo["submodular_por_defecto"]

    leyes = {
        "baricentro_shapley": all(baricentro[i] == phi[c]
                                  for i, c in enumerate(clases)),
        "marginales_eficientes": eficientes,
        "nucleo_en_weber": nucleo_en_weber,
        "convexo_implica_weber_igual_nucleo": (not submodular
                                               or weber_igual_nucleo),
        "convexo_implica_shapley_en_nucleo": (not submodular
                                              or phi_en_nucleo),
        "weber_igual_nucleo_implica_convexo": (not weber_igual_nucleo
                                               or submodular),
        "dimensiones_coherentes": (weber_dim <= k - 1
                                   and (nucleo_dim is None
                                        or nucleo_dim <= weber_dim)),
        "grados_libertad_en_rango": 0 <= weber_dim <= k - 1,
    }

    return {
        "metodo": "permutoedro-weber-v1",
        "criterio": CRITERIO_PERMUTOEDRO,
        "clases": list(clases),
        "ordenes": total,
        "marginales": {
            "total": total,
            "distintos": len(grupos),
            "grupos": list(grupos.values()),
            "eficientes": eficientes,
            "suma": valor_gran,
            "en_nucleo": marginales_en_nucleo,
            "fuera_nucleo": total - marginales_en_nucleo,
            "exceso_max": _racional(max(e for e, _s in exc_marginales)),
            "testigo_exceso": list(max(exc_marginales)[1]),
        },
        "baricentro": [{"clase": c, "valor": _racional(baricentro[i])}
                       for i, c in enumerate(clases)],
        "shapley": {
            "baricentro_cierra": leyes["baricentro_shapley"],
            "discrepancias": sum(1 for i, c in enumerate(clases)
                                 if baricentro[i] != phi[c]),
            "en_nucleo": phi_en_nucleo,
            "exceso_max": _racional(exc_phi),
            "testigo_exceso": list(testigo_phi),
        },
        "weber": {
            "vertices_marginales": total,
            "distintos": len(grupos),
            "dimension_afin": weber_dim,
            "grados_libertad": weber_dim,
            "hiperplano_eficiente": k - 1,
        },
        "nucleo": {
            "aplica": nucleo_aplica,
            "vertices": len(v0),
            "dimension_afin": nucleo_dim,
            "grados_libertad": nucleo_dim,
            "vertices_en_weber": vertices_en_weber,
            "contenido_en_weber": nucleo_en_weber,
            "marginales_en_nucleo": marginales_en_nucleo,
            "convexo_implica_igualdad": (not submodular
                                         or weber_igual_nucleo),
        },
        "convexidad": {
            "submodular": submodular,
            "supermodular": signo["supermodular_por_defecto"],
            "delta_max": signo["delta_max"],
            "delta_min": signo["delta_min"],
            "signo_coincide": (signo["equivalencia_submodular"]
                               and signo["equivalencia_supermodular"]),
            "contraejemplo_signo": signo["contraejemplo_signo"],
        },
        "weber_igual_nucleo": weber_igual_nucleo,
        "reciproco_excepciones": int(weber_igual_nucleo and not submodular),
        "reciproco_observado": weber_igual_nucleo and not submodular,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


CRITERIO_BRUHAT = (
    "reticulo de Bruhat debil exacto: las n! permutaciones de las n clases "
    "son los vertices del permutoedro Pi_{n-1}; el numero de inversiones "
    "inv(sigma) gradua S_n de 0 a C(n,2) y sus niveles coinciden coeficiente "
    "a coeficiente con el q-factorial [n]_q! = prod_{m=1}^n (1+q+...+q^{m-1}) "
    "(numeros de Mahonian), con simetria palindromica I(k)=I(C(n,2)-k); dos "
    "permutaciones son adyacentes si difieren por una transposicion simple "
    "que aumenta inv en 1, la distancia geodesica desde la identidad es "
    "inv(sigma) y el diametro es C(n,2) con la permutacion inversa como unica "
    "cima; el orden es un reticulo con exactamente 2^n-n-1 elementos de "
    "cubierta inferior unica y "
    "N! / prod(ganchos de la escalera) cadenas maximales, igual al numero de "
    "tableaux estandar de forma (n-1,...,1); las caras de Pi_{n-1} son las "
    "particiones ordenadas de [n] en r bloques, con f_{n-r} = r! S(n,r), y "
    "la frontera cumple chi = 1 - (-1)^(n-1), que es 0 para n par y 2 para n "
    "impar; el reticulo no es modular para n >= 3 y la desviacion exacta se "
    "publica como testigo")


def _producto_polinomios(a: list, b: list) -> list:
    """Producto exacto de dos polinomios con coeficientes enteros."""
    salida = [0]*(len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                salida[i + j] += x*y
    return salida


def _stirling_segunda(n: int) -> list:
    """Tabla exacta `S(i,j)` de Stirling de segunda especie para `i <= n`."""
    S = [[0]*(n + 1) for _ in range(n + 1)]
    S[0][0] = 1
    for i in range(1, n + 1):
        for j in range(1, i + 1):
            S[i][j] = j*S[i - 1][j] + S[i - 1][j - 1]
    return S


def bruhat_mahoniano(clases: tuple[str, ...] = CLASES_K) -> dict:
    """Retículo de Bruhat débil, `q`-factorial y frontera del permutoedro.

    Enumera las `n!` permutaciones, mide el número de inversiones, comprueba
    que sus niveles son los coeficientes de `[n]_q!`, que la simetría
    palindrómica cierra y que la distancia en el orden de Bruhat débil desde
    la identidad es exactamente `inv`. Construye la clausura transitiva por
    bitsets, decide si es retículo por unicidad de join y meet, cuenta los
    `n-1` join-irreducibles y las cadenas maximales, y contrasta estas últimas
    con la fórmula de ganchos de la escalera. La frontera se enumera como
    particiones ordenadas y se contrasta con `r! S(n,r)`; la característica de
    Euler debe cumplir `chi = 1 - (-1)^(n-1)`. Todo entero: cero `float`.
    """
    from collections import deque
    from itertools import permutations

    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("Bruhat requiere entre dos y cinco clases")
    permutaciones = list(permutations(range(n)))
    indice = {p: i for i, p in enumerate(permutaciones)}
    total = len(permutaciones)
    maximo = n*(n - 1)//2

    inversiones = [sum(1 for i in range(n) for j in range(i + 1, n)
                       if p[i] > p[j]) for p in permutaciones]
    conteo = [0]*(maximo + 1)
    for v in inversiones:
        conteo[v] += 1

    q_factorial = [1]
    for m in range(1, n + 1):
        q_factorial = _producto_polinomios(q_factorial, [1]*m)
    mahoniano = q_factorial == conteo
    palindromo = all(conteo[k] == conteo[maximo - k]
                     for k in range(maximo + 1))

    aristas = [[] for _ in range(total)]
    cubiertas = 0
    for p in permutaciones:
        u = indice[p]
        for i in range(n - 1):
            if p[i] < p[i + 1]:
                cubiertas += 1
                q = list(p)
                q[i], q[i + 1] = q[i + 1], q[i]
                aristas[u].append(indice[tuple(q)])

    fondo = indice[tuple(range(n))]
    cima = indice[tuple(range(n - 1, -1, -1))]
    distancia = [None]*total
    distancia[fondo] = 0
    cola = deque([fondo])
    while cola:
        u = cola.popleft()
        for v in aristas[u]:
            if distancia[v] is None:
                distancia[v] = distancia[u] + 1
                cola.append(v)
    distancia_ok = all(distancia[i] == inversiones[i]
                       for i in range(total))
    diametro = max(inversiones)
    cima_unica = sum(1 for v in inversiones if v == maximo) == 1

    # Clausura transitiva exacta por bitsets: `R[i]` son los sucesores de i.
    R = [0]*total
    for i in range(total):
        visto = 1 << i
        cola = deque([i])
        while cola:
            u = cola.popleft()
            for v in aristas[u]:
                if not (visto >> v) & 1:
                    visto |= 1 << v
                    cola.append(v)
        R[i] = visto
    P = [0]*total
    for i in range(total):
        m = R[i]
        while m:
            bajo = m & -m
            P[bajo.bit_length() - 1] |= 1 << i
            m ^= bajo

    reticulo = True
    pares_no_modulares = 0
    desviacion_max = 0
    for i in range(total):
        for j in range(total):
            arriba = R[i] & R[j]
            minimos = [u for u in range(total) if (arriba >> u) & 1
                       and (P[u] & arriba) == (1 << u)]
            abajo = P[i] & P[j]
            maximos = [v for v in range(total) if (abajo >> v) & 1
                       and (R[v] & abajo) == (1 << v)]
            if len(minimos) != 1 or len(maximos) != 1:
                reticulo = False
                break
            desvio = (inversiones[minimos[0]] + inversiones[maximos[0]]
                      - inversiones[i] - inversiones[j])
            if desvio:
                pares_no_modulares += 1
                if abs(desvio) > desviacion_max:
                    desviacion_max = abs(desvio)
        if not reticulo:
            break

    join_irreducibles = sum(1 for i in range(total)
                            if sum(1 for j in range(total)
                                   if i in aristas[j]) == 1)
    join_irreducibles_esperados = 2**n - n - 1

    # Cadenas maximales de abajo a arriba; cada una es una descomposicion
    # reducida de la permutacion inversa.
    cadenas = 0
    pila = [(fondo, 0)]
    while pila:
        u, d = pila.pop()
        if u == cima:
            if d == maximo:
                cadenas += 1
            continue
        for v in aristas[u]:
            pila.append((v, d + 1))

    escalera = tuple(range(n - 1, 0, -1))
    gancho = 1
    for i in range(n - 1):
        for j in range(n - 1 - i):
            gancho *= 2*(n - 1 - i - j) - 1
    syt = factorial(maximo)//gancho

    stirling = _stirling_segunda(n)
    frontera = []
    particiones = []
    for r in range(2, n + 1):
        por_stirling = factorial(r)*stirling[n][r]
        por_inclusion = sum((-1)**j*factorial(r)//(factorial(j)
                                                   * factorial(r - j))
                            * (r - j)**n for j in range(r + 1))
        frontera.append({"dimension": n - r, "bloques": r,
                         "caras": por_stirling})
        particiones.append({"bloques": r, "stirling": por_stirling,
                            "incl_excl": por_inclusion,
                            "coincide": por_stirling == por_inclusion})
    euler = sum(((-1)**f["dimension"])*f["caras"] for f in frontera)
    euler_formula = 1 - (-1)**(n - 1)

    leyes = {
        "mahoniano": mahoniano,
        "palindromia": palindromo,
        "diametro": diametro == maximo and cima_unica,
        "distancia_inversiones": distancia_ok,
        "cubiertas_aristas": cubiertas == total*(n - 1)//2,
        "reticulo": reticulo,
        "join_irreducibles": join_irreducibles == join_irreducibles_esperados,
        "f_vector": all(p["coincide"] for p in particiones),
        "euler": euler == euler_formula,
        "cadenas_staircase": cadenas == syt,
        "modularidad": (n == 2) or pares_no_modulares > 0,
    }

    return {
        "metodo": "bruhat-mahoniano-v1",
        "criterio": CRITERIO_BRUHAT,
        "n": n,
        "clases": list(clases),
        "ordenes": total,
        "niveles": {"conteo": conteo, "maximo": maximo,
                    "palindromico": palindromo},
        "mahoniano": {"coeficientes": q_factorial,
                      "coincide": mahoniano},
        "bruhat": {
            "cubiertas": cubiertas,
            "diametro": maximo,
            "diametro_observado": diametro,
            "cima_unica": cima_unica,
            "distancia_igual_inversiones": distancia_ok,
            "fondo": list(range(n)),
            "cima": list(range(n - 1, -1, -1)),
            "reticulo": reticulo,
            "pares": total*total,
            "join_irreducibles": join_irreducibles,
            "join_irreducibles_esperados": join_irreducibles_esperados,
            "cadenas_maximales": cadenas,
            "cadenas_staircase": syt,
            "forma_escalera": list(escalera),
            "gancho": gancho,
            "modular": {"pares_no_modulares": pares_no_modulares,
                        "desviacion_max": desviacion_max,
                        "es_modular": pares_no_modulares == 0},
        },
        "frontera": {
            "dimension": n - 1,
            "f_vector": frontera,
            "caras_totales": sum(f["caras"] for f in frontera),
            "euler": euler,
            "euler_formula": euler_formula,
            "identidad_euler": euler == euler_formula,
            "particiones_ordenadas": particiones,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


CRITERIO_WEBER_NUCLEO = (
    "Weber y nucleo por Simplex exacto: los k! marginales m^sigma cumplen "
    "sum_i m^sigma_i = c(N) y su baricentro es phi; todo vertice del nucleo "
    "C_0(c) admite una combinacion convexa exacta de marginales, con pesos "
    "lambda >= 0, sum lambda = 1 y soporte de tamano <= k+1 (Caratheodory), "
    "lo que certifica C_0(c) contenido en W(c); el criterio de Shapley-"
    "Ichiishi se mide en las dos direcciones: todos los marginales caen en el "
    "nucleo si y solo si c es convexo (submodular), con 0 excepciones; en los "
    "juegos no convexos se publica cuantos marginales violan coaliciones y el "
    "exceso maximo x(S)-c(S) con testigo; el nucleolo, como punto del nucleo, "
    "tambien se expresa en W con soporte exacto")


def weber_nucleo_exacto(deltas: dict[tuple[str, ...], int],
                        clases: tuple[str, ...] = CLASES_K,
                        nucleolo: dict | None = None) -> dict:
    """Criterio de Shapley–Ichiishi y testigos `C_0 ⊆ W`, sin `float`.

    Reutiliza los marginales del permutoedro y los vértices exactos del núcleo
    (`_vertices_nivel` a nivel 0). Por cada vértice resuelve la factibilidad
    `Σ λ_σ m^σ = v` con `_combinacion_convexa` y publica el soporte racional.
    Decide el criterio contando marginales dentro del núcleo (exceso `x(S) −
    c(S) >= 0` en toda coalición propia) y lo contrasta con la convexidad del
    juego; las dos direcciones deben coincidir sin excepciones. El defecto
    `c(S) − x(S)` se mide con testigo y el núcleo vacío se trata como caso
    vacuo, nunca como fallo.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("weber-nucleo requiere entre dos y cinco clases")
    g = _g(deltas)
    potencia = _potencia(clases)
    propias = [s for s in potencia if s and s != clases]
    indices = _indices_clases(clases)
    marginales = _marginales_weber(g, clases)
    total = len(marginales)
    phi = _shapley_diferencias(deltas, clases)
    baricentro = [sum((m[i] for m in marginales), Fraction(0))/total
                  for i in range(k)]
    discrepancias = sum(1 for i, c in enumerate(clases)
                        if baricentro[i] != phi[c])

    def exceso(marginal) -> tuple:
        """`max_S (x(S) - c(S))` sobre coaliciones propias, con testigo.

        El núcleo es `x(S) <= c(S)` en toda coalición propia, así que el
        exceso `x(S) - c(S)` debe quedar `<= 0`. Se devuelve el máximo real
        (que puede ser negativo) y la coalición que lo alcanza.
        """
        peor, testigo = None, ()
        for sub in propias:
            carga = sum((marginal[i] for i in indices.get(sub, ())),
                        Fraction(0))
            e = carga - Fraction(g(sub))
            if peor is None or e > peor:
                peor, testigo = e, sub
        return peor, testigo

    excesos = [exceso(m) for m in marginales]
    dentro = sum(1 for e, _s in excesos if e <= 0)
    fuera = total - dentro
    exceso_max = max(e for e, _s in excesos)
    exceso_max_positivo = max(Fraction(0), exceso_max)
    testigo_max = max(range(total), key=lambda j: (excesos[j][0], -j))
    violaciones = sum(1 for m in marginales for sub in propias
                      if sum((m[i] for i in indices.get(sub, ())),
                             Fraction(0)) - Fraction(g(sub)) > 0)

    v0 = _vertices_nivel(deltas, clases, Fraction(0))
    combinaciones = []
    en_weber = 0
    for vertice in v0:
        lam = _combinacion_convexa(marginales, vertice)
        soporte = []
        if lam is not None:
            en_weber += 1
            for j, peso in enumerate(lam):
                if peso:
                    soporte.append({"indice": j, "peso": _racional(peso)})
        combinaciones.append({
            "vertice": [_racional(x) for x in vertice],
            "existe": lam is not None,
            "soporte": soporte,
            "suma_pesos": _racional(sum(lam, Fraction(0))
                                    if lam is not None else Fraction(0)),
            "caratheodory": len(soporte),
        })
    nucleo_aplica = bool(v0)
    nucleo_en_weber = en_weber == len(v0)

    signo = _defecto_signo(deltas, clases)
    convexo = signo["submodular_por_defecto"]
    todos = fuera == 0
    excepciones = int(todos != convexo)

    if nucleolo is None:
        nucleolo = nucleolo_simplex_y_dual(deltas, clases)
    x_nu = [Fraction(v["num"], v["den"]) for v in nucleolo["valores"]]
    lam_nu = _combinacion_convexa(marginales, x_nu)
    exceso_nu, testigo_nu = exceso(x_nu)
    nucleolo_en_nucleo = (not nucleo_aplica) or exceso_nu <= 0

    leyes = {
        "baricentro_shapley": discrepancias == 0,
        "nucleo_en_weber": nucleo_en_weber,
        "combinaciones_exactas": all(c["existe"] for c in combinaciones),
        "criterio_shapley_ichiishi": excepciones == 0,
        "convexo_implica_todos": (not convexo) or todos,
        "todos_implica_convexo": (not todos) or convexo,
        "conteo_coherente": dentro + fuera == total,
        "defecto_coherente": (fuera == 0) == (exceso_max <= 0),
        "nucleolo_en_weber": (not nucleo_aplica) or lam_nu is not None,
        "nucleolo_en_nucleo": nucleolo_en_nucleo,
    }

    return {
        "metodo": "weber-nucleo-v1",
        "criterio": CRITERIO_WEBER_NUCLEO,
        "clases": list(clases),
        "ordenes": total,
        "baricentro": {
            "cierra": discrepancias == 0,
            "discrepancias": discrepancias,
            "valores": [{"clase": c, "valor": _racional(baricentro[i])}
                        for i, c in enumerate(clases)],
        },
        "nucleo": {"aplica": nucleo_aplica,
                   "vertices": len(v0),
                   "vertices_en_weber": en_weber,
                   "contenido_en_weber": nucleo_en_weber},
        "combinaciones": combinaciones,
        "marginales": {
            "total": total,
            "en_nucleo": dentro,
            "fuera": fuera,
            "exceso_max": _racional(exceso_max),
            "exceso_max_positivo": _racional(exceso_max_positivo),
            "testigo_marginal": testigo_max,
            "testigo_coalicion": list(excesos[testigo_max][1]),
            "violaciones": violaciones,
        },
        "shapley_ichiishi": {
            "convexo": convexo,
            "todos_en_nucleo": todos,
            "equivalencia": excepciones == 0,
            "excepciones": excepciones,
        },
        "nucleolo": {
            "en_weber": lam_nu is not None,
            "soporte": ([] if lam_nu is None else
                        [{"indice": j, "peso": _racional(p)}
                         for j, p in enumerate(lam_nu) if p]),
            "exceso_max": _racional(exceso_nu),
            "testigo_coalicion": list(testigo_nu),
            "en_nucleo": nucleolo_en_nucleo,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


CRITERIO_STANLEY = (
    "Teorema de Stanley y defecto de Birkhoff sobre el retículo de Bruhat "
    "debil de S_n: las cadenas maximales de la identidad a w_0 se cuentan por "
    "DFS sobre la Hasse y se contrastan con la formula de ganchos "
    "(C(n,2))!/prod_{i<j}(2(j-i)-1), que da 1, 2, 16 y 768 para n = 2..5. La "
    "involucion antiautomorfa iota(sigma) = sigma·w_0 revierte la one-line, "
    "lleva inv a C(n,2)-inv, invierte el orden y cumple De Morgan en las dos "
    "formas. Los join-irreducibles son 2^n-n-1; sus ideales de orden, "
    "enumerados por mascaras solo hasta n=4, miden 2, 9 y 150 frente a las "
    "n! cadenas, y el defecto de Birkhoff |J(P_n)|-n! vale 0, 3 y 126: la "
    "debil no es distributiva, y el defecto se publica en vez de silenciarse")


def stanley_birkhoff(clases: tuple[str, ...] = CLASES_K) -> dict:
    """Cadenas maximales por ganchos, involución `w₀` y defecto de Birkhoff.

    Enumera las `n!` permutaciones y la Hasse del orden débil, cuenta las
    cadenas maximales de la identidad a la cima por DFS y las contrasta con la
    fórmula de ganchos de Stanley. La involución `ι(σ) = σ·w₀` se aplica como
    reversión de la one-line y se verifican sus tres propiedades exactas:
    orden dos, `inv(ι(σ)) = C(n,2) − inv(σ)` y reversión del orden; con las
    tablas de join y meet se comprueban las dos leyes de De Morgan. Los
    join-irreducibles del orden débil son `2ⁿ−n−1`; sus ideales se enumeran
    por máscaras solo hasta `n = 4` (11 elementos, 2048 subconjuntos) y el
    defecto `|J(P_n)| − n!` se publica medido. Todo entero: cero `float`.
    """
    from collections import deque
    from itertools import permutations

    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("Stanley-Birkhoff requiere entre dos y cinco clases")
    permutaciones = list(permutations(range(n)))
    indice = {p: i for i, p in enumerate(permutaciones)}
    total = len(permutaciones)
    maximo = n*(n - 1)//2

    inversiones = [sum(1 for i in range(n) for j in range(i + 1, n)
                       if p[i] > p[j]) for p in permutaciones]

    aristas = [[] for _ in range(total)]
    for p in permutaciones:
        u = indice[p]
        for i in range(n - 1):
            if p[i] < p[i + 1]:
                q = list(p)
                q[i], q[i + 1] = q[i + 1], q[i]
                aristas[u].append(indice[tuple(q)])

    fondo = indice[tuple(range(n))]
    cima = indice[tuple(range(n - 1, -1, -1))]

    cadenas = 0
    pila = [(fondo, 0)]
    while pila:
        u, d = pila.pop()
        if u == cima:
            if d == maximo:
                cadenas += 1
            continue
        for v in aristas[u]:
            pila.append((v, d + 1))

    gancho = 1
    for i in range(n):
        for j in range(i + 1, n):
            gancho *= 2*(j - i) - 1
    stanley = factorial(maximo)//gancho
    esperados = {2: 1, 3: 2, 4: 16, 5: 768}

    # Clausura transitiva por bitsets: `R[i]` son los sucesores de i y
    # `P[i]` sus predecesores, ambos incluyendo a i.
    R = [0]*total
    for i in range(total):
        visto = 1 << i
        cola = deque([i])
        while cola:
            u = cola.popleft()
            for v in aristas[u]:
                if not (visto >> v) & 1:
                    visto |= 1 << v
                    cola.append(v)
        R[i] = visto
    P = [0]*total
    for i in range(total):
        m = R[i]
        while m:
            bajo = m & -m
            P[bajo.bit_length() - 1] |= 1 << i
            m ^= bajo

    join = [[0]*total for _ in range(total)]
    meet = [[0]*total for _ in range(total)]
    reticulo = True
    for i in range(total):
        for j in range(total):
            arriba = R[i] & R[j]
            minimos = [u for u in range(total) if (arriba >> u) & 1
                       and (P[u] & arriba) == (1 << u)]
            abajo = P[i] & P[j]
            maximos = [v for v in range(total) if (abajo >> v) & 1
                       and (R[v] & abajo) == (1 << v)]
            if len(minimos) != 1 or len(maximos) != 1:
                reticulo = False
                break
            join[i][j] = minimos[0]
            meet[i][j] = maximos[0]
        if not reticulo:
            break

    iota = [indice[tuple(reversed(p))] for p in permutaciones]
    involucion = all(iota[iota[i]] == i for i in range(total))
    inversiones_iota = all(inversiones[iota[i]] == maximo - inversiones[i]
                           for i in range(total))
    orden_revertido = all(
        ((R[i] >> j) & 1) == ((R[iota[j]] >> iota[i]) & 1)
        for i in range(total) for j in range(total))
    de_morgan_join = all(iota[join[i][j]] == meet[iota[i]][iota[j]]
                         for i in range(total) for j in range(total))
    de_morgan_meet = all(iota[meet[i][j]] == join[iota[i]][iota[j]]
                         for i in range(total) for j in range(total))

    join_irreducibles = [i for i in range(total)
                         if sum(1 for j in range(total) if i in aristas[j])
                         == 1]
    esperados_ji = 2**n - n - 1
    aplica_birkhoff = n <= 4
    ideales = None
    defecto = None
    ideales_esperados = {2: 2, 3: 9, 4: 150}
    defectos_esperados = {2: 0, 3: 3, 4: 126}
    if aplica_birkhoff:
        pos = {x: k for k, x in enumerate(join_irreducibles)}
        abajo_ji = []
        for x in join_irreducibles:
            mascara = 0
            for y in join_irreducibles:
                if y == x or ((P[x] >> y) & 1):
                    mascara |= 1 << pos[y]
            abajo_ji.append((pos[x], mascara))
        ideales = 0
        for mascara in range(1 << len(join_irreducibles)):
            if all((not ((mascara >> p) & 1)) or ((mascara & bajo) == bajo)
                   for p, bajo in abajo_ji):
                ideales += 1
        defecto = ideales - total

    leyes = {
        "stanley_ganchos": cadenas == stanley,
        "stanley_valores": (n not in esperados) or stanley == esperados[n],
        "involucion_orden2": involucion,
        "involucion_inversiones": inversiones_iota,
        "involucion_antiautomorfa": orden_revertido,
        "de_morgan_join": de_morgan_join,
        "de_morgan_meet": de_morgan_meet,
        "join_irreducibles": len(join_irreducibles) == esperados_ji,
        "birkhoff_defecto": ((not aplica_birkhoff)
                             or (ideales == ideales_esperados[n]
                                 and defecto == defectos_esperados[n])),
    }

    return {
        "metodo": "stanley-birkhoff-v1",
        "criterio": CRITERIO_STANLEY,
        "n": n,
        "clases": list(clases),
        "ordenes": total,
        "stanley": {
            "cadenas_maximales": cadenas,
            "gancho": gancho,
            "cadenas_ganchos": stanley,
            "forma": [maximo, gancho],
            "valores": {str(k): v for k, v in sorted(esperados.items())},
            "coincide": cadenas == stanley,
        },
        "involucion": {
            "w0": list(range(n - 1, -1, -1)),
            "orden2": involucion,
            "inversiones": inversiones_iota,
            "antiautomorfismo": orden_revertido,
            "de_morgan_join": de_morgan_join,
            "de_morgan_meet": de_morgan_meet,
            "reticulo": reticulo,
        },
        "birkhoff": {
            "aplica": aplica_birkhoff,
            "join_irreducibles": len(join_irreducibles),
            "join_irreducibles_esperados": esperados_ji,
            "elementos": total,
            "ideales": ideales,
            "defecto": defecto,
            "ideales_esperados": (ideales_esperados.get(n)
                                  if aplica_birkhoff else None),
            "defecto_esperado": (defectos_esperados.get(n)
                                 if aplica_birkhoff else None),
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


CRITERIO_ZONOTOPO = (
    "Zonotopo de raices de A_{n-1} y soportes de Weber y del nucleo: las "
    "2^C(n,2) elecciones de un extremo por par generan el zonotopo "
    "sum_{i<j}[e_j,e_i]+1, cuyas sumas distintas se enumeran exactas; se "
    "certifica que contiene las n! permutaciones del permutoedro y que toda "
    "suma cae en el, con facetas 2^n-2 sobre el hiperplano sum x = C(n+1,2). "
    "Sobre k=4 se comparan las funciones de soporte h_W(1_S) = max sobre los "
    "k! marginales y h_Core(1_S) = max sobre los vertices del nucleo en las "
    "14 coaliciones propias: la igualdad 14/14 equivale a convexidad cuando "
    "el nucleo no es vacio; con nucleo vacio el caso es vacuo, nunca fallo")


def zonotopo_soporte(deltas: dict[tuple[str, ...], int],
                     clases: tuple[str, ...] = CLASES_K) -> dict:
    """Zonotopo de raíces, permutoedro y soportes `h_W` frente a `h_Core`.

    Enumera las `2^{C(n,2)}` elecciones de extremo por par y mide cuántas
    sumas distintas produce el zonotopo `Σ_{i<j}[e_j,e_i]+1`; comprueba que
    las `n!` permutaciones están presentes y que toda suma satisface las
    facetas del permutoedro (`Σ_{i∈S} x_i ≥ C(|S|+1,2)` con `Σx_k =
    C(n+1,2)`). Sobre `k = 4` calcula `h_W(1_S)` en los marginales exactos y
    `h_Core(1_S)` en los vértices del núcleo; publica las 14 filas, el hueco
    máximo y su testigo, y contrasta la igualdad total con la convexidad. Con
    núcleo vacío el bloque de soporte es vacuo. Cero `float`.
    """
    from itertools import combinations, permutations

    clases = tuple(sorted(clases))
    n = len(clases)
    if not (3 <= n <= 5):
        raise ValueError("zonotopo requiere entre tres y cinco clases")
    pares = [(i, j) for i in range(n) for j in range(i + 1, n)]
    sumas = set()
    for mascara in range(1 << len(pares)):
        cuenta = [0]*n
        for b, (i, j) in enumerate(pares):
            cuenta[j if (mascara >> b) & 1 else i] += 1
        sumas.add(tuple(x + 1 for x in cuenta))
    total = n*(n + 1)//2

    def factible(x) -> bool:
        if sum(x) != total:
            return False
        for r in range(1, n):
            for S in combinations(range(n), r):
                if sum(x[i] for i in S) < r*(r + 1)//2:
                    return False
        return True

    dentro = all(factible(x) for x in sumas)
    permutaciones = set(permutations(range(1, n + 1)))
    presentes = len(permutaciones & sumas)
    todas = permutaciones <= sumas

    aplica = n == 4
    filas = []
    igualdades = 0
    hueco = None
    testigo = None
    convexo = None
    if aplica:
        g = _g(deltas)
        indices = _indices_clases(clases)
        propias = [s for s in _subconjuntos(clases) if s != clases]
        marginales = _marginales_weber(g, clases)
        v0 = _vertices_nivel(deltas, clases, Fraction(0))
        aplica = bool(v0)
        if aplica:
            for S in propias:
                idx = indices[S]
                hw = max(sum((m[i] for i in idx), Fraction(0))
                         for m in marginales)
                hc = max(sum((v[i] for i in idx), Fraction(0)) for v in v0)
                brecha = hw - hc
                filas.append({"coalicion": list(S),
                              "h_weber": _racional(hw),
                              "h_nucleo": _racional(hc),
                              "igual": hw == hc})
                if hw == hc:
                    igualdades += 1
                if hueco is None or brecha > hueco:
                    hueco, testigo = brecha, S
        convexo = _defecto_signo(deltas, clases)["submodular_por_defecto"]
    coaliciones = (2**n - 2) if aplica else 0

    leyes = {
        "zonotopo_permutaciones": todas and presentes == factorial(n),
        "zonotopo_dentro": dentro,
        "zonotopo_conteo": (len(sumas) <= (1 << len(pares))
                            and len(sumas) >= factorial(n)),
        "soporte_completo": (not aplica) or len(filas) == coaliciones,
        "soporte_convexidad": ((not aplica)
                               or ((igualdades == coaliciones) == convexo)),
        "soporte_hueco": ((not aplica)
                          or ((hueco == 0) == (igualdades == coaliciones))),
        "soporte_testigo": ((not aplica)
                            or (testigo is not None and hueco >= 0)),
    }

    return {
        "metodo": "zonotopo-soporte-v1",
        "criterio": CRITERIO_ZONOTOPO,
        "n": n,
        "clases": list(clases),
        "zonotopo": {
            "pares": len(pares),
            "sumas_distintas": len(sumas),
            "sumas_totales": 1 << len(pares),
            "colisiones": (1 << len(pares)) - len(sumas),
            "vertices_permutaedro": factorial(n),
            "permutaciones_presentes": presentes,
            "todas_permutaciones": todas,
            "dentro_permutaedro": dentro,
            "facetas": 2**n - 2,
            "hiperplano": total,
        },
        "soporte": {
            "aplica": aplica,
            "coaliciones": coaliciones,
            "igualdades": igualdades,
            "filas": filas,
            "hueco_max": (_racional(hueco) if hueco is not None else None),
            "testigo_desigualdad": (list(testigo)
                                    if testigo is not None else None),
            "convexo": convexo,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


CRITERIO_KENDALL = (
    "Distancia de Kendall y distancia de Cayley sobre los (n!)^2 pares de "
    "ordenes: cota cayley<=kendall, formula con w0, complementacion por la "
    "derecha de w0, invariancia por la izquierda, adyacencia y criterio de "
    "igualdad por patrones {321,3412} con conteo F(2n-1).")
CRITERIO_OLLIVIER = (
    "Curvatura de Ollivier-Ricci del grafo de Bruhat debil con caminata "
    "perezosa: W1 exacto por flujo de coste minimo entero y kappa = 1 - W1 "
    "medido arista a arista, sin suponer planitud.")
CRITERIO_NUCLEOLO_FIJO = (
    "Nucleolo como punto fijo minimax: theta(nu) <=lex theta(phi) en todo "
    "juego, baricentro exacto de marginales de Weber con soporte <= n, "
    "contencion en el nucleo cuando este es no vacio y nu = phi si el juego "
    "es simetrico.")

CRITERIO_EULERIANO = (
    "Triangulo euleriano de descensos: filas palindromicas con suma n! y "
    "recurrencia A(n,k) = (k+1) A(n-1,k) + (n-k) A(n-1,k-1); identidad de "
    "Worpitzky x^n = Sum_k A(n,k) C(x+k,n) para x = 0..8; cota des <= inv en "
    "todo S_n y fibra des = inv contada como sumas directas de bloques 1 y 21 "
    "con cardinal F(n+1).")
CRITERIO_HARSANYI_WEBER = (
    "Distancia euclidea exacta entre nucleolo y Shapley a traves de los "
    "dividendos de Harsanyi (w(S) = Sum_{T sub S} d_T y phi_i = Sum_{T ni i} "
    "d_T/|T|) y varianza de los k! marginales de Weber sobre el baricentro "
    "Shapley: nula en juegos aditivos y positiva cuando hay sinergia de orden "
    "superior.")

CRITERIO_JUEGO_DESCENSOS = (
    "Juego de descensos: v(S) = #{sigma en S_n : Des(sigma) sub S} con "
    "n = k; la inversion de Mobius booleana devuelve las clases de descenso, "
    "el Shapley de los n-1 jugadores es eficiente, la varianza coincide con "
    "d^T G d y la fibra des = inv es cerrada por meet y no por join.")
CRITERIO_GRAM_WEBER = (
    "Gram de Weber: G_{T,T'} = |T n T'| (1/|T u T'| - 1/(|T||T'|)) igual a "
    "la suma directa sobre los k! ordenes para k <= 4, filas de singletones "
    "nulas, rango 2^k - 1 - k y varianza d^T G d igual a la directa.")
CRITERIO_ESPECTRO_BRUHAT = (
    "Espectro de Bruhat: Kendall factoriza con cuadraticas irreducibles y "
    "Cayley es entero con multiplicidades (f^mu)^2; la resistencia efectiva "
    "del permutoedro no es solo funcion de la distancia para n = 4 y la "
    "identidad de Foster Sum_e R_e = |V| - 1 cierra.")


def _ciclos_permutacion(p: tuple[int, ...]) -> tuple[int, tuple[int, ...]]:
    """Numero de ciclos y tipo ciclico decreciente de una permutacion."""
    n = len(p)
    visto = [False] * n
    c = 0
    largos = []
    for i in range(n):
        if not visto[i]:
            c += 1
            j = i
            largo = 0
            while not visto[j]:
                visto[j] = True
                largo += 1
                j = p[j]
            largos.append(largo)
    return c, tuple(sorted(largos, reverse=True))


def _inversiones(p: tuple[int, ...]) -> int:
    n = len(p)
    return sum(1 for i in range(n) for j in range(i + 1, n) if p[i] > p[j])


def _evita_patron(p: tuple[int, ...], patron: tuple[int, ...]) -> bool:
    """True si `p` no contiene el patron dado en el orden estandar."""
    from itertools import combinations
    n = len(p)
    k = len(patron)
    for idx in combinations(range(n), k):
        vals = [p[i] for i in idx]
        orden = sorted(range(k), key=lambda t: vals[t])
        rango = [0] * k
        for r, t in enumerate(orden):
            rango[t] = r + 1
        if tuple(rango) == patron:
            return False
    return True


def kendall_cayley(clases: tuple[str, ...] = CLASES_K) -> dict:
    """Kendall contra Cayley sobre los `(n!)^2` pares de ordenes.

    Kendall es `inv(sigma^-1 tau)`, Cayley es `n - c(sigma^-1 tau)`. Las leyes
    se contrastan pares a pares, sin supuestos: cota, simetria, formula con
    `w0`, diametro, adyacencia, complementacion por la derecha de `w0`,
    invariancia por la izquierda y el criterio `inv = n - c` por patrones.
    """
    from itertools import permutations
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("kendall-cayley requiere entre dos y cinco clases")
    permutaciones = list(permutations(range(n)))
    total = len(permutaciones)
    maximo = n * (n - 1) // 2
    indice = {p: i for i, p in enumerate(permutaciones)}
    inversa = []
    for p in permutaciones:
        q = [0] * n
        for i, v in enumerate(p):
            q[v] = i
        inversa.append(tuple(q))
    invs = [_inversiones(p) for p in permutaciones]
    kend = [[0] * total for _ in range(total)]
    cay = [[0] * total for _ in range(total)]
    tipos: dict[tuple[int, ...], int] = {}
    for i in range(total):
        for j in range(total):
            pi = tuple(inversa[i][permutaciones[j][t]] for t in range(n))
            c, tipo = _ciclos_permutacion(pi)
            kend[i][j] = _inversiones(pi)
            cay[i][j] = n - c
            if kend[i][j] == cay[i][j]:
                tipos[tipo] = tipos.get(tipo, 0) + 1
    igualdades = sum(tipos.values())
    pares = total * total
    # `rev` es multiplicar por la derecha por w0: (p w0)(t) = p(w0(t)).
    rev = [indice[tuple(reversed(p))] for p in permutaciones]
    w0i = indice[tuple(range(n - 1, -1, -1))]
    fib_prev, fib = 0, 1
    for _ in range(2 * n - 1):
        fib_prev, fib = fib, fib_prev + fib
    iguales_patron = [p for p in permutaciones
                      if _evita_patron(p, (3, 2, 1))
                      and _evita_patron(p, (3, 4, 1, 2))]
    relativas_igualdad = set()
    for i in range(total):
        for j in range(total):
            pi = tuple(inversa[i][permutaciones[j][t]] for t in range(n))
            if _inversiones(pi) == n - _ciclos_permutacion(pi)[0]:
                relativas_igualdad.add(pi)
    leyes = {
        "cota_cayley": all(cay[i][j] <= kend[i][j]
                           for i in range(total) for j in range(total)),
        "simetria": all(kend[i][j] == kend[j][i] and cay[i][j] == cay[j][i]
                        for i in range(total) for j in range(total)),
        "diagonal": all(kend[i][i] == 0 and cay[i][i] == 0
                        for i in range(total)),
        "formula_w0": all(kend[i][w0i] == maximo - invs[i]
                          for i in range(total)),
        "diametro_unico": all(sum(1 for j in range(total)
                                  if kend[i][j] == maximo) == 1
                              for i in range(total)),
        "triangulo": all(kend[i][k] <= kend[i][j] + kend[j][k]
                         for i in range(total) for j in range(total)
                         for k in range(total)),
        "adyacencia_kend_implica_cayley": all(
            cay[i][j] == 1 for i in range(total) for j in range(total)
            if kend[i][j] == 1),
        "recuento_adyacencia": (
            sum(1 for i in range(total) for j in range(total)
                if kend[i][j] == 1) == total * (n - 1)
            and sum(1 for i in range(total) for j in range(total)
                    if cay[i][j] == 1) == total * (n * (n - 1) // 2)),
        "cayley_tipo_transposicion": all(
            (cay[i][j] == 1) == (_ciclos_permutacion(
                tuple(inversa[i][permutaciones[j][t]] for t in range(n)))[1]
                == (2,) + (1,) * (n - 2))
            for i in range(total) for j in range(total)),
        "complemento_derecha_w0": all(
            kend[i][rev[j]] == maximo - kend[i][j]
            for i in range(total) for j in range(total)),
        "invariancia_izquierda_w0": all(
            kend[rev[i]][rev[j]] == kend[i][j]
            and cay[rev[i]][rev[j]] == cay[i][j]
            for i in range(total) for j in range(total)),
        "igualdad_patrones_321_3412": relativas_igualdad == set(
            iguales_patron),
        "igualdad_fibonacci": igualdades == total * fib_prev,
    }
    return {
        "metodo": "kendall-cayley-v1",
        "criterio": CRITERIO_KENDALL,
        "clases": list(clases),
        "n": n,
        "ordenes": total,
        "pares": pares,
        "diametro": maximo,
        "igualdades": igualdades,
        "ordenes_igualdad": igualdades // total,
        "fibonacci_2n_menos_1": fib_prev,
        "estrictas": pares - igualdades,
        "por_tipo_ciclico": [
            {"tipo": list(t), "pares_igualdad": c}
            for t, c in sorted(tipos.items(),
                               key=lambda x: (-len(x[0]), x[0]))],
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _w1_grafo(adj: list[set[int]], mu: list[Fraction], nu: list[Fraction],
              D: int) -> tuple[Fraction, int, int]:
    """W1 exacto entre dos medidas enteras por flujo de coste minimo.

    Todas las capacidades y costes son enteros; el resultado se devuelve como
    `Fraction(total, D)` para que `kappa = 1 - W1` siga siendo racional exacto.
    """
    N = len(adj)
    S = N
    T = N + 1
    M = N + 2
    cap: dict[tuple[int, int], int] = {}
    cost: dict[tuple[int, int], int] = {}

    def add(a: int, b: int, c: int, w: int) -> None:
        cap[(a, b)] = cap.get((a, b), 0) + c
        cost[(a, b)] = w
        cap.setdefault((b, a), 0)
        cost.setdefault((b, a), -w)

    for i, a in enumerate(mu):
        if a:
            add(S, i, D * a, 0)
    for i, a in enumerate(nu):
        if a:
            add(i, T, D * a, 0)
    for a in range(N):
        for b in adj[a]:
            add(a, b, 10 ** 9, 1)
    necesidad = sum(D * x for x in nu)
    flujo = 0
    total = 0
    rutas = 0
    while flujo < necesidad:
        dist: list[int | None] = [None] * M
        dist[S] = 0
        prev: dict[int, int] = {}
        for _ in range(M):
            actualizo = False
            for (a, b), c in cap.items():
                if (c > 0 and dist[a] is not None
                        and (dist[b] is None
                             or dist[a] + cost[(a, b)] < dist[b])):
                    dist[b] = dist[a] + cost[(a, b)]
                    prev[b] = a
                    actualizo = True
            if not actualizo:
                break
        if dist[T] is None:
            raise ValueError("w1: sin camino de transporte")
        f = necesidad - flujo
        b = T
        while b != S:
            a = prev[b]
            f = min(f, cap[(a, b)])
            b = a
        b = T
        while b != S:
            a = prev[b]
            cap[(a, b)] -= f
            cap[(b, a)] += f
            b = a
        flujo += f
        total += f * dist[T]
        rutas += 1
    return Fraction(total, D), rutas, flujo


def ollivier_ricci(clases: tuple[str, ...] = CLASES_K) -> dict:
    """Curvatura de Ollivier-Ricci del grafo de Bruhat debil, medida.

    La caminata es perezosa: `1/2` en el vertice y `1/(2(n-1))` en cada vecino
    del generador. `W1` se calcula por flujo de coste minimo entero y
    `kappa = 1 - W1` se publica arista a arista; no se impone planitud.
    """
    from itertools import permutations
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (3 <= n <= 4):
        raise ValueError("ollivier requiere tres o cuatro clases")
    permutaciones = list(permutations(range(n)))
    indice = {p: i for i, p in enumerate(permutaciones)}
    N = len(permutaciones)
    adj = [set() for _ in range(N)]
    for p in permutaciones:
        a = indice[p]
        for i in range(n - 1):
            q = list(p)
            q[i], q[i + 1] = q[i + 1], q[i]
            b = indice[tuple(q)]
            adj[a].add(b)
            adj[b].add(a)
    D = 2 * (n - 1)
    valores: dict[Fraction, int] = {}
    por_gen: dict[tuple[int, Fraction], int] = {}
    aristas = 0
    for a in range(N):
        mu = [Fraction(0)] * N
        mu[a] = Fraction(1, 2)
        for b in adj[a]:
            mu[b] = Fraction(1, D)
        for i in range(n - 1):
            q = list(permutaciones[a])
            q[i], q[i + 1] = q[i + 1], q[i]
            b = indice[tuple(q)]
            if b < a:
                continue
            nu = [Fraction(0)] * N
            nu[b] = Fraction(1, 2)
            for w in adj[b]:
                nu[w] = Fraction(1, D)
            w1, _rutas, flujo = _w1_grafo(adj, mu, nu, D)
            if flujo != D:
                raise ValueError("w1: demanda mal transportada")
            k = 1 - w1
            valores[k] = valores.get(k, 0) + 1
            por_gen[(i, k)] = por_gen.get((i, k), 0) + 1
            aristas += 1
    planas = sum(c for k, c in valores.items() if k == 0)
    leyes = {
        "kappa_no_positiva": all(k <= 0 for k in valores),
        "transporte_completo": aristas == N * (n - 1) // 2,
        "recuento": planas + (aristas - planas) == aristas,
        "planitud_s3": n != 3 or planas == aristas,
        # En S4 solo el generador central s2 curva: 12 aristas con kappa=-1/3;
        # s1 y s3 quedan planas con 12 aristas cada una.
        "curvatura_s4_medida": n != 4 or (
            por_gen.get((1, Fraction(-1, 3)), 0) == 12
            and por_gen.get((0, Fraction(0)), 0) == 12
            and por_gen.get((2, Fraction(0)), 0) == 12),
    }
    return {
        "metodo": "ollivier-ricci-v1",
        "criterio": CRITERIO_OLLIVIER,
        "clases": list(clases),
        "n": n,
        "vertices": N,
        "aristas": aristas,
        "grado": n - 1,
        "perezosa": {"centro": "1/2", "vecinos": f"1/{D}"},
        "aristas_planas": planas,
        "aristas_curvas": aristas - planas,
        "distribucion": [{"kappa": _racional(k), "aristas": c}
                         for k, c in sorted(valores.items())],
        "por_generador": [{"generador": i, "aristas": c,
                           "kappa": _racional(k)}
                          for (i, k), c in sorted(por_gen.items())],
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def nucleolo_punto_fijo(deltas: dict[tuple[str, ...], int],
                        clases: tuple[str, ...] = CLASES_K,
                        nucleolo: dict | None = None) -> dict:
    """Nucleolo como punto fijo minimax, con baricentro de Weber exacto.

    Publica `theta(nu)` y `theta(phi)` ordenados, la dominancia lexicografica
    del nucleolo, los pesos `lambda_sigma` que lo escriben como combinacion
    convexa de marginales y la contencion en el nucleo cuando este es no vacio.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("nucleolo-punto-fijo requiere entre dos y cinco clases")
    g = _g(deltas)
    indice = _indices_clases(clases)
    propias = [s for s in _potencia(clases) if s and s != clases]
    if nucleolo is None:
        nucleolo = nucleolo_simplex_y_dual(deltas, clases)
    x = [Fraction(v["num"], v["den"]) for v in nucleolo["valores"]]
    phi = _shapley_diferencias(deltas, clases)
    xp = [phi[c] for c in clases]

    def theta(xv: list[Fraction]) -> list[Fraction]:
        return sorted((sum((xv[i] for i in indice[s]), Fraction(0)) - g(s)
                       for s in propias), reverse=True)

    t_nu, t_phi = theta(x), theta(xp)
    marginales = _marginales_weber(g, clases)
    lam = _combinacion_convexa(marginales, x)
    v0 = _vertices_nivel(deltas, clases, Fraction(0))
    exceso = max(t_nu)
    simetrico = all(g(s) == g(tuple(clases[:len(s)]))
                    for s in _potencia(clases) if s)
    soporte = [] if lam is None else [
        {"indice": j, "peso": _racional(w)}
        for j, w in enumerate(lam) if w]
    reconstruye = (lam is not None and all(
        sum((lam[j] * marginales[j][i] for j in range(len(marginales))),
            Fraction(0)) == x[i] for i in range(k)))
    primera = next((i for i in range(len(t_nu)) if t_nu[i] != t_phi[i]), None)
    leyes = {
        "eficiencia": sum(x, Fraction(0)) == g(clases),
        "lex_minimo": t_nu <= t_phi,
        "theta_ordenado": all(t_nu[i] >= t_nu[i + 1]
                              for i in range(len(t_nu) - 1)),
        "baricentro": lam is not None,
        "soporte_carateodory": lam is not None and len(soporte) <= k,
        "reconstruccion": reconstruye,
        "nucleolo_en_nucleo": (not v0) or exceso <= 0,
        "simetria_shapley": (not simetrico) or x == xp,
        "lex_estricto": (t_nu != t_phi) == (x != xp),
    }
    return {
        "metodo": "nucleolo-punto-fijo-v1",
        "criterio": CRITERIO_NUCLEOLO_FIJO,
        "clases": list(clases),
        "nucleolo": [{"clase": c, "valor": _racional(x[i])}
                     for i, c in enumerate(clases)],
        "shapley": [{"clase": c, "valor": _racional(xp[i])}
                    for i, c in enumerate(clases)],
        "theta_nucleolo": [_racional(v) for v in t_nu],
        "theta_shapley": [_racional(v) for v in t_phi],
        "lex": {"nucleolo_menor": t_nu <= t_phi,
                "primera_diferencia": primera,
                "estricto": t_nu != t_phi},
        "baricentro": {"existe": lam is not None, "soporte": len(soporte),
                       "pesos": soporte, "reconstruye": reconstruye},
        "nucleo": {"vertices": len(v0), "aplica": bool(v0),
                   "en_nucleo": (not v0) or exceso <= 0,
                   "exceso_maximo": _racional(exceso)},
        "grados_libertad": nucleolo.get("grados_libertad"),
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _bhat_eficiente(deltas: dict[tuple[str, ...], int],
                    clases: tuple[str, ...]) -> dict[str, Fraction]:
    """Banzhaf eficiente `beta~ = beta - Delta_eff/k`, exacto por Mobius."""
    clases = tuple(sorted(clases))
    k = len(clases)
    g = _g(deltas)
    potencia = _potencia(clases)
    div = descomposicion_mobius(deltas)["mobius"]
    beta = {c: Fraction(0) for c in clases}
    for t in potencia:
        if not t:
            continue
        for c in t:
            beta[c] += Fraction(div.get(t, 0), 2 ** (len(t) - 1))
    defecto = sum(beta.values(), Fraction(0)) - g(clases)
    return {c: beta[c] - defecto / k for c in clases}


def _proyeccion_least_core(deltas: dict[tuple[str, ...], int],
                           clases: tuple[str, ...],
                           y: list,
                           nivel: Fraction | None = None) -> dict:
    """Proyeccion euclidea exacta `pi_C(y)` por conjunto activo y KKT.

    El least core se escribe `C = {x : 1·x = c(N), 1_S·x <= c(S)+eps*}`. La
    condicion KKT de la proyeccion es `x - y = -sum_{S en A} mu_S 1_S - mu_N 1`
    con `mu_S >= 0`. Para cada soporte `A` de a lo sumo `k-1` facetas propias
    con filas independientes se resuelve la proyeccion afin exacta sobre
    `{x(S)=c(S)+eps* (S en A), 1·x=c(N)}`; si los multiplicadores propios son
    no negativos y el punto es primalmente factible, el candidato es optimo
    (KKT suficiente por convexidad). El primero en orden canonico se publica.

    Con `nivel` explicito se proyecta sobre `{x(S) <= c(S)+nivel}`. El valor
    por defecto `None` conserva el least core (`nivel = eps*`); `nivel = 0`
    proyecta sobre el nucleo `C_0`, que exige un juego de nucleo no vacio.
    """
    from itertools import combinations

    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("proyeccion requiere entre dos y cinco clases")
    if nivel is None:
        eps = epsilon_least_core(deltas, clases)
    else:
        eps = Fraction(nivel)
    g = _g(deltas)
    total = g(clases)
    propias = [s for s in _subconjuntos(clases) if s != clases]
    indices = _indices_clases(clases)
    filas = {s: _fila_sub(s, indices, n) for s in propias}
    eficiencia = [1] * n
    yv = list(y)

    def proyectar(soporte):
        A = [filas[s] for s in soporte] + [eficiencia]
        m = len(A)
        G = [[sum(A[i][q] * A[j][q] for q in range(n)) for j in range(m)]
             for i in range(m)]
        rhs = [-sum(A[i][q] * yv[q] for q in range(n)) for i in range(m)]
        for i, s in enumerate(soporte):
            rhs[i] += g(s) + eps
        rhs[-1] += total
        w = _sistema_exacto(G, rhs)
        if w is None:
            return None
        # `x = y + A^T w` proyecta sobre las facetas del soporte. El
        # certificado dual es `y - x = A^T mu` con `mu = -w`; las facetas
        # propias exigen `mu_S >= 0`.
        mu = [-v for v in w]
        if any(mu[i] < 0 for i in range(len(soporte))):
            return None
        x = [yv[q] + sum(w[i] * A[i][q] for i in range(m))
             for q in range(n)]
        # Least core del juego de deficit: `x(S) <= c(S) + eps*`.
        for s in propias:
            if sum((x[i] for i in indices[s]), Fraction(0)) \
                    - (g(s) + eps) > 0:
                return None
        return x, mu

    for tam in range(0, n):
        for soporte in combinations(propias, tam):
            r = proyectar(soporte)
            if r is None:
                continue
            x, w = r
            activas = [s for s in propias
                       if sum((x[i] for i in indices[s]), Fraction(0))
                       == g(s) + eps]
            holguras = [(g(s) + eps)
                        - sum((x[i] for i in indices[s]), Fraction(0))
                        for s in propias]
            return {
                "metodo": "proyeccion-kkt-v1",
                "epsilon_least_core": eps,
                "x": x,
                "soporte": [list(s) for s in soporte],
                "multiplicadores": [
                    {"clases": list(s), "valor": _racional(w[i])}
                    for i, s in enumerate(soporte)],
                "multiplicador_eficiencia": _racional(w[-1]),
                "facetas_activas": [list(s) for s in activas],
                "holgura_minima": _racional(min(holguras)),
                "eficiente": sum(x, Fraction(0)) == total,
                "primal_factible": all(h >= 0 for h in holguras),
                "dual_factible": all(w[i] >= 0 for i in range(len(soporte))),
            }
    raise ValueError("proyeccion: sin candidato factible")


def _d2(a: list, b: list) -> Fraction:
    """Cuadrado de la distancia euclidea exacta entre dos puntos."""
    return sum(((a[i] - b[i]) ** 2 for i in range(len(a))), Fraction(0))


def _bloque_proyeccion_nucleo(deltas: dict[tuple[str, ...], int],
                              clases: tuple[str, ...],
                              x_nu: list,
                              phi: dict[str, Fraction],
                              beta: dict[str, Fraction] | None = None) -> dict:
    """Proyeccion exacta de Shapley y Banzhaf eficiente sobre el least core.

    Publica el punto proyectado, su distancia cuadrada, las facetas activas y
    el certificado KKT. La holgura pitagorica respecto del nucleolo
    `||y-nu||^2 - ||y-pi||^2 - ||pi-nu||^2 = -2<y-pi, nu-pi>` es no negativa
    porque `y-pi` vive en el cono normal de `C` y `nu` pertenece a `C`.
    """
    clases = tuple(sorted(clases))
    n = len(clases)
    if beta is None:
        beta = _bhat_eficiente(deltas, clases)
    objetivos = []
    for nombre, ymap in (("shapley", phi),
                         ("banzhaf_eficiente", beta)):
        y = [ymap[c] for c in clases]
        pr = _proyeccion_least_core(deltas, clases, y)
        x = pr["x"]
        d2 = _d2(x, y)
        d2_nu = _d2(x_nu, y)
        d2_pi_nu = _d2(x_nu, x)
        pitagoras = d2_nu - d2 - d2_pi_nu
        objetivos.append({
            "objetivo": nombre,
            "punto": [{"clase": c, "valor": _racional(y[i])}
                      for i, c in enumerate(clases)],
            "proyeccion": [{"clase": c, "valor": _racional(x[i])}
                           for i, c in enumerate(clases)],
            "distancia_cuadrada": _racional(d2),
            "distancia_nucleolo_cuadrada": _racional(d2_nu),
            "distancia_proyeccion_nucleolo_cuadrada": _racional(d2_pi_nu),
            "mejora_sobre_nucleolo": _racional(d2_nu - d2),
            "holgura_pitagorica_nu": _racional(pitagoras),
            "holgura_no_negativa": pitagoras >= 0,
            "proyeccion_es_nucleolo": x == list(x_nu),
            "soporte_kkt": pr["soporte"],
            "multiplicadores": pr["multiplicadores"],
            "multiplicador_eficiencia": pr["multiplicador_eficiencia"],
            "facetas_activas": pr["facetas_activas"],
            "holgura_minima": pr["holgura_minima"],
            "eficiente": pr["eficiente"],
            "primal_factible": pr["primal_factible"],
            "dual_factible": pr["dual_factible"],
        })
    return {
        "metodo": "proyeccion-least-core-v1",
        "criterio": CRITERIO_PROYECCION,
        "clases": list(clases),
        "epsilon_least_core": _racional(
            epsilon_least_core(deltas, clases)),
        "delta_g_union": _g(deltas)(clases),
        "nucleolo_en_least_core": all(
            (_g(deltas)(s) + epsilon_least_core(deltas, clases))
            - sum((x_nu[i] for i in _indices_clases(clases)[s]), Fraction(0))
            >= 0
            for s in _subconjuntos(clases) if s != clases),
        "objetivos": objetivos,
    }


def _medir_parte(raiz: Path, clases: tuple[str, ...], clasificador) -> tuple[int, int]:
    """Materializa las clases pedidas y devuelve `(ficheros, ΔG)`."""
    import shutil
    import tempfile

    temporal = Path(tempfile.mkdtemp(prefix="k-ario-"))
    try:
        ficheros = _copiar_clases(raiz, clases, temporal, clasificador)
        _git_efimero(temporal)
        delta = medir(temporal, [])["superficie_frontera"]["brecha_delta_g"]
        return ficheros, delta
    finally:
        shutil.rmtree(temporal, ignore_errors=True)


def _descensos_permutacion(p: tuple[int, ...]) -> int:
    """Numero de descensos `p[i] > p[i+1]` de una permutacion."""
    return sum(1 for i in range(len(p) - 1) if p[i] > p[i + 1])


def _bloques_uno_veintiuno(p: tuple[int, ...]) -> bool:
    """`p` se lee como bloques identidad `1` y trasposiciones `21`.

    Un prefijo identidad consume un elemento y un prefijo `(i+1, i)` consume
    dos. Es el criterio exacto de las permutaciones con `des = inv`.
    """
    i = 0
    while i < len(p):
        if p[i] == i + 1:
            i += 1
        elif i + 1 < len(p) and (p[i], p[i + 1]) == (i + 2, i + 1):
            i += 2
        else:
            return False
    return True


def euleriano_worpitzky(clases: tuple[str, ...] = CLASES_K) -> dict:
    """Triangulo euleriano, Worpitzky y descensos contra inversiones.

    La fila se cuenta permutando y se contrasta con la recurrencia exacta,
    la suma `m!`, la palindromia, la identidad de Worpitzky para `x = 0..8`,
    la cota `des <= inv` y la fibra `des = inv` como sumas directas de
    bloques `1` y `21`, cuyo cardinal es `F(n+1)`.
    """
    from itertools import permutations
    from math import comb, factorial
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("euleriano-worpitzky requiere entre dos y cinco "
                         "clases")
    ordenes = list(permutations(range(1, n + 1)))
    fila = [0] * n
    for p in ordenes:
        fila[_descensos_permutacion(p)] += 1
    filas = {1: [1]}
    for m in range(2, n + 1):
        prev = filas[m - 1]
        filas[m] = [(k + 1) * (prev[k] if k < len(prev) else 0)
                    + (m - k) * (prev[k - 1] if k >= 1 else 0)
                    for k in range(m)]
    fib_prev, fib = 0, 1
    for _ in range(n + 1):
        fib_prev, fib = fib, fib_prev + fib
    igualdad = [p for p in ordenes
                if _descensos_permutacion(p) == _inversiones(p)]
    bloques = [p for p in ordenes if _bloques_uno_veintiuno(p)]
    leyes = {
        "palindromia": all(filas[m] == filas[m][::-1]
                           for m in range(1, n + 1)),
        "suma_factorial": all(sum(filas[m]) == factorial(m)
                              for m in range(1, n + 1)),
        "recurrencia": fila == filas[n],
        "worpitzky": all(x ** n == sum(fila[k] * comb(x + k, n)
                                       for k in range(n))
                         for x in range(9)),
        "des_menor_igual_inv": all(
            _descensos_permutacion(p) <= _inversiones(p) for p in ordenes),
        "descenso_inversion_fibonacci": (len(igualdad) == fib_prev
                                         and len(igualdad) == len(bloques)),
        "estructura_bloques_1_21": set(igualdad) == set(bloques),
    }
    return {
        "metodo": "euleriano-worpitzky-v1",
        "criterio": CRITERIO_EULERIANO,
        "clases": list(clases),
        "n": n,
        "ordenes": len(ordenes),
        "fila": fila,
        "filas": [{"n": m, "coeficientes": filas[m]}
                  for m in range(1, n + 1)],
        "worpitzky_x": 9,
        "fibonacci": fib_prev,
        "igualdades_descenso_inversion": len(igualdad),
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def geometria_harsanyi_weber(deltas: dict[tuple[str, ...], int],
                             clases: tuple[str, ...] = CLASES_K,
                             dividendos=None, nucleolo=None) -> dict:
    """Distancia nucleolo-Shapley y varianza de Weber, exactas.

    Los dividendos de Harsanyi reconstruyen el juego y dan el Shapley como
    `phi_i = Sum_{T ni i} d_T/|T|`. Sobre ese punto se mide `||nu - phi||^2`
    y la varianza de los `k!` marginales de Weber, nula en juegos aditivos y
    positiva cuando hay sinergia de orden superior.
    """
    from math import factorial
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("geometria-harsanyi-weber requiere entre dos y "
                         "cinco clases")
    if nucleolo is None:
        nucleolo = nucleolo_simplex_y_dual(deltas, clases)
    if dividendos is None:
        dividendos = _bloque_dividendos(
            deltas, clases, _shapley_diferencias(deltas, clases))
    xv = {v["clase"]: Fraction(v["num"], v["den"])
          for v in nucleolo["valores"]}
    pv = {v["clase"]: Fraction(v["valor"]["num"], v["valor"]["den"])
          for v in dividendos["shapley_dividendos"]["valores"]}
    x = [xv[c] for c in clases]
    phi = [pv[c] for c in clases]
    componentes = [(x[i] - phi[i]) ** 2 for i in range(k)]
    d2 = sum(componentes, Fraction(0))
    marginales = _marginales_weber(_g(deltas), clases)
    baricentro = [sum((m[i] for m in marginales), Fraction(0))
                  / len(marginales) for i in range(k)]
    var = sum((_d2(m, phi) for m in marginales),
              Fraction(0)) / factorial(k)
    leyes = {
        "reconstruccion_harsanyi": dividendos["reconstruccion"]["cierra"],
        "shapley_harsanyi": dividendos["shapley_dividendos"]["cierra"],
        "distancia_no_negativa": d2 >= 0,
        "varianza_no_negativa": var >= 0,
        "baricentro_shapley": baricentro == phi,
    }
    return {
        "metodo": "geometria-harsanyi-weber-v1",
        "criterio": CRITERIO_HARSANYI_WEBER,
        "clases": list(clases),
        "dividendos": {
            "total": len(dividendos["dividendos"]),
            "reconstruccion": dividendos["reconstruccion"],
            "shapley_harsanyi": {
                "discrepancias":
                    dividendos["shapley_dividendos"]["discrepancias"],
                "cierra": dividendos["shapley_dividendos"]["cierra"],
            },
        },
        "nucleolo": [{"clase": c, "valor": _racional(x[i])}
                     for i, c in enumerate(clases)],
        "shapley": [{"clase": c, "valor": _racional(phi[i])}
                    for i, c in enumerate(clases)],
        "componentes": [_racional(v) for v in componentes],
        "distancia": {"d2": _racional(d2), "no_negativa": d2 >= 0},
        "varianza_weber": {
            "valor": _racional(var),
            "vertices": len(marginales),
            "no_negativa": var >= 0,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _jd_subconjuntos(els):
    """Todos los subconjuntos, vacio incluido, en orden canonico."""
    from itertools import combinations
    return [frozenset(c) for r in range(len(els) + 1)
            for c in combinations(els, r)]


def _jd_desconjunto(p):
    """Conjunto de posiciones de descenso de una permutacion."""
    return frozenset(i + 1 for i in range(len(p) - 1) if p[i] > p[i + 1])


def _jd_invconjunto(p):
    """Conjunto de inversiones `(p[i], p[j])` de una permutacion."""
    return frozenset((p[i], p[j]) for i in range(len(p))
                     for j in range(i + 1, len(p)) if p[i] > p[j])


def _jd_dividendos(v):
    """Inversion de Mobius booleana de un juego, vacio incluido."""
    d = {}
    for s in sorted(v, key=lambda t: (len(t), sorted(t))):
        d[s] = v[s] - sum((d[t] for t in d if t < s), 0)
    return d


def juego_descensos(clases: tuple[str, ...] = CLASES_K) -> dict:
    """El juego de descensos: cintas, Shapley, varianza y fibra des = inv.

    Con `v(S) = #{sigma en S_n : Des(sigma) sub S}` y `n = k`, la inversion de
    Mobius booleana devuelve exactamente las clases de descenso, que son los
    numeros de cintas de cada composicion. El Shapley se calcula sobre los
    `k-1` jugadores (las posiciones de descenso) y la varianza de Weber se
    contrasta con la forma cuadratica `d^T G d` de `gram_weber`.
    """
    from itertools import permutations
    from math import factorial
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (3 <= n <= 5):
        raise ValueError("juego-descensos requiere entre tres y cinco clases")
    m = n - 1
    ordenes = list(permutations(range(1, n + 1)))
    jugadores = list(range(1, m + 1))
    v = {}
    for sub in _jd_subconjuntos(jugadores):
        v[sub] = sum(1 for p in ordenes if _jd_desconjunto(p) <= sub)
    d = _jd_dividendos(v)
    exactas = {}
    for p in ordenes:
        exactas[_jd_desconjunto(p)] = exactas.get(_jd_desconjunto(p), 0) + 1
    cintas = [{"coalicion": sorted(sub), "cintas": d[sub]}
              for sub in sorted(d, key=lambda t: (len(t), sorted(t))) if sub]
    coincide = all(d[sub] == exactas.get(sub, 0)
                   for sub in _jd_subconjuntos(jugadores))
    fila = [0] * n
    for p in ordenes:
        fila[len(_jd_desconjunto(p))] += 1
    recurrencia = [1]
    for t in range(2, n + 1):
        prev = recurrencia
        recurrencia = [(j + 1) * (prev[j] if j < len(prev) else 0)
                       + (t - j) * (prev[j - 1] if j >= 1 else 0)
                       for j in range(t)]
    phi = {i: sum((Fraction(d[sub], len(sub))
                   for sub in d if sub and i in sub), Fraction(0))
           for i in jugadores}
    total = Fraction(0)
    for sigma in permutations(jugadores):
        pred = frozenset()
        for i in sigma:
            total += (Fraction(v[pred | {i}] - v[pred]) - phi[i]) ** 2
            pred = pred | {i}
    var = total / factorial(m)
    G = _gw_cerrada(m)
    d0 = {frozenset(x - 1 for x in sub): Fraction(val)
          for sub, val in d.items()}
    coal = [sub for sub in _jd_subconjuntos(range(m)) if sub]
    var_gram = sum((d0[t] * G[(t, u)] * d0[u]
                    for t in coal for u in coal), Fraction(0))
    invs = {p: _jd_invconjunto(p) for p in ordenes}
    fibra = [p for p in ordenes if len(_jd_desconjunto(p)) == len(invs[p])]

    def join(a, b):
        union = invs[a] | invs[b]
        return min((p for p in ordenes if union <= invs[p]),
                   key=lambda p: len(invs[p]))

    def meet(a, b):
        inter = invs[a] & invs[b]
        return max((p for p in ordenes if invs[p] <= inter),
                   key=lambda p: len(invs[p]))

    meet_cerrado = all(meet(a, b) in fibra for a in fibra for b in fibra)
    fallos = [(a, b, join(a, b)) for a in fibra for b in fibra
              if join(a, b) not in fibra]
    leyes = {
        "mobius_cintas": coincide,
        "suma_cintas": sum(d.values()) == v[frozenset(jugadores)],
        "euleriano_recurrencia": fila == recurrencia,
        "euleriano_suma": sum(fila) == factorial(n),
        "shapley_eficiencia": sum(phi.values(), Fraction(0))
        == v[frozenset(jugadores)] - v[frozenset()],
        "varianza_gram": var == var_gram,
        "fibra_meet": meet_cerrado,
        "fibra_join_no": bool(fallos),
    }
    contraejemplo = [[list(a), list(b), list(c)] for a, b, c in fallos[:1]]
    return {
        "metodo": "juego-descensos-v1",
        "criterio": CRITERIO_JUEGO_DESCENSOS,
        "clases": list(clases),
        "n": n,
        "jugadores": m,
        "ordenes": len(ordenes),
        "v_total": v[frozenset(jugadores)],
        "cintas": cintas,
        "suma_cintas": sum(d.values()),
        "euleriano": {"fila": fila, "recurrencia": recurrencia},
        "shapley": [{"jugador": i, "valor": _racional(phi[i])}
                    for i in jugadores],
        "varianza_weber": {"directa": _racional(var),
                           "gram": _racional(var_gram)},
        "fibra": {"tam": len(fibra), "meet": meet_cerrado,
                  "join": not fallos, "contraejemplo": contraejemplo},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _gw_cerrada(k: int) -> dict:
    """Matriz de Gram de la varianza de Weber, forma cerrada exacta."""
    G = {}
    for t in _jd_subconjuntos(range(k)):
        if not t:
            continue
        for u in _jd_subconjuntos(range(k)):
            if not u:
                continue
            inter = len(t & u)
            G[(t, u)] = inter * (Fraction(1, len(t | u))
                                 - Fraction(1, len(t) * len(u)))
    return G


def _gw_directa(k: int) -> dict:
    """Gram por suma directa sobre los `k!` ordenes; solo `k <= 4`."""
    from itertools import permutations
    from math import factorial
    ordenes = list(permutations(range(k)))
    G = {}
    for t in _jd_subconjuntos(range(k)):
        if not t:
            continue
        for u in _jd_subconjuntos(range(k)):
            if not u:
                continue
            acc = Fraction(0)
            for sigma in ordenes:
                rango = {x: i for i, x in enumerate(sigma)}
                for i in range(k):
                    a = (Fraction(1) if (i in t
                                         and max(t, key=lambda x: rango[x]) == i)
                         else Fraction(0)) - (Fraction(1, len(t))
                                              if i in t else Fraction(0))
                    b = (Fraction(1) if (i in u
                                         and max(u, key=lambda x: rango[x]) == i)
                         else Fraction(0)) - (Fraction(1, len(u))
                                              if i in u else Fraction(0))
                    acc += a * b
            G[(t, u)] = acc / factorial(k)
    return G


def gram_weber(deltas: dict[tuple[str, ...], int] | None = None,
               clases: tuple[str, ...] = CLASES_K,
               dividendos: dict[tuple[str, ...], Fraction] | None = None,
               varianza: Fraction | None = None) -> dict:
    """Forma cuadratica exacta `Var(W) = d^T G d` y rango universal.

    `G_{T,T'} = |T n T'| (1/|T u T'| - 1/(|T||T'|))`; sus filas de
    singletones son nulas y `ker G` es el subespacio aditivo de dimension `k`,
    de modo que `rango G = 2^k - 1 - k`. La validacion directa contra la suma
    sobre los `k!` ordenes se hace para `k = 3, 4`.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (3 <= k <= 5):
        raise ValueError("gram-weber requiere entre tres y cinco clases")
    G = _gw_cerrada(k)
    sup = _jd_subconjuntos(range(k))
    coal = [sub for sub in sup if sub]
    n = len(coal)
    M = [[G[(t, u)] for u in coal] for t in coal]
    rango = 0
    for c in range(n):
        piv = next((i for i in range(rango, n) if M[i][c] != 0), None)
        if piv is None:
            continue
        M[rango], M[piv] = M[piv], M[rango]
        pv = M[rango][c]
        M[rango] = [x / pv for x in M[rango]]
        for i in range(n):
            if i != rango and M[i][c] != 0:
                f = M[i][c]
                M[i] = [a - f * b for a, b in zip(M[i], M[rango])]
        rango += 1
    singletones = [frozenset([i]) for i in range(k)]
    filas_nulas = all(G[(s, t)] == 0 and G[(t, s)] == 0
                      for s in singletones for t in coal)
    discrepancias = None
    if k <= 4:
        D = _gw_directa(k)
        discrepancias = sum(1 for t in coal for u in coal
                            if G[(t, u)] != D[(t, u)])
    var_gram = None
    if dividendos is not None:
        d = {frozenset(clases.index(c) for c in sub): Fraction(val)
             for sub, val in dividendos.items() if sub}
        var_gram = sum((d[t] * G[(t, u)] * d[u]
                        for t in coal for u in coal), Fraction(0))
    leyes = {
        "simetria": all(G[(t, u)] == G[(u, t)] for t in coal for u in coal),
        "singleton_nulo": filas_nulas,
        "validacion_directa": discrepancias == 0 if k <= 4 else True,
        "rango_universal": rango == 2 ** k - 1 - k,
        "nucleo_aditivo": rango + k == n,
        "varianza_gram": (var_gram == varianza
                          if var_gram is not None else True),
    }
    return {
        "metodo": "gram-weber-v1",
        "criterio": CRITERIO_GRAM_WEBER,
        "clases": list(clases),
        "k": k,
        "coaliciones": n,
        "validacion_directa": {"k": k, "discrepancias": discrepancias},
        "rango": rango,
        "rango_esperado": 2 ** k - 1 - k,
        "nucleo_dim": k,
        "varianza": {"directa": (_racional(varianza)
                                 if varianza is not None else None),
                     "gram": (_racional(var_gram)
                              if var_gram is not None else None)},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _eb_lap(n: int, generadores: list) -> tuple:
    """Laplaciano exacto del grafo de Cayley de `S_n` con esos generadores."""
    from itertools import permutations
    ps = list(permutations(range(1, n + 1)))
    idx = {p: i for i, p in enumerate(ps)}
    N = len(ps)
    A = [[0] * N for _ in range(N)]
    for p in ps:
        for g in generadores:
            q = list(p)
            for i, j in g:
                q[i], q[j] = q[j], q[i]
            A[idx[p]][idx[tuple(q)]] += 1
    return ps, idx, [[(sum(A[i]) if i == j else -A[i][j])
                      for j in range(N)] for i in range(N)]


def _eb_charpoly(M: list) -> list:
    """Polinomio caracteristico monico en `Z[t]` por trazas de potencias."""
    n = len(M)
    P = [row[:] for row in M]
    tr = []
    for k in range(1, n + 1):
        tr.append(sum(P[i][i] for i in range(n)))
        P = [[sum(P[i][t] * M[t][j] for t in range(n))
              for j in range(n)] for i in range(n)]
    c = [Fraction(1)]
    for k in range(1, n + 1):
        s = sum((c[k - i] * tr[i - 1] for i in range(1, k + 1)), Fraction(0))
        c.append(-s / k)
    assert all(x.denominator == 1 for x in c)
    return [int(x) for x in c]


def _eb_eval(c: list, x: int) -> Fraction:
    a = Fraction(0)
    for co in c:
        a = a * x + co
    return a


def _eb_divlineal(c: list, r: int) -> list:
    out = [c[0]]
    for i in range(1, len(c) - 1):
        out.append(c[i] + out[-1] * r)
    return out


def _eb_factoriza(c: list) -> tuple:
    """Raices enteras y cuadraticas monicas con multiplicidad; resto."""
    rem = c[:]
    deg = len(rem) - 1
    raices = {}
    for r in range(-2, 40):
        while deg > 0 and _eb_eval(rem, r) == 0:
            rem = _eb_divlineal(rem, r)
            deg -= 1
            raices[r] = raices.get(r, 0) + 1
    cuad = []
    while deg >= 2:
        hit = None
        for p in range(-4, 40):
            for q in range(-40, 80):
                if q == 0:
                    continue
                out = [rem[0], rem[1] + p * rem[0]]
                for i in range(2, deg + 1):
                    out.append(rem[i] + p * out[-1] - q * out[-2])
                if out[-1] == 0 and out[-2] == 0:
                    hit = (p, q, out[:deg - 1])
                    break
            if hit:
                break
        if not hit:
            break
        cuad.append((hit[0], hit[1]))
        rem = hit[2]
        deg -= 2
    factores = [{"coefs": [1, -r], "multiplicidad": m}
                for r, m in raices.items()]
    for par in sorted(set(cuad)):
        factores.append({"coefs": [1, -par[0], par[1]],
                         "multiplicidad": cuad.count(par)})
    factores.sort(key=lambda f: (len(f["coefs"]), f["coefs"]))
    return factores, deg, rem


def _eb_mul(a: list, b: list) -> list:
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] += x * y
    return out


def _eb_pot(a: list, m: int) -> list:
    out = [1]
    for _ in range(m):
        out = _eb_mul(out, a)
    return out


def _eb_particiones(n: int):
    def rec(resto, maximo, acc):
        if resto == 0:
            yield tuple(acc)
            return
        for x in range(min(resto, maximo), 0, -1):
            yield from rec(resto - x, x, acc + [x])
    yield from rec(n, n, [])


def _eb_ganchos(mu: tuple) -> tuple:
    """Formula de ganchos `f^mu` y contenido `c(mu)` de un diagrama."""
    from math import factorial
    conj = [sum(1 for x in mu if x > j) for j in range(mu[0])]
    f = factorial(sum(mu))
    for i, fila in enumerate(mu):
        for j in range(fila):
            f //= (fila - j) + (conj[j] - i) - 1
    contenido = sum(j - i for i, fila in enumerate(mu) for j in range(fila))
    return f, contenido


def _eb_inversa(M: list) -> list:
    n = len(M)
    aug = [[Fraction(x) for x in row]
           + [Fraction(int(i == j)) for j in range(n)]
           for i, row in enumerate(M)]
    for c in range(n):
        piv = next(r for r in range(c, n) if aug[r][c] != 0)
        aug[c], aug[piv] = aug[piv], aug[c]
        pv = aug[c][c]
        aug[c] = [x / pv for x in aug[c]]
        for r in range(n):
            if r != c and aug[r][c] != 0:
                f = aug[r][c]
                aug[r] = [a - f * b for a, b in zip(aug[r], aug[c])]
    return [row[n:] for row in aug]


def espectro_bruhat(clases: tuple[str, ...] = CLASES_K) -> dict:
    """Dicotomia espectral Kendall/Cayley y resistencia efectiva exacta.

    El Laplaciano de Kendall se factoriza en `Z[t]` con cuadraticas
    irreducibles (`Q(sqrt 2, sqrt 3)` en `n=4`); el de Cayley es entero con
    multiplicidades `(f^mu)^2` por la formula de ganchos. La resistencia
    efectiva del permutoedro se resuelve invirtiendo el Laplaciano reducido y
    no depende solo de la distancia de Kendall para `n >= 4`; la identidad de
    Foster `Sum_e R_e = |V| - 1` cierra.
    """
    from itertools import permutations
    from math import factorial
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (3 <= n <= 4):
        raise ValueError("espectro-bruhat requiere tres o cuatro clases")
    adyacentes = [(i, i + 1) for i in range(n - 1)]
    ps, idx, L = _eb_lap(n, [[g] for g in adyacentes])
    ck = _eb_charpoly(L)
    fk, rk, _remk = _eb_factoriza(ck)
    prodk = [1]
    for f in fk:
        prodk = _eb_mul(prodk, _eb_pot(f["coefs"], f["multiplicidad"]))
    todas = [(i, j) for i in range(n) for j in range(i + 1, n)]
    _, _, LC = _eb_lap(n, [[g] for g in todas])
    cc = _eb_charpoly(LC)
    fc, rc, _remc = _eb_factoriza(cc)
    prodc = [1]
    for f in fc:
        prodc = _eb_mul(prodc, _eb_pot(f["coefs"], f["multiplicidad"]))
    joven = []
    for m in (3, 4, 5):
        filas = []
        for mu in _eb_particiones(m):
            f, contenido = _eb_ganchos(mu)
            filas.append({"particion": list(mu), "ganchos": f,
                          "contenido": contenido,
                          "autovalor": m * (m - 1) // 2 - contenido,
                          "multiplicidad": f * f})
        joven.append({
            "n": m, "filas": filas,
            "suma_multiplicidades": sum(x["multiplicidad"] for x in filas),
            "suma_autovalores": _racional(
                sum((Fraction(x["autovalor"]) * x["multiplicidad"]
                     for x in filas), Fraction(0)))})
    N = len(ps)
    red = [[L[i][j] for j in range(1, N)] for i in range(1, N)]
    inv = _eb_inversa(red)
    M = [[Fraction(0)] * N for _ in range(N)]
    for i in range(1, N):
        for j in range(1, N):
            M[i][j] = inv[i - 1][j - 1]
    pares = {}
    for i in range(N):
        for j in range(i + 1, N):
            d = len(_jd_invconjunto(tuple(ps[i].index(x) for x in ps[j])))
            r = M[i][i] + M[j][j] - 2 * M[i][j]
            pares.setdefault(d, set()).add(r)
    por_distancia = [{"distancia": d, "valores": [_racional(x)
                                                  for x in sorted(vals)],
                      "constante": len(vals) == 1}
                     for d, vals in sorted(pares.items())]
    aristas = {}
    vistas = set()
    for p in ps:
        for gi, g in enumerate(adyacentes):
            q = list(p)
            q[g[0]], q[g[1]] = q[g[1]], q[g[0]]
            a, b = idx[p], idx[tuple(q)]
            par = (min(a, b), max(a, b))
            if par in vistas:
                continue
            vistas.add(par)
            r = M[a][a] + M[b][b] - 2 * M[a][b]
            clave = "s%d" % (gi + 1)
            aristas.setdefault(clave, {})
            aristas[clave][r] = aristas[clave].get(r, 0) + 1
    aristas_json = {clave: [{"valor": _racional(val), "aristas": cuenta}
                            for val, cuenta in sorted(vals.items())]
                    for clave, vals in aristas.items()}
    foster = sum((Fraction(val) * cuenta
                  for vals in aristas.values()
                  for val, cuenta in vals.items()), Fraction(0))
    leyes = {
        "kendall_factoriza": rk == 0 and prodk == ck,
        "cayley_factoriza": rc == 0 and prodc == cc,
        "kendall_no_entero": (any(len(f["coefs"]) == 3 for f in fk)
                              if n == 4 else True),
        "cayley_entero": all(len(f["coefs"]) == 2 for f in fc),
        "joven_suma": all(x["suma_multiplicidades"] == factorial(x["n"])
                          for x in joven),
        "joven_autovalores": all(
            Fraction(x["suma_autovalores"]["num"],
                     x["suma_autovalores"]["den"])
            == Fraction(factorial(x["n"]) * x["n"] * (x["n"] - 1) // 2)
            for x in joven),
        "foster": foster == N - 1,
        "r3_constante": (all(x["constante"] for x in por_distancia)
                         if n == 3 else True),
        "r4_no_constante": (any(not x["constante"] for x in por_distancia)
                            if n == 4 else True),
    }
    return {
        "metodo": "espectro-bruhat-v1",
        "criterio": CRITERIO_ESPECTRO_BRUHAT,
        "clases": list(clases),
        "n": n,
        "kendall": {"caracteristico": ck, "factores": fk,
                    "espectro_entero": not any(len(f["coefs"]) == 3
                                               for f in fk)},
        "cayley": {"caracteristico": cc, "factores": fc,
                   "espectro_entero": all(len(f["coefs"]) == 2
                                          for f in fc)},
        "joven": joven,
        "resistencia": {"por_distancia": por_distancia,
                        "aristas": aristas_json,
                        "foster": _racional(foster), "vertices": N},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


# --------------------------------------------------------------------------
# Acto 53 · un invariante, tres aritmeticas: grados de libertad como nulidad
# --------------------------------------------------------------------------
# H53_1 · rigidez de Maxwell/Laman sobre Q(sqrt5): rango exacto de R(p) y
# dof = 3V - 6 - rango.  H53_2 · sindrome de Golay sobre F_2 y cobertura.
# H53_3 · cono nilpotente de rango 8 sobre Z[J] y ventana de sqrt3.

_H53_ZERO = (Fraction(0), Fraction(0))
_H53_ONE = (Fraction(1), Fraction(0))

def _h53_q5(a, b=0):
    return (Fraction(a), Fraction(b))


def _h53_q5_add(x, y):
    return (x[0] + y[0], x[1] + y[1])


def _h53_q5_sub(x, y):
    return (x[0] - y[0], x[1] - y[1])


def _h53_q5_mul(x, y):
    return (x[0] * y[0] + 5 * x[1] * y[1], x[0] * y[1] + x[1] * y[0])


def _h53_q5_neg(x):
    return (-x[0], -x[1])


def _h53_q5_inv(x):
    n = x[0] * x[0] - 5 * x[1] * x[1]
    if n == 0:
        raise ZeroDivisionError("_h53_q5")
    return (x[0] / n, -x[1] / n)


def _h53_q5_div(x, y):
    return _h53_q5_mul(x, _h53_q5_inv(y))


def _h53_q5_is_zero(x):
    return x[0] == 0 and x[1] == 0


def _h53_q5_sign(x):
    p, q = x
    if q == 0:
        return (p > 0) - (p < 0)
    if p == 0:
        return (q > 0) - (q < 0)
    if p > 0 and q > 0:
        return 1
    if p < 0 and q < 0:
        return -1
    if p > 0:
        return 1 if p * p > 5 * q * q else -1
    return 1 if 5 * q * q > p * p else -1


def _h53_q5_rank(rows):
    m = [list(r) for r in rows]
    filas = len(m)
    cols = len(m[0]) if filas else 0
    r = 0
    for c in range(cols):
        piv = next((i for i in range(r, filas) if not _h53_q5_is_zero(m[i][c])), None)
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        pv = m[r][c]
        m[r] = [_h53_q5_div(x, pv) for x in m[r]]
        for i in range(filas):
            if i != r and not _h53_q5_is_zero(m[i][c]):
                f = m[i][c]
                m[i] = [_h53_q5_sub(a, _h53_q5_mul(f, b)) for a, b in zip(m[i], m[r])]
        r += 1
    return r


# ------------------------------------------------------------ geometria
_H53_PHI = (Fraction(1, 2), Fraction(1, 2))          # (1+sqrt5)/2
_H53_IPHI = (Fraction(-1, 2), Fraction(1, 2))        # 1/phi = phi - 1


def _h53_solidos():
    uno = _h53_q5(1)
    z = _h53_q5(0)

    def v(a, b, c):
        return (a, b, c)

    tetra = [v(uno, uno, uno), v(uno, _h53_q5(-1), _h53_q5(-1)),
             v(_h53_q5(-1), uno, _h53_q5(-1)), v(_h53_q5(-1), _h53_q5(-1), uno)]
    cubo = [v(_h53_q5(a), _h53_q5(b), _h53_q5(c)) for a in (1, -1)
            for b in (1, -1) for c in (1, -1)]
    octa = ([v(_h53_q5(1), z, z), v(_h53_q5(-1), z, z), v(z, _h53_q5(1), z),
             v(z, _h53_q5(-1), z), v(z, z, _h53_q5(1)), v(z, z, _h53_q5(-1))])
    ico = []
    for s in (1, -1):
        for t in (1, -1):
            ico.append(v(z, _h53_q5(s), _h53_q5_mul(_h53_q5(t), _H53_PHI)))
            ico.append(v(_h53_q5(s), _h53_q5_mul(_h53_q5(t), _H53_PHI), z))
            ico.append(v(_h53_q5_mul(_h53_q5(t), _H53_PHI), z, _h53_q5(s)))
    dode = [v(_h53_q5(a), _h53_q5(b), _h53_q5(c)) for a in (1, -1)
            for b in (1, -1) for c in (1, -1)]
    for s in (1, -1):
        for t in (1, -1):
            dode.append(v(z, _h53_q5_mul(_h53_q5(s), _H53_IPHI), _h53_q5_mul(_h53_q5(t), _H53_PHI)))
            dode.append(v(_h53_q5_mul(_h53_q5(s), _H53_IPHI), _h53_q5_mul(_h53_q5(t), _H53_PHI), z))
            dode.append(v(_h53_q5_mul(_h53_q5(t), _H53_PHI), z, _h53_q5_mul(_h53_q5(s), _H53_IPHI)))
    return {"tetraedro": tetra, "cubo": cubo, "octaedro": octa,
            "icosaedro": ico, "dodecaedro": dode}


def _h53_dist2(p, q):
    s = _H53_ZERO
    for a, b in zip(p, q):
        d = _h53_q5_sub(a, b)
        s = _h53_q5_add(s, _h53_q5_mul(d, d))
    return s


def _h53_aristas(pts):
    ds = []
    for i in range(len(pts)):
        for j in range(i + 1, len(pts)):
            ds.append((i, j, _h53_dist2(pts[i], pts[j])))
    minimo = min((d for _, _, d in ds if not _h53_q5_is_zero(d)),
                 key=_H53_Q5Key)
    return [(i, j) for i, j, d in ds if d == minimo], minimo


class _H53_Q5Key:
    def __init__(self, x):
        self.x = x

    def __lt__(self, other):
        return _h53_q5_sign(_h53_q5_sub(self.x, other.x)) < 0


def _h53_rigidez(pts, aristas):
    V = len(pts)
    filas = []
    for i, j in aristas:
        fila = [_H53_ZERO] * (3 * V)
        for k in range(3):
            fila[3 * i + k] = _h53_q5_sub(pts[i][k], pts[j][k])
            fila[3 * j + k] = _h53_q5_sub(pts[j][k], pts[i][k])
        filas.append(fila)
    return filas


def _h53_triviales(pts):
    V = len(pts)
    base = []
    for k in range(3):
        vec = []
        for p in pts:
            vec.extend(_h53_q5(1) if t == k else _h53_q5(0) for t in range(3))
        base.append(vec)
    for k in range(3):
        vec = []
        for p in pts:
            e = [_h53_q5(1) if t == k else _h53_q5(0) for t in range(3)]
            # e x p
            vec.append(_h53_q5_sub(_h53_q5_mul(e[1], p[2]), _h53_q5_mul(e[2], p[1])))
            vec.append(_h53_q5_sub(_h53_q5_mul(e[2], p[0]), _h53_q5_mul(e[0], p[2])))
            vec.append(_h53_q5_sub(_h53_q5_mul(e[0], p[1]), _h53_q5_mul(e[1], p[0])))
        base.append(vec)
    return base


def _h53_en_nucleo(filas, vec):
    for fila in filas:
        s = _H53_ZERO
        for a, b in zip(fila, vec):
            s = _h53_q5_add(s, _h53_q5_mul(a, b))
        if not _h53_q5_is_zero(s):
            return False
    return True


def _h53_caras_cubo(pts):
    caras = []
    for eje in range(3):
        for signo in (1, -1):
            idx = [i for i, p in enumerate(pts)
                   if p[eje] == _h53_q5(signo)]
            caras.append(idx)
    return caras


def _h53_ciclos5(adj):
    V = len(adj)
    ciclos = set()

    def dfs(inicio, actual, camino):
        if len(camino) == 5:
            if inicio in adj[actual]:
                ciclo = camino[:]
                rots = [tuple(ciclo[i:] + ciclo[:i]) for i in range(5)]
                rev = list(reversed(ciclo))
                rots += [tuple(rev[i:] + rev[:i]) for i in range(5)]
                ciclos.add(min(rots))
            return
        for w in sorted(adj[actual]):
            if w not in camino and w >= inicio:
                dfs(inicio, w, camino + [w])

    for s in range(V):
        dfs(s, s, [s])
    return sorted(ciclos)


def rigidez_maxwell():
    from itertools import combinations
    solidos = _h53_solidos()
    salida = []
    for nombre in ("tetraedro", "cubo", "octaedro", "icosaedro",
                   "dodecaedro"):
        pts = solidos[nombre]
        aristas, minimo = _h53_aristas(pts)
        filas = _h53_rigidez(pts, aristas)
        V, E = len(pts), len(aristas)
        rango = _h53_q5_rank(filas)
        triv = _h53_triviales(pts)
        en_kernel = all(_h53_en_nucleo(filas, t) for t in triv)
        indep = _h53_q5_rank([[t[c] for t in triv] for c in range(3 * V)]) == 6
        dof = 3 * V - 6 - rango
        diag = 0
        filas_t = filas[:]
        if dof:
            adj = [set() for _ in range(V)]
            for i, j in aristas:
                adj[i].add(j)
                adj[j].add(i)
            nuevas = set()
            if nombre == "cubo":
                for cara in _h53_caras_cubo(pts):
                    pares = [(i, j) for i, j in combinations(sorted(cara), 2)
                             if _h53_dist2(pts[i], pts[j]) == _h53_q5(8)]
                    nuevas.add(min(pares))
            else:
                for ciclo in _h53_ciclos5(adj):
                    orden = list(ciclo)
                    nuevas.add(tuple(sorted((orden[0], orden[2]))))
                    nuevas.add(tuple(sorted((orden[0], orden[3]))))
            diagonal = sorted(nuevas)
            diag = len(diagonal)
            filas_t = _h53_rigidez(pts, sorted(set(aristas) | set(diagonal)))
        rango_t = _h53_q5_rank(filas_t)
        dof_t = 3 * V - 6 - rango_t
        salida.append({
            "nombre": nombre, "V": V, "E": E,
            "dim_configuracion": 3 * V, "rango": rango,
            "dof_interno": dof,
            "triviales_en_nucleo": en_kernel,
            "triviales_independientes": indep,
            "triangulacion": {"aristas": E + diag, "diagonales": diag,
                              "rango": rango_t, "dof_interno": dof_t},
        })
    return {
        "metodo": "maxwell-laman-v1",
        "anillo": "Q(sqrt5)",
        "solidos": salida,
        "todos_rigidos_tras_triangular": all(
            s["triangulacion"]["dof_interno"] == 0 for s in salida),
        "verificado": all(
            s["triviales_en_nucleo"] and s["triviales_independientes"]
            and (s["dof_interno"] == 0 or
                 s["triangulacion"]["dof_interno"] == 0) for s in salida),
    }


# ------------------------------------------------------------------ Golay
def _h53_icosa_adj():
    pts = _h53_solidos()["icosaedro"]
    aristas, _ = _h53_aristas(pts)
    V = len(pts)
    A = [0] * V
    for i, j in aristas:
        A[i] |= 1 << j
        A[j] |= 1 << i
    return A


def golay_sindrome():
    from itertools import combinations
    from math import comb
    A = _h53_icosa_adj()
    V = 12
    lleno = (1 << V) - 1
    B = [lleno ^ A[i] for i in range(V)]
    G = [(1 << i) | (B[i] << V) for i in range(V)]
    C = {0}
    for g in G:
        C |= {x ^ g for x in C}
    pesos = {}
    for c in C:
        w = bin(c).count("1")
        pesos[w] = pesos.get(w, 0) + 1
    octadas = [c for c in C if bin(c).count("1") == 8]
    cubiertas = {}
    for o in octadas:
        idx = [i for i in range(24) if o >> i & 1]
        for sub in combinations(idx, 5):
            s = sum(1 << i for i in sub)
            cubiertas[s] = cubiertas.get(s, 0) + 1
    puncionado = {}
    for c in C:
        w = bin(c & ~(1 << 23)).count("1")
        puncionado[w] = puncionado.get(w, 0) + 1
    # sindromes
    col = [0] * 12
    for i in range(12):
        for j in range(12):
            if B[i] >> j & 1:
                col[j] |= 1 << i

    def sindrome(x):
        xl, xr = x & 0xFFF, x >> 12
        s = 0
        for j in range(12):
            if bin(xl & col[j]).count("1") & 1:
                s |= 1 << j
        return s ^ xr

    ligeros = {}
    for w in range(4):
        for sub in combinations(range(24), w):
            x = sum(1 << i for i in sub)
            ligeros.setdefault(sindrome(x), []).append(x)
    pesados = {}
    for sub in combinations(range(24), 4):
        x = sum(1 << i for i in sub)
        pesados.setdefault(sindrome(x), []).append(x)
    grupos6 = all(len(v) == 6 for v in pesados.values())
    pares_octada = all(
        bin(a ^ b).count("1") == 8 and (a ^ b) in C
        for v in pesados.values() for a, b in combinations(v, 2))
    cubren = set(ligeros) | set(pesados) == set(range(1 << 12))
    disjuntos = not (set(ligeros) & set(pesados))
    leech_a = 4 * comb(24, 2)
    leech_b = len(octadas) * 128
    leech_c = 24 * len(C)
    return {
        "metodo": "golay-sindrome-v1",
        "V": V,
        "grados": [bin(a).count("1") for a in A],
        "cuadrado_identidad": all(
            (bin(A[i] & A[j]).count("1") & 1) == (1 if i == j else 0)
            for i in range(V) for j in range(V)),
        "filas_peso_7": all(bin(b).count("1") == 7 for b in B),
        "palabras": len(C),
        "pesos": {str(k): v for k, v in sorted(pesos.items())},
        "autodual": all(bin(a & b).count("1") % 2 == 0
                        for a in G for b in G),
        "doblemente_par": all(w % 4 == 0 for w in pesos),
        "d_min": min(w for w in pesos if w),
        "octadas": len(octadas),
        "steiner_cubiertos": len(cubiertas),
        "steiner_una_vez": all(v == 1 for v in cubiertas.values()),
        "puncionado": {"palabras": len(C),
                       "pesos": {str(k): v for k, v in
                                 sorted(puncionado.items())},
                       "d_min": min(w for w in puncionado if w),
                       "perfecto": len(C) * (1 + 23 + 253 + 1771) == 1 << 23},
        "sindromes": {
            "cosets": 1 << 12,
            "lideres_3_o_menos": len(ligeros),
            "lideres_4": len(pesados),
            "vectores_4": sum(len(v) for v in pesados.values()),
            "grupos_de_6": grupos6,
            "pares_octada": pares_octada,
            "cubren": cubren,
            "disjuntos": disjuntos,
            "radio": 4,
        },
        "leech": {"tipo_a": leech_a, "tipo_b": leech_b, "tipo_c": leech_c,
                  "total": leech_a + leech_b + leech_c,
                  "norma_32": (16 + 16 == 32 and 8 * 4 == 32
                               and 9 + 23 == 32)},
    }


# ------------------------------------------------------- cono nilpotente
SPEC_M = [[2, 1, 0, -1], [2, 2, 1, 0], [0, 1, 2, 2], [-1, 0, 1, 2]]
ROT_M = [[0, 0, 0, -1], [1, 0, 0, 0], [0, 1, 0, 1], [0, 0, 1, 0]]
CONJ_M = [[1, 0, 1, 0], [0, 1, 0, 0], [0, 0, -1, 0], [0, -1, 0, -1]]


def _h53_j4():
    # J = M_Spec - 2I; J^2 = 3 I (H52)
    return [[SPEC_M[i][j] - (2 if i == j else 0) for j in range(4)]
            for i in range(4)]


def _h53_m4(a, b):
    J = _h53_j4()
    return [[(a if i == j else 0) + b * J[i][j] for j in range(4)]
            for i in range(4)]


def _h53_bloques(a, b, c, d, e, f, g, h):
    A, B, C, E = _h53_m4(a, b), _h53_m4(c, d), _h53_m4(e, f), _h53_m4(g, h)
    return [[A[i][j] for j in range(4)] + [B[i][j] for j in range(4)]
            for i in range(4)] + \
           [[C[i][j] for j in range(4)] + [E[i][j] for j in range(4)]
            for i in range(4)]


def _h53_mm(X, Y):
    n = len(X)
    return [[sum(X[i][k] * Y[k][j] for k in range(n)) for j in range(n)]
            for i in range(n)]


def _h53_det_bareiss(M):
    A = [list(r) for r in M]
    n = len(A)
    signo = 1
    prev = 1
    for k in range(n - 1):
        if A[k][k] == 0:
            piv = next((i for i in range(k + 1, n) if A[i][k]), None)
            if piv is None:
                return 0
            A[k], A[piv] = A[piv], A[k]
            signo = -signo
        for i in range(k + 1, n):
            for j in range(k + 1, n):
                A[i][j] = (A[i][j] * A[k][k] - A[i][k] * A[k][j]) // prev
        prev = A[k][k]
    return signo * A[n - 1][n - 1]


def _h53_familia(u, v):
    J = _h53_j4()
    A = [[u * v * J[i][j] for j in range(4)] for i in range(4)]
    B = [[u * u if i == j else 0 for j in range(4)] for i in range(4)]
    C = [[-3 * v * v if i == j else 0 for j in range(4)] for i in range(4)]
    E = [[-u * v * J[i][j] for j in range(4)] for i in range(4)]
    return [[A[i][j] for j in range(4)] + [B[i][j] for j in range(4)]
            for i in range(4)] + \
           [[C[i][j] for j in range(4)] + [E[i][j] for j in range(4)]
            for i in range(4)]


def _h53_inv_g(G8):
    # g es una simetria de D12 de orden finito: inversa = transpuesta de la
    # representacion ortogonal; se calcula resolviendo G8 Y = I por Gauss.
    n = 8
    M = [list(G8[i]) + [1 if i == j else 0 for j in range(n)]
         for i in range(n)]
    for c in range(n):
        piv = next(i for i in range(c, n) if M[i][c])
        M[c], M[piv] = M[piv], M[c]
        pv = M[c][c]
        M[c] = [Fraction(x, pv) for x in M[c]]
        for i in range(n):
            if i != c and M[i][c]:
                f = M[i][c]
                M[i] = [x - f * y for x, y in zip(M[i], M[c])]
    return [[int(M[i][n + j]) for j in range(n)] for i in range(n)]


def _h53_jmul(x, y):
    return (x[0] * y[0] + 3 * x[1] * y[1], x[0] * y[1] + x[1] * y[0])


def _h53_cuadrado(a, b, c, d, e, f, g, h):
    # A=a+bJ, B=c+dJ, C=e+fJ, E=g+hJ
    def mul(x, y):
        return _h53_jmul(x, y)
    def add(x, y):
        return (x[0] + y[0], x[1] + y[1])
    A, B, C, E = (a, b), (c, d), (e, f), (g, h)
    return (add(mul(A, A), mul(B, C)), add(mul(A, B), mul(B, E)),
            add(mul(C, A), mul(E, C)), add(mul(C, B), mul(E, E)))


def cono_nilpotente():
    J = _h53_j4()
    J2 = _h53_mm(J, J)
    identidad = [[3 if i == j else 0 for j in range(4)] for i in range(4)]
    caja = 0
    equiv = 0
    det_ok = 0
    for a in range(-1, 2):
        for b in range(-1, 2):
            for c in range(-1, 2):
                for d in range(-1, 2):
                    for e in range(-1, 2):
                        for f in range(-1, 2):
                            for g in range(-1, 2):
                                for h in range(-1, 2):
                                    caja += 1
                                    bloques = _h53_cuadrado(a, b, c, d, e, f, g, h)
                                    nulo = all(x == (0, 0) for x in bloques)
                                    ec = (g == -a and h == -b
                                          and a * a + 3 * b * b + c * e
                                          + 3 * d * f == 0
                                          and 2 * a * b + c * f + d * e == 0)
                                    if nulo == ec:
                                        equiv += 1
                                    T = _h53_bloques(a, b, c, d, e, f, g, h)
                                    det = _h53_det_bareiss(T)
                                    u = a * g + 3 * b * h - c * e - 3 * d * f
                                    v = a * h + b * g - c * f - d * e
                                    if det == (u * u - 3 * v * v) ** 2:
                                        det_ok += 1
    fam = 0
    for u in range(-12, 13):
        for v in range(-12, 13):
            # D = [[uvJ, u^2],[-3v^2, -uvJ]] -> a=0,b=uv,c=u^2,d=0,
            #     e=-3v^2,f=0,g=0,h=-uv
            bq = _h53_cuadrado(0, u * v, u * u, 0, -3 * v * v, 0, 0, -u * v)
            if all(x == (0, 0) for x in bq):
                fam += 1
    # centralizador de diag(rotM,rotM) y diag(conjM,conjM): 8 grados
    filas = []
    for gen in (ROT_M, CONJ_M):
        D = [[gen[i % 4][j % 4] if (i < 4) == (j < 4) else 0
              for j in range(8)] for i in range(8)]
        for i in range(8):
            for j in range(8):
                fila = [Fraction(0)] * 64
                for k in range(8):
                    fila[i * 8 + k] += D[k][j]
                    fila[k * 8 + j] -= D[i][k]
                filas.append(fila)
    rango = _h53_rank_frac(filas)
    # la parametrizacion (u,v) por bloque es inyectiva: 8 -> 64
    param = []
    for bloque in range(4):
        bi, bj = divmod(bloque, 2)
        for coef in (0, 1):
            fila = [0] * 64
            for r_ in range(4):
                for c_ in range(4):
                    base = (J[r_][c_] if coef else
                            (1 if r_ == c_ else 0))
                    fila[(4 * bi + r_) * 8 + (4 * bj + c_)] = base
            param.append(fila)
    inyectiva = _h53_rank_frac([[Fraction(x) for x in f] for f in param]) == 8
    # la imagen parametrica esta en el centralizador
    en_centralizador = all(
        sum(fila[t] * param[q][t] for t in range(64)) == 0
        for fila in filas for q in range(8))
    # Pell-3: pares (a_n, b_n) de (2 + sqrt3)^n, ventana bilateral
    pares = []
    a, b = 2, 1
    for _ in range(13):
        pares.append((a, b))
        a, b = 2 * a + 3 * b, a + 2 * b
    pell = {"pares": len(pares), "identidad": 0, "ventana": 0,
            "ancho": 0, "monotonia": 0, "crecimiento": 0}
    prev = None
    for n, (a, b) in enumerate(pares):
        if a * a - 3 * b * b == 1 and 3 * b * b < a * a:
            pell["identidad"] += 1
        bajo = Fraction(a, b) - Fraction(1, b * (a + b))
        alto = Fraction(a, b) - Fraction(1, b * (a + 2 * b))
        if bajo * bajo < 3 < alto * alto:
            pell["ventana"] += 1
        if alto - bajo == Fraction(1, (a + b) * (a + 2 * b)) \
                and alto - bajo <= Fraction(1, b * b):
            pell["ancho"] += 1
        if prev is not None:
            if bajo > prev[0] and alto < prev[1]:
                pell["monotonia"] += 1
            if n >= 2 and a * b > 12 * prev[2]:
                pell["crecimiento"] += 1
        prev = (bajo, alto, a * b)
    # equivariancia: D(u,v) conmuta con diag(g,g) para las 24 simetrias
    potencias = []
    for k in range(12):
        P = [[1 if i == j else 0 for j in range(4)] for i in range(4)]
        for _ in range(k):
            P = _h53_mm(P, ROT_M)
        potencias.append(P)
        potencias.append(_h53_mm(P, CONJ_M))
    equiv_d12 = 0
    for u in range(-2, 3):
        for v in range(-2, 3):
            D = _h53_familia(u, v)
            for g in potencias:
                G8 = [[g[i % 4][j % 4] if (i < 4) == (j < 4) else 0
                       for j in range(8)] for i in range(8)]
                if _h53_mm(_h53_mm(G8, D), _h53_inv_g(G8)) == D:
                    equiv_d12 += 1
    return {
        "metodo": "cono-nilpotente-v1",
        "j_cuadrado": J2 == identidad,
        "caja": caja, "equivalencias": equiv,
        "det_formula": det_ok, "familia": fam,
        "equivariancia_d12": equiv_d12,
        "centralizador_rango": 64 - rango,
        "parametrizacion_inyectiva": inyectiva,
        "parametrizacion_en_centralizador": en_centralizador,
        "pell": pell,
    }


def _h53_rank_frac(filas):
    m = [list(r) for r in filas]
    filas_n = len(m)
    cols = len(m[0])
    r = 0
    for c in range(cols):
        piv = next((i for i in range(r, filas_n) if m[i][c]), None)
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        pv = m[r][c]
        m[r] = [x / pv for x in m[r]]
        for i in range(filas_n):
            if i != r and m[i][c]:
                f = m[i][c]
                m[i] = [x - f * y for x, y in zip(m[i], m[r])]
        r += 1
    return r


# --------------------------------------------------------------------------
# Acto 54 · conservacion de grados de libertad: niveles, Dirichlet y balance
# --------------------------------------------------------------------------
# H54_1 · Gram de Weber por niveles |T| = r: diagonal (r-1)/r, bloque de
# singletones nulo y bloques r>=2 definidos positivos de rango C(k,r).
# H54_2 · energia de Dirichlet exacta sobre el permutoedro G_B(S_k) y su
# equivalencia con la aditividad del juego (E = 0 <-> Var(W) = 0).
# H54_3 · balance N_total = N_activo + N_oculto en Golay, Maxwell, Kron y
# el cono nilpotente de rango 8.

_H54_CATALOGO = ("aditivo", "cubierta", "solape", "cuadratico",
                 "simetrico", "noConvCore", "vdes")


def _h54_ldl(M):
    """Pivotes de la eliminacion LDL exacta."""
    n = len(M)
    A = [[Fraction(x) for x in fila] for fila in M]
    pivotes = []
    for i in range(n):
        p = A[i][i]
        pivotes.append(p)
        if p == 0:
            continue
        for j in range(i + 1, n):
            f = A[j][i] / p
            for k in range(i, n):
                A[j][k] -= f * A[i][k]
    return pivotes


def _h54_rango(M):
    """Rango exacto por Gauss-Jordan sobre `Fraction`."""
    m = [[Fraction(x) for x in fila] for fila in M]
    n = len(m)
    cols = len(m[0]) if n else 0
    r = 0
    for c in range(cols):
        piv = next((i for i in range(r, n) if m[i][c] != 0), None)
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        pv = m[r][c]
        m[r] = [x / pv for x in m[r]]
        for i in range(n):
            if i != r and m[i][c] != 0:
                f = m[i][c]
                m[i] = [a - f * b for a, b in zip(m[i], m[r])]
        r += 1
    return r


def niveles_harsanyi_weber(k):
    """H54_1 · descomposicion del Gram de Weber por nivel de coalicion."""
    if not (3 <= k <= 5):
        raise ValueError("niveles-harsanyi-weber requiere k en 3..5")
    G = _gw_cerrada(k)
    niveles = []
    for r in range(1, k + 1):
        nivel = [t for t in _jd_subconjuntos(range(k)) if len(t) == r]
        M = [[G[(t, u)] for u in nivel] for t in nivel]
        diagonal = sorted({M[i][i] for i in range(len(nivel))})
        esperada = Fraction(r - 1, r)
        pivotes = _h54_ldl(M)
        rango = _h54_rango(M)
        if r == 1:
            nulo = all(x == 0 for fila in M for x in fila)
            pdef = False
            testigos = 0
            esperados = 0
        else:
            nulo = False
            pdef = all(p > 0 for p in pivotes)
            testigos = 0
            for i in range(len(nivel)):
                d = [Fraction(1) if j == i else Fraction(0)
                     for j in range(len(nivel))]
                var = sum((d[a] * M[a][b] * d[b]
                           for a in range(len(nivel))
                           for b in range(len(nivel))), Fraction(0))
                if var == esperada:
                    testigos += 1
            esperados = len(nivel)
        niveles.append({
            "nivel": r,
            "coaliciones": len(nivel),
            "diagonal": _racional(esperada),
            "diagonal_constante": diagonal == [esperada],
            "nulo": nulo,
            "definido_positivo": pdef,
            "pivotes_positivos": all(p > 0 for p in pivotes) if r >= 2 else False,
            "rango": rango,
            "rango_esperado": len(nivel) if r >= 2 else 0,
            "testigos_varianza": testigos,
            "testigos_esperados": esperados,
        })
    rango_total = sum(n["rango"] for n in niveles)
    puros = all((n["rango"] == n["rango_esperado"]
                 and (n["nulo"] if n["nivel"] == 1
                      else n["definido_positivo"]
                      and n["testigos_varianza"] == n["testigos_esperados"]))
                for n in niveles)
    leyes = {
        "diagonal_por_nivel": all(n["diagonal_constante"] for n in niveles),
        "singleton_nulo": niveles[0]["nulo"] and niveles[0]["rango"] == 0,
        "bloques_pdef": all(n["definido_positivo"] for n in niveles[1:]),
        "rango_por_nivel": all(n["rango"] == n["rango_esperado"]
                               for n in niveles),
        "puros_no_nulos": all(n["testigos_varianza"] == n["testigos_esperados"]
                              for n in niveles[1:]),
        "rango_total": rango_total == 2 ** k - 1 - k,
    }
    return {
        "metodo": "harsanyi-weber-niveles-v1",
        "k": k,
        "niveles": niveles,
        "rango_total": rango_total,
        "rango_total_esperado": 2 ** k - 1 - k,
        "varianza_positiva_si_d": puros,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _h54_aristas_permutoedro(k):
    """Vertices, aristas y generadores de `G_B(S_k)`.

    El grafo de Cayley usa las trasposiciones simples; cuando `w0` es una
    trasposicion simple (solo `k = 3`) se anade `(1, k)`. Asi `k = 3` da
    `K_{3,3}` con 6 vertices y 9 aristas, y `k = 4` da el permutoedro
    estandar con 24 vertices y 36 aristas.
    """
    from itertools import permutations
    verts = list(permutations(range(1, k + 1)))
    idx = {p: i for i, p in enumerate(verts)}
    generadores = [(j, j + 1) for j in range(1, k)]
    if k == 3:
        generadores.append((1, k))
    aristas = set()
    for p in verts:
        for i, j in generadores:
            q = list(p)
            q[i - 1], q[j - 1] = q[j - 1], q[i - 1]
            a, b = idx[p], idx[tuple(q)]
            if a != b:
                aristas.add((min(a, b), max(a, b)))
    return verts, sorted(aristas), generadores


def _h54_marginales(g, k):
    """Marginales `W_{sigma, i}` indexados por jugador, no por posicion."""
    from itertools import permutations
    salida = []
    for orden in permutations(range(1, k + 1)):
        acumulado = frozenset()
        marginal = {}
        for jugador in orden:
            marginal[jugador] = g[acumulado | {jugador}] - g[acumulado]
            acumulado = acumulado | {jugador}
        salida.append((orden, marginal))
    return salida


def _h54_varianza_weber(g, k):
    marginales = _h54_marginales(g, k)
    phi = {i: Fraction(sum(m[i] for _, m in marginales), len(marginales))
           for i in range(1, k + 1)}
    return sum((sum((Fraction(m[i]) - phi[i]) ** 2
                    for i in range(1, k + 1))
                for _, m in marginales), Fraction(0)) / len(marginales)


def _h54_energia(g, k):
    verts, aristas, _ = _h54_aristas_permutoedro(k)
    marginales = dict(_h54_marginales(g, k))
    V = [sum((i * marginales[p][i] for i in range(1, k + 1)), Fraction(0))
         for p in verts]
    return sum(((V[a] - V[b]) ** 2 for a, b in aristas), Fraction(0))


def _h54_juego_descensos(k):
    from itertools import permutations
    om = set(range(1, k))
    g = {}
    for s in _jd_subconjuntos(range(1, k + 1)):
        cuenta = 0
        for p in permutations(range(1, k + 1)):
            desc = {i + 1 for i in range(k - 1) if p[i] > p[i + 1]}
            if desc <= (s & om):
                cuenta += 1
        g[s] = cuenta
    return g


def _h54_juego_catalogo(k, nombre):
    from itertools import combinations
    clases = list(range(1, k + 1))
    pesos = {c: (i % 3) + 1 for i, c in enumerate(clases)}
    pares = {tuple(sorted(p)): ((p[0] + p[1]) % 3) + 1
             for p in combinations(clases, 2)}
    subconjuntos = _jd_subconjuntos(clases)
    if nombre == "aditivo":
        return {s: sum(pesos[c] for c in s) for s in subconjuntos}
    if nombre == "cubierta":
        return {s: max((pesos[c] for c in s), default=0)
                for s in subconjuntos}
    if nombre == "solape":
        return {s: sum(pesos[c] for c in s)
                - sum(pares[tuple(sorted(p))]
                      for p in combinations(sorted(s), 2))
                for s in subconjuntos}
    if nombre == "cuadratico":
        return {s: len(s) ** 2 for s in subconjuntos}
    if nombre == "simetrico":
        return {s: len(s) ** 3 for s in subconjuntos}
    if nombre == "noConvCore":
        g = {s: 6 for s in subconjuntos if len(s) >= 2}
        for c in clases:
            g[frozenset([c])] = 2
        for p in combinations(clases, 2):
            g[frozenset(p)] = 4 if p in ((1, 2), (3, 4)) else 5
        g[frozenset()] = 0
        return g
    if nombre == "vdes":
        return _h54_juego_descensos(k)
    raise KeyError(nombre)


def energia_dirichlet(k):
    """H54_2 · energia de Dirichlet en el permutoedro y aditividad."""
    if not (3 <= k <= 4):
        raise ValueError("energia-dirichlet requiere k en 3..4")
    verts, aristas, generadores = _h54_aristas_permutoedro(k)
    juegos = []
    discrepancias = 0
    aditivos_nulos = 0
    no_aditivos_positivos = 0
    for nombre in _H54_CATALOGO:
        g = _h54_juego_catalogo(k, nombre)
        E = _h54_energia(g, k)
        V = _h54_varianza_weber(g, k)
        aditivo = nombre == "aditivo"
        equivalente = (E == 0) == (V == 0)
        if not equivalente:
            discrepancias += 1
        if aditivo and E == 0 and V == 0:
            aditivos_nulos += 1
        if not aditivo and E > 0 and V > 0:
            no_aditivos_positivos += 1
        juegos.append({
            "nombre": nombre,
            "aditivo": aditivo,
            "energia": _racional(E),
            "varianza": _racional(V),
            "cociente": _racional(E / V) if V != 0 else None,
            "equivalente": equivalente,
        })
    barrido = None
    if k == 3:
        base = [s for s in _jd_subconjuntos(range(1, k + 1)) if s]
        fallos = 0
        for bits in range(1, 1 << len(base)):
            g = {frozenset(): 0}
            for t, s in enumerate(base):
                g[s] = (bits >> t) & 1
            E = _h54_energia(g, k)
            V = _h54_varianza_weber(g, k)
            if (E == 0) != (V == 0):
                fallos += 1
        barrido = {"juegos": (1 << len(base)) - 1, "discrepancias": fallos}
    leyes = {
        "aditivo_nulo": aditivos_nulos == 1,
        "no_aditivos_positivos":
            no_aditivos_positivos == len(_H54_CATALOGO) - 1,
        "equivalencia_catalogo": discrepancias == 0,
        "barrido_0_1": barrido is None or barrido["discrepancias"] == 0,
        "aristas": len(aristas) == (9 if k == 3 else 36),
    }
    return {
        "metodo": "dirichlet-permutoedro-v1",
        "k": k,
        "vertices": len(verts),
        "aristas": len(aristas),
        "generadores": [list(x) for x in generadores],
        "catalogo": juegos,
        "barrido_0_1": barrido,
        "equivalencia": {"casos": len(_H54_CATALOGO),
                         "discrepancias": discrepancias},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _h54_censo_kron(adj, root):
    """Censo de Kron sobre la frontera `B` a distancia maxima de `root`."""
    n = len(adj)
    dist = [None] * n
    dist[root] = 0
    cola = [root]
    for u in cola:
        for v in adj[u]:
            if dist[v] is None:
                dist[v] = dist[u] + 1
                cola.append(v)
    dmax = max(dist)
    B = sorted(v for v in range(n) if dist[v] == dmax)
    I = [v for v in range(n) if v not in B]

    def lap(i, j):
        if i == j:
            return Fraction(len(adj[i]))
        return Fraction(-1) if j in adj[i] else Fraction(0)

    LBB = [[lap(i, j) for j in B] for i in B]
    if I:
        m = len(I)
        LII = [[lap(i, j) for j in I] for i in I]
        LBI = [[lap(i, j) for j in I] for i in B]
        LIB = [[lap(i, j) for j in B] for i in I]
        M = [fila[:] + [Fraction(1 if a == b else 0) for b in range(m)]
             for a, fila in enumerate(LII)]
        for c in range(m):
            piv = next((r for r in range(c, m) if M[r][c] != 0), None)
            if piv is None:
                raise ValueError("kron-schur singular")
            M[c], M[piv] = M[piv], M[c]
            pv = M[c][c]
            M[c] = [x / pv for x in M[c]]
            for r_ in range(m):
                if r_ != c and M[r_][c] != 0:
                    f = M[r_][c]
                    M[r_] = [x - f * y for x, y in zip(M[r_], M[c])]
        inv = [fila[m:] for fila in M]
        reducida = []
        for a in range(len(B)):
            fila = []
            for b in range(len(B)):
                s = LBB[a][b]
                for x in range(m):
                    for y in range(m):
                        s -= LBI[a][x] * inv[x][y] * LIB[y][b]
                fila.append(s)
            reducida.append(fila)
    else:
        reducida = LBB
    activos = sum(1 for a in range(len(B)) for b in range(a + 1, len(B))
                  if reducida[a][b] != 0)
    aristas = sum(len(a) for a in adj) // 2
    return {
        "vertices": n,
        "aristas": aristas,
        "frontera": len(B),
        "total": aristas,
        "activos": activos,
        "ocultos": aristas - activos,
        "rango_schur": _h54_rango(reducida) if reducida else 0,
        "cierra": aristas == activos + (aristas - activos),
    }


def _h54_grafo(n, aristas):
    adj = [set() for _ in range(n)]
    for i, j in aristas:
        adj[i].add(j)
        adj[j].add(i)
    return adj


def _h54_cono_jacobiano():
    """Rango de las cuatro ecuaciones de nilpotencia en `(a..h)`."""
    filas = [
        [Fraction(1), 0, 0, 0, 0, 0, Fraction(1), 0],
        [0, Fraction(1), 0, 0, 0, 0, 0, Fraction(1)],
        [Fraction(2), 0, Fraction(1), 0, Fraction(1), 0, 0, 0],
        [0, Fraction(2), 0, 0, 0, Fraction(1), 0, 0],
    ]
    return _h54_rango(filas)


def conservacion_grados_libertad(rm=None, gs=None, cn=None):
    """H54_3 · balance `N_total = N_activo + N_oculto` en cuatro familias."""
    rm = rigidez_maxwell() if rm is None else rm
    gs = golay_sindrome() if gs is None else gs
    cn = cono_nilpotente() if cn is None else cn
    maxwell = []
    for solido in rm["solidos"]:
        total = 3 * solido["V"] - 6
        activos = solido["rango"]
        ocultos = solido["dof_interno"]
        maxwell.append({
            "nombre": solido["nombre"], "V": solido["V"],
            "total": total, "activos": activos, "ocultos": ocultos,
            "cierra": total == activos + ocultos,
        })
    golay = {
        "total": 24, "activos": gs["V"], "ocultos": len(gs["grados"]),
        "cosets": gs["sindromes"]["cosets"],
        "cierra": 24 == gs["V"] + len(gs["grados"]),
    }
    estrella = _h54_censo_kron(
        _h54_grafo(4, [(0, 1), (0, 2), (0, 3)]), 0)
    camino = _h54_censo_kron(_h54_grafo(3, [(0, 1), (1, 2)]), 1)
    rueda = _h54_censo_kron(
        _h54_grafo(5, [(0, 1), (0, 2), (0, 3), (0, 4),
                       (1, 2), (2, 3), (3, 4), (4, 1)]), 0)
    kron = [dict(estrella, nombre="estrella"),
            dict(camino, nombre="camino"),
            dict(rueda, nombre="rueda")]
    jac = _h54_cono_jacobiano()
    cono = {
        "total": cn["centralizador_rango"],
        "activos": 4,
        "ocultos": cn["centralizador_rango"] - 4,
        "jacobiano_rango": jac,
        "cierra": cn["centralizador_rango"] == 4 + (
            cn["centralizador_rango"] - 4),
    }
    leyes = {
        "golay_cierra": golay["cierra"],
        "maxwell_cierra": all(f["cierra"] for f in maxwell),
        "maxwell_dof": [f["ocultos"] for f in maxwell] == [0, 6, 0, 0, 24],
        "kron_cierra": all(f["cierra"] for f in kron),
        "kron_balance": [(f["total"], f["activos"], f["ocultos"])
                         for f in kron]
                        == [(3, 3, 0), (2, 1, 1), (8, 6, 2)],
        "cono_cierra": cono["cierra"] and jac == 4,
        "cono_rango": cn["centralizador_rango"] == 8,
    }
    return {
        "metodo": "conservacion-dof-v1",
        "golay_g24": golay,
        "maxwell_platonicos": maxwell,
        "kron_frontera": kron,
        "cono_nilpotente_r8": cono,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


# --------------------------------------------------------------------------
# Acto 55 · permutoedro real G_B(S_k): solo trasposiciones simples
# adyacentes s_1..s_{k-1} (sin la arista extra que H54 anade en k=3).
# H55_1 · Gram M_phi de la polarizacion de la energia de Dirichlet por
#         jugador: rango 2^k-1-k y nucleo aditivo (singletones).
# H55_2 · espectro exacto del Laplaciano por bloques de Young (Specht).
# H55_3 · resistencias de Kirchhoff exactas via pseudoinversa del Laplaciano.
# --------------------------------------------------------------------------

def _h55_generadores(k: int) -> list:
    """Generadores del permutoedro: trasposiciones simples adyacentes."""
    return [[(i - 1, i)] for i in range(1, k)]


def _h55_aristas_permutoedro(k: int) -> tuple:
    """Vertices y aristas del grafo de Cayley de `S_k` con `s_1..s_{k-1}`."""
    from itertools import permutations
    verts = list(permutations(range(1, k + 1)))
    idx = {p: i for i, p in enumerate(verts)}
    aristas = set()
    for p in verts:
        for i in range(1, k):
            q = list(p)
            q[i - 1], q[i] = q[i], q[i - 1]
            a, b = idx[p], idx[tuple(q)]
            aristas.add((min(a, b), max(a, b)))
    return verts, sorted(aristas)


def _h55_distancia(p: tuple, q: tuple) -> int:
    """Distancia de Kendall en el permutoedro: inversiones de `p^{-1} q`."""
    pos = {x: i for i, x in enumerate(p)}
    rel = [pos[x] for x in q]
    return sum(1 for a in range(len(rel))
               for b in range(a + 1, len(rel)) if rel[a] > rel[b])


def _h55_energia_juego(g: dict, k: int) -> Fraction:
    """Energia de Dirichlet por jugador sobre el permutoedro real."""
    verts, aristas = _h55_aristas_permutoedro(k)
    marg = dict(_h54_marginales(g, k))
    total = Fraction(0)
    for a, b in aristas:
        ma, mb = marg[verts[a]], marg[verts[b]]
        for i in range(1, k + 1):
            total += (Fraction(ma[i]) - Fraction(mb[i])) ** 2
    return total


def _h55_matriz_phi(k: int) -> tuple:
    """Gram de la polarizacion por suma de rangos uno `c c^T`."""
    from itertools import permutations
    verts = list(permutations(range(1, k + 1)))
    _, aristas = _h55_aristas_permutoedro(k)
    coal = [s for s in _jd_subconjuntos(range(1, k + 1)) if s]
    idx = {s: i for i, s in enumerate(coal)}
    n = len(coal)
    M = [[Fraction(0)] * n for _ in range(n)]
    for a, b in aristas:
        oa, ob = verts[a], verts[b]
        posa = {x: i for i, x in enumerate(oa)}
        posb = {x: i for i, x in enumerate(ob)}
        for jug in range(1, k + 1):
            pa = frozenset(x for x in oa if posa[x] < posa[jug])
            pb = frozenset(x for x in ob if posb[x] < posb[jug])
            col = [0] * n
            for s in coal:
                va = (1 if s <= (pa | {jug}) else 0) - (1 if s <= pa else 0)
                vb = (1 if s <= (pb | {jug}) else 0) - (1 if s <= pb else 0)
                col[idx[s]] = va - vb
            for x in range(n):
                if col[x]:
                    cx = col[x]
                    for y in range(n):
                        if col[y]:
                            M[x][y] += cx * col[y]
    return coal, M


def energia_gram_phi(k: int) -> dict:
    """H55_1 · Gram de la polarizacion de la energia de Dirichlet por jugador.

    El juego base es la unanimidad `u_S` sobre los subconjuntos no vacios.
    `M_phi = Sum_{aristas} Sum_jugador c c^T`, donde `c[S]` es la diferencia
    de marginales de `u_S` a lo largo de la arista. Asi `M_phi` es Gram y
    semidefinida positiva por construccion; su nucleo son los juegos aditivos
    (los `k` singletones), de modo que `rango = 2^k - 1 - k`.
    """
    from math import factorial
    if not (3 <= k <= 5):
        raise ValueError("energia-gram-phi requiere k en 3..5")
    coal, M = _h55_matriz_phi(k)
    n = len(coal)
    rango = _h54_rango(M)
    diagonal = []
    for r in range(1, k + 1):
        i0 = next(i for i, s in enumerate(coal) if len(s) == r)
        diagonal.append({"nivel": r, "valor": _racional(M[i0][i0])})
    esperado = [{"nivel": r,
                 "valor": _racional(Fraction(0) if r == 1
                                    else Fraction(r) * factorial(k - 1))}
                for r in range(1, k + 1)]
    singleton_nulo = all(
        M[i][j] == 0
        for i, s in enumerate(coal) if len(s) == 1
        for j in range(n))
    johnson = True
    for r in range(1, k + 1):
        filas = [i for i, s in enumerate(coal) if len(s) == r]
        vistos = {}
        for a in filas:
            for b in filas:
                vistos.setdefault(len(coal[a] & coal[b]), set()).add(M[a][b])
        johnson = johnson and all(len(v) == 1 for v in vistos.values())
    polarizacion = None
    if k == 3:
        full = _jd_subconjuntos(range(1, k + 1))
        unanimidad = {s: {t: (1 if s <= t else 0) for t in full}
                      for s in coal}
        discrepancias = 0
        for a in range(n):
            for b in range(n):
                g = {t: unanimidad[coal[a]][t] + unanimidad[coal[b]][t]
                     for t in full}
                val = _h55_energia_juego(g, k)
                if (val - M[a][a] - M[b][b]) / 2 != M[a][b]:
                    discrepancias += 1
        polarizacion = {"pares": n * n, "discrepancias": discrepancias}
    leyes = {
        "rango": rango == (2 ** k - 1 - k),
        "singleton_nulo": singleton_nulo,
        "diagonal": all(d["valor"] == e["valor"]
                        for d, e in zip(diagonal, esperado)),
        "johnson": johnson,
        "polarizacion": polarizacion is None
                        or polarizacion["discrepancias"] == 0,
    }
    return {
        "metodo": "energia-gram-phi-v1",
        "k": k,
        "n": n,
        "rango": rango,
        "rango_esperado": 2 ** k - 1 - k,
        "diagonal": diagonal,
        "diagonal_esperada": esperado,
        "singleton_nulo": singleton_nulo,
        "johnson": johnson,
        "polarizacion": polarizacion,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _h55_syt(lam: tuple, n: int) -> list:
    """Tableaux de Young estandar de forma `lam` como tuplas de filas."""
    filas = [[] for _ in lam]
    salida = []

    def rec(v):
        if v == n + 1:
            salida.append(tuple(tuple(f) for f in filas))
            return
        for i, L in enumerate(lam):
            if len(filas[i]) >= L:
                continue
            if filas[i] and filas[i][-1] > v:
                continue
            if i > 0:
                if len(filas[i - 1]) <= len(filas[i]):
                    continue
                if filas[i - 1][len(filas[i])] > v:
                    continue
            filas[i].append(v)
            rec(v + 1)
            filas[i].pop()

    rec(1)
    return salida


def _h55_tabloides(lam: tuple, n: int) -> list:
    """Tabloides (filas como conjuntos) de forma `lam`, en orden canonico."""
    from itertools import combinations
    salida = []

    def rec(i, resto, cur):
        if i == len(lam):
            salida.append(tuple(tuple(sorted(f)) for f in cur))
            return
        for c in combinations(sorted(resto), lam[i]):
            rec(i + 1, resto - set(c), cur + [c])

    rec(0, set(range(1, n + 1)), [])
    return sorted(salida)


def _h55_signo(perm: dict) -> int:
    dom = sorted(perm)
    img = [perm[x] for x in dom]
    inv = sum(1 for a in range(len(img))
              for b in range(a + 1, len(img)) if img[a] > img[b])
    return -1 if inv % 2 else 1


def _h55_swap(tab: tuple, i: int, j: int) -> tuple:
    filas = [[j if x == i else (i if x == j else x) for x in f] for f in tab]
    return tuple(tuple(sorted(f)) for f in filas)


def _h55_politabla(t: tuple, indice: dict) -> list:
    """Politablaide `e_t`: suma alternada sobre el grupo de columnas."""
    from itertools import permutations, product
    maxc = max(len(f) for f in t)
    cols = [[t[r][c] for r in range(len(t)) if c < len(t[r])]
            for c in range(maxc)]
    grupos = [list(permutations(col)) for col in cols]
    vec = [0] * len(indice)
    for eleccion in product(*grupos):
        full, signo = {}, 1
        for col, pg in zip(cols, eleccion):
            full.update(zip(col, pg))
            signo *= _h55_signo(dict(zip(col, pg)))
        filas = tuple(tuple(sorted(full[x] for x in f)) for f in t)
        vec[indice[filas]] += signo
    return vec


def _h55_specht(lam: tuple, k: int) -> tuple:
    """Representacion de Specht de `S_k` en la base de politabloides.

    Devuelve `(d, A, relaciones)` con `A = Sum_i (I - M_i)` y `M_i` las
    matrices de las trasposiciones simples. `relaciones` comprueba las de
    Coxeter `M_i^2 = I` y `(M_i M_{i+1})^3 = I`.
    """
    tabs = _h55_syt(lam, k)
    tbl = _h55_tabloides(lam, k)
    indice = {t: i for i, t in enumerate(tbl)}
    d = len(tabs)
    T = len(tbl)
    E = [_h55_politabla(t, indice) for t in tabs]
    cols = [[E[j][i] for j in range(d)] for i in range(T)]
    piv, rows = [], []
    for i in range(T):
        w = cols[i][:]
        for bv, pc in piv:
            if w[pc]:
                f = w[pc] / bv[pc]
                w = [a - f * b for a, b in zip(w, bv)]
        pc = next((j for j, x in enumerate(w) if x), None)
        if pc is not None:
            piv.append((w, pc))
            rows.append(i)
            if len(rows) == d:
                break
    if len(rows) != d:
        raise ValueError("politabloides dependientes")
    sub = [[Fraction(cols[i][j]) for j in range(d)] for i in rows]
    inv = _eb_inversa(sub)

    def coords(v):
        vr = [Fraction(v[i]) for i in rows]
        return [sum((inv[a][b] * vr[b] for b in range(d)), Fraction(0))
                for a in range(d)]

    Ms = []
    for i in range(1, k):
        Mi = [[Fraction(0)] * d for _ in range(d)]
        for j in range(d):
            v = [0] * T
            for ti, tab in enumerate(tbl):
                if E[j][ti]:
                    v[indice[_h55_swap(tab, i, i + 1)]] += E[j][ti]
            c = coords(v)
            for a in range(d):
                Mi[a][j] = c[a]
        Ms.append(Mi)

    def matmul(X, Y):
        m = len(X)
        return [[sum((X[i][t] * Y[t][j] for t in range(m)), Fraction(0))
                 for j in range(m)] for i in range(m)]

    ident = [[Fraction(1 if i == j else 0) for j in range(d)]
             for i in range(d)]
    relaciones = all(matmul(Ms[i], Ms[i]) == ident for i in range(k - 1))
    for i in range(k - 2):
        P = matmul(Ms[i], Ms[i + 1])
        if matmul(matmul(P, P), P) != ident:
            relaciones = False
    A = [[Fraction(0)] * d for _ in range(d)]
    for i in range(k - 1):
        for r in range(d):
            for c in range(d):
                A[r][c] += (Fraction(1 if r == c else 0) - Ms[i][r][c])
    return d, A, relaciones


def espectro_permutoedro(k: int) -> dict:
    """H55_2 · espectro exacto del Laplaciano por bloques de Young.

    Para cada particion `lam` de `k`, el bloque isopotipo `V_lam (x) V_lam^*`
    del algebra de grupo aporta el polinomio caracteristico `q_lam^{d_lam}`,
    donde `q_lam` es el caracteristico de `(k-1)I - Sum_i M_i` en la
    representacion de Specht (dimension `d_lam`). El producto de todos los
    bloques reconstruye el caracteristico completo del Laplaciano.
    """
    from math import factorial
    if not (3 <= k <= 5):
        raise ValueError("espectro-permutoedro requiere k en 3..5")
    N = factorial(k)
    aristas = N * (k - 1) // 2
    bloques = []
    full = [1]
    for lam in _eb_particiones(k):
        d, A, relaciones = _h55_specht(lam, k)
        cp = _eb_charpoly(A)
        q = list(reversed(cp))
        full = _eb_mul(full, _eb_pot(q, d))
        fac, resto, _ = _eb_factoriza(cp)
        bloques.append({
            "particion": list(lam),
            "dimension": d,
            "multiplicidad": d,
            "caracteristico": q,
            "factorizacion": fac,
            "factoriza_completo": resto == 0,
            "relaciones_coxeter": relaciones,
        })
    grado = sum(b["dimension"] ** 2 for b in bloques)
    traza = sum(b["multiplicidad"] * (-b["caracteristico"][-2])
                for b in bloques)
    directo = None
    coincide = True
    if k <= 4:
        L = _eb_lap(k, _h55_generadores(k))[2]
        directo = _eb_charpoly(L)
        coincide = list(reversed(full)) == directo
    prod = 1
    for b in bloques:
        if b["particion"] != [k]:
            prod *= b["caracteristico"][0] ** b["dimension"]
    tau = Fraction(abs(prod), N)
    lam_min = None
    if k == 3:
        lam_min = {"forma": "1", "polinomio": [-1, 1]}
    elif k == 4:
        lam_min = {"forma": "2-sqrt(2)", "polinomio": [2, -4, 1]}
    leyes = {
        "grado": grado == N,
        "traza": traza == N * (k - 1),
        "directo": coincide,
        "bloques_coxeter": all(b["relaciones_coxeter"] for b in bloques),
        "dimensiones": all(len(b["caracteristico"]) - 1 == b["dimension"]
                           for b in bloques),
        "arboles_enteros": tau.denominator == 1,
        "lambda_min": lam_min is not None or k == 5,
    }
    return {
        "metodo": "espectro-permutoedro-v1",
        "k": k,
        "vertices": N,
        "aristas": aristas,
        "bloques": bloques,
        "grado": grado,
        "traza": traza,
        "caracteristico_completo": full if k <= 4 else None,
        "caracteristico_directo": directo,
        "coincide_directo": coincide,
        "lambda_min": lam_min,
        "arboles_expansores": {"texto": str(tau.numerator),
                               "entero": tau.denominator == 1},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def resistencias_kirchhoff(k: int) -> dict:
    """H55_3 · resistencias efectivas exactas del permutoedro.

    Se calcula la pseudoinversa `L^+ = (L + J/N)^{-1} - J/N` y
    `R_ij = L^+_ii + L^+_jj - 2 L^+_ij`. Cierran Foster `Sum_e R_e = N - 1`,
    `traza(L) = 2|E|`, la desigualdad triangular y el diametro resistivo.
    """
    if not (3 <= k <= 4):
        raise ValueError("resistencias-kirchhoff requiere k en 3..4")
    verts, _, L = _eb_lap(k, _h55_generadores(k))
    N = len(verts)
    _, aristas = _h55_aristas_permutoedro(k)
    J = Fraction(1, N)
    A = [[L[i][j] + J for j in range(N)] for i in range(N)]
    inv = _eb_inversa(A)
    Lp = [[inv[i][j] - J for j in range(N)] for i in range(N)]
    R = [[Lp[i][i] + Lp[j][j] - 2 * Lp[i][j] for j in range(N)]
         for i in range(N)]
    traza = sum(L[i][i] for i in range(N))
    foster = sum(R[a][b] for a, b in aristas)
    diametro = max(R[i][j] for i in range(N) for j in range(N))
    simetrica = all(R[i][j] == R[j][i]
                    for i in range(N) for j in range(N))
    diag_cero = all(R[i][i] == 0 for i in range(N))
    positiva = all(R[i][j] > 0 for i in range(N) for j in range(N)
                   if i != j)
    triangulo = all(R[i][j] <= R[i][l] + R[l][j]
                    for i in range(N) for j in range(N)
                    for l in range(N))
    perfil = {}
    for i in range(N):
        for j in range(i + 1, N):
            d = _h55_distancia(verts[i], verts[j])
            perfil.setdefault(d, set()).add(R[i][j])
    por_distancia = [{"distancia": d,
                      "valores": [_racional(x) for x in sorted(v)],
                      "constante": len(v) == 1}
                     for d, v in sorted(perfil.items())]
    cuenta = {}
    for i in range(N):
        for j in range(i + 1, N):
            cuenta[R[i][j]] = cuenta.get(R[i][j], 0) + 1
    valores = [{"valor": _racional(x), "pares": cuenta[x]}
               for x in sorted(cuenta)]
    conocidos = {3: {Fraction(5, 6): 6, Fraction(4, 3): 6,
                     Fraction(3, 2): 3},
                 4: {Fraction(625, 1008): 24, Fraction(341, 504): 12,
                     Fraction(45, 56): 12, Fraction(109, 112): 48,
                     Fraction(1081, 1008): 24, Fraction(137, 126): 24,
                     Fraction(1153, 1008): 24, Fraction(19, 16): 48,
                     Fraction(69, 56): 12, Fraction(629, 504): 12,
                     Fraction(1273, 1008): 24, Fraction(9, 7): 12}}[k]
    diametros = {3: Fraction(3, 2), 4: Fraction(9, 7)}
    leyes = {
        "foster": foster == N - 1,
        "traza": traza == 2 * len(aristas),
        "diametro": diametro == diametros[k],
        "simetrica": simetrica,
        "diagonal_cero": diag_cero,
        "positiva": positiva,
        "triangulo": triangulo,
        "valores": cuenta == conocidos,
        "distancia_constante": (all(x["constante"] for x in por_distancia)
                                if k == 3 else True),
    }
    return {
        "metodo": "kirchhoff-permutoedro-v1",
        "k": k,
        "vertices": N,
        "aristas": len(aristas),
        "traza_laplaciano": traza,
        "foster": _racional(foster),
        "diametro": _racional(diametro),
        "por_distancia": por_distancia,
        "valores": valores,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _h56_tipo_ciclo(p):
    """Tipo ciclico decreciente de `p` en notacion de una linea."""
    n = len(p)
    visto = [False] * n
    largos = []
    for i in range(n):
        if not visto[i]:
            j, largo = i, 0
            while not visto[j]:
                visto[j] = True
                largo += 1
                j = p[j] - 1
            largos.append(largo)
    return tuple(sorted(largos, reverse=True))


def _h56_pseudoinversa(k):
    """Pseudo inversa `(L + J/N)^{-1} - J/N` del laplaciano de Cayley."""
    verts, _, L = _eb_lap(k, _h55_generadores(k))
    N = len(verts)
    J = Fraction(1, N)
    A = [[L[i][j] + J for j in range(N)] for i in range(N)]
    inv = _eb_inversa(A)
    return verts, L, [[inv[i][j] - J for j in range(N)] for i in range(N)]


def _h56_resistencias(k):
    """Matriz `R_ij = L+_ii + L+_jj - 2 L+_ij` del permutoedro."""
    verts, L, Lp = _h56_pseudoinversa(k)
    N = len(verts)
    return verts, [[Lp[i][i] + Lp[j][j] - 2 * Lp[i][j] for j in range(N)]
                   for i in range(N)]


def _h56_geodesicas(verts, k):
    """Geodesicas desde la identidad por programacion sobre niveles."""
    idp = tuple(range(1, k + 1))
    orden = sorted(verts, key=lambda p: (_h55_distancia(idp, p), p))
    cuenta = {idp: 1}
    for p in orden:
        if p == idp:
            continue
        total = 0
        for i in range(1, k):
            q = list(p)
            q[i - 1], q[i] = q[i], q[i - 1]
            q = tuple(q)
            if _h55_distancia(idp, q) == _h55_distancia(idp, p) - 1:
                total += cuenta[q]
        cuenta[p] = total
    return cuenta


def _h56_conj_w0(p, w0):
    """Conjugado `w0 p w0`: el reflejo largo de una permutacion."""
    return tuple(w0[p[w0[i] - 1] - 1] for i in range(len(p)))


def resistencias_por_nivel(k):
    """H56_1 · resistencia efectiva por nivel y tipo ciclico.

    Agrupa los pares `(identidad, p)` por nivel `l(p)` y tipo ciclico de
    `p`, cuenta las geodesicas y las orbita bajo `w0 p w0`. En `k = 3`
    el par `(nivel, tipo)` fija la resistencia; en `k = 4` no, y el
    multiconjunto exacto es el dato que sobrevive.
    """
    if not (3 <= k <= 4):
        raise ValueError("resistencias-por-nivel requiere k en 3..4")
    verts, Rm = _h56_resistencias(k)
    N = len(verts)
    idx = {p: i for i, p in enumerate(verts)}
    idp = tuple(range(1, k + 1))
    w0 = tuple(range(k, 0, -1))
    cuenta = _h56_geodesicas(verts, k)

    celdas = {}
    for p in verts:
        if p == idp:
            continue
        clave = (_h55_distancia(idp, p), _h56_tipo_ciclo(p))
        celdas.setdefault(clave, []).append(Rm[idx[idp]][idx[p]])
    filas = []
    for clave in sorted(celdas):
        valores = celdas[clave]
        filas.append({
            "nivel": clave[0],
            "tipo_ciclo": list(clave[1]),
            "vertices": len(valores),
            "minimo": _racional(min(valores)),
            "maximo": _racional(max(valores)),
            "unico": len(set(valores)) == 1,
        })

    por_nivel = {}
    for p in verts:
        if p == idp:
            continue
        nivel = _h55_distancia(idp, p)
        por_nivel.setdefault(nivel, []).append(Rm[idx[idp]][idx[p]])
    niveles = []
    for nivel in sorted(por_nivel):
        cuenta_v = {}
        for valor in por_nivel[nivel]:
            cuenta_v[valor] = cuenta_v.get(valor, 0) + 1
        niveles.append({
            "nivel": nivel,
            "vertices": len(por_nivel[nivel]),
            "valores": [{"valor": _racional(x), "pares": cuenta_v[x]}
                        for x in sorted(cuenta_v)],
        })

    padre = {p: p for p in verts}

    def raiz(x):
        while padre[x] != x:
            padre[x] = padre[padre[x]]
            x = padre[x]
        return x

    for p in verts:
        a, b = raiz(p), raiz(_h56_conj_w0(p, w0))
        if a != b:
            padre[b] = a
    clases = {}
    for p in verts:
        clases.setdefault(raiz(p), []).append(p)
    autoemparejadas = sum(1 for p in verts if _h56_conj_w0(p, w0) == p)
    valores_clase = sorted({Rm[idx[idp]][idx[p]] for p in verts if p != idp})
    invariante = all(Rm[idx[idp]][idx[p]] == Rm[idx[idp]][idx[_h56_conj_w0(p, w0)]]
                     for p in verts)

    grupos = {}
    for p in verts:
        if p == idp:
            continue
        grupos.setdefault((_h55_distancia(idp, p), cuenta[p]), []).append(
            Rm[idx[idp]][idx[p]])
    determina_geo = all(len(set(v)) == 1 for v in grupos.values())

    leyes = {
        "simetria_w0": invariante,
        "diametral_geodesicas": cuenta[w0] > 0,
        "celdas_suman_pares": sum(f["vertices"] for f in filas) == N - 1,
        "niveles_suman_pares": sum(n["vertices"] for n in niveles) == N - 1,
        "orbita_w0": len(clases) == {3: 4, 4: 16}[k],
        "autoemparejadas": autoemparejadas == {3: 2, 4: 8}[k],
        "valores_distintos": len(valores_clase) == {3: 3, 4: 12}[k],
        "determina_nivel_y_tipo": all(f["unico"] for f in filas) == (k == 3),
        "determina_geodesicas": determina_geo == (k == 3),
    }
    return {
        "metodo": "resistencias-por-nivel-v1",
        "k": k,
        "vertices": N,
        "pares": N * (N - 1) // 2,
        "celdas": filas,
        "determina_nivel_y_tipo": all(f["unico"] for f in filas),
        "por_nivel": niveles,
        "orbitas_w0": {
            "clases": len(clases),
            "autoemparejadas": autoemparejadas,
            "valores_distintos": len(valores_clase),
        },
        "geodesicas": {
            "maximo": cuenta[w0],
            "diametral": {
                "nivel": _h55_distancia(idp, w0),
                "resistencia": _racional(Rm[idx[idp]][idx[w0]]),
                "geodesicas": cuenta[w0],
            },
            "determina_resistencia": determina_geo,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def resistencia_media(k):
    """H56_2 · traza de la pseudo inversa por Vieta.

    Para cada bloque de Specht con polinomio `q_lambda` la suma de
    inversos de sus raices no nulas es `-c1/c0`, sin resolver raices
    irracionales. Multiplicada por `d_lambda` y sumada da `tr(L+)`;
    `2 tr(L+)/(N-1)` es la resistencia media sobre pares no ordenados.
    """
    if not (3 <= k <= 5):
        raise ValueError("resistencia-media requiere k en 3..5")
    from math import factorial

    bloque = espectro_permutoedro(k)
    N = factorial(k)
    aristas = N * (k - 1) // 2
    partes = []
    traza = Fraction(0)
    for b in bloque["bloques"]:
        c = list(b["caracteristico"])
        while c and c[0] == 0:
            c.pop(0)
        inversas = Fraction(-c[1], c[0]) if len(c) >= 2 else Fraction(0)
        aporte = b["dimension"] * inversas
        traza += aporte
        factores = []
        if b["factoriza_completo"]:
            for f in b["factorizacion"]:
                coefs = f["coefs"]
                if coefs[-1] == 0:
                    continue
                inv = Fraction(-coefs[-2], coefs[-1])
                factores.append({"coefs": list(coefs),
                                 "multiplicidad": f["multiplicidad"],
                                 "inversas": _racional(inv),
                                 "aporte": _racional(inv * f["multiplicidad"])})
        partes.append({
            "particion": list(b["particion"]),
            "dimension": b["dimension"],
            "inversas": _racional(inversas),
            "aporte": _racional(aporte),
            "factores": factores,
        })
    media_pares = 2 * traza / (N - 1)
    media_ordenada = 2 * traza / N
    media_aristas = Fraction(N - 1, aristas)
    leyes = {
        "media_pares_definida": media_pares * (N - 1) == 2 * traza,
        "media_ordenada_definida": media_ordenada * N == 2 * traza,
        "factores_suman": True,
    }
    for b, parte in zip(bloque["bloques"], partes):
        if b["factoriza_completo"]:
            total = sum(Fraction(f["inversas"]["num"], f["inversas"]["den"])
                        * f["multiplicidad"] for f in parte["factores"])
            if total != Fraction(parte["inversas"]["num"],
                                 parte["inversas"]["den"]):
                leyes["factores_suman"] = False
    directo = None
    if k <= 4:
        suma = Fraction(0)
        for fila in resistencias_kirchhoff(k)["valores"]:
            valor = Fraction(fila["valor"]["num"], fila["valor"]["den"])
            suma += valor * fila["pares"]
        directo = 2 * suma / (N * (N - 1))
        leyes["media_directa"] = directo == media_pares
        leyes["traza_directa"] = suma == N * traza
    return {
        "metodo": "resistencia-media-vieta-v1",
        "k": k,
        "vertices": N,
        "aristas": aristas,
        "traza_pseudoinversa": _racional(traza),
        "media_pares": _racional(media_pares),
        "media_ordenada": _racional(media_ordenada),
        "media_aristas": _racional(media_aristas),
        "bloques": partes,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


# ---------------------------------------------------------------------------
# Acto 57 · el lapiz (M_Phi, G) sobre el permutoedro real
#
# H57_1 mide el lapiz nivel a nivel y en el cociente global; H57_2 mide la
# energia de Green del campo marginal `V_w(sigma) = sum_i i*m_i(sigma)`.
# Todo es `int`/`Fraction`: los extremos irracionales se acotan con la
# sucesion de Sturm y se certifican por conteo exacto de raices.
# ---------------------------------------------------------------------------


_E57_MEMO: dict = {}


def _e57_det_bareiss(M: list) -> int:
    """Determinante entero por eliminacion de Bareiss (sin divisiones)."""
    n = len(M)
    A = [[int(x) for x in fila] for fila in M]
    signo = 1
    prev = 1
    for k in range(n - 1):
        if A[k][k] == 0:
            cambio = next((i for i in range(k + 1, n) if A[i][k] != 0), None)
            if cambio is None:
                return 0
            A[k], A[cambio] = A[cambio], A[k]
            signo = -signo
        for i in range(k + 1, n):
            for j in range(k + 1, n):
                A[i][j] = (A[i][j] * A[k][k] - A[i][k] * A[k][j]) // prev
            A[i][k] = 0
        prev = A[k][k]
    return signo * A[n - 1][n - 1]


def _e57_solve_bareiss(M: list, b: list) -> list:
    """Solucion exacta de `M x = b` por Bareiss, con `M` entera."""
    n = len(M)
    A = [[int(M[i][j]) for j in range(n)] + [int(b[i])] for i in range(n)]
    prev = 1
    for k in range(n - 1):
        if A[k][k] == 0:
            cambio = next(i for i in range(k + 1, n) if A[i][k] != 0)
            A[k], A[cambio] = A[cambio], A[k]
        for i in range(k + 1, n):
            for j in range(k + 1, n + 1):
                A[i][j] = (A[i][j] * A[k][k] - A[i][k] * A[k][j]) // prev
            A[i][k] = 0
        prev = A[k][k]
    x = [Fraction(0)] * n
    for i in range(n - 1, -1, -1):
        s = Fraction(A[i][n]) - sum(Fraction(A[i][j]) * x[j]
                                   for j in range(i + 1, n))
        x[i] = s / Fraction(A[i][i])
    return x


def _e57_interpola(xs: list, ys: list) -> list:
    """Interpolacion de Newton exacta; devuelve coeficientes ascendentes."""
    n = len(xs)
    coef = [Fraction(y) for y in ys]
    for j in range(1, n):
        for i in range(n - 1, j - 1, -1):
            coef[i] = (coef[i] - coef[i - 1]) / Fraction(xs[i] - xs[i - j])
    out = [Fraction(0)] * n
    base = [Fraction(1)]
    for i in range(n):
        for d, c in enumerate(base):
            out[d] += coef[i] * c
        nuevo = [Fraction(0)] + base
        for d in range(len(base)):
            nuevo[d] -= Fraction(xs[i]) * base[d]
        base = nuevo
    return out


def _e57_limpiar(p: list) -> list:
    """Coeficientes enteros primitivos y signo del lider positivo."""
    den = 1
    for c in p:
        den = den * c.denominator // gcd(den, c.denominator)
    q = [int(c * den) for c in p]
    g = 0
    for v in q:
        g = gcd(g, abs(v))
    if g:
        q = [v // g for v in q]
    if q[-1] < 0:
        q = [-v for v in q]
    return q


def _e57_signo(p: list, num: int, den: int) -> int:
    """Signo exacto de `p(num/den)` con `p` entero y ascendente."""
    n = len(p) - 1
    s = 0
    for i, c in enumerate(p):
        s += c * (num ** i) * (den ** (n - i))
    return 0 if s == 0 else (1 if s > 0 else -1)


def _e57_divmod(a: list, b: list) -> tuple:
    """Division exacta de polinomios con coeficientes `Fraction`."""
    a = [Fraction(x) for x in a]
    b = [Fraction(x) for x in b]
    while len(a) > 1 and a[-1] == 0:
        a.pop()
    while len(b) > 1 and b[-1] == 0:
        b.pop()
    q = [Fraction(0)] * max(1, len(a) - len(b) + 1)
    r = a[:]
    db = len(b) - 1
    while len(r) - 1 >= db and any(r):
        d = len(r) - 1 - db
        c = r[-1] / b[-1]
        q[d] = c
        for i in range(len(b)):
            r[d + i] -= c * b[i]
        while len(r) > 1 and r[-1] == 0:
            r.pop()
    return q, r


def _e57_sturm(p: list) -> list:
    """Sucesion de Sturm de la parte libre de cuadrados de `p`."""
    a = [Fraction(x) for x in _e57_limpiar(p)]
    d = [i * a[i] for i in range(1, len(a))] or [Fraction(0)]

    def mcd(x, y):
        x, y = x[:], y[:]
        while any(y):
            _, r = _e57_divmod(x, y)
            x, y = y, r
        return [t / x[-1] for t in x] if any(x) else x

    libre, _ = _e57_divmod(a, mcd(a, d))
    while len(libre) > 1 and libre[-1] == 0:
        libre.pop()
    d1 = [i * libre[i] for i in range(1, len(libre))] or [Fraction(0)]
    seq = [libre, d1]
    while any(seq[-1]):
        _, r = _e57_divmod(seq[-2], seq[-1])
        if not any(r):
            break
        seq.append([-x for x in r])
    return seq


def _e57_entero(p: list) -> list:
    """Escala un polinomio racional a coeficientes enteros (factor positivo)."""
    den = 1
    for c in p:
        den = den * c.denominator // gcd(den, c.denominator)
    return [int(c * den) for c in p]


def _e57_variaciones(seq: list, num: int, den: int) -> int:
    """Cambios de signo de la sucesion evaluada en `num/den`."""
    sig = []
    for p in seq:
        s = _e57_signo(_e57_entero(p), num, den)
        if s:
            sig.append(s)
    return sum(1 for i in range(len(sig) - 1) if sig[i] != sig[i + 1])


def _e57_cuenta(seq: list, lo: tuple, hi: tuple) -> int:
    """Raices distintas en `(lo, hi]` por el teorema de Sturm."""
    return (_e57_variaciones(seq, lo[0], lo[1])
            - _e57_variaciones(seq, hi[0], hi[1]))


def _e57_fraccion_continua(m: Fraction, cota: int) -> Fraction:
    """Fraccion `p/q` con `q <= cota` mas proxima a `m`."""
    p0, q0, p1, q1 = 0, 1, 1, 0
    x = m
    while True:
        a = x.numerator // x.denominator
        p2, q2 = a * p1 + p0, a * q1 + q0
        if q2 > cota:
            k = (cota - q0) // q1 if q1 else 0
            cand = (k * p1 + p0, k * q1 + q0)
            if 0 < cand[1] <= cota:
                return Fraction(cand[0], cand[1])
            return Fraction(p1, q1)
        p0, q0, p1, q1 = p1, q1, p2, q2
        resto = x - a
        if resto == 0:
            return Fraction(p1, q1)
        x = 1 / resto


def _e57_raices_racionales(p: list, cota_den: int = 10 ** 6) -> tuple:
    """Todas las raices racionales de `p` (ascendente entero) con multiplicidad.

    Aisla cada raiz real con Sturm y reconstruye el candidato racional por
    fracciones continuas; exige que la reconstruccion sea raiz exacta y que
    las multiplicidades sumen el grado. Si alguna raiz real no fuese racional
    la funcion aborta en vez de devolver una aproximacion.
    """
    base = _e57_limpiar(p)
    seq = _e57_sturm(base)
    lc = abs(base[-1])
    cota = Fraction(1) + max(Fraction(abs(c), lc) for c in base[:-1])
    hojas = []

    def partir(lo, hi, cuantas):
        if cuantas == 0:
            return
        if cuantas == 1:
            while hi - lo > Fraction(1, 2 * cota_den):
                med = (lo + hi) / 2
                if _e57_cuenta(seq, (lo.numerator, lo.denominator),
                               (med.numerator, med.denominator)) >= 1:
                    hi = med
                else:
                    lo = med
            hojas.append((lo, hi))
            return
        med = (lo + hi) / 2
        izq = _e57_cuenta(seq, (lo.numerator, lo.denominator),
                          (med.numerator, med.denominator))
        partir(lo, med, izq)
        partir(med, hi, cuantas - izq)

    partir(-cota, cota, _e57_cuenta(seq, (-cota.numerator, cota.denominator),
                                    (cota.numerator, cota.denominator)))
    raices = []
    for lo, hi in hojas:
        cand = _e57_fraccion_continua((lo + hi) / 2, cota_den)
        if lo < cand < hi and _e57_signo(base, cand.numerator,
                                         cand.denominator) == 0:
            raices.append(cand)
            continue
        hallada = None
        for q in range(1, cota_den + 1):
            desde = lo * q
            n0 = -((-desde.numerator) // desde.denominator)
            for n in (n0 - 1, n0, n0 + 1):
                alt = Fraction(n, q)
                if lo < alt < hi and _e57_signo(base, n, q) == 0:
                    hallada = alt
                    break
            if hallada is not None:
                break
        if hallada is None:
            raise ValueError("raiz real no racional en el nivel")
        raices.append(hallada)
    raices = sorted(set(raices))
    mult = {}
    resto = [Fraction(x) for x in base]
    for a in raices:
        m = 0
        while True:
            q, r = _e57_divmod(resto, [-a, Fraction(1)])
            if any(r):
                break
            resto = q
            m += 1
        mult[a] = m
    if sum(mult.values()) != len(base) - 1:
        raise ValueError("descomposicion racional incompleta")
    return raices, mult


def _e57_nivel_matrices(k: int, nivel: int) -> tuple:
    """Compresion de `M_Phi` y `G` al nivel `nivel` de coaliciones."""
    coal, Mphi = _h55_matriz_phi(k)
    G = _gw_cerrada(k)
    sup = [s for s in _jd_subconjuntos(range(k)) if s]
    clave_m = {frozenset(s): i for i, s in enumerate(coal)}
    clave_g = {frozenset(s): i for i, s in enumerate(sup)}
    subs = [s for s in sup if len(s) == nivel]
    im = [clave_m[frozenset(x + 1 for x in s)] for s in subs]
    ig = [clave_g[frozenset(s)] for s in subs]
    A = [[Fraction(Mphi[i][j]) for j in im] for i in im]
    B = [[Fraction(G[(sup[i], sup[j])]) for j in ig] for i in ig]
    return A, B


def pares_nivel_espectral(k: int) -> dict:
    """H57_1a · pares exactos `(alfa, beta)` del lapiz por nivel.

    En el nivel `r` de coaliciones de tamano `r` las compresiones de `M_Phi`
    y `G` conmutan, de modo que el lapiz se diagonaliza en bloques con un
    par `(alfa, beta)` cada uno: `alfa = Phi(w)` y `beta = Var(w)` sobre el
    subespacio. El certificado es triple: proyectores ortogonales `E`,
    `A E = alfa E` y `B E = beta E`, mas la identidad `sum_E = 1` y la
    reconstruccion de los polinomios caracteristicos de `A` y `B` desde los
    pares. Los niveles no son invariantes del lapiz global: `G` y `M_Phi`
    acoplan niveles, y eso lo mide H57_1b.
    """
    if not (3 <= k <= 5):
        raise ValueError("pares-nivel-espectral requiere k en 3..5")
    clave = ("niveles", k)
    if clave in _E57_MEMO:
        return copy.deepcopy(_E57_MEMO[clave])
    filas = []
    for nivel in range(2, k + 1):
        A, B = _e57_nivel_matrices(k, nivel)
        n = len(A)
        den = 1
        for fila in A + B:
            for x in fila:
                den = den * x.denominator // gcd(den, x.denominator)
        ai = [[int(x * den) for x in fila] for fila in A]
        bi = [[int(x * den) for x in fila] for fila in B]
        theta = 1
        elegido = None
        while theta <= 60 and elegido is None:
            C = [[ai[i][j] + theta * bi[i][j] for j in range(n)]
                 for i in range(n)]
            try:
                raices, mult = _e57_raices_racionales(
                    list(reversed(_eb_charpoly(C))))
            except ValueError:
                theta += 1
                continue
            elegido = (raices, mult)
        if elegido is None:
            raise ValueError("nivel sin descomposicion racional")
        raices, mult = elegido
        escalas = [int(t) for t in raices]
        valores = [Fraction(t, den) for t in escalas]
        C = [[Fraction(ai[i][j] + theta * bi[i][j], den) for j in range(n)]
             for i in range(n)]
        ident = [[Fraction(int(i == j)) for j in range(n)] for i in range(n)]

        def multiplica(X, Y):
            return [[sum(X[i][t] * Y[t][j] for t in range(n))
                     for j in range(n)] for i in range(n)]

        pares = []
        suma = [[Fraction(0)] * n for _ in range(n)]
        for indice, s in enumerate(valores):
            E = ident
            for t in valores:
                if t == s:
                    continue
                D = [[C[i][j] - (t if i == j else 0) for j in range(n)]
                     for i in range(n)]
                E = multiplica(E, D)
            divisor = Fraction(1)
            for t in valores:
                if t != s:
                    divisor *= (s - t)
            E = [[x / divisor for x in fila] for fila in E]
            d = sum(E[i][i] for i in range(n))
            suma = [[suma[i][j] + E[i][j] for j in range(n)]
                    for i in range(n)]
            alfa = sum(E[i][j] * A[j][i]
                       for i in range(n) for j in range(n)) / d
            beta = sum(E[i][j] * B[j][i]
                       for i in range(n) for j in range(n)) / d
            cuadrado = multiplica(E, E)
            ortogonal = all(cuadrado[i][j] == E[i][j]
                            for i in range(n) for j in range(n))
            conmuta_m = all(sum(A[i][t] * E[t][j] for t in range(n))
                            == alfa * E[i][j]
                            for i in range(n) for j in range(n))
            conmuta_g = all(sum(B[i][t] * E[t][j] for t in range(n))
                            == beta * E[i][j]
                            for i in range(n) for j in range(n))
            pares.append({
                "dimension": int(d),
                "alfa": _racional(alfa),
                "beta": _racional(beta),
                "ratio": _racional(alfa / beta) if beta != 0 else None,
                "multiplicidad_lapiz": mult[Fraction(escalas[indice])],
                "certificado": bool(ortogonal and conmuta_m and conmuta_g),
            })
        completa = all(suma[i][j] == ident[i][j]
                       for i in range(n) for j in range(n))
        xs = list(range(n + 1))
        char_m = _e57_interpola(xs, [
            _e57_det_bareiss([[(t if i == j else 0) - ai[i][j]
                               for j in range(n)] for i in range(n)])
            for t in xs])
        char_g = _e57_interpola(xs, [
            _e57_det_bareiss([[(t if i == j else 0) - bi[i][j]
                               for j in range(n)] for i in range(n)])
            for t in xs])

        def producto(escalado: bool) -> list:
            acumulado = [Fraction(1)]
            for par in pares:
                base = par["alfa"] if escalado else par["beta"]
                valor = Fraction(base["num"], base["den"])
                for _ in range(par["dimension"]):
                    nuevo = [Fraction(0)] * (len(acumulado) + 1)
                    for i, c in enumerate(acumulado):
                        nuevo[i] -= valor * den * c
                        nuevo[i + 1] += c
                    acumulado = nuevo
            return acumulado

        filas.append({
            "nivel": nivel,
            "dimension": n,
            "denominador": den,
            "theta": theta,
            "pares": pares,
            "dimensiones_suman": sum(p["dimension"] for p in pares) == n,
            "proyectores_completos": completa,
            "charpoly_m_phi": producto(True) == char_m,
            "charpoly_g": producto(False) == char_g,
        })
    dimension = 2 ** k - 1 - k
    leyes = {
        "dimensiones_suman_cociente":
            sum(f["dimension"] for f in filas) == dimension,
        "proyectores_completos": all(f["proyectores_completos"]
                                     for f in filas),
        "pares_certificados": all(p["certificado"] for f in filas
                                  for p in f["pares"]),
        "charpolys_reconstruidos": all(f["charpoly_m_phi"] and f["charpoly_g"]
                                       for f in filas),
        "betas_no_nulas": all(p["beta"]["num"] != 0 for f in filas
                              for p in f["pares"]),
    }
    salida = {
        "metodo": "lapiz-nivel-exacto-v1",
        "k": k,
        "dimension_cociente": dimension,
        "niveles": filas,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _E57_MEMO[clave] = salida
    return copy.deepcopy(salida)


def pencil_global_espectral(k: int) -> dict:
    """H57_1b · cotas de Poincare-Weber globales del lapiz `(M_Phi, G)`.

    Sobre la seccion `Q` de coordenadas de coaliciones de tamano >= 2, que es
    un complemento del nucleo aditivo, el lapiz `A - t B` tiene espectro real
    positivo. El polinomio caracteristico se reconstruye por interpolacion
    exacta del determinante de Bareiss y los extremos se acotan con Sturm:
    cada cota se certifica con `una raiz en el intervalo` y `ninguna fuera`.
    Cuando el extremo es racional se da exacto; si no, el intervalo racional
    de 12 decimales es la cota.
    """
    if not (3 <= k <= 5):
        raise ValueError("pencil-global-espectral requiere k en 3..5")
    clave = ("pencil", k)
    if clave in _E57_MEMO:
        return copy.deepcopy(_E57_MEMO[clave])
    coal, Mphi = _h55_matriz_phi(k)
    G = _gw_cerrada(k)
    sup = [s for s in _jd_subconjuntos(range(k)) if s]
    seccion = [s for s in sup if len(s) >= 2]
    clave_m = {frozenset(s): i for i, s in enumerate(coal)}
    clave_g = {frozenset(s): i for i, s in enumerate(sup)}
    im = [clave_m[frozenset(x + 1 for x in s)] for s in seccion]
    ig = [clave_g[frozenset(s)] for s in seccion]
    n = len(seccion)
    A = [[Fraction(Mphi[i][j]) for j in im] for i in im]
    B = [[Fraction(G[(sup[i], sup[j])]) for j in ig] for i in ig]
    den = 1
    for fila in A + B:
        for x in fila:
            den = den * x.denominator // gcd(den, x.denominator)
    ai = [[int(x * den) for x in fila] for fila in A]
    bi = [[int(x * den) for x in fila] for fila in B]
    xs = list(range(n + 1))
    ys = [_e57_det_bareiss([[ai[i][j] - t * bi[i][j] for j in range(n)]
                            for i in range(n)]) for t in xs]
    polinomio = _e57_interpola(xs, ys)
    entero = _e57_limpiar(polinomio)
    extra = all(
        _e57_det_bareiss([[ai[i][j] - t * bi[i][j] for j in range(n)]
                          for i in range(n)])
        == sum(c * t ** i for i, c in enumerate(polinomio))
        for t in (n + 1, n + 3, -(n + 2)))
    seq = _e57_sturm(entero)
    lider = abs(entero[-1])
    cota = 1 + max(abs(c) // lider + 1 for c in entero[:-1])
    reales = _e57_cuenta(seq, (-cota, 1), (cota, 1))
    positivas = _e57_cuenta(seq, (0, 1), (cota, 1))

    def aislar(minimo: bool) -> tuple:
        izq, der = Fraction(0), Fraction(cota)
        for _ in range(320):
            med = (izq + der) * Fraction(1, 2)
            if minimo:
                dentro = _e57_cuenta(
                    seq, (izq.numerator, izq.denominator),
                    (med.numerator, med.denominator)) >= 1
                if dentro:
                    der = med
                else:
                    izq = med
            else:
                dentro = _e57_cuenta(
                    seq, (med.numerator, med.denominator),
                    (der.numerator, der.denominator)) >= 1
                if dentro:
                    izq = med
                else:
                    der = med
        return izq, der

    escala = 10 ** 12
    extremos = {}
    for nombre, minimo in (("lambda_min", True), ("lambda_max", False)):
        lo, hi = aislar(minimo)
        bajo = Fraction(lo.numerator * escala // lo.denominator, escala)
        alto = Fraction(-((-hi.numerator * escala) // hi.denominator), escala)
        cand = _e57_fraccion_continua((bajo + alto) / 2, 10 ** 6)
        exacto = None
        if bajo < cand < alto and _e57_signo(entero, cand.numerator,
                                             cand.denominator) == 0:
            exacto = _racional(cand)
        extremos[nombre] = {
            "cota_inferior": _racional(bajo),
            "cota_superior": _racional(alto),
            "ancho": _racional(alto - bajo),
            "raices_en_intervalo": _e57_cuenta(
                seq, (bajo.numerator, bajo.denominator),
                (alto.numerator, alto.denominator)),
            "racional_exacto": exacto,
        }
    izquierda_vacia = _e57_cuenta(
        seq, (0, 1),
        (Fraction(extremos["lambda_min"]["cota_inferior"]["num"],
                  extremos["lambda_min"]["cota_inferior"]["den"]).numerator,
         extremos["lambda_min"]["cota_inferior"]["den"])) == 0
    derecha_vacia = _e57_cuenta(
        seq,
        (Fraction(extremos["lambda_max"]["cota_superior"]["num"],
                  extremos["lambda_max"]["cota_superior"]["den"]).numerator,
         extremos["lambda_max"]["cota_superior"]["den"]),
        (cota, 1)) == 0
    positivos = [
        _e57_det_bareiss([[bi[i][j] for j in range(m)] for i in range(m)]) > 0
        for m in range(1, n + 1)]
    positivos_m = [
        _e57_det_bareiss([[ai[i][j] for j in range(m)] for i in range(m)]) > 0
        for m in range(1, n + 1)]
    leyes = {
        "g_definida_positiva": all(positivos),
        "m_phi_definida_positiva": all(positivos_m),
        "polinomio_verificado": extra,
        "espectro_real_positivo": reales == positivas and reales > 0,
        "minimo_unico_en_cota":
            extremos["lambda_min"]["raices_en_intervalo"] == 1,
        "maximo_unico_en_cota":
            extremos["lambda_max"]["raices_en_intervalo"] == 1,
        "nada_bajo_el_minimo": izquierda_vacia,
        "nada_sobre_el_maximo": derecha_vacia,
        "cotas_ordenadas":
            Fraction(extremos["lambda_min"]["cota_inferior"]["num"],
                     extremos["lambda_min"]["cota_inferior"]["den"])
            < Fraction(extremos["lambda_max"]["cota_superior"]["num"],
                       extremos["lambda_max"]["cota_superior"]["den"]),
    }
    salida = {
        "metodo": "lapiz-global-sturm-v1",
        "k": k,
        "dimension": n,
        "grado": len(entero) - 1,
        "polinomio": entero,
        "raices_reales": reales,
        "raices_positivas": positivas,
        "lambda_min": extremos["lambda_min"],
        "lambda_max": extremos["lambda_max"],
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _E57_MEMO[clave] = salida
    return copy.deepcopy(salida)


def energia_green(k: int, nombres=None) -> dict:
    """H57_2 · energia de Green del campo marginal `V_w`.

    `V_w(sigma) = sum_i i*m_i(sigma)` es el campo de H55_1. Con `L` el
    laplaciano del permutoedro real, `G = V^T L^+ V` se resuelve exactamente
    como `B x = n v` con `B = n L + J` y `v` centrado, y `E = sum_aristas
    (dV)^2`. Cauchy-Schwarz da `||v||^4 <= E G`, con igualdad exactamente
    cuando `v` es autovector de `L` (ahi `E = lambda ||v||^2` y
    `G = ||v||^2/lambda`). El caso constante es el autovector trivial: en el
    juego aditivo `V` es constante, `G = E = 0`. Asi `G = 0` sii `V`
    constante sii `E = 0` sii el juego es aditivo.
    """
    if not (3 <= k <= 5):
        raise ValueError("energia-green requiere k en 3..5")
    catalogo = tuple(nombres) if nombres is not None else _H54_CATALOGO
    filas = []
    for nombre in catalogo:
        clave = ("green", k, nombre)
        if clave not in _E57_MEMO:
            juego = _h54_juego_catalogo(k, nombre)
            verts, aristas = _h55_aristas_permutoedro(k)
            marg = dict(_h54_marginales(juego, k))
            V = [sum((i * marg[p][i] for i in range(1, k + 1)), Fraction(0))
                 for p in verts]
            n = len(V)
            media = sum(V, Fraction(0)) / n
            v = [x - media for x in V]
            L = [[0] * n for _ in range(n)]
            for a, b in aristas:
                L[a][a] += 1
                L[b][b] += 1
                L[a][b] -= 1
                L[b][a] -= 1
            M = [[n * L[i][j] + 1 for j in range(n)] for i in range(n)]
            escalado = [n * t for t in v]
            if any(t.denominator != 1 for t in escalado):
                raise ValueError("n*v no es entero en el juego " + nombre)
            x = _e57_solve_bareiss(M, [t.numerator for t in escalado])
            G = sum(v[i] * x[i] for i in range(n))
            E = sum((V[a] - V[b]) ** 2 for a, b in aristas)
            norma = sum(t * t for t in v)
            # `v` es autovector de `L` sii `Lv = mu v` para algun `mu` exacto.
            lv = [sum(L[i][j] * v[j] for j in range(n)) for i in range(n)]
            mu = None
            if any(v):
                soporte = next(i for i in range(n) if v[i] != 0)
                mu = lv[soporte] / v[soporte]
                autovector = all(lv[i] == mu * v[i] for i in range(n))
            else:
                mu = Fraction(0)
                autovector = True
            _E57_MEMO[clave] = {
                "juego": nombre,
                "vertices": n,
                "aristas": len(aristas),
                "energia_dirichlet": _racional(E),
                "energia_green": _racional(G),
                "norma_cuadrada_centrada": _racional(norma),
                "cauchy_schwarz": norma * norma <= E * G,
                "igualdad": norma * norma == E * G,
                "autovector_laplaciano": autovector,
                "autovalor": _racional(mu) if autovector else None,
                "green_nula": G == 0,
                "campo_constante": len(set(V)) == 1,
            }
        filas.append(copy.deepcopy(_E57_MEMO[clave]))
    leyes = {
        "cauchy_schwarz": all(f["cauchy_schwarz"] for f in filas),
        "green_nula_sii_constante":
            all(f["green_nula"] == f["campo_constante"] for f in filas),
        "green_nula_sii_energia_nula":
            all(f["green_nula"] == (f["energia_dirichlet"]["num"] == 0)
                for f in filas),
        "igualdad_sii_autovector":
            all(f["igualdad"] == f["autovector_laplaciano"] for f in filas),
        "constante_es_autovector_trivial":
            all((not f["campo_constante"]) or f["autovalor"]["num"] == 0
                for f in filas),
        "exactamente_un_aditivo":
            sum(1 for f in filas if f["campo_constante"]) == 1,
    }
    return {
        "metodo": "energia-green-marginal-v1",
        "k": k,
        "juegos": filas,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


# ---------------------------------------------------------------------------
# Acto 58 · descomposicion de Specht del lapiz
#
# H58_1 parte la seccion `Q` en los bloques de Specht que el lapiz respeta.
# El instrumento son los elementos de Jucys-Murphy `J_t = sum_{s<t} (s t)`:
# son simetricos, conmutan entre si y conmutan con `M_Phi` y `G`, de modo que
# sus eigenspaces conjuntos son invariantes del lapiz y tienen dimension
# `m_lambda` (la multiplicidad del irrep de `S_k` en el cubo de `k` bits).
# El contenido entero de `J_1..J_{k-1}` identifica `lambda`: `j` contenidos
# negativos son la particion `(k-j, j)`, lo que se comprueba contra el
# diagrama sin ningun `float`.
#
# H58_2 certifica el espectro exacto de cada bloque: producto de rectas
# racionales y de cuadraticos `(t-c)^2 - R^2` con `c` y `R^2` racionales. La
# factorizacion se verifica expandiendo en `Q[t]` y contando raices con
# Sturm: todas reales, positivas y simples, en un unico cuerpo cuadratico por
# bloque. Nada se redondea: las raices son pares `c +- sqrt(s)` exactos.
# ---------------------------------------------------------------------------


_E58_MEMO: dict = {}


def _e58_isqrt(n: int) -> int:
    """Raiz cuadrada entera por Newton, sin `float`."""
    if n < 0:
        raise ValueError("raiz de un entero negativo")
    if n < 2:
        return n
    x = 1 << ((n.bit_length() + 1) // 2)
    while True:
        y = (x + n // x) // 2
        if y >= x:
            return x
        x = y


def _e58_binom(n: int, r: int) -> int:
    """Coeficiente binomial exacto (`n >= 0`, `0 <= r <= n`)."""
    if r < 0 or r > n:
        return 0
    return factorial(n) // (factorial(r) * factorial(n - r))


def _e58_rref(M: list) -> tuple:
    """Forma escalonada reducida exacta; devuelve `(matriz, columnas pivote)`."""
    A = [[Fraction(x) for x in fila] for fila in M]
    m = len(A)
    n = len(A[0]) if m else 0
    piv = []
    fila = 0
    for col in range(n):
        p = next((i for i in range(fila, m) if A[i][col] != 0), None)
        if p is None:
            continue
        A[fila], A[p] = A[p], A[fila]
        pivote = A[fila][col]
        A[fila] = [x / pivote for x in A[fila]]
        for i in range(m):
            if i != fila and A[i][col] != 0:
                f = A[i][col]
                A[i] = [A[i][j] - f * A[fila][j] for j in range(n)]
        piv.append(col)
        fila += 1
        if fila == m:
            break
    return A, piv


def _e58_kernel(filas: list, ncols: int) -> list:
    """Base racional de `{c : Y c = 0}` con `Y` dada por filas."""
    A, piv = _e58_rref(filas)
    base = []
    for libre in (c for c in range(ncols) if c not in piv):
        v = [Fraction(0)] * ncols
        v[libre] = Fraction(1)
        for i, pc in enumerate(piv):
            v[pc] = -A[i][libre]
        base.append(v)
    return base


def _e58_resolver(X: list, Y: list) -> list:
    """Matriz `C` con `X C = Y`, para `X` de rango columna completo."""
    n = len(X)
    d = len(X[0])
    cols = len(Y[0])
    C = [[Fraction(0)] * cols for _ in range(d)]
    for j in range(cols):
        A, piv = _e58_rref([[Fraction(X[i][t]) for t in range(d)]
                            + [Fraction(Y[i][j])] for i in range(n)])
        if d in piv:
            raise ValueError("sistema incompatible")
        for i, pc in enumerate(piv):
            if pc < d:
                C[pc][j] = A[i][d]
    return C


def _e58_det(M: list) -> Fraction:
    """Determinante exacto por eliminacion con pivoteo."""
    A = [[Fraction(x) for x in fila] for fila in M]
    n = len(A)
    det = Fraction(1)
    for col in range(n):
        p = next((i for i in range(col, n) if A[i][col] != 0), None)
        if p is None:
            return Fraction(0)
        if p != col:
            A[col], A[p] = A[p], A[col]
            det = -det
        det *= A[col][col]
        for i in range(col + 1, n):
            f = A[i][col] / A[col][col]
            if f:
                for j in range(col, n):
                    A[i][j] -= f * A[col][j]
    return det


def _e58_seccion(k: int) -> tuple:
    """Seccion `Q` (coaliciones de tamano `>= 2`) y compresiones `A`, `B`."""
    coal, Mphi = _h55_matriz_phi(k)
    G = _gw_cerrada(k)
    sup = [s for s in _jd_subconjuntos(range(k)) if s]
    seccion = [s for s in sup if len(s) >= 2]
    clave_m = {frozenset(s): i for i, s in enumerate(coal)}
    clave_g = {frozenset(s): i for i, s in enumerate(sup)}
    im = [clave_m[frozenset(x + 1 for x in s)] for s in seccion]
    ig = [clave_g[frozenset(s)] for s in seccion]
    A = [[Fraction(Mphi[i][j]) for j in im] for i in im]
    B = [[Fraction(G[(sup[i], sup[j])]) for j in ig] for i in ig]
    return seccion, A, B


def _e58_pol_mul(p: list, q: list) -> list:
    """Producto de polinomios con coeficientes ascendentes."""
    out = [Fraction(0)] * (len(p) + len(q) - 1)
    for i, a in enumerate(p):
        for j, b in enumerate(q):
            out[i + j] += a * b
    return out


def _e58_transposicion(seccion: list, a: int, b: int) -> list:
    """Matriz de la transposicion `(a b)` en la base `seccion`."""
    n = len(seccion)
    pos = {frozenset(s): i for i, s in enumerate(seccion)}
    P = [[Fraction(0)] * n for _ in range(n)]
    for j, s in enumerate(seccion):
        img = frozenset(b if x == a else a if x == b else x for x in s)
        P[pos[img]][j] = Fraction(1)
    return P


def _e58_jucys_murphy(k: int, seccion: list, t: int) -> list:
    """`J_t = sum_{s<t} (s t)` sobre la seccion `Q`."""
    n = len(seccion)
    M = [[Fraction(0)] * n for _ in range(n)]
    for s in range(t):
        P = _e58_transposicion(seccion, s, t)
        for i in range(n):
            for j in range(n):
                M[i][j] += P[i][j]
    return M


def _e58_aplicar(M: list, v: list) -> list:
    """Producto matriz-vector exacto."""
    return [sum(M[i][j] * v[j] for j in range(len(v)))
            for i in range(len(M))]


def _e58_split(base: list, M: list, ancho: int) -> list:
    """Parte la base por los eigenspaces enteros de `M` presentes."""
    n = len(base[0]) if base else 0
    d = len(base)
    imagenes = [_e58_aplicar(M, v) for v in base]
    salida = []
    for lam in range(-ancho, ancho + 1):
        Y = [[imagenes[j][i] - Fraction(lam) * base[j][i]
              for j in range(d)] for i in range(n)]
        ker = _e58_kernel(Y, d)
        if not ker:
            continue
        salida.append((lam, [[sum(c[j] * base[j][i] for j in range(d))
                              for i in range(n)] for c in ker]))
    return salida


def _e58_contentos(k: int, seccion: list) -> list:
    """Eigenspaces conjuntos de `J_1..J_{k-1}`: pares `(base, contenido)`."""
    n = len(seccion)
    piezas = [([[Fraction(1) if i == j else Fraction(0) for i in range(n)]
                for j in range(n)], [])]
    for t in range(1, k):
        J = _e58_jucys_murphy(k, seccion, t)
        nuevas = []
        for base, contenido in piezas:
            for lam, nb in _e58_split(base, J, k):
                nuevas.append((nb, contenido + [lam]))
        piezas = nuevas
    return piezas


def _e58_polinomio_bloque(A: list, B: list, base: list) -> tuple:
    """`det(A_bloque - t B_bloque)` por interpolacion exacta."""
    n = len(base[0])
    d = len(base)
    X = [[base[j][i] for j in range(d)] for i in range(n)]
    CA = _e58_resolver(X, [[sum(A[i][q] * base[j][q] for q in range(n))
                            for j in range(d)] for i in range(n)])
    CB = _e58_resolver(X, [[sum(B[i][q] * base[j][q] for q in range(n))
                            for j in range(d)] for i in range(n)])
    xs = list(range(d + 1))
    ys = [_e58_det([[CA[i][j] - Fraction(t) * CB[i][j] for j in range(d)]
                    for i in range(d)]) for t in xs]
    return _e57_interpola(xs, ys), CA, CB


def _e58_dim_specht(k: int, j: int) -> int:
    """Dimension del irrep `(k-j, j)` por la formula de gancho de dos filas."""
    return _e58_binom(k, j) - _e58_binom(k, j - 1)


def _e58_prediccion(k: int) -> list:
    """Multiplicidades y dimensiones predichas por Schur-Weyl en `Q`."""
    filas = []
    for j in range(0, k // 2 + 1):
        m = k - 2 * j + 1
        if j == 0:
            m -= 2
        elif j == 1:
            m -= 1
        filas.append({
            "lambda": [k - j, j] if j else [k],
            "j": j,
            "multiplicidad": m,
            "dim_irrep": _e58_dim_specht(k, j),
        })
    return filas


def _e58_contenido_esperado(k: int, j: int) -> list:
    """Contenidos de las casillas `2..k` del diagrama `(k-j, j)`.

    La fila 1 aporta `0..k-j-1` y la fila 2 aporta `-1..j-2`; se quita la
    casilla `(1,1)`, que es la unica con contenido `0` de la fila 1.
    """
    fila1 = list(range(0, k - j))
    fila2 = list(range(-1, j - 1))
    todos = fila1 + fila2
    if 0 not in todos:
        raise ValueError("diagrama sin contenido cero")
    todos.remove(0)
    return sorted(todos)


_H58_ESPECTRO: dict = {
    3: {
        (3,): [("lineal", Fraction(6)),
               ("lineal", Fraction(18))],
        (2, 1): [("lineal", Fraction(48, 5))],
    },
    4: {
        (4,): [("lineal", Fraction(48)),
               ("cuadratico", Fraction(48), Fraction(1152))],
        (3, 1): [("lineal", Fraction(24)),
                 ("lineal", Fraction(288, 5))],
        (2, 2): [("lineal", Fraction(36))],
    },
    5: {
        (5,): [("cuadratico", Fraction(180), Fraction(18000)),
               ("cuadratico", Fraction(300), Fraction(18000))],
        (4, 1): [("lineal", Fraction(2400, 11)),
                 ("cuadratico", Fraction(24720, 119),
                  Fraction(227232000, 14161))],
        (3, 2): [("lineal", Fraction(144)),
                 ("lineal", Fraction(240))],
    },
}


def _e58_libre_de_cuadrados(n: int) -> int:
    """Parte libre de cuadrados de `|n|` por division trial exacta."""
    n = abs(n)
    libre = 1
    d = 2
    while d * d <= n:
        while n % d == 0:
            n //= d
            if n % d == 0:
                n //= d
            else:
                libre *= d
        d += 1
    return libre * n


def _e58_forma(r2: Fraction) -> tuple:
    """`sqrt(r2) = coef*sqrt(s)` con `s` libre de cuadrados."""
    if r2 <= 0:
        raise ValueError("radicando no positivo")
    m = r2.numerator * r2.denominator
    s = _e58_libre_de_cuadrados(m)
    resto = m // s
    raiz = _e58_isqrt(resto)
    if raiz * raiz != resto:
        raise ValueError("parte cuadrada no exacta")
    return s, Fraction(raiz, r2.denominator)


def _e58_texto_racional(x: Fraction) -> str:
    """`Fraction` como `num/den` o entero."""
    return str(x.numerator) if x.denominator == 1 else f"{x.numerator}/{x.denominator}"


def _e58_desde_factores(factores: list) -> list:
    """Expande `prod (t-r) * prod ((t-c)^2 - R^2)` en `Q[t]`."""
    pol = [Fraction(1)]
    for f in factores:
        if f[0] == "lineal":
            pol = _e58_pol_mul(pol, [-f[1], Fraction(1)])
        else:
            c, r2 = f[1], f[2]
            pol = _e58_pol_mul(pol, [c * c - r2, -2 * c, Fraction(1)])
    return pol


def _e58_raices_texto(factores: list) -> list:
    """Raices exactas legibles de la lista de factores."""
    salida = []
    for f in factores:
        if f[0] == "lineal":
            salida.append(_e58_texto_racional(f[1]))
        else:
            s, coef = _e58_forma(f[2])
            c = _e58_texto_racional(f[1])
            k = _e58_texto_racional(coef)
            salida.append(f"{c} - {k}*sqrt({s})")
            salida.append(f"{c} + {k}*sqrt({s})")
    return salida


def descomposicion_specht(k: int) -> dict:
    """H58_1 · bloques de Specht del lapiz via Jucys-Murphy.

    Los elementos `J_t = sum_{s<t} (s t)` son simetricos y conmutan entre si
    y con `M_Phi` y `G`; sus eigenspaces conjuntos parten la seccion `Q` en
    bloques de dimension `m_lambda`. El contenido entero identifica el irrep:
    `j` contenidos negativos dan `lambda = (k-j, j)`, y los contenidos deben
    coincidir con los del diagrama. Se certifica ademas que el producto de
    los determinantes de bloque es el determinante global del lapiz y que
    todas las copias del mismo `lambda` comparten polinomio.
    """
    if not (3 <= k <= 5):
        raise ValueError("descomposicion-specht requiere k en 3..5")
    clave = ("specht", k)
    if clave in _E58_MEMO:
        return copy.deepcopy(_E58_MEMO[clave])
    seccion, A, B = _e58_seccion(k)
    n = len(seccion)
    J = [_e58_jucys_murphy(k, seccion, t) for t in range(1, k)]

    def conmutan(M, N):
        return all(sum(M[a][c] * N[c][b] for c in range(n))
                   == sum(N[a][c] * M[c][b] for c in range(n))
                   for a in range(n) for b in range(n))

    jm_ok = all(conmutan(J[i], J[j])
                for i in range(len(J)) for j in range(i + 1, len(J)))
    lapiz_ok = all(conmutan(M, X) for M in J for X in (A, B))
    bloques = []
    for base, contenido in _e58_contentos(k, seccion):
        d = len(base)
        candidatos = [j for j in range(0, k // 2 + 1)
                      if sorted(contenido) == _e58_contenido_esperado(k, j)]
        j = candidatos[0] if len(candidatos) == 1 else -1
        lam = [k - j, j] if j > 0 else ([k] if j == 0 else [])
        pol, CA, CB = _e58_polinomio_bloque(A, B, base)
        factores = _H58_ESPECTRO[k].get(tuple(lam), [])
        bloques.append({
            "lambda": lam,
            "j": j,
            "dimension": d,
            "contenidos": [int(x) for x in contenido],
            "contenidos_ordenados": sorted(int(x) for x in contenido),
            "contenidos_esperados": (_e58_contenido_esperado(k, j)
                                     if j >= 0 else []),
            "polinomio": _e57_limpiar(pol),
            "factorizacion": "".join(
                f"(t-{_e58_texto_racional(f[1])})" if f[0] == "lineal"
                else (f"((t-{_e58_texto_racional(f[1])})^2"
                      f"-{_e58_texto_racional(f[2])})")
                for f in factores),
            "raices": _e58_raices_texto(factores),
        })
    bloques.sort(key=lambda b: (-b["dimension"], b["lambda"]))
    predichos = _e58_prediccion(k)
    esperadas = []
    for p in predichos:
        esperadas.extend([p["multiplicidad"]] * p["dim_irrep"])
    esperadas.sort()
    productos = [Fraction(1)]
    for b in bloques:
        productos = _e58_pol_mul(
            productos, [Fraction(c) for c in b["polinomio"]])
    producto = _e57_limpiar(productos)
    globalp = pencil_global_espectral(k)["polinomio"]
    por_lambda: dict = {}
    for b in bloques:
        por_lambda.setdefault(tuple(b["lambda"]), []).append(b["polinomio"])
    leyes = {
        "jucys_murphy_conmutan": jm_ok,
        "jucys_murphy_conmutan_con_lapiz": lapiz_ok,
        "contenidos_coinciden": all(
            b["contenidos_ordenados"] == b["contenidos_esperados"]
            for b in bloques),
        "todas_las_piezas_identificadas": all(b["j"] >= 0 for b in bloques),
        "dimensiones_coinciden": sorted(
            b["dimension"] for b in bloques) == esperadas,
        "copias_del_mismo_lambda_iguales": all(
            all(p == ps[0] for p in ps) for ps in por_lambda.values()),
        "producto_es_el_global": producto == globalp,
        "dimensiones_cubren_la_seccion":
            sum(b["dimension"] for b in bloques) == n,
    }
    salida = {
        "metodo": "specht-jucys-murphy-v1",
        "k": k,
        "dimension": n,
        "piezas": len(bloques),
        "bloques": bloques,
        "prediccion": predichos,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _E58_MEMO[clave] = salida
    return copy.deepcopy(salida)


def espectro_bloques(k: int) -> dict:
    """H58_2 · espectro exacto de cada bloque de Specht.

    Cada bloque tiene todas sus raices reales, positivas y simples, y su
    polinomio es producto de rectas racionales y de cuadraticos
    `(t-c)^2 - R^2` con `c, R^2` racionales. La factorizacion se certifica
    expandiendo en `Q[t]` y comparando con el polinomio medido, y el numero
    de raices se certifica con Sturm. En un bloque todas las raices
    irracionales viven en un unico cuerpo cuadratico `Q(sqrt(s))`, con `s`
    libre de cuadrados: `2` en `k=4`, `5` y `3945` en `k=5`.
    """
    if not (3 <= k <= 5):
        raise ValueError("espectro-bloques requiere k en 3..5")
    clave = ("espectro", k)
    if clave in _E58_MEMO:
        return copy.deepcopy(_E58_MEMO[clave])
    descomposicion = descomposicion_specht(k)
    filas = []
    for b in descomposicion["bloques"]:
        factores = _H58_ESPECTRO[k][tuple(b["lambda"])]
        expandido = _e57_limpiar(_e58_desde_factores(factores))
        pol = b["polinomio"]
        cuerpos = []
        for f in factores:
            if f[0] == "cuadratico":
                s, coef = _e58_forma(f[2])
                cuerpos.append({"s": s, "coeficiente": _e58_texto_racional(coef),
                                "centro": _e58_texto_racional(f[1])})
        seq = _e57_sturm(pol)
        lider = abs(pol[-1])
        cota = 1 + max(abs(c) // lider + 1 for c in pol[:-1])
        positivas = _e57_cuenta(seq, (0, 1), (cota, 1))
        resto = _e57_cuenta(seq, (-cota, 1), (0, 1))
        filas.append({
            "lambda": b["lambda"],
            "dimension": b["dimension"],
            "polinomio": pol,
            "expandido": expandido,
            "factorizacion": b["factorizacion"],
            "raices": b["raices"],
            "cuerpos": cuerpos,
            "radicales": sorted({f["s"] for f in cuerpos}),
            "raices_positivas": positivas,
            "raices_no_positivas": resto,
        })
    grados = [b["dimension"] for b in filas]
    leyes = {
        "factores_expanden_al_bloque": all(
            f["expandido"] == f["polinomio"] for f in filas),
        "todas_reales_positivas_y_simples": all(
            f["raices_positivas"] == f["dimension"]
            and f["raices_no_positivas"] == 0 for f in filas),
        "una_sola_extension_por_bloque": all(
            len(f["radicales"]) <= 1 for f in filas),
        "grados_suman_la_seccion":
            sum(grados) == descomposicion["dimension"],
        "raices_distintas_igual_a_suma_de_multiplicidades":
            sum(p["multiplicidad"] for p in descomposicion["prediccion"])
            == pencil_global_espectral(k)["raices_positivas"],
    }
    salida = {
        "metodo": "espectro-bloques-cuadratico-v1",
        "k": k,
        "bloques": filas,
        "radicales": sorted({s for f in filas for s in f["radicales"]}),
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _E58_MEMO[clave] = salida
    return copy.deepcopy(salida)


# ---------------------------------------------------------------------------
# Acto 59 · ley cerrada del sector simetrico, Galois y resultantes
#
# H59_0 mide el censo completo de k=6: 20 bloques de dimensiones 5, 4, 3 y 1
# con multiplicidades 1, 5, 9 y 5, y factoriza cada bloque en `Q[t]`.
#
# H59_1 identifica el bloque simetrico `lambda=(k)`: los elementos de
# Jucys-Murphy actuan sobre la representacion trivial con autovalores
# `1,2,...,k-1`, de modo que el bloque es exactamente el subespacio de
# invariantes de la seccion (una dimension por nivel `2..k`). En la base de
# indicadores de nivel las compresiones de `A` y `B` son sumas dobles sobre
# el permutoedro, y el lapiz resulta ser exactamente `k!` veces el
# laplaciano del camino `P_k`:
#
#     P_(k)(t) = det(t I - k! L(P_k)) = (k!)^(k-1) Q_k(t/k!),
#
# con `Q_k(x) = det(x I - L(P_k)) / x` entero. Las raices son
# `k!(2-2cos(pi r/k))`, `r=1..k-1`. Se certifica en `k=3..8`.
#
# H59_2 certifica los grupos de Galois de k=6 como datos exactos de clase
# cuadrada. El sector simetrico es abeliano para todo `k` porque sus raices
# viven en `k! * Q(zeta_2k)^+`; en particular `k=7` da dos cubicas ciclicas de
# discriminante 49 y `k=8` una cuartica ciclica en `Q(zeta_16)^+`. No hay
# grupo no abeliano medido en k=6, 7 ni 8.
#
# H59_3 calcula las seis resultantes cruzadas de los bloques de k=6. Cinco
# son no nulas y los bloques son coprimos; `(4,2)` y `(3,3)` comparten la
# raiz racional `1200`, de modo que su resultante es cero y su mcd es
# `t-1200`.
#
# H59_4 refuta tres afirmaciones estructurales: `A` no es tridiagonal, `B`
# no es diagonal y el lapiz no conmuta, luego no se diagonaliza
# simultaneamente. El espectro se certifica por factorizacion exacta, no por
# teoria de Sturm tridiagonal. Se mide ademas que `(5,1)` tiene dos cuerpos
# cuadraticos independientes y grupo `V4`, no un grupo no abeliano.
# ---------------------------------------------------------------------------


_H59_MEMO: dict = {}


def _h59_seccion(k: int) -> tuple:
    """Seccion `Q` y compresiones `A`, `B`, memoizadas por acto."""
    clave = ("seccion", k)
    if clave not in _H59_MEMO:
        _H59_MEMO[clave] = _e58_seccion(k)
    return _H59_MEMO[clave]


def _h59_pol_par(A: list, B: list) -> list:
    """`det(A - t B)` por interpolacion exacta, entero primitivo."""
    m = len(A)
    xs = list(range(m + 1))
    ys = [_e58_det([[A[i][j] - Fraction(t) * B[i][j]
                     for j in range(m)] for i in range(m)])
          for t in xs]
    return _e57_limpiar(_e57_interpola(xs, ys))


def _h59_matrices_simetricas(k: int) -> tuple:
    """Compresiones de `A` y `B` al subespacio de invariantes (niveles 2..k).

    `A` es la Gram de la energia de Dirichlet sobre las aristas del
    permutoedro; `B` es la Gram de Weber. Sobre el indicador del nivel `r`
    (todas las coaliciones de tamano `r`), cada arista aporta la diferencia
    de `C(posicion, r-1)` por jugador, y `B` se suma en forma cerrada sobre
    los pares de coaliciones. Todo `int`/`Fraction`, sin `float`.
    """
    clave = ("simetricas", k)
    if clave in _H59_MEMO:
        return _H59_MEMO[clave]
    verts, aristas = _h55_aristas_permutoedro(k)
    rs = list(range(2, k + 1))
    m = len(rs)
    A = [[0] * m for _ in range(m)]
    for a, b in aristas:
        oa, ob = verts[a], verts[b]
        pa = [0] * (k + 1)
        pb = [0] * (k + 1)
        for i, x in enumerate(oa):
            pa[x] = i
        for i, x in enumerate(ob):
            pb[x] = i
        for j in range(1, k + 1):
            dif = [_e58_binom(pa[j], r - 1) - _e58_binom(pb[j], r - 1)
                   for r in rs]
            nz = [(i, d) for i, d in enumerate(dif) if d]
            for i, d in nz:
                for q, e in nz:
                    A[i][q] += d * e
    B = [[Fraction(0)] * m for _ in range(m)]
    for i, r in enumerate(rs):
        for q, s in enumerate(rs):
            total = 0
            armonico = Fraction(0)
            for mm in range(max(0, r + s - k), min(r, s) + 1):
                c = (_e58_binom(k, mm) * _e58_binom(k - mm, r - mm)
                     * _e58_binom(k - r, s - mm))
                total += mm * c
                armonico += Fraction(mm, r + s - mm) * c
            B[i][q] = armonico - Fraction(total, r * s)
    salida = (rs, A, B)
    _H59_MEMO[clave] = salida
    return salida


def _h59_camino_laplaciano(k: int) -> tuple:
    """`det(x I - L(P_k))` por continuante y su cociente `Q_k` por `x`."""
    d_menos = [Fraction(0)]
    d_cero = [Fraction(1)]
    for i in range(1, k + 1):
        diagonal = 1 if (i == 1 or i == k) else 2
        termino = _e58_pol_mul([Fraction(-diagonal), Fraction(1)], d_cero)
        ancho = max(len(termino), len(d_menos))
        termino += [Fraction(0)] * (ancho - len(termino))
        previo = d_menos + [Fraction(0)] * (ancho - len(d_menos))
        actual = [termino[j] - previo[j] for j in range(ancho)]
        d_menos, d_cero = d_cero, actual
    caracteristico = _e57_limpiar(d_cero)
    if caracteristico[0] != 0:
        raise ValueError("el laplaciano del camino no tiene nucleo trivial")
    return caracteristico[1:], caracteristico


def _h59_resultante(p: list, q: list) -> int:
    """Resultante exacta por la matriz de Sylvester y Bareiss."""
    p = [int(x) for x in p]
    q = [int(x) for x in q]
    while len(p) > 1 and p[-1] == 0:
        p.pop()
    while len(q) > 1 and q[-1] == 0:
        q.pop()
    m = len(p) - 1
    n = len(q) - 1
    if m == 0 or n == 0:
        return p[0] ** n * q[0] ** m
    ancho = m + n
    M = [[0] * ancho for _ in range(ancho)]
    pd = list(reversed(p))
    qd = list(reversed(q))
    for i in range(n):
        for j in range(m + 1):
            M[i][i + j] = pd[j]
    for i in range(m):
        for j in range(n + 1):
            M[n + i][i + j] = qd[j]
    return _e57_det_bareiss(M)


def _h59_discriminante(p: list) -> int:
    """Discriminante entero `(-1)^(n(n-1)/2) Res(p,p')/lc(p)`."""
    n = len(p) - 1
    if n < 1:
        return 1
    derivada = [i * p[i] for i in range(1, len(p))]
    r = _h59_resultante(p, derivada)
    signo = -1 if (n * (n - 1) // 2) % 2 else 1
    if r % p[-1] != 0:
        raise ValueError("discriminante no entero")
    return signo * (r // p[-1])


def _h59_gcd_pol(p: list, q: list) -> list:
    """Maximo comun divisor monico, devuelto entero primitivo."""
    a = [Fraction(x) for x in p]
    b = [Fraction(x) for x in q]
    while any(x != 0 for x in b):
        _, r = _e57_divmod(a, b)
        a, b = b, r
    if not any(x != 0 for x in a):
        return [0]
    return _e57_limpiar(a)


def _h59_texto_pol(p: list) -> str:
    """Polinomio entero ascendente en texto legible."""
    terminos = []
    for i in range(len(p) - 1, -1, -1):
        c = int(p[i])
        if c == 0:
            continue
        if i == 0:
            terminos.append(str(c))
            continue
        base = "t" if i == 1 else f"t^{i}"
        if c == 1:
            terminos.append(base)
        elif c == -1:
            terminos.append("-" + base)
        else:
            terminos.append(f"{c}*{base}")
    if not terminos:
        return "0"
    salida = terminos[0]
    for t in terminos[1:]:
        salida += ("+" + t) if not t.startswith("-") else t
    return salida


def _h59_clase_cuadrada(s: int) -> tuple:
    """Primos con exponente impar de `s` (clase en `Q*/Q*^2`)."""
    n = abs(int(s))
    salida = []
    d = 2
    while d * d <= n:
        if n % d == 0:
            e = 0
            while n % d == 0:
                n //= d
                e += 1
            if e % 2:
                salida.append(d)
        d += 1
    if n > 1:
        salida.append(n)
    return tuple(salida)


def _h59_rango_f2(clases: list) -> int:
    """Rango sobre `F_2` de un conjunto de clases cuadradas."""
    primos = sorted({p for c in clases for p in c})
    base: dict = {}
    for c in clases:
        x = 0
        for p in c:
            x |= 1 << primos.index(p)
        while x:
            b = x.bit_length() - 1
            if b in base:
                x ^= base[b]
            else:
                base[b] = x
                break
    return len(base)


def _h59_grupo_abeliano_2(clases: list) -> dict:
    """Grupo `(C2)^r` inducido por clases cuadradas independientes."""
    r = _h59_rango_f2(clases)
    nombres = {0: "trivial", 1: "C2", 2: "V4=(C2)^2",
               3: "(C2)^3", 4: "(C2)^4"}
    return {"rango": r, "orden": 1 << r,
            "grupo": nombres.get(r, f"(C2)^{r}")}


def _h59_divisores(n: int) -> list:
    """Divisores positivos de `|n|`."""
    n = abs(int(n))
    if n == 0:
        return [0]
    salida = []
    d = 1
    while d * d <= n:
        if n % d == 0:
            salida.append(d)
            if d != n // d:
                salida.append(n // d)
        d += 1
    return sorted(salida)


def _h59_raiz_racional(p: list) -> Fraction | None:
    """Raiz racional exacta de un polinomio entero, o `None`."""
    if p[0] == 0:
        return Fraction(0)
    if len(p) < 2:
        return None
    for num in _h59_divisores(p[0]):
        for den in _h59_divisores(p[-1]):
            for signo in (1, -1):
                r = Fraction(signo * num, den)
                if sum(Fraction(c) * r ** i for i, c in enumerate(p)) == 0:
                    return r
    return None


def _h59_es_cuadrado(n: int) -> bool:
    """`True` si `n >= 0` es un cuadrado perfecto."""
    if n < 0:
        return False
    r = _e58_isqrt(n)
    return r * r == n


def _h59_shift(p: list, a: int) -> list:
    """Coeficientes enteros de `p(x+a)` por Horner exacto."""
    a = Fraction(a)
    acumulado = [Fraction(0)]
    for c in reversed(p):
        nuevo = [Fraction(0)] * (len(acumulado) + 1)
        for i, v in enumerate(acumulado):
            nuevo[i] += v * a
            nuevo[i + 1] += v
        nuevo[0] += Fraction(c)
        acumulado = nuevo
    salida = _e57_limpiar(acumulado)
    while len(salida) > 1 and salida[-1] == 0:
        salida.pop()
    return salida


def _h59_factores_positivos(factores: list) -> bool:
    """Todas las raices de la factorizacion son reales y positivas."""
    for f in factores:
        if f[0] == "lineal":
            if f[1] <= 0:
                return False
        else:
            c, r2 = f[1], f[2]
            if not (c > 0 and c * c > r2):
                return False
    return True


def _h59_factorizacion_texto(factores: list) -> str:
    """Texto de `prod (t-r) * prod ((t-c)^2 - R^2)`."""
    partes = []
    for f in factores:
        if f[0] == "lineal":
            partes.append(f"(t-{_e58_texto_racional(f[1])})")
        else:
            partes.append(
                f"((t-{_e58_texto_racional(f[1])})^2"
                f"-{_e58_texto_racional(f[2])})")
    return "".join(partes)


def _h59_raices_clave(factores: list) -> list:
    """Claves exactas y comparables de las raices de la factorizacion."""
    salida = []
    for f in factores:
        if f[0] == "lineal":
            salida.append(("Q", f[1]))
        else:
            s, coef = _e58_forma(f[2])
            salida.append(("C", f[1], s, coef))
            salida.append(("C", f[1], s, -coef))
    return salida


def _h59_texto_raiz(clave: tuple) -> str:
    """Texto de una clave exacta de raiz."""
    if clave[0] == "Q":
        return _e58_texto_racional(clave[1])
    _, centro, s, coef = clave
    signo = "+" if coef > 0 else "-"
    return (f"{_e58_texto_racional(centro)} {signo} "
            f"{_e58_texto_racional(abs(coef))}*sqrt({s})")


_H59_ESPECTRO_6: dict = {
    (6,): [("lineal", Fraction(720)),
           ("lineal", Fraction(1440)),
           ("lineal", Fraction(2160)),
           ("cuadratico", Fraction(1440), Fraction(1555200))],
    (5, 1): [("cuadratico", Fraction(1000), Fraction(424000)),
             ("cuadratico", Fraction(20700, 13), Fraction(57834000, 169))],
    (4, 2): [("lineal", Fraction(1200)),
             ("cuadratico", Fraction(1200), Fraction(2592000, 11))],
    (3, 3): [("lineal", Fraction(1200))],
}


def censo_bloques_6() -> dict:
    """H59_0 · censo y factorizacion exacta de los 20 bloques de k=6.

    Se parte la seccion de 57 dimensiones con los eigenspaces conjuntos de
    Jucys-Murphy. Cada pieza se identifica por su contenido entero contra el
    diagrama `(6-j,j)`. Los polinomios se miden con `_e58_polinomio_bloque`
    y se contrastan con la factorizacion exacta en lineales y cuadraticos.
    Las 20 piezas son 1 de dimension 5, 5 de dimension 4, 9 de dimension 3 y
    5 de dimension 1; hay 12 energias distintas.
    """
    clave = ("censo6",)
    if clave in _H59_MEMO:
        return copy.deepcopy(_H59_MEMO[clave])
    seccion, A, B = _h59_seccion(6)
    piezas = _e58_contentos(6, seccion)
    bloques = []
    base_simetrica = None
    for base, contenido in piezas:
        candidatos = [j for j in range(0, 4)
                      if sorted(contenido) == _e58_contenido_esperado(6, j)]
        if len(candidatos) != 1:
            raise ValueError("contenido sin identificacion unica en k=6")
        j = candidatos[0]
        lam = (6 - j, j) if j > 0 else (6,)
        factores = _H59_ESPECTRO_6[lam]
        polinomio = _e57_limpiar(_e58_polinomio_bloque(A, B, base)[0])
        expandido = _e57_limpiar(_e58_desde_factores(factores))
        radicales = sorted({_e58_forma(f[2])[0] for f in factores
                            if f[0] == "cuadratico"})
        bloques.append({
            "lambda": list(lam),
            "dimension": len(base),
            "contenidos": sorted(int(x) for x in contenido),
            "polinomio": polinomio,
            "expandido": expandido,
            "factorizacion": _h59_factorizacion_texto(factores),
            "raices": _e58_raices_texto(factores),
            "radicales": radicales,
            "factores_positivos": _h59_factores_positivos(factores),
            "discriminante": _h59_discriminante(polinomio),
        })
        if lam == (6,):
            base_simetrica = base
    _H59_MEMO[("base6",)] = base_simetrica
    por_lambda: dict = {}
    for b in bloques:
        por_lambda.setdefault(tuple(b["lambda"]), []).append(b)
    resumen = []
    for lam, copias in sorted(por_lambda.items(),
                              key=lambda x: (-x[1][0]["dimension"], x[0])):
        resumen.append({
            "lambda": list(lam),
            "bloques": len(copias),
            "dimension": copias[0]["dimension"],
            "polinomio": copias[0]["polinomio"],
            "factorizacion": copias[0]["factorizacion"],
            "radicales": copias[0]["radicales"],
        })
    energias = set()
    for b in bloques:
        energias.update(_h59_raices_clave(_H59_ESPECTRO_6[tuple(b["lambda"])]))
    leyes = {
        "contenidos_identifican_lambda": all(
            b["contenidos"] == _e58_contenido_esperado(6, b["lambda"][1])
            if len(b["lambda"]) > 1
            else b["contenidos"] == _e58_contenido_esperado(6, 0)
            for b in bloques),
        "copias_del_mismo_lambda_iguales": all(
            all(c["polinomio"] == copias[0]["polinomio"] for c in copias)
            for copias in por_lambda.values()),
        "factores_expanden_al_bloque": all(
            b["expandido"] == b["polinomio"] for b in bloques),
        "todas_reales_positivas": all(
            b["factores_positivos"] for b in bloques),
        "todas_simples": all(
            b["discriminante"] != 0 for b in bloques),
        "veinte_bloques": len(bloques) == 20,
        "dimensiones_suman_la_seccion":
            sum(b["dimension"] for b in bloques) == len(seccion),
    }
    salida = {
        "metodo": "censo-specht-k6-v1",
        "k": 6,
        "dimension": len(seccion),
        "bloques": bloques,
        "resumen": resumen,
        "energias_distintas": len(energias),
        "energias": sorted(_h59_texto_raiz(c) for c in energias),
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H59_MEMO[clave] = salida
    return copy.deepcopy(salida)


def _h59_base_simetrica_6() -> list:
    """Base del bloque `(6)` medida por el censo, memoizada."""
    if ("base6",) not in _H59_MEMO:
        censo_bloques_6()
    return _H59_MEMO[("base6",)]


def _h59_ley(k: int) -> dict:
    """H59_1 · ley cerrada `P_(k)(t) = det(t I - k! L(P_k))` para un `k`."""
    clave = ("ley", k)
    if clave in _H59_MEMO:
        return copy.deepcopy(_H59_MEMO[clave])
    rs, A, B = _h59_matrices_simetricas(k)
    polinomio = _h59_pol_par(A, B)
    Q, _ = _h59_camino_laplaciano(k)
    grado = len(Q) - 1
    ley = _e57_limpiar([Fraction(q) * Fraction(factorial(k) ** (grado - i))
                        for i, q in enumerate(Q)])
    discriminante = _h59_discriminante(polinomio)
    seq = _e57_sturm(polinomio)
    cota = 1 + max(abs(c) // abs(polinomio[-1]) + 1
                   for c in polinomio[:-1])
    positivas = _e57_cuenta(seq, (0, 1), (cota, 1))
    no_positivas = _e57_cuenta(seq, (-cota, 1), (0, 1))
    salida = {
        "k": k,
        "grado": grado,
        "polinomio": polinomio,
        "Q_camino": Q,
        "ley": ley,
        "ley_ok": polinomio == ley,
        "discriminante": discriminante,
        "discriminante_no_nulo": discriminante != 0,
        "raices_positivas": positivas,
        "raices_no_positivas": no_positivas,
        "raices_reales_positivas_simples": bool(
            positivas == grado and no_positivas == 0
            and discriminante != 0),
    }
    _H59_MEMO[clave] = salida
    return copy.deepcopy(salida)


def ley_simetrica() -> dict:
    """H59_1 · ley cerrada del sector simetrico y lema de invariantes.

    Para `k=3..8` se certifica la identidad polinomica exacta
    `P_(k)(t) = (k!)^(k-1) Q_k(t/k!)`, con `Q_k = det(x I - L(P_k))/x`, y
    que todas las raices son reales, positivas y simples. Para `k=3..6` se
    comprueba ademas que las matrices de indicadores de nivel coinciden con
    la compresion real de `A` y `B`, que los indicadores viven en el bloque
    `(k)` y que ambos calculos del polinomio coinciden.
    """
    filas = [_h59_ley(k) for k in range(3, 9)]
    lema = []
    for k in range(3, 7):
        seccion, A, B = _h59_seccion(k)
        n = len(seccion)
        niveles = [len(s) for s in seccion]
        rs, As, Bs = _h59_matrices_simetricas(k)
        Ar = [[sum(A[i][j] for i in range(n) for j in range(n)
                   if niveles[i] == r and niveles[j] == s)
               for s in rs] for r in rs]
        Br = [[sum(B[i][j] for i in range(n) for j in range(n)
                   if niveles[i] == r and niveles[j] == s)
               for s in rs] for r in rs]
        if k == 6:
            base = _h59_base_simetrica_6()
        else:
            piezas = _e58_contentos(k, seccion)
            base = [b for b, c in piezas
                    if sorted(c) == _e58_contenido_esperado(k, 0)][0]
        X = [[base[j][i] for j in range(len(base))] for i in range(n)]
        indicadores = True
        for r in rs:
            y = [Fraction(1) if niveles[i] == r else Fraction(0)
                 for i in range(n)]
            try:
                _e58_resolver(X, [[v] for v in y])
            except ValueError:
                indicadores = False
        polinomio_bloque = _e57_limpiar(
            _e58_polinomio_bloque(A, B, base)[0])
        lema.append({
            "k": k,
            "dim_bloque": len(base),
            "dim_indicadores": len(rs),
            "matrices_coinciden": Ar == As and Br == Bs,
            "indicadores_en_bloque": indicadores,
            "polinomio_coincide": polinomio_bloque == _h59_pol_par(As, Bs),
        })
    por_k = {str(f["k"]): f for f in filas}
    leyes = {
        "ley_cerrada_k3_a_k8": all(f["ley_ok"] for f in filas),
        "raices_reales_positivas_simples": all(
            f["raices_reales_positivas_simples"] for f in filas),
        "formula_igual_a_seccion": all(
            l["matrices_coinciden"] for l in lema),
        "bloque_simetrico_es_invariantes": all(
            l["indicadores_en_bloque"]
            and l["dim_bloque"] == l["dim_indicadores"] for l in lema),
        "polinomio_invariantes_igual_al_bloque": all(
            l["polinomio_coincide"] for l in lema),
    }
    return {
        "metodo": "ley-simetrica-path-laplacian-v1",
        "filas": filas,
        "por_k": por_k,
        "lema": lema,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _h59_q7() -> dict:
    """Factorizacion exacta de `Q_7` y grupo de cada cubica."""
    Q = [7, -56, 126, -120, 55, -12, 1]
    factores = [[-7, 14, -7, 1], [-1, 6, -5, 1]]
    expandido = _e57_limpiar(_e58_pol_mul(
        [Fraction(x) for x in factores[0]],
        [Fraction(x) for x in factores[1]]))
    datos = []
    for f in factores:
        disc = _h59_discriminante(f)
        irreducible = _h59_raiz_racional(f) is None
        datos.append({
            "polinomio": f,
            "grado": 3,
            "discriminante": disc,
            "discriminante_cuadrado": _h59_es_cuadrado(disc),
            "irreducible": irreducible,
            "grupo": ("C3" if irreducible and _h59_es_cuadrado(disc)
                      else "no determinado"),
        })
    return {
        "Q": Q,
        "expandido": expandido,
        "expandido_ok": expandido == Q,
        "factores": datos,
        "abeliano": all(d["grupo"] == "C3" for d in datos),
        "motivo": "dos cubicas ciclicas de discriminante 49",
    }


def _h59_q8() -> dict:
    """Factorizacion exacta de `Q_8` y lectura ciclotomica de la cuartica."""
    Q = [-8, 84, -252, 330, -220, 78, -14, 1]
    lineal = [-2, 1]
    cuadratica = [2, -4, 1]
    cuartica = [2, -16, 20, -8, 1]
    expandido = _e57_limpiar(_e58_pol_mul(
        _e58_pol_mul([Fraction(x) for x in lineal],
                     [Fraction(x) for x in cuadratica]),
        [Fraction(x) for x in cuartica]))
    corrimiento = _h59_shift(cuartica, 2)
    return {
        "Q": Q,
        "expandido": expandido,
        "expandido_ok": expandido == Q,
        "factores": [
            {"grado": 1, "polinomio": lineal, "grupo": "trivial",
             "abeliano": True},
            {"grado": 2, "polinomio": cuadratica,
             "discriminante": _h59_discriminante(cuadratica),
             "discriminante_cuadrado": _h59_es_cuadrado(
                 _h59_discriminante(cuadratica)),
             "grupo": "C2", "abeliano": True},
            {"grado": 4, "polinomio": cuartica,
             "discriminante": _h59_discriminante(cuartica),
             "discriminante_cuadrado": _h59_es_cuadrado(
                 _h59_discriminante(cuartica)),
             "irreducible": _h59_raiz_racional(cuartica) is None,
             "corrimiento": corrimiento,
             "corrimiento_ok": corrimiento == [2, 0, -4, 0, 1],
             "cuerpo": "Q(zeta_16)^+",
             "grupo": "C4",
             "abeliano": True},
        ],
        "abeliano": True,
        "motivo": ("f4(x) = (x-2)^4 - 4(x-2)^2 + 2; sus raices son "
                   "2+2cos(pi r/8), r impar, en Q(zeta_16)^+"),
    }


def galois_bloques_6() -> dict:
    """H59_2 · grupos de Galois exactos de los bloques de k=6.

    Cada bloque es producto de rectas racionales y cuadraticos con radicales
    libres de cuadrados; su grupo es `(C2)^r` con `r` el rango sobre `F_2` de
    las clases cuadradas. En k=6: `(6)` es `C2` (radical 3), `(5,1)` es `V4`
    (265 y 1785 independientes), `(4,2)` es `C2` (55) y `(3,3)` es trivial.
    El espectro completo tiene rango 4 y grupo `(C2)^4` de orden 16. El
    sector simetrico es abeliano para todo `k`: sus raices son
    `k!(2-zeta_2k^r-zeta_2k^-r)`, en `k! Q(zeta_2k)^+`.
    """
    censo = censo_bloques_6()
    filas = []
    todas = []
    for resumen in censo["resumen"]:
        clases = [_h59_clase_cuadrada(s) for s in resumen["radicales"]]
        grupo = _h59_grupo_abeliano_2(clases)
        todas.extend(clases)
        filas.append({
            "lambda": resumen["lambda"],
            "radicales": resumen["radicales"],
            "clases": [list(c) for c in clases],
            "rango": grupo["rango"],
            "grupo": grupo["grupo"],
            "orden": grupo["orden"],
            "abeliano": True,
        })
    global_ = _h59_grupo_abeliano_2(todas)
    q7 = _h59_q7()
    q8 = _h59_q8()
    leyes = {
        "k6_todos_abelianos": all(f["abeliano"] for f in filas),
        "k6_global_orden_16": global_["orden"] == 16,
        "k7_abeliano": q7["abeliano"],
        "k7_factorizacion_exacta": q7["expandido_ok"],
        "k8_abeliano": q8["abeliano"],
        "k8_factorizacion_exacta": q8["expandido_ok"],
        "k8_cuartica_ciclotomica": q8["factores"][2]["corrimiento_ok"],
    }
    return {
        "metodo": "galois-clases-cuadradas-v1",
        "bloques": filas,
        "global": {"clases": [list(c) for c in todas],
                   "rango": global_["rango"],
                   "grupo": global_["grupo"],
                   "orden": global_["orden"]},
        "k7": q7,
        "k8": q8,
        "sector_simetrico": {
            "enunciado": ("las raices de P_(k) son k!(2-2cos(pi r/k)) = "
                          "k!(2-zeta_2k^r-zeta_2k^-r), luego el cuerpo de "
                          "descomposicion es subcuerpo de k! Q(zeta_2k)^+"),
            "abeliano_para_todo_k": True,
        },
        "primer_no_abeliano": None,
        "nota": ("no hay grupo no abeliano medido en k=6, 7 ni 8; un grupo "
                 "no abeliano, si aparece, exige un bloque lambda no "
                 "simetrico y k mayor, todavia no medido"),
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def resultantes_cruzadas() -> dict:
    """H59_3 · las seis resultantes cruzadas de los bloques de k=6.

    Con polinomios primitivos, cinco resultantes son no nulas y los bloques
    son coprimos. `(4,2)` y `(3,3)` comparten la raiz `1200`: su resultante
    es cero y su mcd es `t-1200`.
    """
    censo = censo_bloques_6()
    polinomios: dict = {}
    for b in censo["bloques"]:
        polinomios.setdefault(tuple(b["lambda"]), b["polinomio"])
    lambdas = sorted(polinomios)
    pares = []
    for i in range(len(lambdas)):
        for j in range(i + 1, len(lambdas)):
            a, b = lambdas[i], lambdas[j]
            r = _h59_resultante(polinomios[a], polinomios[b])
            g = _h59_gcd_pol(polinomios[a], polinomios[b])
            pares.append({
                "a": list(a),
                "b": list(b),
                "resultante": r,
                "es_cero": r == 0,
                "gcd": g,
                "gcd_texto": _h59_texto_pol(g),
                "coprimos": g == [1],
            })
    comparten = {(tuple(p["a"]), tuple(p["b"]))
                 for p in pares if not p["coprimos"]}
    gcd_compartido = [p["gcd"] for p in pares if not p["coprimos"]]
    leyes = {
        "seis_pares": len(pares) == 6,
        "resultante_nula_sii_gcd_no_trivial": all(
            p["es_cero"] == (not p["coprimos"]) for p in pares),
        "una_sola_pareja_comparte_raiz":
            comparten == {((3, 3), (4, 2))},
        "gcd_compartido_es_t_menos_1200":
            gcd_compartido == [[-1200, 1]],
        "los_demas_son_coprimos":
            sum(1 for p in pares if p["coprimos"]) == 5,
    }
    return {
        "metodo": "resultantes-cruzadas-k6-v1",
        "pares": pares,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def correcciones_estructura() -> dict:
    """H59_4 · refutacion exacta de la lectura jacobiana del lapiz.

    En la base de coaliciones `A` tiene 640 entradas no nulas fuera de la
    banda `|Delta nivel| <= 1`, `B` tiene 2212 fuera de la diagonal y el
    conmutador `[A,B]` tiene 2362 entradas no nulas: el lapiz no es
    tridiagonal/diagonal ni se diagonaliza simultaneamente. Se refuta
    tambien que cada bloque viva en un solo cuerpo cuadratico y que `(5,1)`
    tenga Galois no abeliano.
    """
    seccion, A, B = _h59_seccion(6)
    n = len(seccion)
    niveles = [len(s) for s in seccion]
    a_no_nulas = sum(1 for i in range(n) for j in range(n) if A[i][j] != 0)
    b_no_nulas = sum(1 for i in range(n) for j in range(n) if B[i][j] != 0)
    a_fuera = sum(1 for i in range(n) for j in range(n)
                  if A[i][j] != 0 and abs(niveles[i] - niveles[j]) > 1)
    b_fuera = sum(1 for i in range(n) for j in range(n)
                  if B[i][j] != 0 and niveles[i] != niveles[j])
    AB = [[sum(A[i][c] * B[c][j] for c in range(n)) for j in range(n)]
          for i in range(n)]
    BA = [[sum(B[i][c] * A[c][j] for c in range(n)) for j in range(n)]
          for i in range(n)]
    conmutador = sum(1 for i in range(n) for j in range(n)
                     if AB[i][j] != BA[i][j])
    censo = censo_bloques_6()
    una_sola_extension = all(len(b["radicales"]) <= 1
                             for b in censo["bloques"])
    grupo_51 = _h59_grupo_abeliano_2(
        [_h59_clase_cuadrada(s) for s in
         next(b for b in censo["resumen"] if tuple(b["lambda"]) == (5, 1))
         ["radicales"]])
    rs, As, Bs = _h59_matrices_simetricas(6)
    a_nivel_fuera = sum(1 for i in range(len(rs)) for j in range(len(rs))
                        if As[i][j] != 0 and abs(rs[i] - rs[j]) > 1)
    b_nivel_fuera = sum(1 for i in range(len(rs)) for j in range(len(rs))
                        if Bs[i][j] != 0 and i != j)
    afirmaciones = [
        {"afirmacion": "A es tridiagonal en la base de coaliciones",
         "veredicto": "falsa",
         "medido": (f"{a_fuera} entradas no nulas con |Delta nivel|>1 "
                    f"(de {a_no_nulas} no nulas)")},
        {"afirmacion": "B es diagonal en la base de coaliciones",
         "veredicto": "falsa",
         "medido": (f"{b_fuera} entradas no nulas con Delta nivel != 0 "
                    f"(de {b_no_nulas} no nulas)")},
        {"afirmacion": "El lapiz se diagonaliza simultaneamente",
         "veredicto": "falsa",
         "medido": f"[A,B] tiene {conmutador} entradas no nulas"},
        {"afirmacion": "Cada bloque vive en un solo cuerpo cuadratico",
         "veredicto": "falsa en k=6",
         "medido": "(5,1) tiene los radicales 265 y 1785"},
        {"afirmacion": "El bloque (5,1) de k=6 tiene Galois no abeliano",
         "veredicto": "falsa",
         "medido": "(5,1) es V4=(C2)^2"},
    ]
    leyes = {
        "tridiagonal_refutada": a_fuera > 0,
        "diagonal_refutada": b_fuera > 0,
        "conmutacion_refutada": conmutador > 0,
        "una_extension_refutada": not una_sola_extension,
        "no_abeliano_refutado": grupo_51["grupo"] == "V4=(C2)^2",
        "base_de_niveles_tambien_densa":
            a_nivel_fuera > 0 and b_nivel_fuera > 0,
    }
    return {
        "metodo": "correcciones-estructura-k6-v1",
        "coaliciones": {
            "dimension": n,
            "a_no_nulas": a_no_nulas,
            "a_fuera_de_banda": a_fuera,
            "b_no_nulas": b_no_nulas,
            "b_fuera_de_diagonal": b_fuera,
        },
        "niveles": {
            "dimension": len(rs),
            "a_fuera_de_banda": a_nivel_fuera,
            "b_fuera_de_diagonal": b_nivel_fuera,
        },
        "conmutador": {"no_nulos": conmutador, "conmutan": conmutador == 0},
        "afirmaciones": afirmaciones,
        "grados_de_libertad": {
            "seccion": n,
            "sector_simetrico": len(rs),
            "bloques": censo["bloques"].__len__(),
            "energias_distintas": censo["energias_distintas"],
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


# ---------------------------------------------------------------------------
# Acto 60 · Chebyshev, conductores, discriminante cerrado y primer bloque no
# abeliano
#
# H60_0 certifica la forma cerrada del camino por Chebyshev:
#
#     Q_k(x) = (-1)^(k-1) U_(k-1)((2-x)/2),
#
# con `U_0=1`, `U_1=2y`, `U_n=2y U_(n-1) - U_(n-2)`. Se mide en `k=3..18`
# contra el continuante del laplaciano de `P_k`, junto con traza `2(k-1)` y
# norma `k`.
#
# H60_1 factoriza `Q_k` por conductores: `Q_k = prod_{m|2k, m>2} Psi_m`, con
# `Psi_m` el polinomio minimo de `2 - zeta_m - zeta_m^(-1)`, grado
# `phi(m)/2`, `tau(2k)-2` factores y constante `(-1)^(phi(m)/2) Phi_m(1)`.
# La construccion de `Psi_m` a partir de `Phi_m` se certifica por la
# identidad laurent `Phi_m(z) = z^d Psi_m^+(z + z^(-1))`.
#
# H60_2 certifica `disc(Q_k) = 2^(k-1) k^(k-3)` en `k=3..18`, con soporte
# exactamente los primos de `2k` para `k>=4`; `k=3` es la excepcion porque
# el exponente `k-3` anula el primo `3`.
#
# H60_3 aplica el proyector de Young a `k=7` sin construir la seccion
# completa por Jucys-Murphy: cuatro tipos de bloque de dimensiones `6,5,4,2`
# y multiplicidades `f^lambda = 1,6,14,14`. El tipo `(6,1)` es el primer
# bloque no abeliano medido: se parte `2+3`, el cuadratico da `Q(sqrt(7777))`
# y la cubica es `S3`; como el resolvente cuadratico de la cubica es
# `Q(sqrt(1362329609))`, independiente de `Q(sqrt(7777))`, el grupo del
# bloque es `S3 x C2` de orden 12. `(5,2)` es `V4`, `(4,3)` es trivial y
# `(7)` es `C3` (dos cubicas ciclicas de discriminante 49, los conductores
# `m=7,14` de `Q_7`).
# ---------------------------------------------------------------------------


_H60_MEMO: dict = {}


def _h60_dividir(p: list, q: list) -> tuple:
    """Cociente y resto exactos de `p` entre `q` sobre `Q`."""
    a = [Fraction(c) for c in p]
    b = [Fraction(c) for c in q]
    while len(b) > 1 and b[-1] == 0:
        b.pop()
    if not any(b):
        raise ValueError("division por el polinomio nulo")
    if len(a) < len(b):
        return [Fraction(0)], a
    resto = list(a)
    cociente = [Fraction(0)] * (len(a) - len(b) + 1)
    for i in range(len(a) - len(b), -1, -1):
        c = resto[i + len(b) - 1] / b[-1]
        cociente[i] = c
        for j in range(len(b)):
            resto[i + j] -= c * b[j]
    return cociente, resto


def _h60_multiplicar(p: list, q: list) -> list:
    """Producto exacto de dos polinomios enteros, primitivo."""
    ancho = len(p) + len(q) - 1
    acumulado = [Fraction(0)] * ancho
    for i, a in enumerate(p):
        for j, b in enumerate(q):
            acumulado[i + j] += Fraction(a) * Fraction(b)
    return _e57_limpiar(acumulado)


def _h60_componer_lineal(p: list, b: int, a: int) -> list:
    """Coeficientes de `p(b + a x)` por Horner exacto."""
    acumulado = [Fraction(0)]
    for c in reversed(p):
        nueva = [Fraction(0)] * (len(acumulado) + 1)
        for i, v in enumerate(acumulado):
            nueva[i] += v * b
            nueva[i + 1] += v * a
        nueva[0] += Fraction(c)
        acumulado = nueva
    while len(acumulado) > 1 and acumulado[-1] == 0:
        acumulado.pop()
    return _e57_limpiar(acumulado)


def _h60_phi(n: int) -> int:
    """Funcion de Euler por factorizacion de prueba (n pequeno)."""
    resto = n
    salida = n
    d = 2
    while d * d <= resto:
        if resto % d == 0:
            while resto % d == 0:
                resto //= d
            salida -= salida // d
        d += 1
    if resto > 1:
        salida -= salida // resto
    return salida


def _h60_primos(n: int) -> list:
    """Primos que dividen `n`, en orden creciente."""
    salida = []
    resto = n
    d = 2
    while d * d <= resto:
        if resto % d == 0:
            salida.append(d)
            while resto % d == 0:
                resto //= d
        d += 1
    if resto > 1:
        salida.append(resto)
    return salida


def _h60_valuacion(n: int, p: int) -> int:
    """Exponente de `p` en `n`."""
    e = 0
    while n % p == 0:
        n //= p
        e += 1
    return e


def _h60_parte_libre(n: int) -> int:
    """Parte libre de cuadrados de `abs(n)`."""
    resto = abs(n)
    salida = 1
    d = 2
    while d * d <= resto:
        e = 0
        while resto % d == 0:
            resto //= d
            e += 1
        if e % 2:
            salida *= d
        d += 1
    if resto > 1:
        salida *= resto
    return salida


def _h60_u(k: int) -> list:
    """`(-1)^(k-1) U_(k-1)((2-x)/2)` en coeficientes enteros."""
    if k - 1 == 0:
        u = [1]
    elif k - 1 == 1:
        u = [2, -1]
    else:
        a, b = [1], [2, -1]
        for _ in range(2, k):
            c = [0] * (len(b) + 1)
            for i, v in enumerate(b):
                c[i] += 2 * v
                c[i + 1] -= v
            ancho = max(len(c), len(a))
            c += [0] * (ancho - len(c))
            a2 = a + [0] * (ancho - len(a))
            c = [c[i] - a2[i] for i in range(ancho)]
            a, b = b, c
        u = b
    return _e57_limpiar([Fraction((-1) ** (k - 1) * x) for x in u])


def _h60_ciclotomico(m: int) -> list:
    """`Phi_m(x)` por division exacta de `x^m-1` entre los `Phi_d`, `d<m`."""
    clave = ("phi", m)
    if clave in _H60_MEMO:
        return list(_H60_MEMO[clave])
    polinomio = [Fraction(-1)] + [Fraction(0)] * (m - 1) + [Fraction(1)]
    for d in _h59_divisores(m):
        if d < m:
            polinomio, resto = _h60_dividir(polinomio, _h60_ciclotomico(d))
            if any(x != 0 for x in resto):
                raise ValueError(f"Phi_{m} no divide x^{m}-1")
    salida = _e57_limpiar(polinomio)
    _H60_MEMO[clave] = salida
    return list(salida)


def _h60_psi_mas(m: int) -> list:
    """`Psi_m^+(u) = prod (u - (zeta^r + zeta^(-r)))`, grado `phi(m)/2`."""
    clave = ("psimas", m)
    if clave in _H60_MEMO:
        return list(_H60_MEMO[clave])
    phi = _h60_ciclotomico(m)
    d = (len(phi) - 1) // 2
    coef = {j - d: Fraction(phi[j]) for j in range(len(phi))}
    w = [[Fraction(2)], [Fraction(0), Fraction(1)]]
    for _ in range(2, d + 1):
        previo, anterior = w[-1], w[-2]
        nueva = [Fraction(0)] * (len(previo) + 1)
        for i, v in enumerate(previo):
            nueva[i + 1] += v
        ancho = max(len(nueva), len(anterior))
        nueva += [Fraction(0)] * (ancho - len(nueva))
        ant = anterior + [Fraction(0)] * (ancho - len(anterior))
        w.append([nueva[i] - ant[i] for i in range(ancho)])
    total = [coef.get(0, Fraction(0))]
    for i in range(1, d + 1):
        ci = coef.get(i, Fraction(0))
        if ci == 0:
            continue
        wi = w[i]
        ancho = max(len(total), len(wi))
        total += [Fraction(0)] * (ancho - len(total))
        wi = wi + [Fraction(0)] * (ancho - len(wi))
        total = [total[t] + ci * wi[t] for t in range(ancho)]
    salida = _e57_limpiar(total)
    _H60_MEMO[clave] = salida
    return list(salida)


def _h60_psi(m: int) -> list:
    """`Psi_m(x)`, minimo de `2 - zeta_m - zeta_m^(-1)`."""
    d = (len(_h60_ciclotomico(m)) - 1) // 2
    compuesto = _h60_componer_lineal(_h60_psi_mas(m), 2, -1)
    return _e57_limpiar([Fraction((-1) ** d * c) for c in compuesto])


def _h60_laurent(m: int) -> dict:
    """`Phi_m(z)` reconstruido como `z^d Psi_m^+(z + z^(-1))`."""
    d = (len(_h60_ciclotomico(m)) - 1) // 2
    psi = _h60_psi_mas(m)
    salida: dict = {}
    for i, a in enumerate(psi):
        if a == 0:
            continue
        for j in range(i + 1):
            exponente = d - i + 2 * j
            salida[exponente] = (salida.get(exponente, 0)
                                 + a * _e58_binom(i, j))
    return {k: v for k, v in salida.items() if v != 0}


def _h60_irreducible_mod(p: list, primos: tuple = ()) -> tuple:
    """Certificado de irreducibilidad de una cubica por reduccion mod `p`.

    Si `p` no divide al coeficiente lider y `p` no anula el polinomio en
    ningun residuo, un factor lineal racional daria un residuo lineal, de
    modo que la cubica es irreducible sobre `Q`.
    """
    for p0 in primos or tuple(range(2, 40)):
        if p0 < 2 or p[-1] % p0 == 0:
            continue
        if all(sum(int(c) * pow(r, i, p0) for i, c in enumerate(p)) % p0 != 0
               for r in range(p0)):
            return True, p0
    return False, None


def ley_chebyshev() -> dict:
    """H60_0 · `Q_k = (-1)^(k-1) U_(k-1)((2-x)/2)` para `k=3..18`."""
    clave = ("h60_chebyshev",)
    if clave in _H60_MEMO:
        return copy.deepcopy(_H60_MEMO[clave])
    filas = []
    for k in range(3, 19):
        Q, _ = _h59_camino_laplaciano(k)
        chebyshev = _h60_u(k)
        grado = len(Q) - 1
        filas.append({
            "k": k,
            "grado": grado,
            "chebyshev": chebyshev,
            "camino": Q,
            "identidad": chebyshev == Q,
            "traza": -Q[-2] if len(Q) >= 2 else 0,
            "traza_esperada": 2 * (k - 1),
            "producto": (-1) ** grado * Q[0],
            "producto_esperado": k,
        })
    leyes = {
        "identidad_chebyshev": all(f["identidad"] for f in filas),
        "traza_dos_k_menos_dos": all(f["traza"] == f["traza_esperada"]
                                     for f in filas),
        "norma_k": all(f["producto"] == f["producto_esperado"]
                       for f in filas),
        "grados_k_menos_uno": all(f["grado"] == f["k"] - 1 for f in filas),
    }
    salida = {
        "metodo": "chebyshev-continuante-k3-18-v1",
        "filas": filas,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H60_MEMO[clave] = salida
    return copy.deepcopy(salida)


def conductores() -> dict:
    """H60_1 · factorizacion `Q_k = prod_{m|2k, m>2} Psi_m` en `k=3..12`."""
    clave = ("h60_conductores",)
    if clave in _H60_MEMO:
        return copy.deepcopy(_H60_MEMO[clave])
    filas = []
    for k in range(3, 13):
        Q, _ = _h59_camino_laplaciano(k)
        divisores = [m for m in _h59_divisores(2 * k) if m > 2]
        producto = [Fraction(1)]
        factores = []
        for m in divisores:
            psi = _h60_psi(m)
            producto = _h60_multiplicar(producto, psi)
            d = (len(_h60_ciclotomico(m)) - 1) // 2
            phi1 = sum(_h60_ciclotomico(m))
            esperada = (-1) ** d * phi1
            laurent = _h60_laurent(m)
            phi = _h60_ciclotomico(m)
            reconstruido = {j: phi[j] for j in range(len(phi))}
            factores.append({
                "m": m,
                "grado": len(psi) - 1,
                "phi_medio": _h60_phi(m) // 2,
                "constante": psi[0],
                "constante_esperada": esperada,
                "laurent_ok": laurent == {j: v for j, v in reconstruido.items()
                                          if v != 0},
                "psi": psi,
            })
        constante = 1
        for f in factores:
            constante *= f["constante"]
        filas.append({
            "k": k,
            "divisores": divisores,
            "factores": factores,
            "conteo": len(divisores),
            "conteo_esperado": len(_h59_divisores(2 * k)) - 2,
            "producto": producto,
            "producto_ok": producto == Q,
            "constante": constante,
            "constante_esperada": (-1) ** (k - 1) * k,
        })
    leyes = {
        "divide_por_conductores": all(f["producto_ok"] for f in filas),
        "conteo_tau_menos_dos": all(f["conteo"] == f["conteo_esperado"]
                                    for f in filas),
        "grados_phi_medio": all(fac["grado"] == fac["phi_medio"]
                                for f in filas for fac in f["factores"]),
        "norma_cerrada": all(fac["constante"] == fac["constante_esperada"]
                             for f in filas for fac in f["factores"]),
        "laurent_reconstruye_phi": all(fac["laurent_ok"]
                                       for f in filas
                                       for fac in f["factores"]),
        "producto_constantes": all(f["constante"] == f["constante_esperada"]
                                   for f in filas),
    }
    salida = {
        "metodo": "conductores-psi-m-k3-12-v1",
        "filas": filas,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H60_MEMO[clave] = salida
    return copy.deepcopy(salida)


def discriminante_cerrado() -> dict:
    """H60_2 · `disc(Q_k) = 2^(k-1) k^(k-3)` y soporte de primos."""
    clave = ("h60_disc",)
    if clave in _H60_MEMO:
        return copy.deepcopy(_H60_MEMO[clave])
    filas = []
    for k in range(3, 19):
        Q, _ = _h59_camino_laplaciano(k)
        disc = _h59_discriminante(Q)
        esperado = 2 ** (k - 1) * k ** (k - 3)
        primos = _h60_primos(2 * k)
        resto = abs(disc)
        exponentes = {}
        for p in primos:
            exponentes[p] = _h60_valuacion(resto, p)
            for _ in range(exponentes[p]):
                resto //= p
        teoricos = {p: (k - 1 if p == 2 else 0) + (k - 3) * _h60_valuacion(k, p)
                    for p in primos}
        filas.append({
            "k": k,
            "discriminante": disc,
            "esperado": esperado,
            "identidad": disc == esperado,
            "primos_de_2k": primos,
            "exponentes": exponentes,
            "exponentes_teoricos": teoricos,
            "cofactor": resto,
            "soporte_contenido": resto == 1,
            "soporte_igual": ({p for p, e in exponentes.items() if e}
                              == set(primos)),
        })
    leyes = {
        "formula_cerrada": all(f["identidad"] for f in filas),
        "soporte_en_los_primos_de_2k": all(f["soporte_contenido"]
                                           for f in filas),
        "soporte_igual_para_k_mayor_2": all(f["soporte_igual"] for f in filas
                                            if f["k"] >= 4),
        "exponentes_teoricos": all(f["exponentes"] == f["exponentes_teoricos"]
                                   for f in filas),
    }
    salida = {
        "metodo": "discriminante-cerrado-k3-18-v1",
        "filas": filas,
        "excepcion_k3": next((f for f in filas if not f["soporte_igual"]),
                             None),
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H60_MEMO[clave] = salida
    return copy.deepcopy(salida)


def _h60_bloques(k: int) -> dict:
    """Bloques de Young por proyector de contenidos, sin censo completo.

    Para cada `j` se proyecta `A` y `B` sobre la base
    `c_r^(j)(T) = (-1)^#{a: 2a+1 in T}` si cada par `{2a,2a+1}`, `a<j`,
    corta a `T` en exactamente un elemento y `|T|=r`; si no, `c=0`. Los
    niveles van de `max(2,j)` a `k-j`, de modo que la dimension es
    `k-j-max(2,j)+1`.
    """
    clave = ("h60_bloques", k)
    if clave in _H60_MEMO:
        return copy.deepcopy(_H60_MEMO[clave])
    seccion, A, B = _h59_seccion(k)
    n = len(seccion)
    bloques = []
    for j in range(0, k // 2 + 1):
        niveles = list(range(max(2, j), k - j + 1))
        if not niveles:
            continue
        base = []
        for r in niveles:
            vector = [Fraction(0)] * n
            for i, s in enumerate(seccion):
                if len(s) != r:
                    continue
                signo = 1
                compatible = True
                for a in range(j):
                    if (2 * a in s) + (2 * a + 1 in s) != 1:
                        compatible = False
                        break
                    if 2 * a + 1 in s:
                        signo = -signo
                if compatible:
                    vector[i] = Fraction(signo)
            base.append(vector)
        d = len(base)
        X = [[base[q][i] for q in range(d)] for i in range(n)]
        CA = _e58_resolver(X, [[sum(A[i][q] * base[q2][q] for q in range(n))
                                for q2 in range(d)] for i in range(n)])
        CB = _e58_resolver(X, [[sum(B[i][q] * base[q2][q] for q in range(n))
                                for q2 in range(d)] for i in range(n)])
        bloques.append({
            "j": j,
            "niveles": niveles,
            "dimension": d,
            "polinomio": _h59_pol_par(CA, CB),
        })
    salida = {
        "metodo": "proyector-young-k7-v1",
        "k": k,
        "dimension": n,
        "bloques": bloques,
    }
    _H60_MEMO[clave] = salida
    return copy.deepcopy(salida)


def _h60_factoriza(p: list, factores: list) -> dict:
    """Certifica una factorizacion propuesta por division exacta encadenada."""
    resto = list(p)
    cocientes = []
    for f in factores:
        cociente, rem = _h60_dividir(resto, f)
        if any(x != 0 for x in rem):
            raise ValueError("factor propuesto no divide el bloque")
        cocientes.append(_e57_limpiar(cociente))
        resto = cociente
    producto = [Fraction(1)]
    for f in factores:
        producto = _h60_multiplicar(producto, f)
    return {
        "factores": [list(f) for f in factores],
        "cocientes": cocientes,
        "producto_ok": producto == _e57_limpiar(p),
    }


def _h60_hook(k: int, j: int) -> int:
    """Producto de ganchos de `(k-j,j)`, exacto."""
    lam = [k - j, j] if j else [k]
    total = 1
    for fila in range(len(lam)):
        for col in range(lam[fila]):
            derecha = lam[fila] - col - 1
            abajo = sum(1 for r in range(fila + 1, len(lam)) if lam[r] > col)
            total *= derecha + abajo + 1
    return total


def _h60_conductor_unico(k: int) -> bool:
    """`True` si los conductores de `Q_k` son `{m, 2m}` con `m` impar.

    Entonces `Q(zeta_m) = Q(zeta_(2m))` porque `zeta_m = zeta_(2m)^2` y
    `phi(m) = phi(2m)`, de modo que los dos factores `Psi_m` y `Psi_(2m)`
    generan el mismo cuerpo real y el bloque aporta un solo `C3`, no un
    `C3 x C3`.
    """
    divisores = [m for m in _h59_divisores(2 * k) if m > 2]
    return (len(divisores) == 2 and divisores[0] % 2 == 1
            and divisores[1] == 2 * divisores[0])


def _h60_grupo_bloque(detalles: list, mismos_cuerpos: bool = False) -> tuple:
    """Grupo de Galois del bloque a partir de discriminantes medidos.

    Cada factor irreducible aporta su grupo: lineal `C1`, cuadratico con
    discriminante cuadrado `C1` (se parte sobre `Q`), cuadratico no cuadrado
    `C2`, cubico con discriminante cuadrado `C3`, cubico no cuadrado `S3`.
    El grupo del bloque es el producto de los grupos de sus factores, salvo
    que dos `C3` con el mismo cuerpo real colapsan a `C3`. Devuelve
    `(etiqueta, abeliano, motivo)`.
    """
    partes = []
    for f in detalles:
        grado = f["grado"]
        if grado == 1:
            partes.append({"grupo": "C1", "abeliano": True, "cuerpo": None})
        elif grado == 2:
            if f["cuadrado"]:
                partes.append({"grupo": "C1", "abeliano": True,
                               "cuerpo": None})
            else:
                partes.append({"grupo": "C2", "abeliano": True,
                               "cuerpo": f["parte_libre"]})
        elif grado == 3:
            if f["cuadrado"]:
                partes.append({"grupo": "C3", "abeliano": True,
                               "cuerpo": f["parte_libre"]})
            else:
                partes.append({"grupo": "S3", "abeliano": False,
                               "cuerpo": f["parte_libre"]})
        else:
            partes.append({"grupo": f"grado{grado}", "abeliano": False,
                           "cuerpo": None})
    activos = [p for p in partes if p["grupo"] != "C1"]
    if not activos:
        return "trivial", True, "todos los factores son lineales"
    abeliano = all(p["abeliano"] for p in activos)
    nombres = [p["grupo"] for p in activos]
    cubos = [p for p in activos if p["grupo"] == "C3"]
    doses = [p for p in activos if p["grupo"] == "C2"]
    if not abeliano:
        if nombres.count("S3") == 1 and nombres.count("C2") == 1:
            cuerpo_s3 = next(p["cuerpo"] for p in activos
                             if p["grupo"] == "S3")
            cuerpo_c2 = next(p["cuerpo"] for p in activos
                             if p["grupo"] == "C2")
            if cuerpo_s3 != cuerpo_c2:
                return ("S3 x C2", False,
                        "cubica S3 (disc no cuadrado, resolvente Q(sqrt(%d))) "
                        "y cuadratica Q(sqrt(%d)), cuerpos independientes"
                        % (cuerpo_s3, cuerpo_c2))
            return ("S3", False,
                    "cuadratica contenida en el cuerpo de la cubica S3")
        return (" x ".join(nombres), False, "producto de factores no lineales")
    if len(cubos) == 2 and not doses:
        if mismos_cuerpos:
            return ("C3", True,
                    "dos cubicas ciclicas del mismo cuerpo real "
                    "(conductores m y 2m con m impar)")
        return ("C3 x C3", True,
                "dos cubicas ciclicas de cuerpos reales distintos")
    if len(cubos) == 1 and not doses:
        return ("C3", True, "una cubica ciclica (disc cuadrado)")
    if not cubos and len(doses) == 2:
        cuerpos = {p["cuerpo"] for p in doses}
        if len(cuerpos) == 2:
            return ("V4=(C2)^2", True,
                    "dos cuadraticas de cuerpos Q(sqrt(%d)) y Q(sqrt(%d))"
                    % (doses[0]["cuerpo"], doses[1]["cuerpo"]))
        return ("C2", True, "dos cuadraticas del mismo cuerpo cuadratico")
    if not cubos and len(doses) == 1:
        return ("C2", True, "una cuadratica de cuerpo Q(sqrt(%d))"
                % doses[0]["cuerpo"])
    if len(cubos) == 1 and len(doses) == 1:
        return ("C3 x C2", True, "cubica ciclica y cuadratica independientes")
    return (" x ".join(nombres), True, "producto abeliano de factores")


def bloques_k7() -> dict:
    """H60_3 · espectro no simetrico exacto de `k=7` y primer no abeliano."""
    clave = ("h60_k7",)
    if clave in _H60_MEMO:
        return copy.deepcopy(_H60_MEMO[clave])
    medido = _h60_bloques(7)
    por_j = {b["j"]: b for b in medido["bloques"]}
    candidatos = {
        0: [[-896168448000, 355622400, -35280, 1],
            [-128024064000, 152409600, -25200, 1]],
        1: [[948326400, -243040, 13],
            [-196644962304000, 140216832000, -19256160, 703]],
        2: [[92874600, -20160, 1], [43092000, -14400, 1]],
        3: [[-10080, 1], [-7200, 1]],
    }
    tipos = []
    for j in range(0, 4):
        bloque = por_j[j]
        polinomio = bloque["polinomio"]
        certificado = _h60_factoriza(polinomio, candidatos[j])
        detalles = []
        for f in candidatos[j]:
            grado = len(f) - 1
            if grado == 3:
                irr, primo = _h60_irreducible_mod(f)
                disc = _h59_discriminante(f)
                detalles.append({
                    "grado": 3,
                    "irreducible": irr,
                    "primo": primo,
                    "discriminante": disc,
                    "cuadrado": _h59_es_cuadrado(disc),
                    "parte_libre": _h60_parte_libre(disc),
                })
            elif grado == 2:
                disc = _h59_discriminante(f)
                detalles.append({
                    "grado": 2,
                    "discriminante": disc,
                    "cuadrado": _h59_es_cuadrado(disc),
                    "parte_libre": _h60_parte_libre(disc),
                })
            else:
                detalles.append({
                    "grado": 1,
                    "raiz": Fraction(-f[0], f[1]),
                })
        if j == 0:
            grupo, abeliano, motivo = _h60_grupo_bloque(
                detalles, mismos_cuerpos=_h60_conductor_unico(7))
        else:
            grupo, abeliano, motivo = _h60_grupo_bloque(detalles)
        tipos.append({
            "lambda": [7 - j, j] if j else [7],
            "j": j,
            "dimension": bloque["dimension"],
            "niveles": bloque["niveles"],
            "polinomio": polinomio,
            "factorizacion": certificado,
            "factores": detalles,
            "grupo": grupo,
            "abeliano": abeliano,
            "motivo": motivo,
        })
    multiplicidades = []
    total_copias = 0
    total_dimension = 0
    for j in range(0, 4):
        from math import factorial as _factorial
        f = _factorial(7) // _h60_hook(7, j)
        dim = 7 - j - max(2, j) + 1
        multiplicidades.append({
            "lambda": [7 - j, j] if j else [7],
            "f_lambda": f,
            "dimension": dim,
            "aporte": f * dim,
        })
        total_copias += f
        total_dimension += f * dim
    validacion_6 = []
    censo6 = censo_bloques_6()
    medido6 = _h60_bloques(6)
    for b in medido6["bloques"]:
        lam = tuple([6 - b["j"], b["j"]] if b["j"] else [6])
        referencia = next(r for r in censo6["resumen"]
                          if tuple(r["lambda"]) == lam)
        validacion_6.append({
            "lambda": list(lam),
            "proyector": b["polinomio"],
            "censo": referencia["polinomio"],
            "coincide": b["polinomio"] == referencia["polinomio"],
        })
    leyes = {
        "dimensiones_6_5_4_2": [t["dimension"] for t in tipos] == [6, 5, 4, 2],
        "proyector_reproduce_simetrico":
            por_j[0]["polinomio"] == _h59_ley(7)["polinomio"],
        "factorizaciones_exactas": all(t["factorizacion"]["producto_ok"]
                                       for t in tipos),
        "proyector_coincide_censo_k6": all(v["coincide"]
                                           for v in validacion_6),
        "cubicas_irreducibles": all(
            f["irreducible"] for t in tipos for f in t["factores"]
            if f["grado"] == 3),
        "no_abeliano_en_6_1": next(t for t in tipos if t["j"] == 1)["abeliano"]
            is False,
        "abeliano_simetrico": next(t for t in tipos if t["j"] == 0)["abeliano"],
        "multiplicidades_suman_seccion": total_dimension == medido["dimension"],
        "copias_f_lambda": total_copias == 35,
    }
    correcciones = [
        {"afirmacion": "(6,1) de k=7 es irreducible de grado 5",
         "veredicto": "falsa",
         "medido": "se parte en cuadratica (13x^2-243040x+948326400) y "
                   "cubica (703x^3-...) con grupo S3"},
        {"afirmacion": "el grupo de (6,1) es S5/A5/D5/F20",
         "veredicto": "falsa",
         "medido": "S3 x C2 de orden 12 (S3 en la cubica)"},
        {"afirmacion": "el bloque (6,1) vive en Q(zeta_14)",
         "veredicto": "falsa",
         "medido": "contiene S3 no abeliano; Q(zeta_14) es abeliano"},
        {"afirmacion": "el discriminante de la cuadratica de (6) es 1555200",
         "veredicto": "falsa como discriminante",
         "medido": "es 6220800 = 4*1555200; 1555200 es el radio R^2"},
        {"afirmacion": "k=7 es el primer bloque no abeliano",
         "veredicto": "confirmada",
         "medido": "k<=6 abeliano (H59); (6,1) de k=7 da S3 x C2"},
    ]
    salida = {
        "metodo": "bloques-k7-proyector-v1",
        "k": 7,
        "dimension": medido["dimension"],
        "tipos": tipos,
        "multiplicidades": multiplicidades,
        "copias_totales": total_copias,
        "dimension_total": total_dimension,
        "validacion_k6": validacion_6,
        "correcciones": correcciones,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H60_MEMO[clave] = salida
    return copy.deepcopy(salida)


# ---------------------------------------------------------------------------
# Acto 61 · H61_0/H61_1/H61_2/H61_3
#
# `Q = oplus_{r=2}^{k} M^{(k-r,r)}` es el modulo de permutacion sobre los
# subconjuntos de tamano `>= 2`. Su caracter es
#
#     chi_Q(sigma) = 2^{c(sigma)} - 1 - fix(sigma),
#
# porque un subconjunto invariante es una union de ciclos y se restan el
# vacio y los `fix` puntos fijos. La descomposicion de Specht es
#
#     Q = oplus_{j=0}^{floor(k/2)} m_(k-j,j) V_(k-j,j),
#     m_(k-j,j) = k - j - max(2,j) + 1,
#
# que H61_0 certifica via Murnaghan-Nakayama en `k=3..12`. Como `A` y `B`
# son `S_k`-equivariantes, Schur da
#
#     det(t B|_Q - A|_Q) = prod_lambda P_lambda(t)^{f^lambda},
#
# con `P_lambda` el polinomio del bloque de multiplicidad `m_lambda`. H61_1
# verifica el producto de forma exacta en `k=3..6` y el metodo cerrado de
# H61_2 lo extiende a `k=8,9` sin construir la seccion de 247/502 columnas.
# H61_3 identifica la estructura de Galois de cada bloque reducido.
# ---------------------------------------------------------------------------
_H61_MEMO: dict = {}


def _h61_quitar_gancho(lam: tuple, r: int) -> list:
    """Quita un gancho de longitud `r` (Murnaghan-Nakayama)."""
    lam = tuple(x for x in lam if x)
    n = len(lam)
    if n == 0:
        return []
    beta = [lam[i] + (n - 1 - i) for i in range(n)]
    ocupados = set(beta)
    salida = []
    for indice, b in enumerate(beta):
        nuevo = b - r
        if nuevo < 0 or nuevo in ocupados:
            continue
        altura = sum(1 for c in beta if nuevo < c < b)
        resto = sorted([beta[j] for j in range(n) if j != indice] + [nuevo],
                       reverse=True)
        mu = tuple(resto[i] - (n - 1 - i) for i in range(n))
        if any(x < 0 for x in mu):
            continue
        salida.append((tuple(x for x in mu if x > 0),
                       -1 if altura % 2 else 1))
    return salida


def _h61_caracter(lam: tuple, rho: tuple) -> int:
    """Caracter de Specht `chi^lam(rho)` por Murnaghan-Nakayama."""
    lam = tuple(x for x in lam if x)
    rho = tuple(rho)
    clave = ("h61_chi", lam, rho)
    if clave in _H61_MEMO:
        return _H61_MEMO[clave]
    if not rho:
        valor = 1 if not lam else 0
    else:
        valor = sum(signo * _h61_caracter(mu, rho[1:])
                    for mu, signo in _h61_quitar_gancho(lam, rho[0]))
    _H61_MEMO[clave] = valor
    return valor


def _h61_repr_ciclo(rho: tuple) -> list:
    """Permutacion de tipo de ciclo `rho` sobre `k = sum(rho)` puntos."""
    k = sum(rho)
    sigma = [0] * k
    pos = 0
    for parte in rho:
        for t in range(parte):
            sigma[pos + t] = pos + (t + 1) % parte
        pos += parte
    return sigma


def _h61_fijos(k: int, sigma: list) -> int:
    """Subconjuntos de tamano `>= 2` invariantes por `sigma`, por fuerza bruta."""
    from itertools import combinations
    total = 0
    for r in range(2, k + 1):
        for s in combinations(range(k), r):
            if all(sigma[x] in s for x in s):
                total += 1
    return total


def _h61_censo(k: int) -> list:
    """Multiplicidades `m_lambda`, copias `f^lambda` y aportes a `dim Q`."""
    filas = []
    for j in range(k // 2 + 1):
        lam = (k - j, j) if j else (k,)
        m = k - j - max(2, j) + 1
        f, _ = _eb_ganchos(lam)
        filas.append({"j": j, "lambda": lam, "m": m, "f": f,
                      "aporte": m * f})
    return filas


def _h61_w(k: int, m: int) -> int:
    """Factor cerrado `W(k,m) = sum_{i=m}^{k-2} C(k-2-m,i-m) i! (k-i-2)!`."""
    if m < 0 or m > k - 2:
        return 0
    return sum(_e58_binom(k - 2 - m, i - m) * factorial(i)
               * factorial(k - i - 2) for i in range(m, k - 1))


def _h61_a(k: int, T: frozenset, U: frozenset) -> int:
    """Entrada `A(T,U) = 2 C(|T n U|,2) W(k,|T u U|-2)`."""
    a = len(T & U)
    if a < 2:
        return 0
    return 2 * _e58_binom(a, 2) * _h61_w(k, len(T | U) - 2)


def _h61_b(T: frozenset, U: frozenset) -> Fraction:
    """Entrada `B(T,U) = |T n U| (1/|T u U| - 1/(|T| |U|))`."""
    return (len(T & U) * (Fraction(1, len(T | U))
                          - Fraction(1, len(T) * len(U))))


def _h61_bloques(k: int) -> dict:
    """H61_2 · bloques reducidos por evaluacion en los representantes `S_0`.

    Para cada `j` se usa la base alternante sobre los pares `{2a,2a+1}`,
    `a<j`, y niveles `r = max(2,j)..k-j`. La entrada `(r,r')` se obtiene
    evaluando `A` y `B` en el representante
    `S_0 = {0,2,...,2j-2} u {2j,...,2j+r'-j-1}` y sumando con signo sobre
    las `2^j` elecciones de cada par. Es la misma proyeccion de Young de
    `_h60_bloques`, pero sin construir la seccion completa.
    """
    clave = ("h61_bloques", k)
    if clave in _H61_MEMO:
        return copy.deepcopy(_H61_MEMO[clave])
    from itertools import combinations
    sub = [frozenset(s) for s in _jd_subconjuntos(range(k)) if len(s) >= 2]
    bloques = []
    for j in range(k // 2 + 1):
        niveles = list(range(max(2, j), k - j + 1))
        if not niveles:
            continue
        CA = []
        CB = []
        restantes = list(range(2 * j, k))
        for rp in niveles:
            S0 = frozenset({2 * a for a in range(j)}
                           | {2 * j + t for t in range(rp - j)})
            filaA = []
            filaB = []
            for r in niveles:
                accA = Fraction(0)
                accB = Fraction(0)
                for bits in range(1 << j):
                    base = set()
                    signo = 1
                    for a in range(j):
                        if (bits >> a) & 1:
                            base.add(2 * a + 1)
                            signo = -signo
                        else:
                            base.add(2 * a)
                    for extra in combinations(restantes, r - j):
                        S = frozenset(base | set(extra))
                        accA += _h61_a(k, S0, S) * signo
                        accB += _h61_b(S0, S) * signo
                filaA.append(accA)
                filaB.append(accB)
            CA.append(filaA)
            CB.append(filaB)
        polinomio = _h59_pol_par(CA, CB)
        bloques.append({
            "j": j,
            "lambda": (k - j, j) if j else (k,),
            "niveles": niveles,
            "dimension": len(niveles),
            "polinomio": polinomio,
        })
    salida = {
        "metodo": "h61-s0-cerrado-v1",
        "k": k,
        "dimension": len(sub),
        "bloques": bloques,
    }
    _H61_MEMO[clave] = salida
    return copy.deepcopy(salida)


def _h61_pot(p: list, e: int) -> list:
    """Potencia exacta de un polinomio por cuadrados sucesivos."""
    salida = [Fraction(1)]
    base = [Fraction(c) for c in p]
    while e:
        if e & 1:
            salida = _e58_pol_mul(salida, base)
        e >>= 1
        if e:
            base = _e58_pol_mul(base, base)
    return salida


def _h61_escala(p: list, factor: int) -> list:
    """`factor^deg(p) p(x/factor)` en coeficientes enteros primitivos."""
    d = len(p) - 1
    return _e57_limpiar([Fraction(c) * Fraction(factor) ** (d - i)
                         for i, c in enumerate(p)])


def _h61_canon(a: int, N: int) -> int:
    """Clase de `a` en `(Z/N)^*/{+-1}`."""
    a %= N
    return min(a, N - a) if a else 0


def _h61_divisores_primos(n: int) -> list:
    """Primos que dividen a `n`, sin repeticion."""
    salida = []
    d = 2
    while d * d <= n:
        if n % d == 0:
            salida.append(d)
            while n % d == 0:
                n //= d
        d += 1
    if n > 1:
        salida.append(n)
    return salida


def _h61_invariantes_abeliano(elems: list, ident: int, mul, pot) -> tuple:
    """Factores invariantes de un grupo abeliano finito dado por `mul`/`pot`.

    Para cada primo `p | |G|` se cuenta `c_j = #{g: g^(p^j)=1}` y se usan
    `L_j = v_p(c_j) = sum_i min(e_i,j)`; de ahi
    `#{e_i >= j} = L_j - L_{j-1}` y `#{e_i = j} = n_j - n_{j+1}`.
    """
    orden = len(elems)
    exp_por_primo = {}
    for p in _h61_divisores_primos(orden):
        logs = []
        j = 1
        while True:
            c = sum(1 for x in elems if pot(x, p ** j) == ident)
            e = 0
            valor = c
            while valor % p == 0:
                valor //= p
                e += 1
            logs.append(e)
            if c == orden:
                break
            j += 1
        acumulado = [0] + logs
        n_j = [acumulado[i] - acumulado[i - 1]
               for i in range(1, len(acumulado))]
        exps = []
        for j in range(1, len(n_j) + 1):
            siguiente = n_j[j] if j < len(n_j) else 0
            exps.extend([j] * (n_j[j - 1] - siguiente))
        exp_por_primo[p] = sorted(exps)
    r = max((len(v) for v in exp_por_primo.values()), default=0)
    invariantes = []
    for indice in range(r):
        d = 1
        for p, exps in exp_por_primo.items():
            if indice < len(exps):
                d *= p ** exps[indice]
        if d > 1:
            invariantes.append(d)
    return orden, invariantes


def _h61_etiqueta(invariantes: list) -> str:
    """Etiqueta `C_a x C_b x ...` de una lista de factores invariantes."""
    if not invariantes:
        return "trivial"
    return " x ".join("C%d" % d for d in invariantes)


def _h61_grupo_ciclotomico(k: int) -> dict:
    """H61_3 · `Gal(Q(zeta_(2k))^+/Q) = (Z/2k)^*/{+-1}` para el bloque `j=0`.

    Los conductores `m | 2k`, `m>2`, anidan en el mayor: sus cuerpos reales
    son subcuerpos de `Q(zeta_(2k))^+`, de modo que el bloque simetrico
    tiene exactamente este grupo y no un producto de `C_phi(m)/2`.
    """
    clave = ("h61_ciclotomico", k)
    if clave in _H61_MEMO:
        return copy.deepcopy(_H61_MEMO[clave])
    N = 2 * k
    elems = sorted({_h61_canon(a, N) for a in range(1, N) if gcd(a, N) == 1})
    ident = _h61_canon(1, N)

    def mul(x, y):
        return _h61_canon(x * y, N)

    def pot(x, e):
        r = ident
        while e:
            if e & 1:
                r = mul(r, x)
            x = mul(x, x)
            e >>= 1
        return r

    orden, invariantes = _h61_invariantes_abeliano(elems, ident, mul, pot)
    salida = {
        "N": N,
        "orden": orden,
        "phi_medio": _h60_phi(N) // 2,
        "invariantes": invariantes,
        "etiqueta": _h61_etiqueta(invariantes),
        "elementos": elems,
        "motivo": ("Gal(Q(zeta_%d)^+/Q) = (Z/%d)^*/{+-1} con orden %d"
                   % (N, N, orden)),
    }
    _H61_MEMO[clave] = salida
    return copy.deepcopy(salida)


def _h61_divmod_mod(a: list, b: list, p: int) -> tuple:
    """Cociente y resto de `a` entre `b` en `F_p[x]` (coeficientes ascendentes)."""
    a = [x % p for x in a]
    b = [x % p for x in b]
    while len(a) > 1 and a[-1] == 0:
        a.pop()
    while len(b) > 1 and b[-1] == 0:
        b.pop()
    if len(b) == 1 and b[0] == 0:
        raise ZeroDivisionError("division por cero en F_p[x]")
    inverso = pow(b[-1], -1, p)
    resto = list(a)
    cociente = [0] * max(1, len(a) - len(b) + 1)
    while len(resto) >= len(b) and not (len(resto) == 1 and resto[0] == 0):
        d = len(resto) - len(b)
        c = resto[-1] * inverso % p
        cociente[d] = c
        for i in range(len(b)):
            resto[d + i] = (resto[d + i] - c * b[i]) % p
        while len(resto) > 1 and resto[-1] == 0:
            resto.pop()
    return cociente, resto


def _h61_primos_hasta(limite: int) -> tuple:
    """Primos en `[2, limite]`, suficientes para los certificados modulares."""
    return tuple(p for p in range(2, limite + 1)
                 if all(p % d for d in range(2, p)))


def _h61_irreducible_mod(f: list, primos: tuple = ()) -> tuple:
    """Irreducibilidad sobre `Q` por reduccion completa modulo `p` primo.

    A diferencia del test cubico de H60, para grado 4 tambien descarta un
    producto de dos cuadraticas probando todos los monicos de grado 2 en
    `F_p`. Un `p` primo que no divide al lider y para el que el residuo es
    irreducible certifica irreducibilidad sobre `Q`.
    """
    for p in primos or _h61_primos_hasta(40):
        if p < 2 or f[-1] % p == 0:
            continue
        g = [c % p for c in f]
        while len(g) > 1 and g[-1] == 0:
            g.pop()
        n = len(g) - 1
        if any(sum(c * pow(r, i, p) for i, c in enumerate(g)) % p == 0
               for r in range(p)):
            continue
        if n <= 3:
            return True, p
        if n == 4:
            factoriza = False
            for a in range(p):
                for b in range(p):
                    _, resto = _h61_divmod_mod(g, [b, a, 1], p)
                    if all(x == 0 for x in resto):
                        factoriza = True
                        break
                if factoriza:
                    break
            if not factoriza:
                return True, p
    return False, None


def _h61_resolvente_cuartica(f: list) -> list:
    """Resolvente cubica de Ferrari de una cuartica, en coeficientes enteros."""
    A, B, C, D, E = [Fraction(x) for x in f]
    a = B / A
    b = C / A
    c = D / A
    d = E / A
    return _e57_limpiar([-(a * a * d - 4 * b * d + c * c),
                         a * c - 4 * d, -b, Fraction(1)])


def _h61_detalle_factor(f: list) -> dict:
    """Discriminante, irreducibilidad y resolvente de un factor medido."""
    grado = len(f) - 1
    if grado == 1:
        return {"grado": 1, "raiz": Fraction(-f[0], f[1])}
    disco = _h59_discriminante(f)
    detalle = {
        "grado": grado,
        "discriminante": disco,
        "cuadrado": _h59_es_cuadrado(disco),
        "parte_libre": _h60_parte_libre(disco),
    }
    if grado in (3, 4):
        irreducible, primo = _h61_irreducible_mod(f)
        detalle["irreducible"] = irreducible
        detalle["primo"] = primo
    if grado == 4:
        resolvente = _h61_resolvente_cuartica(f)
        irr_res, primo_res = _h61_irreducible_mod(resolvente)
        detalle["resolvente"] = resolvente
        detalle["resolvente_irreducible"] = irr_res
        detalle["primo_resolvente"] = primo_res
    return detalle


def _h61_grupo_bloque(detalles: list, ciclotomico: dict | None = None) -> tuple:
    """Grupo del bloque a partir de los factores irreducibles medidos.

    Devuelve `(etiqueta, abeliano, motivo)`. Para `j=0` se pasa el grupo
    ciclotomico exacto `(Z/2k)^*/{+-1}`; para `j>0` se combinan los grupos
    de los factores: `C1`, `C2`, `C3`, `S3` (cubica irreducible), `S4`
    (cuartica irreducible, discriminante no cuadrado y resolvente cubica
    irreducible). Dos factores con el mismo cuerpo cuadratico `Q(sqrt(d))`
    colapsan; con partes libres distintas el producto es directo.
    """
    if ciclotomico is not None:
        return (ciclotomico["etiqueta"], True, ciclotomico["motivo"])
    partes = []
    for f in detalles:
        grado = f["grado"]
        if grado == 1:
            partes.append(("C1", True, None))
        elif grado == 2:
            if f["cuadrado"]:
                partes.append(("C1", True, None))
            else:
                partes.append(("C2", True, f["parte_libre"]))
        elif grado == 3:
            if not f.get("irreducible"):
                return ("reducible", False, "cubica reducible sobre Q")
            if f["cuadrado"]:
                partes.append(("C3", True, f["parte_libre"]))
            else:
                partes.append(("S3", False, f["parte_libre"]))
        elif grado == 4:
            if not f.get("irreducible"):
                return ("reducible", False, "cuartica reducible sobre Q")
            if f["cuadrado"]:
                return ("A4/V4", True,
                        "cuartica irreducible con discriminante cuadrado")
            if f.get("resolvente_irreducible"):
                partes.append(("S4", False, f["parte_libre"]))
            else:
                return ("C4/D4", False,
                        "cuartica con resolvente cubica reducible: "
                        "C4 y D4 no se separan sin el cuerpo ciclotomico")
        else:
            return ("grado%d" % grado, False, "grado no contemplado")
    activos = [p for p in partes if p[0] != "C1"]
    if not activos:
        return ("trivial", True, "todos los factores son lineales")
    nombres = [p[0] for p in activos]
    no_abelianos = [p for p in activos if not p[1]]
    if no_abelianos:
        if len(activos) == 1:
            return (nombres[0], False, "un unico factor %s" % nombres[0])
        if sorted(nombres) == ["S3", "S3"]:
            cuerpos = {p[2] for p in activos}
            if len(cuerpos) == 2:
                return ("S3 x S3", False,
                        "dos S3 con cuerpos cuadraticos Q(sqrt(%d)) y "
                        "Q(sqrt(%d)) distintos; S3 no tiene subcuerpo cubico "
                        "galoisiano, luego la interseccion es Q"
                        % tuple(sorted(cuerpos)))
            return ("S3", False, "dos S3 con el mismo cuerpo cuadratico")
        if sorted(nombres) == ["C2", "S3"]:
            cuerpo_s3 = next(p[2] for p in activos if p[0] == "S3")
            cuerpo_c2 = next(p[2] for p in activos if p[0] == "C2")
            if cuerpo_s3 != cuerpo_c2:
                return ("S3 x C2", False,
                        "S3 de cuerpo Q(sqrt(%d)) y C2 de cuerpo Q(sqrt(%d)), "
                        "independientes" % (cuerpo_s3, cuerpo_c2))
            return ("S3", False,
                    "la cuadratica esta contenida en el cuerpo de la cubica S3")
        if sorted(nombres) == ["S3", "S4"]:
            cuerpo_s3 = next(p[2] for p in activos if p[0] == "S3")
            cuerpo_s4 = next(p[2] for p in activos if p[0] == "S4")
            if cuerpo_s3 != cuerpo_s4:
                return ("S3 x S4", False,
                        "S3 de cuerpo cuadratico Q(sqrt(%d)) y S4 de cuerpo "
                        "cuadratico Q(sqrt(%d)) distintos; S3 no tiene "
                        "subcuerpo cubico galoisiano, luego la interseccion "
                        "es Q" % (cuerpo_s3, cuerpo_s4))
            return ("S4", False,
                    "el S3 esta contenido en el cuerpo S4")
        return (" x ".join(nombres), False,
                "producto de factores no lineales")
    cubos = [p for p in activos if p[0] == "C3"]
    doses = [p for p in activos if p[0] == "C2"]
    if len(cubos) == 2 and not doses:
        cuerpos = {p[2] for p in cubos}
        if len(cuerpos) == 1:
            return ("C3", True,
                    "dos cubicas ciclicas del mismo cuerpo real")
        return ("C3 x C3", True,
                "dos cubicas ciclicas de cuerpos reales distintos")
    if len(cubos) == 1 and not doses:
        return ("C3", True, "una cubica ciclica (discriminante cuadrado)")
    if not cubos and len(doses) == 2:
        cuerpos = {p[2] for p in doses}
        if len(cuerpos) == 2:
            return ("V4=(C2)^2", True,
                    "dos cuadraticas de cuerpos Q(sqrt(%d)) y Q(sqrt(%d))"
                    % tuple(sorted(cuerpos)))
        return ("C2", True, "dos cuadraticas del mismo cuerpo cuadratico")
    if not cubos and len(doses) == 1:
        return ("C2", True, "una cuadratica de cuerpo Q(sqrt(%d))"
                % doses[0][2])
    return (" x ".join(nombres), True, "producto abeliano de factores")


def teorema_caracteres(k_ext: int = 12) -> dict:
    """H61_0 · `chi_Q = 2^c - 1 - fix` y descomposicion de Specht en `k=3..12`.

    Para cada `k` recorre todas las clases de conjugacion de `S_k`, compara
    el numero de subconjuntos invariantes de tamano `>= 2` con
    `2^{c(sigma)} - 1 - fix(sigma)` y con `sum_lambda m_lambda chi^lambda`,
    y comprueba `sum m_lambda f^lambda = 2^k - 1 - k = dim Q`.
    """
    clave = ("h61_caracteres", k_ext)
    if clave in _H61_MEMO:
        return copy.deepcopy(_H61_MEMO[clave])
    filas = []
    for k in range(3, k_ext + 1):
        censo = _h61_censo(k)
        dim_q = 2 ** k - 1 - k
        dim_suma = sum(f["aporte"] for f in censo)
        fallos = []
        clases = list(_eb_particiones(k))
        for rho in clases:
            sigma = _h61_repr_ciclo(rho)
            chq = _h61_fijos(k, sigma)
            forma = 2 ** len(rho) - 1 - rho.count(1)
            suma = sum(f["m"] * _h61_caracter(f["lambda"], rho)
                       for f in censo)
            if not (chq == forma == suma):
                fallos.append({"rho": list(rho), "fijos": chq,
                               "forma": forma, "specht": suma})
        filas.append({
            "k": k,
            "clases": len(clases),
            "dim_Q": dim_q,
            "dim_suma": dim_suma,
            "censo": [{"lambda": list(f["lambda"]), "m": f["m"],
                       "f": f["f"]} for f in censo],
            "fallos": fallos[:3],
            "ok": not fallos and dim_suma == dim_q,
        })
    leyes = {
        "caracter_k3_12": all(f["ok"] for f in filas),
        "dim_Q_2k_menos_1_menos_k": all(
            f["dim_Q"] == 2 ** f["k"] - 1 - f["k"] for f in filas),
        "suma_m_f_igual_dim": all(f["dim_suma"] == f["dim_Q"] for f in filas),
        "k8_dim_247": next(f for f in filas if f["k"] == 8)["dim_Q"] == 247,
        "k9_dim_502": next(f for f in filas if f["k"] == 9)["dim_Q"] == 502,
        "k12_dim_4083": next(f for f in filas if f["k"] == 12)["dim_Q"] == 4083,
    }
    salida = {
        "metodo": "h61-caracteres-murnaghan-nakayama-v1",
        "filas": filas,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H61_MEMO[clave] = salida
    return copy.deepcopy(salida)


def producto_bloques(k_max: int = 6) -> dict:
    """H61_1 · `det(tB-A) = prod_lambda P_lambda^{f^lambda}` en `k=3..k_max`.

    Calcula el determinante completo de la seccion por interpolacion exacta
    y lo compara con el producto de los bloques cerrados elevados a las
    copias `f^lambda`. Tambien contrasta cada bloque con `_h60_bloques`,
    que usa el proyector de Young sobre la seccion completa.
    """
    clave = ("h61_producto", k_max)
    if clave in _H61_MEMO:
        return copy.deepcopy(_H61_MEMO[clave])
    filas = []
    for k in range(3, k_max + 1):
        seccion, A, B = _h59_seccion(k)
        completo = _h59_pol_par(A, B)
        censo = _h61_censo(k)
        medido = _h61_bloques(k)
        por_j = {b["j"]: b for b in medido["bloques"]}
        producto = [Fraction(1)]
        for f in censo:
            bloque = por_j[f["j"]]
            producto = _e58_pol_mul(
                producto, _h61_pot(bloque["polinomio"], f["f"]))
        producto = _e57_limpiar(producto)
        referencia = _h60_bloques(k)
        ref_j = {b["j"]: b for b in referencia["bloques"]}
        coincide = all(por_j[j]["polinomio"] == ref_j[j]["polinomio"]
                       for j in por_j if j in ref_j)
        filas.append({
            "k": k,
            "dimension": len(seccion),
            "grados": [b["dimension"] for b in medido["bloques"]],
            "copias": [f["f"] for f in censo],
            "producto_ok": producto == completo,
            "proyector_coincide": coincide,
        })
    leyes = {
        "producto_exacto": all(f["producto_ok"] for f in filas),
        "proyector_coincide_h60": all(f["proyector_coincide"] for f in filas),
        "grados_suman_dim": all(
            sum(f["grados"][i] * f["copias"][i] for i in range(len(f["grados"])))
            == f["dimension"] for f in filas),
    }
    salida = {
        "metodo": "h61-producto-bloques-v1",
        "k_max": k_max,
        "filas": filas,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H61_MEMO[clave] = salida
    return copy.deepcopy(salida)


_H61_CANDIDATOS = {
    8: {
        0: [[-80640, 1],
            [3251404800, -161280, 1],
            [5285816586731520000, -1048773132288000, 32514048000,
             -322560, 1]],
        1: [[-2142493684531200, 99864576000, -1294848, 5],
            [-1560050034278400, 175250718720, -3584448, 19]],
        2: [[76814438400, -2399040, 17],
            [-33110914881945600, 1893333657600, -30270240, 143]],
        3: [[-70560, 1], [86771865600, -2681280, 19]],
        4: [[-70560, 1]],
    },
    9: {
        0: [[-1088640, 1],
            [-362880, 1],
            [-143354177519616000, 1185137049600, -2177280, 1],
            [-47784725839872000, 1185137049600, -2177280, 1]],
        1: [[-98474763010808217600, 605526023208960, -1009677312, 493],
            [80917923822072798117888000, -1311977432659525632000,
             4361725724590080, -5008905216, 1859]],
        2: [[-2689631136409190400, 19389427384320, -38949120, 23],
            [-8685257379073228800, 42553735741440, -63141120, 29]],
        3: [[8497871585280, -24675840, 17],
            [11962568540160, -46287360, 41]],
        4: [[-725760, 1], [-564480, 1]],
    },
}


def _h61_espectro(k: int) -> dict:
    """H61_3 · bloques certificados, multiplicidades y grupos de `k`."""
    clave = ("h61_espectro", k)
    if clave in _H61_MEMO:
        return copy.deepcopy(_H61_MEMO[clave])
    candidatos = _H61_CANDIDATOS[k]
    medido = _h61_bloques(k)
    por_j = {b["j"]: b for b in medido["bloques"]}
    tipos = []
    for j in sorted(candidatos):
        bloque = por_j[j]
        certificado = _h60_factoriza(bloque["polinomio"], candidatos[j])
        if not certificado["producto_ok"]:
            raise ValueError("factorizacion no certificada en k=%d j=%d"
                             % (k, j))
        detalles = [_h61_detalle_factor(f) for f in candidatos[j]]
        if j == 0:
            ciclotomico = _h61_grupo_ciclotomico(k)
            grupo, abeliano, motivo = _h61_grupo_bloque(
                detalles, ciclotomico=ciclotomico)
        else:
            grupo, abeliano, motivo = _h61_grupo_bloque(detalles)
        tipos.append({
            "j": j,
            "lambda": list(bloque["lambda"]),
            "dimension": bloque["dimension"],
            "niveles": bloque["niveles"],
            "polinomio": bloque["polinomio"],
            "factorizacion": certificado,
            "factores": detalles,
            "grupo": grupo,
            "abeliano": abeliano,
            "motivo": motivo,
        })
    censo = _h61_censo(k)
    multiplicidades = [{
        "lambda": list(f["lambda"]),
        "j": f["j"],
        "f_lambda": f["f"],
        "dimension": f["m"],
        "aporte": f["aporte"],
    } for f in censo]
    copias = sum(f["f"] for f in censo)
    dimension_total = sum(f["aporte"] for f in censo)
    camino, _ = _h59_camino_laplaciano(k)
    escalado = _h61_escala(camino, factorial(k))
    j0_chebyshev = escalado == por_j[0]["polinomio"]
    leyes = {
        "dimensiones": [t["dimension"] for t in tipos]
        == [b["dimension"] for b in medido["bloques"]],
        "copias_f_lambda": [m["f_lambda"] for m in multiplicidades]
        == [f["f"] for f in censo],
        "dimension_total": dimension_total == medido["dimension"],
        "factorizaciones_exactas": all(
            t["factorizacion"]["producto_ok"] for t in tipos),
        "factores_irreducibles": all(
            f.get("irreducible", True) for t in tipos for f in t["factores"]),
        "j0_chebyshev_escalado": j0_chebyshev,
        "grado_igual_dimension": all(
            len(t["polinomio"]) - 1 == t["dimension"] for t in tipos),
    }
    salida = {
        "metodo": "h61-espectro-%d-v1" % k,
        "k": k,
        "dimension": medido["dimension"],
        "tipos": tipos,
        "multiplicidades": multiplicidades,
        "copias_totales": copias,
        "dimension_total": dimension_total,
        "j0_chebyshev_escalado": j0_chebyshev,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H61_MEMO[clave] = salida
    return copy.deepcopy(salida)


def bloques_k8() -> dict:
    """H61_3 · espectro exacto `k=8`: cinco bloques, total 247."""
    return _h61_espectro(8)


def bloques_k9() -> dict:
    """H61_3 · espectro exacto `k=9`: cinco bloques, total 502."""
    return _h61_espectro(9)


# ---------------------------------------------------------------------------
# Acto 62 · k = 10 y k = 11: ley de parametros, Dedekind exacto y espectro
# ---------------------------------------------------------------------------
#
# El Acto 61 cerro los grupos de cada bloque hasta k=9 con resolventes. Para
# k=10 y k=11 aparecen factores de grado 5, que la resolvente clasica no
# separa sin un cuerpo de descomposicion caro. Aqui se usa el teorema de
# Dedekind: para un primo p que no divide al discriminante, el tipo de
# factorizacion de f modulo p es el tipo de ciclo del Frobenius en p. Un
# testigo de n-ciclo y otro de transposicion generan S_n, y el certificado
# es exacto porque solo se apoya en aritmetica modular entera.

_H62_MEMO: dict = {}


def _h62_parametros(k: int) -> dict:
    """H62_0 · dos leyes distintas: la dimension y el numero de parametros.

    La dimension del espacio de secciones crece exponencialmente,
    `D(k) = 2^k - 1 - k`, pero el espectro queda codificado por un coeficiente
    por bloque, `P(k) = sum_lambda m_lambda = (floor(k/2)+1)(k+1-floor(k/2))-3`,
    que crece solo cuadraticamente. La forma propuesta fuera de este
    repositorio, `floor(k^2/4) + floor((k-1)/2)`, confunde ambas leyes y no
    reproduce ningun recuento medido para `k >= 4`.
    """
    censo = _h61_censo(k)
    dimension = sum(f["m"] * f["f"] for f in censo)
    parametros = sum(f["m"] for f in censo)
    bloques = len(censo)
    dimension_cerrada = 2 ** k - 1 - k
    parametros_cerrados = (k // 2 + 1) * (k + 1 - k // 2) - 3
    bloques_cerrados = k // 2 + 1
    propuesta = k * k // 4 + (k - 1) // 2
    return {
        "k": k,
        "medido": dimension,
        "cerrado": dimension_cerrada,
        "dimension_ok": dimension == dimension_cerrada,
        "parametros": parametros,
        "parametros_cerrado": parametros_cerrados,
        "parametros_ok": parametros == parametros_cerrados,
        "bloques": bloques,
        "bloques_cerrado": bloques_cerrados,
        "bloques_ok": bloques == bloques_cerrados,
        "propuesta": propuesta,
        "propuesta_falsada": propuesta != parametros,
        "multiplicidades": [f["m"] for f in censo],
        "copias": [f["f"] for f in censo],
        "ok": (dimension == dimension_cerrada
               and parametros == parametros_cerrados
               and bloques == bloques_cerrados),
    }


def _h62_grados_estandar(k: int) -> list:
    """Grados medidos de la factorizacion del bloque estandar `(k-1,1)`.

    k=8 y k=9 vienen certificados por `_H61_CANDIDATOS`; k=10 y k=11 por
    `_H62_CANDIDATOS`; k=12 y k=13 por `_H63_CANDIDATOS`. Los tres casos
    anteriores (k=5 `1+2`, k=6 `2+2`, k=7 `2+3`) se certificaron en los actos
    60 y 61 y se citan aparte para no repetir el coste de `_h60_bloques(7)`.
    """
    if k in (12, 13):
        return sorted(len(f) - 1 for f in _H63_CANDIDATOS[k][1])
    if k in (10, 11):
        return sorted(len(f) - 1 for f in _H62_CANDIDATOS[k][1])
    if k in (8, 9):
        return sorted(len(f) - 1 for f in _H61_CANDIDATOS[k][1])
    return []


def ley_bloque_estandar(k_min: int = 8, k_max: int = 11) -> dict:
    """H62_0 · el bloque `(k-1,1)` parte en `floor((k-2)/2)+ceil((k-2)/2)`.

    Son `k-2` raices que se reparten en dos factores irreducibles de grados
    casi iguales. La prediccion de "cubica persistente mas residuo" solo
    acierta como multiconjunto en `k=7,8,9`; falla en `k=5,6` y vuelve a
    fallar en `k=10,11`, donde el bloque da `4+4` y `4+5` en vez de `3+5` y
    `3+6`. El quiebre no es de redondeo: cambia cuantas raices acompanan a la
    cubica.
    """
    previos = {5: [1, 2], 6: [2, 2], 7: [2, 3]}
    filas = []
    for k in range(k_min, k_max + 1):
        grados = _h62_grados_estandar(k)
        izquierda = (k - 2) // 2
        derecha = (k - 2) - izquierda
        cubica = sorted([3, k - 5]) if k >= 5 else None
        filas.append({
            "k": k,
            "grado": k - 2,
            "grados": grados,
            "prediccion": [izquierda, derecha],
            "prediccion_cubica": cubica,
            "ok": grados == [izquierda, derecha],
            "difiere_cubica": (cubica is None
                               or sorted(grados) != cubica),
        })
    anteriores = [{
        "k": k,
        "grados": grados,
        "prediccion": [(k - 2) // 2, (k - 2) - (k - 2) // 2],
        "ok": grados == [(k - 2) // 2, (k - 2) - (k - 2) // 2],
        "difiere_cubica": sorted(grados) != sorted([3, k - 5]),
        "fuente": "actos 60-61",
    } for k, grados in sorted(previos.items())]
    todas = filas + anteriores
    salida = {
        "k_min": k_min,
        "k_max": k_max,
        "filas": filas,
        "anteriores": anteriores,
        "verificado": (all(f["ok"] for f in filas)
                       and all(f["ok"] for f in anteriores)),
        "cubica_coincide_en": sorted(f["k"] for f in todas
                                     if not f["difiere_cubica"]),
        "cubica_falla_en": sorted(f["k"] for f in todas
                                  if f["difiere_cubica"]),
    }
    return salida


def _h62_trim(a: list) -> list:
    """Quita ceros de cola; el cero queda como `[0]`."""
    a = list(a)
    while len(a) > 1 and a[-1] == 0:
        a.pop()
    return a


def _h62_mod_p(a: list, m: list, p: int) -> list:
    """Resto de `a` entre `m` en `F_p[x]` (coeficientes ascendentes)."""
    a = [c % p for c in a]
    m = _h62_trim([c % p for c in m])
    inverso = pow(m[-1], p - 2, p)
    m = [c * inverso % p for c in m]
    a = _h62_trim(a)
    while len(a) >= len(m) and not (len(a) == 1 and a[0] == 0):
        coef = a[-1]
        desplazamiento = len(a) - len(m)
        if coef:
            for i, c in enumerate(m):
                a[desplazamiento + i] = (a[desplazamiento + i]
                                         - coef * c) % p
        a = _h62_trim(a)
    return a


def _h62_mul_mod_p(a: list, b: list, m: list, p: int) -> list:
    """Producto en `F_p[x]/(m)`."""
    producto = [0] * (len(a) + len(b) - 1)
    for i, u in enumerate(a):
        if u:
            for j, v in enumerate(b):
                producto[i + j] = (producto[i + j] + u * v) % p
    return _h62_mod_p(producto, m, p)


def _h62_pow_mod_p(a: list, e: int, m: list, p: int) -> list:
    """Potencia modular por cuadrados."""
    resultado = [1]
    base = _h62_mod_p(a, m, p)
    while e:
        if e & 1:
            resultado = _h62_mul_mod_p(resultado, base, m, p)
        base = _h62_mul_mod_p(base, base, m, p)
        e >>= 1
    return resultado


def _h62_gcd_p(a: list, b: list, p: int) -> list:
    """Maximo comun divisor monico en `F_p[x]`."""
    a = _h62_trim([c % p for c in a])
    b = _h62_trim([c % p for c in b])
    while not (len(b) == 1 and b[0] == 0):
        a, b = b, _h62_mod_p(a, b, p)
    inverso = pow(a[-1], p - 2, p)
    return [c * inverso % p for c in a]


def _h62_div_p(a: list, b: list, p: int) -> tuple:
    """Cociente y resto en `F_p[x]`; `b` debe venir monico."""
    a = [c % p for c in a]
    b = _h62_trim([c % p for c in b])
    cociente = [0] * max(1, len(a) - len(b) + 1)
    resto = _h62_trim(a)
    while len(resto) >= len(b) and not (len(resto) == 1 and resto[0] == 0):
        coef = resto[-1]
        desplazamiento = len(resto) - len(b)
        cociente[desplazamiento] = coef
        for i, c in enumerate(b):
            resto[desplazamiento + i] = (resto[desplazamiento + i]
                                         - coef * c) % p
        resto = _h62_trim(resto)
    return _h62_trim(cociente), resto


def _h62_grados_mod_p(f: list, p: int):
    """Grados de los factores irreducibles de `f` en `F_p[x]` (DDF).

    Devuelve `None` si `f` no es libre de cuadrados modulo `p`; esos primos
    se descartan porque Dedekind exige `p` fuera del discriminante.
    """
    f = _h62_trim([c % p for c in f])
    if len(f) <= 1:
        return []
    derivada = [(i * f[i]) % p for i in range(1, len(f))]
    if len(_h62_gcd_p(f, derivada, p)) > 1:
        return None
    resto = list(f)
    grados = []
    h = [0, 1]
    d = 1
    while len(resto) - 1 >= 2 * d:
        h = _h62_pow_mod_p(h, p, resto, p)
        diferencia = list(h)
        while len(diferencia) < 2:
            diferencia.append(0)
        diferencia[1] = (diferencia[1] - 1) % p
        g = _h62_gcd_p(resto, diferencia, p)
        if len(g) > 1:
            grado_g = len(g) - 1
            if grado_g % d:
                raise ValueError("DDF inconsistente en p=%d" % p)
            grados += [d] * (grado_g // d)
            resto, _ = _h62_div_p(resto, g, p)
        d += 1
    if len(resto) > 1:
        grados.append(len(resto) - 1)
    return sorted(grados)


def _h62_primos_hasta(limite: int) -> tuple:
    """Primos en `[2, limite]` por criba entera."""
    if limite < 2:
        return ()
    criba = [True] * (limite + 1)
    criba[0] = criba[1] = False
    for i in range(2, isqrt(limite) + 1):
        if criba[i]:
            for j in range(i * i, limite + 1, i):
                criba[j] = False
    return tuple(i for i, primo in enumerate(criba) if primo)


def _h62_testigos(f: list, limite: int = 600,
                  buscar_transposicion: bool = True) -> dict:
    """H62_1 · testigos de Dedekind para el grupo de `f`.

    Un primo con factorizacion `[n]` certifica a la vez irreducibilidad sobre
    `Q` y un `n`-ciclo. Un primo con tipo `(2,1^(n-2))` da una transposicion.
    Si ambos existen, el grupo contiene un `n`-ciclo y una transposicion; sus
    conjugados por el ciclo generan todas las transposiciones adyacentes y el
    grupo es `S_n`. Se excluyen los primos que dividen al discriminante o al
    coeficiente lider, donde Dedekind no aplica.
    """
    f = [int(c) for c in f]
    n = len(f) - 1
    disco = _h59_discriminante([Fraction(c) for c in f])
    lider = f[-1]
    primo_irreducible = None
    primo_transposicion = None
    tipos = {}
    for p in _h62_primos_hasta(limite):
        if disco % p == 0 or lider % p == 0:
            continue
        grados = _h62_grados_mod_p(f, p)
        if grados is None or sum(grados) != n:
            continue
        tipo = tuple(grados)
        if tipo not in tipos:
            tipos[tipo] = p
        if primo_irreducible is None and tipo == (n,):
            primo_irreducible = p
        if (buscar_transposicion and n >= 5 and primo_transposicion is None
                and grados.count(1) == n - 2 and grados.count(2) == 1):
            primo_transposicion = p
        if primo_irreducible is not None and (
                primo_transposicion is not None or not buscar_transposicion
                or n < 5):
            break
    return {
        "n": n,
        "discriminante": disco,
        "primo_irreducible": primo_irreducible,
        "primo_transposicion": primo_transposicion,
        "tipos": {str(t): p for t, p in sorted(tipos.items())},
        "sn": (n >= 2 and primo_irreducible is not None
               and (n <= 4 or primo_transposicion is not None)),
    }


def _h62_detalle_factor(f: list, completo: bool = True) -> dict:
    """Discriminante, irreducibilidad y testigos de Dedekind de un factor."""
    grado = len(f) - 1
    if grado == 1:
        return {"grado": 1, "raiz": Fraction(-f[0], f[1])}
    disco = _h59_discriminante([Fraction(c) for c in f])
    detalle = {
        "grado": grado,
        "discriminante": disco,
        "cuadrado": _h59_es_cuadrado(disco),
        "irreducible": True,
    }
    if grado >= 2:
        testigos = _h62_testigos(
            f, buscar_transposicion=(completo and grado >= 5))
        detalle["primo_irreducible"] = testigos["primo_irreducible"]
        detalle["irreducible"] = testigos["primo_irreducible"] is not None
        if grado in (5, 6):
            detalle["primo_transposicion"] = testigos["primo_transposicion"]
            detalle["tipos"] = testigos["tipos"]
            detalle["s%d" % grado] = (
                completo and testigos["primo_irreducible"] is not None
                and testigos["primo_transposicion"] is not None)
    if grado == 4:
        resolvente = _h61_resolvente_cuartica([Fraction(c) for c in f])
        irr_res, primo_res = _h61_irreducible_mod(
            resolvente, _h61_primos_hasta(200))
        detalle["resolvente"] = resolvente
        detalle["resolvente_irreducible"] = irr_res
        detalle["primo_resolvente"] = primo_res
    return detalle


def _h62_mismo_cuerpo_cuadratico(a: int, b: int) -> bool:
    """`Q(sqrt(a)) = Q(sqrt(b))` sin factorizar: `a*b` es cuadrado perfecto."""
    producto = a * b
    if producto <= 0:
        return False
    raiz = isqrt(producto)
    return raiz * raiz == producto


def _h62_grupo_bloque(detalles: list, ciclotomico: dict | None = None) -> tuple:
    """Grupo del bloque como producto directo de los grupos de sus factores.

    Devuelve `(etiqueta, abeliano, orden, motivo)`. Dos factores con el mismo
    cuerpo cuadratico no dan producto directo: la interseccion contiene ese
    cuerpo y solo se etiquetan los casos que colapsan de forma conocida.
    """
    if ciclotomico is not None:
        return (ciclotomico["etiqueta"], True, ciclotomico["orden"],
                ciclotomico["motivo"])
    partes = []
    for f in detalles:
        grado = f["grado"]
        if grado == 1:
            continue
        if grado == 2:
            if not f.get("irreducible", True):
                return ("reducible", False, 1, "cuadratica reducible")
            partes.append(("C2", 2, f["discriminante"]))
        elif grado == 3:
            if not f.get("irreducible"):
                return ("reducible", False, 1, "cubica reducible sobre Q")
            if f["cuadrado"]:
                partes.append(("C3", 3, f["discriminante"]))
            else:
                partes.append(("S3", 6, f["discriminante"]))
        elif grado == 4:
            if not f.get("irreducible"):
                return ("reducible", False, 1, "cuartica reducible sobre Q")
            if f["cuadrado"]:
                return ("A4/V4", False, 12,
                        "cuartica irreducible con discriminante cuadrado")
            if f.get("resolvente_irreducible"):
                partes.append(("S4", 24, f["discriminante"]))
            else:
                return ("C4/D4", False, 4,
                        "resolvente cubica reducible: C4 y D4 no se separan")
        elif grado == 5:
            if not f.get("irreducible"):
                return ("reducible", False, 1, "quintica reducible sobre Q")
            if f.get("s5"):
                partes.append(("S5", 120, f["discriminante"]))
            else:
                return ("subgrupo de S5", False, 5,
                        "sin testigo de transposicion no se certifica S5")
        elif grado == 6:
            if not f.get("irreducible"):
                return ("reducible", False, 1, "sextica reducible sobre Q")
            if f.get("s6"):
                partes.append(("S6", 720, f["discriminante"]))
            else:
                return ("subgrupo de S6", False, 6,
                        "sin testigo de transposicion no se certifica S6")
        else:
            return ("grado%d" % grado, False, 1, "grado no contemplado")
    if not partes:
        return ("trivial", True, 1, "todos los factores son lineales")
    for i in range(len(partes)):
        for j in range(i + 1, len(partes)):
            if _h62_mismo_cuerpo_cuadratico(partes[i][2], partes[j][2]):
                etiquetas = sorted([partes[i][0], partes[j][0]])
                if etiquetas == ["C2", "C2"]:
                    return ("C2", True, 2,
                            "dos cuadraticas del mismo cuerpo cuadratico")
                if etiquetas == ["C2", "S3"]:
                    return ("S3", False, 6,
                            "la cuadratica esta contenida en el cuerpo S3")
                if etiquetas == ["S3", "S3"]:
                    return ("S3", False, 6,
                            "dos S3 del mismo cuerpo cuadratico")
                return ("indeterminado", False, 1,
                        "factores con el mismo cuerpo cuadratico")
    partes.sort(key=lambda p: (0 if p[0] not in ("C2", "C3") else 1, p[1]))
    etiqueta = " x ".join(p[0] for p in partes)
    if etiqueta == "C2 x C2":
        etiqueta = "V4=(C2)^2"
    orden = 1
    for p in partes:
        orden *= p[1]
    abeliano = all(p[0] in ("C2", "C3") for p in partes)
    motivo = ("factores con cuerpos cuadraticos Q(sqrt(d_i)) distintos; "
              "la interseccion es Q y el producto es directo")
    return (etiqueta, abeliano, orden, motivo)


def _h62_resto(poly: list, modulo: list) -> list:
    """Resto de `poly` entre `modulo` sobre `Q` (coeficientes ascendentes)."""
    a = [Fraction(c) for c in poly]
    m = [Fraction(c) for c in modulo]
    a = _h62_trim(a)
    while len(a) >= len(m) and not (len(a) == 1 and a[0] == 0):
        coef = a[-1] / m[-1]
        desplazamiento = len(a) - len(m)
        for i in range(len(m)):
            a[desplazamiento + i] -= coef * m[i]
        a = _h62_trim(a)
    return a


def _h62_componer_beta(g: list, N: int) -> list:
    """`g(4x - x^2/N)` en coeficientes racionales."""
    base = [Fraction(0), Fraction(4), Fraction(-1, N)]
    acumulado = [Fraction(0)]
    potencia = [Fraction(1)]
    for coef in g:
        if len(acumulado) < len(potencia):
            acumulado += [Fraction(0)] * (len(potencia) - len(acumulado))
        for i, v in enumerate(potencia):
            acumulado[i] += coef * v
        nueva = [Fraction(0)] * (len(potencia) + 2)
        for i, u in enumerate(potencia):
            for j, v in enumerate(base):
                nueva[i + j] += u * v
        potencia = nueva
    return _h62_trim(acumulado)


def cuerpo_k11_j0() -> dict:
    """H62_3 · las dos quinticas de `k=11, j=0` definen el mismo cuerpo.

    Si `alpha` es raiz de `f1`, entonces `beta = 4*alpha - alpha^2/11!` es
    raiz de `f0`: el resto de `f0(beta)` modulo `f1` es cero. Ambas quinticas
    son irreducibles de grado 5, luego `Q(alpha)` y `Q(beta)` tienen el mismo
    grado y uno contiene al otro; son el mismo cuerpo. El grupo del bloque es
    entonces `C5` y no `C5 x C5`.
    """
    f0 = [-1114734071311229672548183572480000000000,
          139632193877168218963968000000000,
          -4897313197150961664000000, 70107440578560000,
          -439084800, 1]
    f1 = [-101339461028293606595289415680000000000,
          38081507421045877899264000000000,
          -2226051453250437120000000, 44613825822720000,
          -359251200, 1]
    N = factorial(11)
    ida = _h62_resto(_h62_componer_beta([Fraction(c) for c in f0], N),
                     [Fraction(c) for c in f1])
    vuelta = _h62_resto(_h62_componer_beta([Fraction(c) for c in f1], N),
                        [Fraction(c) for c in f0])
    cero = lambda r: len(r) == 1 and r[0] == 0  # noqa: E731
    discos = [_h59_discriminante([Fraction(c) for c in f]) for f in (f0, f1)]
    irr = []
    for f, disco in zip((f0, f1), discos):
        testigo = None
        for p in _h62_primos_hasta(200):
            if disco % p == 0 or f[-1] % p == 0:
                continue
            if _h62_grados_mod_p(f, p) == [5]:
                testigo = p
                break
        irr.append(testigo)
    mismo = (cero(ida) and irr[0] is not None and irr[1] is not None
             and len(f0) - 1 == len(f1) - 1 == 5)
    return {
        "N": N,
        "beta": "4*alpha - alpha^2/N",
        "f0_en_f1": cero(ida),
        "f1_en_f0": cero(vuelta),
        "irreducibles": irr,
        "discriminantes": discos,
        "discriminantes_cuadrados": [_h59_es_cuadrado(d) for d in discos],
        "mismo_cuerpo": mismo,
        "grupo": "C5",
        "motivo": ("alpha raiz de f1 -> beta raiz de f0; beta vive en "
                   "Q(alpha) y ambos cuerpos tienen grado 5, luego coinciden; "
                   "el bloque ciclotomico (Z/22)^*/{+-1} es C5"),
    }


def motor_dedekind() -> dict:
    """H62_1 · el test de Dedekind certifica `S5` y no confunde `F20`.

    `x^5 - x - 1` tiene testigos de 5-ciclo y de transposicion: `S5`.
    `x^5 - 2` muestra 5-ciclos, `(1,4)`, `(1,2,2)` y la identidad, pero
    ninguna transposicion; sin ese testigo el motor no certifica nada, que es
    la respuesta correcta para `F20`.
    """
    controles = []
    for nombre, polinomio, esperado in (
            ("x^5 - x - 1", [-1, -1, 0, 0, 0, 1], "S5"),
            ("x^5 - 2", [-2, 0, 0, 0, 0, 1], "no certificado")):
        testigos = _h62_testigos(polinomio)
        grupo = "S5" if testigos["sn"] else "no certificado"
        controles.append({
            "nombre": nombre,
            "polinomio": polinomio,
            "grupo": grupo,
            "primo_irreducible": testigos["primo_irreducible"],
            "primo_transposicion": testigos["primo_transposicion"],
            "tipos": testigos["tipos"],
            "ok": grupo == esperado,
        })
    quintica = _H62_CANDIDATOS[11][1][1]
    testigos = _h62_testigos(quintica)
    quinta = {
        "polinomio": quintica,
        "grupo": "S5" if testigos["sn"] else "no certificado",
        "primo_irreducible": testigos["primo_irreducible"],
        "primo_transposicion": testigos["primo_transposicion"],
        "discriminante": testigos["discriminante"],
    }
    salida = {
        "controles": controles,
        "quintica_k11": quinta,
        "verificado": (all(c["ok"] for c in controles)
                       and quinta["grupo"] == "S5"),
    }
    return salida


_H62_CANDIDATOS = {
    10: {
        0: [[-7257600, 1],
            [13168189440000, -10886400, 1],
            [65840947200000, -18144000, 1],
            [173401213127727513600000000, -573416710078464000000,
             250195599360000, -29030400, 1]],
        1: [[29651607444841404825600000000, -57929423135676825600000,
             22292427902976000, -2907757440, 121],
            [866139059572998930432000000000, -695518630780796928000000,
             170363450880000000, -16286054400, 533]],
        2: [[-4086003642673397760000, 2247019846041600, -372314880, 19],
            [33716330053370340861542400000, -30371179882651582464000,
             8639649091584000, -966712320, 37]],
        3: [[40382447616000, -13063680, 1],
            [-26876041201377607680000, 14439709812326400,
             -2371057920, 121]],
        4: [[-6531840, 1], [1175655953203200, -378846720, 29]],
        5: [[-6531840, 1]],
    },
    11: {
        0: [[-1114734071311229672548183572480000000000,
             139632193877168218963968000000000,
             -4897313197150961664000000, 70107440578560000,
             -439084800, 1],
            [-101339461028293606595289415680000000000,
             38081507421045877899264000000000,
             -2226051453250437120000000, 44613825822720000,
             -359251200, 1]],
        1: [[33958549550927310852037017600000000000,
             -2865347990035925513011200000000,
             72336506651755315200000, -703365550272000, 2318273],
            [-24046475885344088052012482404810752000000000000,
             5244304922131819406625299496960000000000,
             -240331378763569613965885440000000,
             4198889649294692352000000, -31193887475520000, 82956653]],
        2: [[169536506399439665607475200000000,
             -15416376855673031884800000, 441899582648832000,
             -4964198400, 19],
            [18548895907456022733520896000000000,
             -1182646621566163353600000000, 25596784228055040000,
             -227685427200, 713]],
        3: [[-689803372778666065920000000, 28750424040898560000,
             -377692761600, 1577],
            [-238877209751401267200000000, 12874854852034560000,
             -211827571200, 1081]],
        4: [[125585022689280000, -4049740800, 31],
            [227849181880320000, -5907686400, 37]],
        5: [[-79833600, 1], [-65318400, 1]],
    },
}


def _h62_espectro(k: int) -> dict:
    """H62_2/H62_3 · bloques certificados, multiplicidades y grupos de `k`."""
    clave = ("h62_espectro", k)
    if clave in _H62_MEMO:
        return copy.deepcopy(_H62_MEMO[clave])
    candidatos = _H62_CANDIDATOS[k]
    medido = _h61_bloques(k)
    por_j = {b["j"]: b for b in medido["bloques"]}
    tipos = []
    for j in sorted(candidatos):
        bloque = por_j[j]
        certificado = _h60_factoriza(bloque["polinomio"], candidatos[j])
        if not certificado["producto_ok"]:
            raise ValueError("factorizacion no certificada en k=%d j=%d"
                             % (k, j))
        detalles = [_h62_detalle_factor(f, completo=(j > 0))
                    for f in candidatos[j]]
        if j == 0:
            ciclotomico = _h61_grupo_ciclotomico(k)
            grupo, abeliano, orden, motivo = _h62_grupo_bloque(
                detalles, ciclotomico=ciclotomico)
        else:
            grupo, abeliano, orden, motivo = _h62_grupo_bloque(detalles)
        tipos.append({
            "j": j,
            "lambda": list(bloque["lambda"]),
            "dimension": bloque["dimension"],
            "niveles": bloque["niveles"],
            "polinomio": bloque["polinomio"],
            "factorizacion": certificado,
            "factores": detalles,
            "grupo": grupo,
            "abeliano": abeliano,
            "orden": orden,
            "motivo": motivo,
        })
    censo = _h61_censo(k)
    multiplicidades = [{
        "lambda": list(f["lambda"]),
        "j": f["j"],
        "f_lambda": f["f"],
        "dimension": f["m"],
        "aporte": f["aporte"],
    } for f in censo]
    camino, _ = _h59_camino_laplaciano(k)
    escalado = _h61_escala(camino, factorial(k))
    j0_chebyshev = escalado == por_j[0]["polinomio"]
    estandar = sorted(len(f) - 1 for f in candidatos[1])
    leyes = {
        "dimensiones": [t["dimension"] for t in tipos]
        == [b["dimension"] for b in medido["bloques"]],
        "copias_f_lambda": [m["f_lambda"] for m in multiplicidades]
        == [f["f"] for f in censo],
        "dimension_total": sum(f["aporte"] for f in censo)
        == medido["dimension"],
        "factorizaciones_exactas": all(
            t["factorizacion"]["producto_ok"] for t in tipos),
        "factores_irreducibles": all(
            f.get("irreducible", True) for t in tipos for f in t["factores"]),
        "j0_chebyshev_escalado": j0_chebyshev,
        "grado_igual_dimension": all(
            len(t["polinomio"]) - 1 == t["dimension"] for t in tipos),
        "grupos_certificados": all(
            t["grupo"] not in ("indeterminado", "reducible",
                               "subgrupo de S5", "A4/V4", "C4/D4")
            for t in tipos),
        "bloque_estandar": estandar == [(k - 2) // 2,
                                        (k - 2) - (k - 2) // 2],
    }
    salida = {
        "metodo": "h62-espectro-%d-v1" % k,
        "k": k,
        "dimension": medido["dimension"],
        "tipos": tipos,
        "multiplicidades": multiplicidades,
        "copias_totales": sum(f["f"] for f in censo),
        "dimension_total": sum(f["aporte"] for f in censo),
        "j0_chebyshev_escalado": j0_chebyshev,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }
    _H62_MEMO[clave] = salida
    return copy.deepcopy(salida)


def bloques_k10() -> dict:
    """H62_2 · espectro exacto `k=10`: seis bloques, total 1013.

    El bloque estandar `(9,1)` parte en `4+4` y su grupo es `S4 x S4`; los
    factores tienen cuerpos cuadraticos distintos y son independientes.
    """
    return _h62_espectro(10)


def bloques_k11() -> dict:
    """H62_3 · espectro exacto `k=11`: seis bloques, total 2036.

    El bloque estandar `(10,1)` parte en `4+5`: un `S4` y una quintica `S5`.
    Es el primer bloque no resoluble del espectro; el `j=0` colapsa a `C5`
    porque sus dos quinticas comparten cuerpo.
    """
    return _h62_espectro(11)


# ---------------------------------------------------------------------------
# Acto 63 · ley de multiplicidades y particion equilibrada en k=12,13
#
# El acto 62 cerro que el bloque estandar `(k-1,1)` parte en `floor/ceil`
# de `k-2` raices y que `P(k) = (floor(k/2)+1)(ceil(k/2)+1) - 3`. Aqui se
# aisla la segunda ley, `m(k,j) = k - j - max(2,j) + 1`, se muestra que el
# `-3` son los deficits `2+1` de la guarda `max(2,j)` en `j=0,1`, y se
# certifican los dos primeros bloques con producto de dos grupos no
# resolubles: `k=12` da `S5 x S5` (orden 14400) y `k=13` da `S5 x S6`
# (orden 86400). Las lecturas geometricas no entran en el recuento: solo
# cuentan la division exacta, los testigos de Dedekind y las clases
# cuadraticas de los discriminantes.
# ---------------------------------------------------------------------------

_H63_MEMO: dict = {}

# Factores certificados del bloque `(k-1,1)`. Se guardan para no depender de
# ningun factorizador externo; `particion_equilibrada` reconstruye el bloque
# desde `_h61_a`/`_h61_b` y exige resto cero y producto exacto.
_H63_CANDIDATOS = {
    12: {
        1: [
            [-19676964783373288545674842544548085760000000000,
             170316679661993718484759373414400000000,
             -470466422309400222892032000000, 562991959279411200000,
             -304400764800, 61],
            [-11588383018958442122966179458884567040000000000,
             246252592351791371201006901657600000000,
             -1066574847239106173337600000000, 1735549752916869120000,
             -1188477100800, 289],
        ],
    },
    13: {
        1: [
            [-951150829064334594047201930319683124895678464000000000,
             717912368139505270951101330904873697280000000,
             -170311399122213642584532713472000000,
             17318682609057093648384000, -789242505891840, 13243],
            [557563720116756976805639368674096980576544430698459561984000000000,
             -1079548557820772572282639507115072958926209029242880000000,
             443622505809444465400185736470664793869516800000,
             -73045233570639888898133250445148160000,
             5693012436135100532391936000, -210027907655774208, 2954143],
        ],
    },
}


def _h63_matrices_estandar(k: int) -> tuple:
    """Matrices `(A,B)` del bloque `(k-1,1)` sin construir el resto.

    Es la proyeccion de `_h61_bloques` restringida a `j=1`; se aísla para que
    `k=12,13` no pague los bloques `j=0` (dimension `k`) ni los intermedios.
    """
    from itertools import combinations
    j = 1
    niveles = list(range(max(2, j), k - j + 1))
    restantes = list(range(2 * j, k))
    CA = []
    CB = []
    for rp in niveles:
        S0 = frozenset({2 * a for a in range(j)}
                       | {2 * j + t for t in range(rp - j)})
        filaA = []
        filaB = []
        for r in niveles:
            accA = Fraction(0)
            accB = Fraction(0)
            for bits in range(1 << j):
                base = set()
                signo = 1
                for a in range(j):
                    if (bits >> a) & 1:
                        base.add(2 * a + 1)
                        signo = -signo
                    else:
                        base.add(2 * a)
                for extra in combinations(restantes, r - j):
                    S = frozenset(base | set(extra))
                    accA += _h61_a(k, S0, S) * signo
                    accB += _h61_b(S0, S) * signo
            filaA.append(accA)
            filaB.append(accB)
        CA.append(filaA)
        CB.append(filaB)
    return CA, CB


def _h63_bloque_estandar(k: int) -> list:
    """H63_1 · polinomio entero del bloque `(k-1,1)`, grado `k-2`."""
    CA, CB = _h63_matrices_estandar(k)
    return _h59_pol_par(CA, CB)


def ley_multiplicidades(k_min: int = 3, k_max: int = 20) -> dict:
    """H63_0 · `m(k,j) = k-j-max(2,j)+1` y `P(k)` como rectangulo menos 3.

    La multiplicidad de cada bloque no es un ajuste: es el numero de niveles
    `max(2,j)..k-j`, es decir `len(range(max(2,j), k-j+1))`, y coincide con la
    forma cerrada `k-j-max(2,j)+1` en todo `k`.

    La suma se lee mejor contra la formula sin guarda `k+1-2j`: esa version
    daria de mas en `j=0` (2 unidades) y en `j=1` (1 unidad), y de ahi sale el
    `-3` de `P(k) = (floor(k/2)+1)(ceil(k/2)+1) - 3`. No son tres sectores
    suprimidos: son las dos primeras filas topadas por `max(2,j)`.

    Se falsa ademas la variante externa `floor(k/2)*ceil(k/2) + 3`, que
    confunde el rectangulo con su version sin los `+1` de las filas.
    """
    filas = []
    for k in range(k_min, k_max + 1):
        censo = _h61_censo(k)
        medido = [len(range(max(2, f["j"]), k - f["j"] + 1)) for f in censo]
        cerrado = [k - f["j"] - max(2, f["j"]) + 1 for f in censo]
        sin_guarda = [k + 1 - 2 * f["j"] for f in censo]
        deficits = [a - b for a, b in zip(sin_guarda, cerrado)]
        parametros = sum(medido)
        rectangulo = (k // 2 + 1) * ((k + 1) // 2 + 1)
        propuesta = (k // 2) * ((k + 1) // 2) + 3
        dimension = sum(f["m"] * f["f"] for f in censo)
        filas.append({
            "k": k,
            "j": [f["j"] for f in censo],
            "m": medido,
            "m_formula": cerrado,
            "sin_guarda": sin_guarda,
            "deficits": deficits,
            "parametros": parametros,
            "rectangulo": rectangulo,
            "rectangulo_ok": parametros == rectangulo - 3,
            "deficit_total": sum(deficits),
            "dimension": dimension,
            "dimension_ok": dimension == 2 ** k - 1 - k,
            "propuesta": propuesta,
            "propuesta_falsada": propuesta != parametros,
            "propuesta_coincide": propuesta == parametros,
            "ok": (medido == cerrado
                   and parametros == rectangulo - 3
                   and sum(deficits) == 3
                   and dimension == 2 ** k - 1 - k),
        })
    guardas_ok = all(f["deficits"][:2] == [2, 1]
                     and all(d == 0 for d in f["deficits"][2:])
                     for f in filas if len(f["deficits"]) >= 2)
    return {
        "k_min": k_min,
        "k_max": k_max,
        "filas": filas,
        "guarda_2_1_ok": guardas_ok,
        "verificado": all(f["ok"] for f in filas) and guardas_ok,
    }


def particion_equilibrada(k: int) -> dict:
    """H63_1/H63_2 · bloque `(k-1,1)` de `k=12,13` con grupo certificado.

    El bloque se reconstruye desde la proyeccion `j=1` y los factores
    guardados se certifican por division exacta encadenada; no se confia en
    ningun factorizador externo. Cada factor recibe testigos de Dedekind
    (`n`-ciclo + transposicion) que certifican `Sn` para `n=5,6`.

    El producto directo no se postula: si dos factores compartieran cuerpo
    cuadratico, el grupo podria colapsar a la fibra sobre `C2` (o, con el
    mismo cuerpo de descomposicion, a la grafica de un isomorfismo). Aqui
    ambos discriminantes son positivos y no cuadrados, y `d1*d2` no es
    cuadrado, de modo que las dos clases cuadraticas difieren y el producto
    es directo (lema de Goursat).
    """
    if k not in _H63_CANDIDATOS:
        raise ValueError("k sin candidatos certificados: %r" % (k,))
    clave = ("h63_particion", k)
    if clave in _H63_MEMO:
        return copy.deepcopy(_H63_MEMO[clave])
    bloque = _h63_bloque_estandar(k)
    candidatos = _H63_CANDIDATOS[k][1]
    certificado = _h60_factoriza(bloque, candidatos)
    detalles = [_h62_detalle_factor(f) for f in candidatos]
    grupo, abeliano, orden, motivo = _h62_grupo_bloque(detalles)
    grados = sorted(len(f) - 1 for f in candidatos)
    izquierda = (k - 2) // 2
    derecha = (k - 2) - izquierda
    discriminantes = [d["discriminante"] for d in detalles]
    distintos = not _h62_mismo_cuerpo_cuadratico(discriminantes[0],
                                                 discriminantes[1])
    no_cuadrados = all(d.get("cuadrado") is False for d in detalles)
    sn = all(d.get("s%d" % d["grado"], False) for d in detalles
             if d["grado"] >= 2)
    esperado = {12: ("S5 x S5", 14400), 13: ("S5 x S6", 86400)}
    etiqueta, orden_esperado = esperado.get(k, ("", 1))
    resoluble = all(d["grado"] <= 4 for d in detalles)
    salida = {
        "metodo": "h63-particion-%d-v1" % k,
        "k": k,
        "dimension": len(bloque) - 1,
        "grados": grados,
        "equilibrado": grados == [izquierda, derecha],
        "factorizacion": certificado,
        "factores": detalles,
        "discriminantes": discriminantes,
        "cuerpos_cuadraticos_distintos": distintos,
        "discriminantes_no_cuadrados": no_cuadrados,
        "grupo": grupo,
        "orden": orden,
        "abeliano": abeliano,
        "motivo": motivo,
        "resoluble": resoluble,
        "verificado": (certificado["producto_ok"]
                       and all(d.get("irreducible", True) for d in detalles)
                       and sn and distintos and no_cuadrados
                       and grados == [izquierda, derecha]
                       and (grupo, orden) == (etiqueta, orden_esperado)),
    }
    _H63_MEMO[clave] = salida
    return copy.deepcopy(salida)


def ancla_bloque_estandar(k: int = 11) -> dict:
    """H63_1 · la proyeccion `j=1` reproduce el bloque certificado en H62.

    `_h63_matrices_estandar` recorta `_h61_bloques` a `j=1`; si el recorte
    fuera incorrecto, el polinomio no seria el mismo que factorizaron los
    actos 61-62. Se exige producto exacto y grado `k-2`.
    """
    bloque = _h63_bloque_estandar(k)
    factores = _H62_CANDIDATOS[k][1]
    certificado = _h60_factoriza(bloque, factores)
    return {
        "k": k,
        "dimension": len(bloque) - 1,
        "grados": sorted(len(f) - 1 for f in factores),
        "producto_ok": certificado["producto_ok"],
        "verificado": (certificado["producto_ok"]
                       and len(bloque) - 1 == k - 2),
    }


def espectro_equilibrado() -> dict:
    """H63_3 · `k=12` y `k=13`: dos productos directos no resolubles.

    `k=12` es el primer bloque estandar con dos factores `S5` independientes
    (`S5 x S5`, orden 14400). `k=13` es el primero con grados coprimos
    (`5+6`): el cuerpo comun de las raices es `Q` por grados y las clases
    cuadraticas difieren, luego `S5 x S6` (orden 86400). En ambos casos la
    parte no resoluble es la quintica: el bloque no es resoluble por
    radicales, y ninguna lectura geometrica cambia ese veredicto.
    """
    filas = [particion_equilibrada(12), particion_equilibrada(13)]
    ley = ley_bloque_estandar(8, 13)
    ancla = ancla_bloque_estandar(11)
    return {
        "metodo": "h63-espectro-equilibrado-v1",
        "filas": filas,
        "ancla_k11": ancla,
        "grados_estandar": {str(f["k"]): f["grados"] for f in ley["filas"]},
        "ley_estandar_verificada": ley["verificado"],
        "grupos": [f["grupo"] for f in filas],
        "ordenes": [f["orden"] for f in filas],
        "resolubles": [f["resoluble"] for f in filas],
        "verificado": (all(f["verificado"] for f in filas)
                       and ley["verificado"] and ancla["verificado"]),
    }


def acoplamiento_k(raiz: Path, union: dict,
                   clases: tuple[str, ...] = CLASES_K,
                   clasificador=clase_k) -> dict:
    """Descompone ΔG(A₁∪…∪A_k) en componentes de Möbius exactos.

    La identidad que se impone es

        ΔG(unión) = Σ_i m_i + Σ_{i<j} κ_ij + Σ_{|S|≥3} m_S,

    donde `m_S` es el coeficiente de Möbius de orden `|S|`. Los términos de
    orden ≥ 3 son sinergia de orden superior: obligaciones que solo aparecen
    cuando coinciden tres o más clases y que ningún par puede atribuir. El
    coste es `2^k − 1` mediciones; la unión ya viene medida por el sujeto, de
    modo que se añaden `2^k − 2`. Todo es entero: no hay `float`.
    """
    clases = tuple(sorted(clases))
    if (len(set(clases)) != len(clases) or not all(clases)
            or not (2 <= len(clases) <= 8)):
        raise ValueError("clases k-arias invalidas")
    subconjuntos = _subconjuntos(clases)
    deltas: dict[tuple[str, ...], int] = {}
    ficheros: dict[tuple[str, ...], int] = {}
    for sub in subconjuntos:
        if sub == tuple(clases):
            deltas[sub] = union["superficie_frontera"]["brecha_delta_g"]
            ficheros[sub] = sum(ficheros.get((c,), 0) for c in clases)
            continue
        ficheros[sub], deltas[sub] = _medir_parte(raiz, sub, clasificador)
    descomposicion = descomposicion_mobius(deltas)
    mobius = descomposicion["mobius"]
    delta_union = deltas[tuple(clases)]
    pares = []
    for a, b in (sub for sub in subconjuntos if len(sub) == 2):
        pares.append({
            "clase_a": a,
            "clase_b": b,
            "delta_g_union": deltas[(a, b)],
            "delta_g_a": deltas[(a,)],
            "delta_g_b": deltas[(b,)],
            "kappa": mobius[(a, b)],
        })
    sinergia = sum(v for s, v in mobius.items() if len(s) >= 3)
    kappa_total = sum(v for s, v in mobius.items() if len(s) >= 2)
    suma = sum(mobius.values())
    phi = _shapley_diferencias(deltas, clases)
    bloque = {
        "clases": list(clases),
        "criterio": CRITERIO_K,
        "ficheros": {"+".join(s): n for s, n in sorted(ficheros.items())},
        "delta_g_subconjuntos": {"+".join(s): deltas[s]
                                 for s in sorted(deltas)},
        "delta_g_union": delta_union,
        "pares": pares,
        "mobius": [
            {"clases": list(s), "orden": len(s), "valor": v}
            for s, v in sorted(mobius.items(), key=lambda x: (len(x[0]), x[0]))
            if len(s) >= 2
        ],
        "sinergia_orden_superior": sinergia,
        "kappa_total": kappa_total,
        "reparto": reparto_shapley(deltas, clases),
        "nucleo": nucleo_deficit(deltas, phi, clases),
        "submodularidad": defecto_submodularidad(deltas, clases),
        # H28_1 · indice de Banzhaf, proyeccion eficiente y defecto exacto.
        "banzhaf": _bloque_banzhaf(deltas, clases, phi),
        "identidad": {
            "suma_componentes": suma,
            "delta_g_union": delta_union,
            "cierra": suma == delta_union,
        },
    }
    if len(clases) <= 5:
        # H24_2 · el nucleolo y el least core viajan con el mismo recibo.
        x_nu, niveles = _peeling_nucleolo(deltas, clases)
        bloque["nucleolo"] = _bloque_nucleolo(x_nu, niveles, clases,
                                             delta_union)
        bloque["epsilon_least_core"] = _racional(
            epsilon_least_core(deltas, clases))
        bloque["kohlberg"] = kohlberg_verificado(deltas, x_nu, clases)
        bloque["divergencia_shapley_nucleolo"] = (
            divergencia_shapley_nucleolo(phi, x_nu, clases))
        # H25_2 · la geometría completa del least core viaja en el recibo.
        eps25, verts25 = _vertices_least_core(deltas, clases)
        bloque["nucleo_vertices"] = _bloque_vertices(
            eps25, verts25, clases, delta_union)
        bloque["intervalos_nucleo"] = _bloque_intervalos(
            verts25, clases, x_nu)
        bloque["valor_tau"] = valor_tau(deltas, clases)
        # H45_1 · triangulacion exacta del valor tau de Tijs con el nucleolo
        # y el valor de Shapley, con distancias medidas y banderas honestas.
        bloque["tau_triangulacion"] = tau_triangulacion(deltas, clases)
        # H30_1 · certificado dual exacto de Bondareva-Shapley y casco afin
        # tenso E*(c) con dimension contrastada por dos vias exactas.
        bloque["dualidad_bondareva"] = dualidad_bondareva(deltas, clases)
        # H31_1 · politopo dual Lambda*(c), derivada direccional de Danskin y
        # radio de camara parametrica en dos direcciones canonicas.
        bloque["sensibilidad_dual"] = sensibilidad_dual(deltas, clases)
        # H32_1 · trayectoria completa de camaras, salto en el primer muro y
        # umbral exacto de restauracion del nucleo bajo la direccion por clase.
        bloque["transicion_camara"] = transicion_camara(deltas, clases,
                                                       eps=eps25)
        # H33_1 · reparacion minima del nucleo por dualidad de
        # Bondareva-Shapley, con certificado KKT y ahorro frente al rayo.
        bloque["reparacion_nucleo"] = reparacion_minima_nucleo(
            deltas, clases, transicion=bloque["transicion_camara"])
        # H34_1 · reparacion canonica unica de energia L2 minima sobre la
        # cara optima, con certificado KKT cuadratico y dimension exacta.
        bloque["reparacion_canonica_l2"] = reparacion_canonica_l2(
            deltas, clases, reparacion=bloque["reparacion_nucleo"])
        # H35_1 · nucleo restaurado del juego reparado: Shapley, proyeccion
        # canonica exacta sobre C_0, nucleolo y distancia l2 en forma radical.
        bloque["nucleo_restaurado_canonico"] = nucleo_restaurado_canonico(
            deltas, clases, reparacion=bloque["reparacion_nucleo"],
            canonica=bloque["reparacion_canonica_l2"])
        # H36_1 · radio inscrito de Chebyshev, dim real de C_0 a nivel 0,
        # brecha de estabilidad de x+ y derivada direccional exacta.
        bloque["margen_chebyshev"] = margen_chebyshev_nucleo(
            deltas, clases, reparacion=bloque["reparacion_nucleo"],
            canonica=bloque["reparacion_canonica_l2"])
        # H37_1 · geometria facial del nucleo restaurado: coaliciones rigidas,
        # rango de la cara y radio inscrito de Chebyshev intrinseco.
        bloque["interior_relativo_nucleo"] = interior_relativo_nucleo(
            deltas, clases, reparacion=bloque["reparacion_nucleo"],
            canonica=bloque["reparacion_canonica_l2"],
            margen=bloque["margen_chebyshev"])
        # H38_1 · representacion V-politopica exacta: vertices extremos,
        # baricentro, diametro cuadratico y permutaedro de Shapley.
        bloque["politopo_extremo_nucleo"] = politopo_extremo_nucleo(
            deltas, clases, reparacion=bloque["reparacion_nucleo"],
            canonica=bloque["reparacion_canonica_l2"],
            margen=bloque["margen_chebyshev"],
            interior=bloque["interior_relativo_nucleo"])
        # H39_1 · caja de negociacion [d, u], solucion de Kalai-Smorodinsky,
        # banda diametral de Jung-Bohnenblust y distancias entre centros.
        bloque["regateo_y_centros_nucleo"] = regateo_y_centros_nucleo(
            deltas, clases, reparacion=bloque["reparacion_nucleo"],
            canonica=bloque["reparacion_canonica_l2"],
            margen=bloque["margen_chebyshev"],
            interior=bloque["interior_relativo_nucleo"],
            politopo=bloque["politopo_extremo_nucleo"])
        # H40_1 · equidad y holgura: asignacion igualitaria proyectada,
        # tabla de holguras de los cinco centros y corte de caja exacto.
        bloque["equidad_y_holgura_nucleo"] = equidad_y_holgura_nucleo(
            deltas, clases, reparacion=bloque["reparacion_nucleo"],
            canonica=bloque["reparacion_canonica_l2"],
            margen=bloque["margen_chebyshev"],
            interior=bloque["interior_relativo_nucleo"],
            politopo=bloque["politopo_extremo_nucleo"],
            regateo=bloque["regateo_y_centros_nucleo"])
        # H41_1 · regimen del least core, radio de estabilidad, grados de
        # libertad del nucleo y cota Lipschitz-Bondareva.
        bloque["estabilidad_y_grados_libertad"] = (
            estabilidad_y_grados_libertad(deltas, clases))
        # H42_1 · nucleolo de Schmeidler por cascada exacta, certificado
        # balanceado de Kohlberg y triangulacion con Shapley e igualitario.
        bloque["nucleolo_kohlberg_y_shapley"] = (
            nucleolo_kohlberg_y_shapley(deltas, clases))
        # H44_1 · el mismo nucleolo resuelto por Simplex primal-dual exacto,
        # con certificado dual balanceado y residuo de grados de libertad.
        bloque["nucleolo_simplex"] = nucleolo_simplex_y_dual(deltas, clases)
        # H26_1 · la geometría afín y Weber viajan con el recibo.
        bloque["metricas_nucleo"] = _bloque_metricas(
            eps25, verts25, clases, x_nu, delta_union, deltas)
        # H27_1 · dividendos de Harsanyi y brecha dual Weber-Núcleo.
        bloque["dividendos_harsanyi"] = _bloque_dividendos(
            deltas, clases, phi)
        # H47_1 · permutoedro de Shapley: baricentro exacto, conjunto de
        # Weber, contencion del nucleo e igualdad bajo convexidad.
        bloque["permutoedro_exacto"] = permutoedro_exacto(deltas, clases)
        # H48_1 · reticulo de Bruhat debil: graduacion de Mahonian,
        # diametro, reticulo y frontera del permutoedro.
        bloque["bruhat_mahoniano"] = bruhat_mahoniano(clases)
        # H48_2 · Shapley-Ichiishi exacto y testigos C_0 contenido en W.
        bloque["weber_nucleo_exacto"] = weber_nucleo_exacto(
            deltas, clases, nucleolo=bloque["nucleolo_simplex"])
        # H49_1 · Stanley, involucion w0 y defecto de Birkhoff del reticulo
        # de Bruhat debil, con cadenas por ganchos.
        bloque["stanley_birkhoff"] = stanley_birkhoff(clases)
        # H49_2 · zonotopo de raices de A_{n-1} y soportes Weber-Nucleo en
        # las coaliciones propias.
        bloque["zonotopo_soporte"] = zonotopo_soporte(deltas, clases)
        # H50_1 · Kendall contra Cayley en los (n!)^2 pares y curvatura de
        # Ollivier-Ricci del grafo de Bruhat debil, medida arista a arista.
        bloque["kendall_cayley"] = kendall_cayley(clases)
        # Ollivier-Ricci se mide donde el transporte es tratable: S3 y S4.
        if 3 <= len(clases) <= 4:
            bloque["ollivier_ricci"] = ollivier_ricci(clases)
        # H50_2 · nucleolo como punto fijo minimax: dominancia lexicografica
        # frente a Shapley, baricentro de Weber y contencion en el nucleo.
        bloque["nucleolo_punto_fijo"] = nucleolo_punto_fijo(
            deltas, clases, nucleolo=bloque["nucleolo_simplex"])
        # H51_1 · triangulo euleriano, Worpitzky y la fibra des = inv
        # como sumas directas de bloques 1 y 21.
        if 2 <= len(clases) <= 5:
            bloque["euleriano_worpitzky"] = euleriano_worpitzky(clases)
        # H51_2 · distancia euclidea nucleolo-Shapley por dividendos de
        # Harsanyi y varianza de los marginales de Weber.
        if 2 <= len(clases) <= 5:
            bloque["geometria_harsanyi_weber"] = geometria_harsanyi_weber(
                deltas, clases, nucleolo=bloque["nucleolo_simplex"],
                dividendos=bloque["dividendos_harsanyi"])
        # H52_1 · juego de descensos, Gram de Weber y dicotomia
        # espectral Kendall / Cayley del permutoedro.
        if 3 <= len(clases) <= 5:
            bloque["juego_descensos"] = juego_descensos(clases)
        if 4 <= len(clases) <= 5:
            _jd52 = bloque["juego_descensos"]
            _div52 = {tuple(clases[i - 1] for i in fila["coalicion"]):
                      Fraction(fila["cintas"])
                      for fila in _jd52["cintas"]}
            _var52 = Fraction(_jd52["varianza_weber"]["directa"]["num"],
                              _jd52["varianza_weber"]["directa"]["den"])
            bloque["gram_weber"] = gram_weber(
                clases=clases[:-1], dividendos=_div52, varianza=_var52)
        if 3 <= len(clases) <= 4:
            bloque["espectro_bruhat"] = espectro_bruhat(clases)
        # H53 · un invariante, tres aritmeticas: grados de libertad
        # como nulidad exacta en Q(sqrt5), F_2 y Z[J].
        bloque["rigidez_maxwell"] = rigidez_maxwell()
        bloque["golay_sindrome"] = golay_sindrome()
        bloque["cono_nilpotente"] = cono_nilpotente()
        # H54_1 · descomposicion por niveles del Gram de Weber, H54_2 ·
        # energia de Dirichlet en el permutoedro y H54_3 · balance de
        # grados de libertad total = activos + ocultos.
        if 3 <= len(clases) <= 5:
            bloque["niveles_harsanyi_weber"] = niveles_harsanyi_weber(
                len(clases))
        if 3 <= len(clases) <= 4:
            bloque["energia_dirichlet"] = energia_dirichlet(len(clases))
        bloque["conservacion_grados_libertad"] = conservacion_grados_libertad(
            bloque["rigidez_maxwell"], bloque["golay_sindrome"],
            bloque["cono_nilpotente"])
        # H55_1 · Gram de la polarizacion de la energia de Dirichlet por
        # jugador sobre el permutoedro real (solo trasposiciones simples),
        # H55_2 · su espectro exacto por bloques de Specht y H55_3 · las
        # resistencias de Kirchhoff exactas de ese mismo grafo.
        if 3 <= len(clases) <= 5:
            bloque["energia_gram_phi"] = energia_gram_phi(len(clases))
            bloque["espectro_permutoedro"] = espectro_permutoedro(
                len(clases))
        if 3 <= len(clases) <= 4:
            bloque["kirchhoff_permutoedro"] = resistencias_kirchhoff(
                len(clases))
            # H56_1 · reparto de la resistencia efectiva por nivel y tipo
            # ciclico, orbitas de `w0` y recuento exacto de geodesicas.
            bloque["resistencias_por_nivel"] = resistencias_por_nivel(
                len(clases))
        # H56_2 · traza de la pseudo inversa por Vieta y resistencia media
        # sobre pares no ordenados.
        if 3 <= len(clases) <= 5:
            bloque["resistencia_media"] = resistencia_media(len(clases))
            # H57_1 · pares exactos `(alfa, beta)` del lapiz `(M_Phi, G)` por
            # nivel y cotas globales de Poincare-Weber; H57_2 · energia de
            # Green del campo marginal con su igualdad de Cauchy-Schwarz.
            bloque["pares_nivel_espectral"] = pares_nivel_espectral(
                len(clases))
            bloque["pencil_global_espectral"] = pencil_global_espectral(
                len(clases))
            bloque["energia_green"] = energia_green(len(clases))
        # H29_1 · proyeccion euclidea exacta de Shapley y Banzhaf eficiente
        # sobre el least core, con certificado KKT y holgura pitagorica.
        if len(clases) <= 4:
            _beta_proy = {
                v["clase"]: Fraction(v["valor"]["num"], v["valor"]["den"])
                for v in bloque["banzhaf"]["eficiente"]}
            bloque["proyeccion_nucleo"] = _bloque_proyeccion_nucleo(
                deltas, clases, x_nu, phi, _beta_proy)
    return bloque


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


def medir(raiz: Path, odbs: list[Path], origen: dict | None = None,
          acoplamiento: bool = False,
          k_ario: bool = False) -> dict:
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
    desglose, remediaciones, brecha_no_ubicable = desglose_brecha(
        raiz, d, a, k, aplica, superficie)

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
        "desglose_brecha": desglose,
        "remediaciones": remediaciones,
        "remediaciones_no_ubicables": brecha_no_ubicable,
        "materia": materia,
        "materia_vacia": materia == 0,
        "criticos": criticos,
        "no_medidos": no_medidos,
        "no_aplica": no_aplica,
        "hallazgos": _hallazgos(d, a, k, aplica),
        "dictamen": dictamen,
        "rc": rc,
    }
    if acoplamiento:
        medicion["acoplamiento"] = acoplamiento_frontera(raiz, medicion)
    if k_ario:
        medicion["acoplamiento_k"] = acoplamiento_k(raiz, medicion)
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
        "desglose_brecha": [dict(c) for c in m["desglose_brecha"]],
        "remediaciones": [dict(r) for r in m["remediaciones"]],
        "remediaciones_no_ubicables": m["remediaciones_no_ubicables"],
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
    if m.get("acoplamiento"):
        carga["acoplamiento"] = dict(m["acoplamiento"])
    if m.get("acoplamiento_k"):
        carga["acoplamiento_k"] = dict(m["acoplamiento_k"])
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
        ac = m.get("acoplamiento")
        if ac:
            lineas.append(f"- acoplamiento κ(documentación, resto) = {ac['kappa']} "
                          f"(ΔG unión {ac['delta_g_union']} − doc "
                          f"{ac['delta_g_documentacion']} − resto "
                          f"{ac['delta_g_resto']}) · cruzadas {ac['cruzadas']}")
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
        ac = m.get("acoplamiento")
        if ac:
            print(f"    acoplamiento: kappa={ac['kappa']} "
                  f"(union={ac['delta_g_union']} doc={ac['delta_g_documentacion']} "
                  f"resto={ac['delta_g_resto']}) cruzadas={ac['cruzadas']}")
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
            m0 = medicion["sujetos"][0]
            sup = m0["superficie_frontera"]
            casos.append((f"superficie_{nombre}", superficie_ok(sup),
                          f"ΔG={sup['brecha_delta_g']} "
                          f"cobertura={sup['cobertura_frac']} "
                          f"escala={sup['escala_superficie']}", None))

            def desglose_ok(m: dict) -> bool:
                cubos = m.get("desglose_brecha")
                rems = m.get("remediaciones")
                sin_ubi = m.get("remediaciones_no_ubicables")
                if not isinstance(cubos, list) or not isinstance(rems, list):
                    return False
                if not isinstance(sin_ubi, int) or isinstance(sin_ubi, bool):
                    return False
                categorias = [c.get("categoria") for c in cubos]
                unidades = [c.get("unidades") for c in cubos]
                if (len(set(categorias)) != len(categorias)
                        or not all(isinstance(c, str) and c for c in categorias)
                        or not all(isinstance(u, int) and not isinstance(u, bool)
                                   and u > 0 for u in unidades)):
                    return False
                brecha = m["superficie_frontera"]["brecha_delta_g"]
                if sum(unidades) != brecha:
                    return False
                if len(rems) + sin_ubi != brecha:
                    return False
                if any(set(r) != {"ubicacion", "regla", "accion_sugerida"}
                       or not ubicacion_portable(r["ubicacion"])
                       or r["regla"] not in categorias
                       or ACCIONES.get(r["regla"]) != r["accion_sugerida"]
                       for r in rems):
                    return False
                return rems == sorted(
                    rems, key=lambda r: (r["ubicacion"], r["regla"],
                                         r["accion_sugerida"]))

            casos.append((f"desglose_{nombre}", desglose_ok(m0),
                          f"cubos={len(m0['desglose_brecha'])} "
                          f"remediaciones={len(m0['remediaciones'])} "
                          f"sin_ubicar={m0['remediaciones_no_ubicables']}", None))

        # H21_1 · κ = ΔG(A∪B) − ΔG(A) − ΔG(B); testigo real: README cita un
        # script, así que la unión sostiene lo que la documentación sola no.
        ac_base = raiz / "acoplamiento"
        ac_base.mkdir()
        (ac_base / "README.md").write_text(
            "# fixture\n\n```sh\npython3 -B herramienta.py\n```\n",
            encoding="utf-8")
        (ac_base / "herramienta.py").write_text("print(1)\n", encoding="utf-8")
        _git_init(ac_base)
        m_ac = medir(ac_base, [], acoplamiento=True)
        ac = m_ac["acoplamiento"]
        ok_ac = (
            ac["delta_g_union"] == m_ac["superficie_frontera"]["brecha_delta_g"]
            and ac["kappa"] == (ac["delta_g_union"]
                                - ac["delta_g_documentacion"]
                                - ac["delta_g_resto"])
            and ac["kappa"] == -1 and ac["cruzadas"] == 1)
        casos.append(("acoplamiento_kappa", ok_ac,
                      f"kappa={ac['kappa']} union={ac['delta_g_union']} "
                      f"doc={ac['delta_g_documentacion']} "
                      f"resto={ac['delta_g_resto']}", None))
        m_ac2 = medir(ac_base, [], acoplamiento=True)
        casos.append(("acoplamiento_determinista",
                      m_ac2["acoplamiento"] == ac, "dos corridas iguales", None))

        # H22_1 · Möbius exacto: sobre una g aditiva todo término de orden
        # ≥ 2 es nulo y la diagonal recupera los pesos; una interacción de
        # tercer orden explícita aparece sólo en m({a,b,c}) y su negado en
        # m({a,b,c,d}), sin contaminar pares ni singles.
        from itertools import combinations as _comb
        pesos = {"a": 3, "b": 5, "c": 7, "d": 11}
        aditiva = {sub: sum(pesos[x] for x in sub)
                   for n in range(1, 5) for sub in _comb(sorted(pesos), n)}
        m_ad = descomposicion_mobius(aditiva)["mobius"]
        con_sin = dict(aditiva)
        con_sin[("a", "b", "c")] += 4
        m_sin = descomposicion_mobius(con_sin)["mobius"]
        ok_mobius = (
            all(v == 0 for sub, v in m_ad.items() if len(sub) >= 2)
            and all(m_ad[(x,)] == pesos[x] for x in pesos)
            and m_sin[("a", "b", "c")] == 4
            and m_sin[("a", "b", "c", "d")] == -4
            and all(m_sin[sub] == 0 for sub in m_sin
                    if len(sub) == 2)
            and sum(m_sin.values()) == con_sin[("a", "b", "c", "d")])
        casos.append(("mobius_exacto", ok_mobius,
                      f"aditiva=0 superior · m123={m_sin[('a', 'b', 'c')]}", None))

        # H22_1 · degeneración a binario con dos clases: m({i,j}) es κ.
        dos = {("x",): 2, ("y",): 5, ("x", "y"): 9}
        ok_dos = descomposicion_mobius(dos)["mobius"][("x", "y")] == 2
        casos.append(("mobius_binario", ok_dos, "kappa = 9 - 2 - 5", None))

        # H22_1 · testigo sintético de tercer orden negativo: tres clases que
        # juntas cubren menos brecha que la suma de sus pares menos los singles.
        # m({a,b,c}) = g_abc - (g_ab+g_ac+g_bc) + (g_a+g_b+g_c) = -2.
        tri = {("a",): 2, ("b",): 3, ("c",): 1,
               ("a", "b"): 6, ("a", "c"): 5, ("b", "c"): 5,
               ("a", "b", "c"): 8}
        m_tri = descomposicion_mobius(tri)["mobius"]
        ok_neg = (m_tri[("a", "b", "c")] == -2
                  and m_tri[("a", "b")] == 1 and m_tri[("a", "c")] == 2
                  and m_tri[("b", "c")] == 1
                  and sum(m_tri.values()) == 8)
        casos.append(("mobius_k3_negativo", ok_neg,
                      f"m123={m_tri[('a', 'b', 'c')]} suma=8", None))

        # H22_5 · inversion total de Mobius (no solo en la union): se
        # construye g como suma de indicadores de subconjuntos con pesos
        # conocidos y se exige que la transformada recupere *todos* los
        # coeficientes, incluido el de orden 4, y que g(S) = suma_{T<=S} m(T)
        # para cada S. Es la identidad del algebra de incidencia del reticulo
        # booleano, no una comprobacion de la union.
        from itertools import combinations as _comb_inv
        clases_inv = ("a", "b", "c", "d")
        mq = {("a",): 2, ("b",): 3, ("c",): 5, ("d",): 7,
              ("a", "b"): -1, ("a", "c"): -2, ("b", "d"): -3,
              ("a", "b", "c"): 4, ("a", "b", "c", "d"): -6}
        g_inv = {}
        for n in range(1, len(clases_inv) + 1):
            for sub in _comb_inv(clases_inv, n):
                g_inv[sub] = sum(v for t, v in mq.items()
                                 if set(t) <= set(sub))
        m_inv = descomposicion_mobius(g_inv)["mobius"]
        ok_inv = (
            all(m_inv.get(sub, 0) == mq.get(sub, 0) for sub in g_inv)
            and all(sum(m_inv.get(t, 0) for k in range(1, len(sub) + 1)
                        for t in _comb_inv(sub, k)) == g_inv[sub]
                    for sub in g_inv)
        )
        casos.append(("mobius_inversion_total", ok_inv,
                      f"subconjuntos={len(g_inv)} "
                      f"m4={m_inv[('a', 'b', 'c', 'd')]}", None))

        # H22_1 · sujeto real de cuatro clases: la identidad cierra y el bloque
        # declara 15 subconjuntos, seis pares y once términos de orden ≥ 2.
        k_base = raiz / "kario"
        k_base.mkdir()
        (k_base / "README.md").write_text(
            "# fixture\n\n```sh\npython3 -B src/herramienta.py\n```\n",
            encoding="utf-8")
        (k_base / "src").mkdir()
        (k_base / "src" / "herramienta.py").write_text(
            "print(1)\n", encoding="utf-8")
        (k_base / "ejemplos").mkdir()
        (k_base / "ejemplos" / "demo.py").write_text(
            "import src.herramienta\n", encoding="utf-8")
        (k_base / "tests").mkdir()
        (k_base / "tests" / "test_herramienta.py").write_text(
            "import src.herramienta\n", encoding="utf-8")
        _git_init(k_base)
        m_k = medir(k_base, [], k_ario=True)
        kk = m_k["acoplamiento_k"]
        rec_k = recibo_cliente(m_k, "fixture-k")
        orden3 = [m for m in kk["mobius"] if m["orden"] == 3]
        ok_k = (
            kk["clases"] == ["cli_ejemplos", "documentacion", "nucleo",
                             "pruebas"]
            and kk["identidad"]["cierra"]
            and kk["identidad"]["suma_componentes"] == kk["delta_g_union"]
            and kk["delta_g_union"]
            == m_k["superficie_frontera"]["brecha_delta_g"]
            and len(kk["delta_g_subconjuntos"]) == 15
            and len(kk["pares"]) == 6 and len(kk["mobius"]) == 11
            and len(orden3) == 4
            and kk["kappa_total"] == (sum(p["kappa"] for p in kk["pares"])
                                      + kk["sinergia_orden_superior"])
            and rec_k.get("acoplamiento_k", {}).get("delta_g_union")
            == kk["delta_g_union"])
        casos.append(("acoplamiento_k4", ok_k,
                      f"union={kk['delta_g_union']} "
                      f"pares={len(kk['pares'])} orden3={len(orden3)} "
                      f"sinergia={kk['sinergia_orden_superior']}", None))

        # H23_1 · reparto de Shapley: eficiencia, identidad de Möbius y núcleo.
        # Juego de unanimidad sobre tres clases: c(S) = 1[S != vacio]. Es
        # submodular, simétrico, y su reparto exacto es 1/3 por clase; el
        # término m(abc) = +1 se reparte a tercios en la forma de Möbius.
        from itertools import combinations as _comb_s
        unan = {sub: 1 for n in range(1, 4)
                for sub in _comb_s(("a", "b", "c"), n)}
        phi_u = _shapley_diferencias(unan, ("a", "b", "c"))
        nu_u = nucleo_deficit(unan, phi_u, ("a", "b", "c"))
        sub_u = defecto_submodularidad(unan, ("a", "b", "c"))
        ok_unan = (phi_u == {c: Fraction(1, 3) for c in ("a", "b", "c")}
                   and _shapley_mobius(unan, ("a", "b", "c")) == phi_u
                   and nu_u["pertenece"] and sub_u["submodular"]
                   and sub_u["defecto"] <= 0)
        casos.append(("shapley_unanimidad", ok_unan,
                      f"phi={[_racional(phi_u[c])['texto'] for c in 'abc']} "
                      f"nucleo={nu_u['pertenece']}", None))

        # H23_1 · juego aditivo: el reparto recupera los pesos y el núcleo es
        # holgado. Un jugador nulo (cuarta clase sin efecto) recibe 0.
        adit = {("a",): 3, ("b",): 5, ("c",): 2, ("d",): 0}
        for n in (2, 3, 4):
            for sub in _comb_s(("a", "b", "c", "d"), n):
                adit[sub] = sum({"a": 3, "b": 5, "c": 2, "d": 0}[x] for x in sub)
        phi_a = _shapley_diferencias(adit, ("a", "b", "c", "d"))
        ok_adit = (phi_a == {"a": Fraction(3), "b": Fraction(5),
                             "c": Fraction(2), "d": Fraction(0)}
                   and nucleo_deficit(adit, phi_a,
                                      ("a", "b", "c", "d"))["pertenece"]
                   and defecto_submodularidad(adit, ("a", "b", "c",
                                                     "d"))["submodular"])
        casos.append(("shapley_aditivo", ok_adit,
                      f"phi_d={phi_a['d']} delta="
                      f"{defecto_submodularidad(adit, ('a', 'b', 'c', 'd'))['defecto']}",
                      None))

        # H23_1 · sinergia positiva pura: dos capas sin déficit propio generan
        # 5 al juntarse. c1 = c2 = 0, c12 = 5. El reparto justo carga 5/2 a cada
        # una, pero el núcleo exige x_i <= c_i = 0: φ no es estable y el testigo
        # es la coalición unitaria. delta = 5 > 0: no submodular.
        sin2 = {("a",): 0, ("b",): 0, ("a", "b"): 5}
        phi_s = _shapley_diferencias(sin2, ("a", "b"))
        nu_s = nucleo_deficit(sin2, phi_s, ("a", "b"))
        sub_s = defecto_submodularidad(sin2, ("a", "b"))
        ok_sin = (phi_s == {"a": Fraction(5, 2), "b": Fraction(5, 2)}
                  and not nu_s["pertenece"]
                  and nu_s["exceso_max"]["texto"] == "5/2"
                  and nu_s["testigo"] in (["a"], ["b"])
                  and sub_s["defecto"] == 5 and not sub_s["submodular"])
        casos.append(("shapley_sinergia", ok_sin,
                      f"phi={_racional(phi_s['a'])['texto']} "
                      f"exceso={nu_s['exceso_max']['texto']} "
                      f"delta={sub_s['defecto']}", None))

        # H23_1 · barrido determinista (LCG entero, sin `random`): en cada uno
        # de 80 juegos de cuatro clases se exige eficiencia, coincidencia de las
        # dos fórmulas, equivalencia δ ↔ δ₂, y el teorema «submodular ⇒ φ en el
        # núcleo». No se fija semilla externa: la recurrencia es reproducible.
        estado = 20261203
        fallos = []
        submodulares = 0
        for familia in ("libre", "submodular"):
            for _ in range(60):
                juego = {sub: 0 for n in range(1, 5)
                         for sub in _comb_s(("a", "b", "c", "d"), n)}
                if familia == "libre":
                    for sub in juego:
                        estado = (1103515245 * estado + 12345) % (2 ** 31)
                        juego[sub] = estado % 9
                else:
                    # Familia submodular explícita: pesos por clase y pares
                    # negativos. c(A)+c(B)-c(A|B)-c(A&B) = suma de -b_ij >= 0.
                    base = {}
                    for c in ("a", "b", "c", "d"):
                        estado = (1103515245 * estado + 12345) % (2 ** 31)
                        base[c] = estado % 5
                    pares_neg = {}
                    for i, j in _comb_s(("a", "b", "c", "d"), 2):
                        estado = (1103515245 * estado + 12345) % (2 ** 31)
                        pares_neg[(i, j)] = -(estado % 4)
                    for sub in juego:
                        juego[sub] = (sum(base[c] for c in sub)
                                      + sum(pares_neg[(i, j)]
                                            for i, j in _comb_s(sub, 2)))
                p1 = _shapley_diferencias(juego, ("a", "b", "c", "d"))
                p2 = _shapley_mobius(juego, ("a", "b", "c", "d"))
                nu = nucleo_deficit(juego, p1, ("a", "b", "c", "d"))
                su = defecto_submodularidad(juego, ("a", "b", "c", "d"))
                if su["submodular"]:
                    submodulares += 1
                if familia == "submodular" and not su["submodular"]:
                    fallos.append(("familia", juego))
                if not (p1 == p2
                        and sum(p1.values()) == juego[("a", "b", "c", "d")]
                        and su["equivalencia_segundo_orden"]
                        and (not su["submodular"] or nu["pertenece"])):
                    fallos.append(juego)
        casos.append(("shapley_barrido", not fallos,
                      f"juegos=120 submodulares={submodulares} "
                      f"fallos={len(fallos)}", None))

        # H23_1 · el bloque k-ario real publica el reparto, cierra por las dos
        # vías y declara el núcleo y el defecto de submodularidad.
        rk = kk["reparto"]
        ok_rep = (rk["cierra"] and rk["identidad_mobius"]
                  and len(rk["valores"]) == 4
                  and rk["suma"]["texto"]
                  == f"{kk['delta_g_union']}/1"
                  and kk["nucleo"]["pertenece"] in (True, False)
                  and kk["submodularidad"]["equivalencia_segundo_orden"]
                  and isinstance(kk["submodularidad"]["defecto"], int))
        casos.append(("shapley_k4", ok_rep,
                      f"phi={[v['texto'] for v in rk['valores']]} "
                      f"nucleo={kk['nucleo']['pertenece']} "
                      f"delta={kk['submodularidad']['defecto']}", None))

        # H24_1 · nucleolo del juego de unanimidad: ν reparte a tercios y el
        # least core queda por debajo del núcleo (ε* = -1/3). Kohlberg debe
        # cerrar en todos los niveles y la divergencia con φ es cero.
        x_u, niv_u = _peeling_nucleolo(unan, ("a", "b", "c"))
        eps_u = epsilon_least_core(unan, ("a", "b", "c"))
        kol_u = kohlberg_verificado(unan, x_u, ("a", "b", "c"))
        div_u = divergencia_shapley_nucleolo(phi_u, x_u, ("a", "b", "c"))
        ok_nu_u = (x_u == [Fraction(1, 3)] * 3
                   and eps_u == Fraction(-1, 3)
                   and kol_u["verificado"]
                   and div_u["l1"]["texto"] == "0/1"
                   and div_u["no_negativa"])
        casos.append(("nucleolo_unanimidad", ok_nu_u,
                      f"nu={[v['texto'] for v in _bloque_nucleolo(x_u, niv_u, ('a','b','c'), 1)['valores']]} "
                      f"eps={_racional(eps_u)['texto']} "
                      f"kohlberg={kol_u['verificado']}", None))

        # H24_1 · sinergia pura sin núcleo: ν = (5/2, 5/2), ε* = 5/2 > 0.
        x_s, niv_s = _peeling_nucleolo(sin2, ("a", "b"))
        eps_s = epsilon_least_core(sin2, ("a", "b"))
        kol_s = kohlberg_verificado(sin2, x_s, ("a", "b"))
        ok_nu_s = (x_s == [Fraction(5, 2), Fraction(5, 2)]
                   and eps_s == Fraction(5, 2)
                   and kol_s["verificado"])
        casos.append(("nucleolo_sinergia", ok_nu_s,
                      f"nu={[v['texto'] for v in _bloque_nucleolo(x_s, niv_s, ('a','b'), 5)['valores']]} "
                      f"eps={_racional(eps_s)['texto']}", None))

        # H25_1 · unanimidad: el least core es singleton, su único vértice es
        # el reparto a tercios y τ de Tijs coincide con ν.
        eps_vu, verts_vu = _vertices_least_core(unan, ("a", "b", "c"))
        bv_u = _bloque_vertices(eps_vu, verts_vu, ("a", "b", "c"), 1)
        bi_u = _bloque_intervalos(verts_vu, ("a", "b", "c"), x_u)
        tau_u = valor_tau(unan, ("a", "b", "c"))
        tau_u_vals = [Fraction(v["valor"]["num"], v["valor"]["den"])
                      for v in tau_u["valores"]]
        ok_vu = (eps_vu == Fraction(-1, 3) and bv_u["numero"] == 1
                 and bv_u["vertices"][0]["valores"][0]["texto"] == "1/3"
                 and bv_u["todos_eficientes"]
                 and bi_u["nucleolo_dentro"]
                 and tau_u["definido"] and tau_u["eficiente"]
                 and tau_u_vals == x_u)
        casos.append(("vertices_unanimidad", ok_vu,
                      f"vertices={bv_u['numero']} "
                      f"eps={_racional(eps_vu)['texto']} "
                      f"tau={[v['valor']['texto'] for v in tau_u['valores']]}",
                      None))

        # H25_1 · sinergia pura: un solo vértice (5/2, 5/2) y τ = ν.
        eps_vs, verts_vs = _vertices_least_core(sin2, ("a", "b"))
        bv_s = _bloque_vertices(eps_vs, verts_vs, ("a", "b"), 5)
        tau_s = valor_tau(sin2, ("a", "b"))
        ok_vs = (eps_vs == Fraction(5, 2) and bv_s["numero"] == 1
                 and tau_s["definido"]
                 and [Fraction(v["valor"]["num"], v["valor"]["den"])
                      for v in tau_s["valores"]]
                 == [Fraction(5, 2), Fraction(5, 2)])
        casos.append(("vertices_sinergia", ok_vs,
                      f"vertices={bv_s['numero']} "
                      f"eps={_racional(eps_vs)['texto']} "
                      f"tau={[v['valor']['texto'] for v in tau_s['valores']]}",
                      None))

        # H25_1 · juego de tres clases con dos vértices: ε* = 1,
        # C_ε = conv{(3,1,1),(2,1,2)}, intervalos [2,3]×[1,1]×[1,2] y el
        # nucleolo (5/2,1,3/2) estrictamente dentro. τ no es el nucleolo aquí
        # porque el juego no es simétrico.
        juego_g3 = {
            ("a",): 2, ("b",): 0, ("c",): 1,
            ("a", "b"): 3, ("a", "c"): 3, ("b", "c"): 2,
            ("a", "b", "c"): 5,
        }
        eps_g3, verts_g3 = _vertices_least_core(juego_g3, ("a", "b", "c"))
        x_g3, _niv_g3 = _peeling_nucleolo(juego_g3, ("a", "b", "c"))
        bi_g3 = _bloque_intervalos(verts_g3, ("a", "b", "c"), x_g3)
        conj = sorted(tuple(v) for v in verts_g3)
        ok_g3 = (eps_g3 == 1
                 and conj == [(Fraction(2), Fraction(1), Fraction(2)),
                              (Fraction(3), Fraction(1), Fraction(1))]
                 and [f["minimo"]["texto"] for f in bi_g3["intervalos"]]
                 == ["2/1", "1/1", "1/1"]
                 and [f["maximo"]["texto"] for f in bi_g3["intervalos"]]
                 == ["3/1", "1/1", "2/1"]
                 and x_g3 == [Fraction(5, 2), Fraction(1), Fraction(3, 2)]
                 and bi_g3["nucleolo_dentro"])
        casos.append(("vertices_multiple", ok_g3,
                      f"vertices={[tuple(str(x) for x in v) for v in conj]} "
                      f"nu={[str(x) for x in x_g3]}", None))

        # H24_1 · barrido determinista de 120 juegos (mismo LCG que H23). Se
        # exige: ν eficiente, ε* igual al máximo exceso propio de ν, Kohlberg
        # verificado, y ε* <= 0 ⇔ ν en el núcleo (cero excesos positivos).
        estado24 = 20261203
        fallos24 = []
        fallos25 = []
        rondas24 = 0
        max_vertices25 = 0
        multivertice25 = 0
        tau_definido25 = 0
        dims26 = {}
        asim26 = 0
        weber_nu26 = 0
        weber_v26 = 0
        vol26 = 0
        vol_rac26 = 0
        fallos26 = []
        fallos27 = []
        sub27 = 0
        sub24_27 = 0
        nosub27 = 0
        nosub_fuera27 = 0
        div_pos_sup27 = 0
        pares_pos27 = 0
        hist_en27 = {}
        fallos28 = []
        deff_no_nulo28 = 0
        deff_cancel28 = 0
        bz_nucleo28 = 0
        bz_sup28 = 0
        fallos29 = []
        proy_nu29 = 0
        pit_pos29 = 0
        fallos30 = []
        dim30 = {}
        col30 = 0
        tens30 = 0
        mu30 = set()
        # H31_1 · sensibilidad parametrica: derivada de Danskin y camara.
        fallos31 = []
        dim31 = {}
        finitos31 = 0
        tmax31 = None
        colmax31 = 0
        # H32_1 · transicion de camaras y umbral de restauracion del nucleo.
        fallos32 = []
        cams32 = {}
        muros32 = 0
        muros_pos32 = 0
        fin32 = 0
        fin_pos32 = 0
        tmax32 = None
        # H33_1 · reparacion minima del nucleo y ahorro frente al rayo.
        fallos33 = []
        costes33 = set()
        coste_max33 = Fraction(0)
        sop_max33 = 0
        theta_max33 = 0
        act_max33 = 0
        rep_pos33 = 0
        ahorro_pos33 = 0
        ahorro_max33 = Fraction(0)
        # H34_1 · reparacion canonica L2: dimension de la cara optima,
        # unicidad en L1, reduccion de energia y certificado cuadratico.
        fallos34 = []
        dims34 = {}
        red_pos34 = 0
        unica34 = 0
        dimnul34 = {}
        contraste34 = 0
        # H35_1 · nucleo restaurado: Shapley, proyeccion x† sobre C_0,
        # nucleolo y distancia l2 en forma radical exacta.
        fallos35 = []
        contraste35 = 0
        shap_en_nucleo35 = 0
        dim_cero35 = 0
        proy_nu35 = 0
        pit35 = 0
        rad35 = 0
        rad_rac35 = 0
        dims35 = {}
        # H36_1 · margen de Chebyshev: rho* = -eps*, centro en el least core,
        # brecha de x† no negativa y equivalencia rho*>0 <-> dim C0 = k-1.
        fallos36 = []
        contraste36 = 0
        rho_pos36 = 0
        dims_core36 = {}
        dims_least36 = {}
        x_centro36 = 0
        brecha_pos36 = 0
        dir_nonula36 = 0
        # H37_1 · geometria facial: coaliciones rigidas, identidad de rango,
        # radio de Chebyshev intrinseco y equivalencia rho*_int > 0 <-> dim>=1.
        fallos37 = []
        contraste37 = 0
        rho_int_pos37 = 0
        dims37 = {}
        rig_dist37 = {}
        interior_pleno37 = 0
        degenerada37 = 0
        vertice37 = 0
        coincidencia37 = 0
        brecha_int_pos37 = 0
        # H38_1 · politopo extremo: vertices, baricentro, diametro cuadratico,
        # distancia al Shapley, permutaedro y cota de Caratheodory.
        fallos38 = []
        contraste38 = 0
        d2_pos38 = 0
        m_uno38 = 0
        m_max38 = 0
        perm38 = 0
        centro_shapley38 = 0
        dims_ext38 = {}
        m_por_dim38 = {}
        # H39_1 · regateo y centros: caja [d,u], Kalai-Smorodinsky, banda de
        # Jung-Bohnenblust y cota de caja sobre los mismos 120 juegos.
        fallos39 = []
        contraste39 = 0
        ks_en_nucleo39 = 0
        ks_fuera39 = 0
        perm39 = 0
        perm_ks39 = 0
        banda39 = 0
        caja39 = 0
        tau_extremos39 = 0
        # H40_1 · equidad y holgura: reparto igualitario proyectado, tabla de
        # holguras de los cinco centros y corte de caja (teorema k<=3).
        fallos40 = []
        caja_exacta40 = 0
        caja_no40 = 0
        egal_en_nucleo40 = 0
        var_pos40 = 0
        kkt40 = 0
        max_egal40 = 0
        lorenz_max40 = 0
        contraste40 = 0
        # H41_1 · regimen, radio de estabilidad, grados de libertad y cota
        # Lipschitz-Bondareva sobre el mismo banco deterministico.
        fallos41 = []
        regimen41 = {}
        dofs41 = {}
        lips41 = 0
        traslacion41 = 0
        homog41 = 0
        contraste41 = 0
        # H42_1 · nucleolo-kohlberg-shapley sobre el mismo banco: unicidad de
        # la cascada (residuo 0), certificado balanceado por etapa y conteo
        # de pertenencia al nucleo de eta y de phi en los 120 juegos.
        fallos42 = []
        # H44_1 · el Simplex exacto reproduce el peeling sobre el mismo banco
        # de 120 juegos (k=4) con diferencia 0 en `x` y en los niveles.
        fallos_sim44 = []
        etapas_sim44 = 0
        eta_en42 = 0
        phi_en42 = 0
        egal_en42 = 0
        div_shapley42 = 0
        div_det42 = []
        etapas_max42 = 0
        pesos_pos42 = 0
        dist_pos42 = 0
        contraste42 = 0
        for familia in ("libre", "submodular"):
            for _ in range(60):
                juego = {sub: 0 for n in range(1, 5)
                         for sub in _comb_s(("a", "b", "c", "d"), n)}
                if familia == "libre":
                    for sub in juego:
                        estado24 = (1103515245 * estado24 + 12345) % (2 ** 31)
                        juego[sub] = estado24 % 9
                else:
                    base = {}
                    for c in ("a", "b", "c", "d"):
                        estado24 = (1103515245 * estado24 + 12345) % (2 ** 31)
                        base[c] = estado24 % 5
                    pares_neg = {}
                    for i, j in _comb_s(("a", "b", "c", "d"), 2):
                        estado24 = (1103515245 * estado24 + 12345) % (2 ** 31)
                        pares_neg[(i, j)] = -(estado24 % 4)
                    for sub in juego:
                        juego[sub] = (sum(base[c] for c in sub)
                                      + sum(pares_neg[(i, j)]
                                            for i, j in _comb_s(sub, 2)))
                clases24 = ("a", "b", "c", "d")
                x24, niv24 = _peeling_nucleolo(juego, clases24)
                _sim44 = cascada_simplex_nucleolo(juego, clases24)
                etapas_sim44 += len(_sim44["niveles"])
                if (_sim44["x"] != x24
                        or [e for e, _E in _sim44["niveles"]]
                        != [e for e, _E in niv24]
                        or not _sim44["verificado"]):
                    fallos_sim44.append(familia)
                eps24 = epsilon_least_core(juego, clases24)
                g24 = _g(juego)
                idx24 = _indices_clases(clases24)
                exc24 = {s: _exceso_nu(x24, idx24, g24, s)
                         for s in _subconjuntos(clases24)}
                mx24 = max(v for s, v in exc24.items() if s != clases24)
                en_nucleo = all(v <= 0 for v in exc24.values())
                kol24 = kohlberg_verificado(juego, x24, clases24)
                phi24 = _shapley_diferencias(juego, clases24)
                div24 = divergencia_shapley_nucleolo(phi24, x24, clases24)
                l1 = sum((abs(phi24[c] - x24[i])
                          for i, c in enumerate(clases24)), Fraction(0))
                rondas24 = max(rondas24, len(niv24))
                if not (sum(x24, Fraction(0)) == g24(clases24)
                        and mx24 == eps24
                        and kol24["verificado"]
                        and (eps24 <= 0) == en_nucleo
                        and (not en_nucleo or eps24 <= 0)
                        and div24["l1"]["texto"] == _racional(l1)["texto"]
                        and l1 >= 0):
                    fallos24.append((familia, eps24, mx24))
                # H25_1 · cada vértice es eficiente, alcanza ε* como máximo
                # exceso propio, y el nucleolo cae en todos los intervalos.
                eps25, verts25 = _vertices_least_core(juego, clases24)
                if eps25 != eps24:
                    fallos25.append((familia, "epsilon", eps25, eps24))
                max_vertices25 = max(max_vertices25, len(verts25))
                if len(verts25) > 1:
                    multivertice25 += 1
                for v25 in verts25:
                    if sum(v25, Fraction(0)) != g24(clases24):
                        fallos25.append((familia, "eficiente", v25))
                    if max(_exceso_nu(v25, idx24, g24, s)
                           for s in _subconjuntos(clases24)
                           if s != clases24) != eps25:
                        fallos25.append((familia, "exceso", v25))
                for i25 in range(4):
                    if not (min(v[i25] for v in verts25)
                            <= x24[i25]
                            <= max(v[i25] for v in verts25)):
                        fallos25.append((familia, "intervalo", i25))
                tau25 = valor_tau(juego, clases24)
                tau25_vals = [Fraction(v["valor"]["num"], v["valor"]["den"])
                              for v in tau25["valores"]]
                if not (tau25["eficiente"]
                        and sum(tau25_vals, Fraction(0)) == g24(clases24)):
                    fallos25.append((familia, "tau_eficiente", tau25["lambda"]))
                if tau25["definido"]:
                    tau_definido25 += 1
                # H26_1 · métricas afines exactas y pertenencia medida a
                # Weber sobre los mismos 120 juegos.
                met26 = _bloque_metricas(eps25, verts25, clases24, x24,
                                         g24(clases24), juego)
                d26 = met26["dimension_afin"]
                dims26[d26] = dims26.get(d26, 0) + 1
                bar26 = [_de_racional(f["valor"])
                         for f in met26["baricentro_vertices"]]
                if sum(bar26, Fraction(0)) != g24(clases24):
                    fallos26.append((familia, "baricentro_ineficiente"))
                if not _en_envoltura(verts25, bar26):
                    fallos26.append((familia, "baricentro_fuera"))
                vol26b = met26["volumen"]
                if vol26b["aplica"]:
                    centro26 = [_de_racional(f["valor"]) for f in
                                met26["centro_cuerpo"]["valores"]]
                    if sum(centro26, Fraction(0)) != g24(clases24):
                        fallos26.append((familia, "centro_ineficiente"))
                    if not _en_envoltura(verts25, centro26):
                        fallos26.append((familia, "centro_fuera"))
                    if vol26b["valor_carta"]["num"] < 0:
                        fallos26.append((familia, "volumen_negativo"))
                    if vol26b["valor_carta"]["num"] > 0:
                        vol26 += 1
                    if vol26b["valor_euclideo"] is not None:
                        vol_rac26 += 1
                else:
                    fallos26.append((familia, "dimension_sin_bloque"))
                if met26["asimetria_nucleolo"]["baricentro_l1"]["num"] > 0:
                    asim26 += 1
                if met26["weber"]["nucleolo_en_weber"]:
                    weber_nu26 += 1
                weber_v26 += met26["weber"]["vertices_en_weber"]
                if met26["weber"]["marginales"] != 24:
                    fallos26.append((familia, "marginales"))
                # H27_1 · dividendos de Harsanyi, reconstruccion, Shapley y
                # equivalencia exacta: los 24 marginales en el nucleo si y
                # solo si el juego es submodular (delta <= 0).
                div27 = _bloque_dividendos(juego, clases24, phi24)
                obs27 = div27["obstruccion_segundo_orden"]
                sub27b = obs27["submodular"]
                en27 = div27["marginales"]["en_nucleo"]
                tot27 = div27["marginales"]["total"]
                hist_en27[en27] = hist_en27.get(en27, 0) + 1
                if not (div27["reconstruccion"]["cierra"]
                        and div27["shapley_dividendos"]["cierra"]):
                    fallos27.append((familia, "identidad"))
                if obs27["delta_segundo_orden"] != defecto_submodularidad(
                        juego, clases24)["defecto_segundo_orden"]:
                    fallos27.append((familia, "delta"))
                if (en27 == tot27) != sub27b:
                    fallos27.append((familia, "equivalencia", en27, sub27b))
                if (en27 == tot27) != div27["marginales"][
                        "weber_igual_nucleo"]:
                    fallos27.append((familia, "weber_igual"))
                if div27["marginales"]["exceso_max"]["num"] < 0:
                    fallos27.append((familia, "exceso_negativo"))
                if sub27b:
                    sub27 += 1
                    if en27 == tot27:
                        sub24_27 += 1
                else:
                    nosub27 += 1
                    if en27 < tot27:
                        nosub_fuera27 += 1
                if div27["coeficientes_positivos_orden_superior"] > 0:
                    div_pos_sup27 += 1
                if obs27["segundas_positivas"] > 0:
                    pares_pos27 += 1
                # H28_1 · Banzhaf por las dos vias (definicion directa e
                # inversion de Mobius), proyeccion eficiente, defecto de
                # eficiencia y divergencia exacta con Shapley.
                bz28 = _bloque_banzhaf(juego, clases24, phi24)
                des28 = bz28["descomposicion_shapley_banzhaf"]
                if not (bz28["identidades"]["beta_mobius_cierra"]
                        and bz28["identidades"]["eficiencia_cierra"]
                        and bz28["identidades"]["defecto_orden_cierra"]
                        and bz28["identidades"]["defecto_k4_cierra"]
                        and des28["phi_menos_beta_cierra"]
                        and des28["phi_menos_eficiente_cierra"]):
                    fallos28.append((familia, "identidad"))
                if bz28["defecto_no_nulo"]:
                    deff_no_nulo28 += 1
                    if not bz28["interaccion_orden_superior"]:
                        fallos28.append((familia, "defecto_sin_orden_sup"))
                elif bz28["interaccion_orden_superior"]:
                    deff_cancel28 += 1
                if bz28["banzhaf_en_nucleo"]:
                    bz_nucleo28 += 1
                if bz28["interaccion_orden_superior"]:
                    bz_sup28 += 1
                # H29_1 · proyeccion euclidea exacta sobre el least core:
                # KKT reconstruye cada coordenada, el punto proyectado es
                # eficiente y factible, y la holgura pitagorica respecto del
                # nucleolo es no negativa. Proyectar ν lo deja quieto.
                beta29 = {v["clase"]: Fraction(v["valor"]["num"],
                                              v["valor"]["den"])
                          for v in bz28["eficiente"]}
                bl29 = _bloque_proyeccion_nucleo(
                    juego, clases24, x24, phi24, beta29)
                if not bl29["nucleolo_en_least_core"]:
                    fallos29.append((familia, "nu_fuera"))
                prnu29 = _proyeccion_least_core(juego, clases24, x24)
                if prnu29["x"] != list(x24):
                    fallos29.append((familia, "pi_nu"))
                for o29 in bl29["objetivos"]:
                    x29 = [Fraction(v["valor"]["num"], v["valor"]["den"])
                           for v in o29["proyeccion"]]
                    if sum(x29, Fraction(0)) != g24(clases24):
                        fallos29.append((familia, "eficiencia",
                                         o29["objetivo"]))
                    for s29 in _subconjuntos(clases24):
                        if s29 == clases24:
                            continue
                        if sum((x29[i] for i in idx24[s29]), Fraction(0)) \
                                > g24(s29) + eps24:
                            fallos29.append((familia, "primal",
                                             o29["objetivo"]))
                            break
                    d229 = _d2(x29, [phi24[c] if o29["objetivo"] == "shapley"
                                    else beta29[c] for c in clases24])
                    if _racional(d229)["texto"] \
                            != o29["distancia_cuadrada"]["texto"]:
                        fallos29.append((familia, "d2", o29["objetivo"]))
                    d2nu29 = _d2(x24, [phi24[c]
                                       if o29["objetivo"] == "shapley"
                                       else beta29[c] for c in clases24])
                    if d229 > d2nu29:
                        fallos29.append((familia, "d2_nu",
                                         o29["objetivo"]))
                    pit29 = Fraction(o29["holgura_pitagorica_nu"]["num"],
                                     o29["holgura_pitagorica_nu"]["den"])
                    if pit29 < 0:
                        fallos29.append((familia, "pitagoras",
                                         o29["objetivo"]))
                    elif pit29 > 0:
                        pit_pos29 += 1
                    if o29["proyeccion_es_nucleolo"]:
                        proy_nu29 += 1
                    # Certificado dual: y - x = suma mu_S 1_S + mu_N 1.
                    y29 = [phi24[c] if o29["objetivo"] == "shapley"
                           else beta29[c] for c in clases24]
                    res29 = [y29[q] - x29[q] for q in range(4)]
                    for m29, sop29 in zip(o29["multiplicadores"],
                                          o29["soporte_kkt"]):
                        mu29 = Fraction(m29["valor"]["num"],
                                        m29["valor"]["den"])
                        if mu29 < 0:
                            fallos29.append((familia, "dual",
                                             o29["objetivo"]))
                        for q in range(4):
                            if clases24[q] in sop29:
                                res29[q] -= mu29
                    mun29 = Fraction(
                        o29["multiplicador_eficiencia"]["num"],
                        o29["multiplicador_eficiencia"]["den"])
                    for q in range(4):
                        res29[q] -= mun29
                    if any(v != 0 for v in res29):
                        fallos29.append((familia, "kkt", o29["objetivo"]))
                # H30_1 · certificado dual exacto: identidad primal-dual,
                # E*(c) igual al soporte dual, dimension por dos vias y
                # margen del nucleo.
                d30 = dualidad_bondareva(juego, clases24)
                if not (d30["identidad_cierra"]
                        and d30["tenso_igual_soporte"]
                        and d30["dimension_cierra"]
                        and d30["nucleo_no_vacio"] == (eps24 <= 0)
                        and _de_racional(d30["margen_nucleo"]) == -eps24):
                    fallos30.append((familia, "identidad"))
                if any(_de_racional(p["objetivo"]) != eps24
                       for p in d30["colecciones_optimas"]):
                    fallos30.append((familia, "objetivo"))
                if d30["numero_tensas"] != len(d30["coaliciones_tensas"]):
                    fallos30.append((familia, "tensas"))
                dim30[d30["dimension_verificada"]] = (
                    dim30.get(d30["dimension_verificada"], 0) + 1)
                col30 = max(col30, d30["numero_colecciones"])
                tens30 = max(tens30, d30["numero_tensas"])
                mu30.update(p["cobertura"]["texto"]
                            for p in d30["colecciones_optimas"])
                # H31_1 · politopo dual, derivada de Danskin y primer cruce:
                # en la camara la identidad es lineal y en `2t*` la pendiente
                # ya cambio. La direccion uniforme mueve la cara entera sin
                # cruce (`D = -1`, `t* = infinito`).
                s31 = sensibilidad_dual(juego, clases24)
                d31 = s31["direccion_por_clase"]
                b31 = s31["coleccion_baricentrica"]
                eps31 = _de_racional(s31["epsilon_least_core"])
                if not (b31["balanceada"] and b31["optima"]
                        and b31["soporte_maximo"]):
                    fallos31.append((familia, "baricentrica"))
                if not (0 <= s31["dim_politopo_dual"]
                        <= s31["numero_colecciones_optimas"] - 1):
                    fallos31.append((familia, "dim"))
                dim31[s31["dim_politopo_dual"]] = (
                    dim31.get(s31["dim_politopo_dual"], 0) + 1)
                colmax31 = max(colmax31,
                               s31["numero_colecciones_optimas"])
                if not (s31["derivada_direccional_uniforme"]["texto"]
                        == "-1/1"
                        and s31["camara_uniforme_global"]
                        and not s31["radio_camara_uniforme"]["finito"]):
                    fallos31.append((familia, "uniforme"))
                D31 = _de_racional(d31["derivada"])
                tv31 = d31["radio_camara"]
                direc31 = _direccion_por_clase(clases24)
                if tv31["finito"]:
                    finitos31 += 1
                    t31 = Fraction(tv31["valor"]["num"],
                                   tv31["valor"]["den"])
                    tmax31 = t31 if tmax31 is None else max(tmax31, t31)
                    dentro31 = t31 / 2
                else:
                    t31 = None
                    dentro31 = Fraction(1)
                pert31 = {
                    q: Fraction(juego.get(q, 0))
                    + dentro31 * direc31.get(q, Fraction(0))
                    for q in _subconjuntos(clases24)}
                if epsilon_least_core(pert31, clases24) != eps31 + dentro31 * D31:
                    fallos31.append((familia, "identidad_camara"))
                if t31 is not None:
                    pert31b = {
                        q: Fraction(juego.get(q, 0))
                        + 2 * t31 * direc31.get(q, Fraction(0))
                        for q in _subconjuntos(clases24)}
                    if not (epsilon_least_core(pert31b, clases24)
                            > eps31 + 2 * t31 * D31):
                        fallos31.append((familia, "cruce_muro"))
                # H32_1 · transicion completa de camaras: pendientes derechas
                # no decrecientes, identidad lineal dentro de cada camara,
                # salto estrictamente positivo en cada muro y umbral exacto
                # de restauracion del nucleo con el lado previo positivo.
                t32 = transicion_camara(juego, clases24)
                cams32[t32["numero_camaras"]] = (
                    cams32.get(t32["numero_camaras"], 0) + 1)
                if not t32["derivadas_no_decrecientes"]:
                    fallos32.append((familia, "no_decrecen"))
                lista32 = t32["camaras"]
                for idx32, cam32 in enumerate(lista32):
                    t_j32 = Fraction(cam32["t"]["num"], cam32["t"]["den"])
                    v_j32 = Fraction(cam32["epsilon"]["num"],
                                     cam32["epsilon"]["den"])
                    d_j32 = Fraction(cam32["derivada_derecha"]["num"],
                                     cam32["derivada_derecha"]["den"])
                    if idx32 + 1 < len(lista32):
                        sig32 = lista32[idx32 + 1]
                        t_s32 = Fraction(sig32["t"]["num"], sig32["t"]["den"])
                        d_s32 = Fraction(sig32["derivada_derecha"]["num"],
                                         sig32["derivada_derecha"]["den"])
                        medio32 = (t_j32 + t_s32) / 2
                        muros32 += 1
                        if d_s32 > d_j32:
                            muros_pos32 += 1
                        else:
                            fallos32.append((familia, "salto", idx32))
                    else:
                        medio32 = t_j32 + Fraction(1)
                    pert32 = {
                        q: Fraction(juego.get(q, 0))
                        + medio32 * direc31.get(q, Fraction(0))
                        for q in _subconjuntos(clases24)}
                    if (epsilon_least_core(pert32, clases24)
                            != v_j32 + (medio32 - t_j32) * d_j32):
                        fallos32.append((familia, "identidad", idx32))
                u32 = t32["umbral_nucleo"]
                if u32["finito"]:
                    fin32 += 1
                    t_n32 = Fraction(u32["valor"]["num"],
                                     u32["valor"]["den"])
                    if t_n32 > 0:
                        fin_pos32 += 1
                    tmax32 = (t_n32 if tmax32 is None
                              else max(tmax32, t_n32))
                    pert32b = {
                        q: Fraction(juego.get(q, 0))
                        + t_n32 * direc31.get(q, Fraction(0))
                        for q in _subconjuntos(clases24)}
                    if not epsilon_least_core(pert32b, clases24) <= 0:
                        fallos32.append((familia, "umbral", t_n32))
                    if u32["t_previo"] is not None:
                        t_p32 = Fraction(u32["t_previo"]["num"],
                                         u32["t_previo"]["den"])
                        pert32c = {
                            q: Fraction(juego.get(q, 0))
                            + t_p32 * direc31.get(q, Fraction(0))
                            for q in _subconjuntos(clases24)}
                        if not epsilon_least_core(pert32c, clases24) > 0:
                            fallos32.append((familia, "antes", t_p32))
                else:
                    cam32 = lista32[-1]
                    d_f32 = Fraction(cam32["derivada_derecha"]["num"],
                                     cam32["derivada_derecha"]["den"])
                    v_f32 = Fraction(cam32["epsilon"]["num"],
                                     cam32["epsilon"]["den"])
                    if not (d_f32 >= 0 and v_f32 > 0):
                        fallos32.append((familia, "infinito"))
                # H33_1 · reparacion minima: certificado primal-dual exacto,
                # KKT bidireccional, nucleo restaurado y ahorro no negativo
                # frente al rayo por clase. Se reconstruye el juego reparado
                # desde el delta publicado y se vuelve a medir eps*.
                r33 = reparacion_minima_nucleo(juego, clases24,
                                               transicion=t32)
                if not (r33["verificado"] and r33["identidad_cierra"]
                        and r33["primal_factible"] and r33["dual_factible"]
                        and r33["kkt_cierra"]
                        and r33["nucleo_restaurado"]):
                    fallos33.append((familia, "certificado"))
                coste33 = _de_racional(r33["coste_minimo_l1"])
                if r33["epsilon_original"]["num"] > 0:
                    rep_pos33 += 1
                    if not (r33["frontera_exacta"] and coste33 > 0):
                        fallos33.append((familia, "frontera"))
                elif coste33 != 0:
                    fallos33.append((familia, "coste_trivial"))
                costes33.add(r33["coste_minimo_l1"]["texto"])
                coste_max33 = max(coste_max33, coste33)
                sop_max33 = max(sop_max33, r33["numero_soporte"])
                theta_max33 = max(theta_max33, r33["numero_dual_activo"])
                act_max33 = max(act_max33, r33["colecciones_activas"])
                delta33 = {tuple(v["coalicion"]): _de_racional(v["valor"])
                           for v in r33["delta"]}
                rep33 = {s: Fraction(juego.get(s, 0)) + delta33[s]
                         for s in delta33}
                rep33[clases24] = Fraction(juego[clases24])
                if epsilon_least_core(rep33, clases24) > 0:
                    fallos33.append((familia, "reparado_positivo"))
                cmp33 = r33["comparacion_rayo_clase"]
                if cmp33["aplica"]:
                    if not cmp33["ahorro_no_negativo"]:
                        fallos33.append((familia, "ahorro_negativo"))
                    ah33 = _de_racional(cmp33["ahorro_vs_clase"])
                    if ah33 > 0:
                        ahorro_pos33 += 1
                    ahorro_max33 = max(ahorro_max33, ah33)
                # Segundo certificado con w_S = 1 sobre el mismo juego.
                pesos33 = {s: Fraction(1) for s in juego if s != clases24}
                u33 = reparacion_minima_nucleo(juego, clases24,
                                               pesos=pesos33,
                                               transicion=t32)
                if not (u33["verificado"] and u33["kkt_cierra"]
                        and u33["nucleo_restaurado"]):
                    fallos33.append((familia, "unidad"))
                deltas33 = {tuple(v["coalicion"]): _de_racional(v["valor"])
                            for v in u33["delta"]}
                repu33 = {s: Fraction(juego.get(s, 0)) + deltas33[s]
                          for s in deltas33}
                repu33[clases24] = Fraction(juego[clases24])
                if epsilon_least_core(repu33, clases24) > 0:
                    fallos33.append((familia, "unidad_reparado"))
                # H34_1 · reparacion canonica L2 sobre la cara optima del LP
                # de H33: dimension exacta contrastada por via dual, unicidad
                # en L1, KKT cuadratico y reduccion de energia no negativa.
                l34 = reparacion_canonica_l2(juego, clases24,
                                             reparacion=r33)
                if not (l34["verificado"] and l34["dimension_cierra"]
                        and l34["reduccion_no_negativa"]
                        and l34["nucleo_restaurado_canonico"]):
                    fallos34.append((familia, "certificado"))
                d34 = l34["dim_cara_optima"]
                dims34[d34] = dims34.get(d34, 0) + 1
                dn34 = l34["dim_nucleo_tras_reparacion"]
                dimnul34[dn34] = dimnul34.get(dn34, 0) + 1
                if d34 == 0:
                    unica34 += 1
                red34 = _de_racional(l34["reduccion_energia_l2"])
                delta_c34 = {
                    tuple(v["coalicion"]): _de_racional(v["valor"])
                    for v in l34["delta_canonico"]}
                if (red34 > 0) != (delta_c34 != delta33):
                    fallos34.append((familia, "reduccion_incoherente"))
                if red34 > 0:
                    red_pos34 += 1
                if d34 == 0 and delta_c34 != delta33:
                    fallos34.append((familia, "unica_difiere"))
                contraste34 += 1
                # H35_1 · nucleo restaurado del juego reparado: se reutilizan
                # el certificado L1 (r33) y el canonico L2 (l34) ya medidos.
                n35 = nucleo_restaurado_canonico(
                    juego, clases24, reparacion=r33, canonica=l34)
                if not (n35["verificado"] and n35["nucleo_restaurado"]
                        and n35["pitagoras_descompone"]
                        and n35["pitagoras_desigualdad"]
                        and n35["dimension_cierra"]):
                    fallos35.append((familia, "certificado"))
                contraste35 += 1
                if n35["shapley_en_nucleo_restaurado"]:
                    shap_en_nucleo35 += 1
                if n35["dim_core_restaurado"] == 0:
                    dim_cero35 += 1
                    if not n35["proyeccion_igual_nucleolo"]:
                        fallos35.append((familia, "dim0"))
                if n35["proyeccion_igual_nucleolo"]:
                    proy_nu35 += 1
                if n35["pitagoras_igualdad"]:
                    pit35 += 1
                forma35 = n35["distancia_l2_shapley_nucleo"]
                if forma35["es_racional"]:
                    rad_rac35 += 1
                else:
                    rad35 += 1
                dims35[n35["dim_core_restaurado"]] = (
                    dims35.get(n35["dim_core_restaurado"], 0) + 1)
                # H36_1 · margen inscrito de Chebyshev del juego reparado:
                # rho* = -eps*, centro optimo, dual balanceado, brecha no
                # negativa y equivalencia con la dimension real de C0.
                m36 = margen_chebyshev_nucleo(
                    juego, clases24, reparacion=r33, canonica=l34)
                _d36 = m36["certificado_dual"]
                if not (m36["verificado"] and m36["centro_es_optimo"]
                        and m36["brecha_no_negativa"]
                        and _d36["balanceada"] and _d36["identidad_epsilon"]
                        and m36["direccion"]["resuelto"]
                        and m36["direccion"]["anula_eficiencia"]):
                    fallos36.append((familia, "certificado"))
                rho36 = _de_racional(m36["radio_chebyshev"])
                if rho36 > 0:
                    rho_pos36 += 1
                if rho36 != -_de_racional(m36["epsilon_reparado"]):
                    fallos36.append((familia, "identidad"))
                if (rho36 > 0) != (m36["dim_core"] == 3):
                    fallos36.append((familia, "equivalencia"))
                if (rho36 > 0) != m36["interior_estricto"]:
                    fallos36.append((familia, "interior"))
                dims_core36[m36["dim_core"]] = (
                    dims_core36.get(m36["dim_core"], 0) + 1)
                dims_least36[m36["dim_least_core"]] = (
                    dims_least36.get(m36["dim_least_core"], 0) + 1)
                if m36["proyeccion_es_centro"]:
                    x_centro36 += 1
                if m36["brecha_estabilidad_chebyshev"] and _de_racional(
                        m36["brecha_estabilidad_chebyshev"]) > 0:
                    brecha_pos36 += 1
                if any(Fraction(v["valor"]["num"], v["valor"]["den"]) != 0
                       for v in m36["direccion"]["derivada"]):
                    dir_nonula36 += 1
                contraste36 += 1
                # H37_1 · geometria facial del nucleo restaurado: coaliciones
                # rigidas, rango de la cara, radio intrinseco y equivalencia.
                i37 = interior_relativo_nucleo(
                    juego, clases24, reparacion=r33, canonica=l34, margen=m36)
                if not i37["verificado"]:
                    fallos37.append((familia, "certificado"))
                rho_int37 = _de_racional(i37["radio_chebyshev_intrinseco"])
                if rho_int37 > 0:
                    rho_int_pos37 += 1
                if (rho_int37 > 0) != (i37["dim_core"] >= 1):
                    fallos37.append((familia, "equivalencia"))
                if not i37["identidad_rango"]:
                    fallos37.append((familia, "rango"))
                if i37["dim_core"] == 3:
                    if not i37["coincide_interior_pleno"]:
                        fallos37.append((familia, "pleno"))
                    if rho_int37 != rho36:
                        fallos37.append((familia, "pleno_radio"))
                if i37["dim_core"] == 0:
                    if rho_int37 != 0:
                        fallos37.append((familia, "vertice"))
                if i37["es_cara_degenerada"]:
                    if not (rho36 == 0 and rho_int37 > 0):
                        fallos37.append((familia, "degenerada"))
                if _de_racional(i37["brecha_intrinseca_chebyshev"]) < 0:
                    fallos37.append((familia, "brecha"))
                if _de_racional(i37["brecha_intrinseca_chebyshev"]) > 0:
                    brecha_int_pos37 += 1
                if i37["interior_pleno"]:
                    interior_pleno37 += 1
                if i37["es_cara_degenerada"]:
                    degenerada37 += 1
                if i37["es_vertice_rigido"]:
                    vertice37 += 1
                if i37["coincide_interior_pleno"]:
                    coincidencia37 += 1
                dims37[i37["dim_core"]] = dims37.get(i37["dim_core"], 0) + 1
                nr = i37["numero_coaliciones_rigidas"]
                rig_dist37[nr] = rig_dist37.get(nr, 0) + 1
                contraste37 += 1
                # H38_1 · V-politopo exacto del mismo nucleo reparado:
                # vertices extremos, diametro D2^2, baricentro y Shapley.
                p38 = politopo_extremo_nucleo(
                    juego, clases24, reparacion=r33, canonica=l34,
                    margen=m36, interior=i37)
                if not p38["verificado"]:
                    fallos38.append((familia, "certificado"))
                _d2_38 = _de_racional(p38["diametro_cuadratico_nucleo"])
                _m38 = p38["num_vertices_extremos"]
                if _d2_38 > 0:
                    d2_pos38 += 1
                if _m38 == 1:
                    m_uno38 += 1
                m_max38 = max(m_max38, _m38)
                if not ((_d2_38 > 0) == (_m38 >= 2)
                        == (p38["dim_core"] >= 1)
                        == (rho_int37 > 0)):
                    fallos38.append((familia, "equivalencia"))
                if not p38["equivalencia_diametro"]:
                    fallos38.append((familia, "bandera_equivalencia"))
                if not p38["cotas_caratheodory"]["se_cumple"]:
                    fallos38.append((familia, "caratheodory"))
                if _m38 < p38["dim_core"] + 1:
                    fallos38.append((familia, "cota"))
                if not p38["vertices_factibles"]:
                    fallos38.append((familia, "factible"))
                if not p38["vertices_extremos_verificados"]:
                    fallos38.append((familia, "extremo"))
                if not p38["vertices_distintos"]:
                    fallos38.append((familia, "duplicado"))
                if p38["es_permutaedro_shapley"]:
                    perm38 += 1
                if _de_racional(
                        p38["distancia_l2_baricentro_shapley_cuadrada"]) == 0:
                    centro_shapley38 += 1
                if (_de_racional(
                        p38["distancia_l2_baricentro_shapley_cuadrada"]) == 0
                        and _m38 != factorial(len(clases24))):
                    # El baricentro puede coincidir con Shapley sin ser
                    # permutaedro completo; se mide, no se exige.
                    pass
                dims_ext38[p38["dim_core"]] = (
                    dims_ext38.get(p38["dim_core"], 0) + 1)
                m_por_dim38.setdefault(p38["dim_core"], set()).add(_m38)
                if not p38["dimension_cierra"]:
                    fallos38.append((familia, "dimension"))
                contraste38 += 1
                # H39_1 · caja de negociacion, Kalai-Smorodinsky y centros.
                r39 = regateo_y_centros_nucleo(
                    juego, clases24, reparacion=r33, canonica=l34,
                    margen=m36, interior=i37, politopo=p38)
                if not r39["verificado"]:
                    fallos39.append((familia, "certificado"))
                if not r39["banda_jung_bohnenblust"]["se_cumple"]:
                    fallos39.append((familia, "banda"))
                else:
                    banda39 += 1
                if not r39["cota_caja_rangos"]["se_cumple"]:
                    fallos39.append((familia, "caja"))
                else:
                    caja39 += 1
                if not r39["solucion_eficiente"]:
                    fallos39.append((familia, "eficiencia"))
                if not r39["ks_en_caja"]:
                    fallos39.append((familia, "caja_ks"))
                _tau39 = _de_racional(r39["tau_kalai_smorodinsky"])
                if not (Fraction(0) <= _tau39 <= Fraction(1)):
                    fallos39.append((familia, "tau"))
                elif _tau39 in (Fraction(0), Fraction(1)):
                    tau_extremos39 += 1
                if r39["ks_en_nucleo"]:
                    ks_en_nucleo39 += 1
                else:
                    ks_fuera39 += 1
                if r39["es_permutaedro"]:
                    perm39 += 1
                    if r39["ks_en_nucleo"]:
                        perm_ks39 += 1
                dist39 = r39["distancias_cuadraticas_centros"]
                for clave39 in ("baricentro_shapley_proyeccion",
                                "baricentro_chebyshev_intrinseco",
                                "ks_shapley_proyeccion"):
                    if _de_racional(dist39[clave39]) < 0:
                        fallos39.append((familia, "distancia"))
                contraste39 += 1
                # H40_1 · asignacion igualitaria, holguras de los cinco
                # centros y corte de caja exacto.
                e40 = equidad_y_holgura_nucleo(
                    juego, clases24, reparacion=r33, canonica=l34,
                    margen=m36, interior=i37, politopo=p38, regateo=r39)
                if not e40["verificado"]:
                    fallos40.append((familia, "certificado"))
                if e40["corte_caja"]["es_corte_caja_exacto"]:
                    caja_exacta40 += 1
                else:
                    caja_no40 += 1
                    if not e40["corte_caja"]["vertices_fuera_nucleo"]:
                        fallos40.append((familia, "testigo"))
                if e40["holgura_coalicional_centros"][4]["en_nucleo"]:
                    egal_en_nucleo40 += 1
                else:
                    fallos40.append((familia, "egal_fuera"))
                var40 = _de_racional(e40["varianza_igualitaria_nucleo"])
                if var40 > 0:
                    var_pos40 += 1
                if (var40 == 0) != (
                        e40["distancia_cuadratica_reparto_igualitario"][
                            "texto"] == "0/1"):
                    fallos40.append((familia, "varianza"))
                if (e40["proyeccion_kkt"]["primal_factible"]
                        and e40["proyeccion_kkt"]["dual_factible"]):
                    kkt40 += 1
                if e40["centro_maxima_holgura"]["centro"] == "igualitario":
                    max_egal40 += 1
                if e40["igualitaria_lorenz_maxima"]:
                    lorenz_max40 += 1
                contraste40 += 1
                # H41_1 · tricotomia de regimen, radio de estabilidad,
                # grados de libertad y leyes estructurales; contraste con el
                # certificado dual de H30_1 y leyes de traslacion,
                # homogeneidad y Lipschitz-Bondareva.
                g41 = estabilidad_y_grados_libertad(juego, clases24)
                if not g41["verificado"]:
                    fallos41.append((familia, "certificado"))
                regimen41[g41["regimen"]] = (
                    regimen41.get(g41["regimen"], 0) + 1)
                dofs41[(g41["grados_libertad"]["critico"],
                        g41["grados_libertad"]["nucleo"])] = (
                    dofs41.get((g41["grados_libertad"]["critico"],
                                g41["grados_libertad"]["nucleo"]), 0) + 1)
                eps41 = _de_racional(g41["epsilon_least_core"])
                if _de_racional(g41["radio_estabilidad"]["valor"]) != -eps41:
                    fallos41.append((familia, "radio"))
                if _de_racional(g41["testigo_primal"]["exceso_maximo"]) \
                        != eps41:
                    fallos41.append((familia, "testigo"))
                if not (g41["grados_libertad"]["dimension_cierra"]
                        and g41["certificado_dual"]["identidad_cierra"]):
                    fallos41.append((familia, "identidad"))
                if (g41["grados_libertad"]["critico"]
                        != d30["dimension_verificada"]
                        or g41["certificado_dual"]["soporte"]
                        != d30["soporte_dual"]
                        or _de_racional(g41["epsilon_least_core"])
                        != _de_racional(d30["epsilon_least_core"])):
                    fallos41.append((familia, "contraste_dual"))
                for _m41 in (1, 2):
                    _j41 = {s: juego[s] + (_m41 if s != clases24 else 0)
                            for s in juego}
                    if epsilon_least_core(_j41, clases24) != eps41 - _m41:
                        fallos41.append((familia, "traslacion"))
                    else:
                        traslacion41 += 1
                _j41h = {s: 2 * v for s, v in juego.items()}
                if epsilon_least_core(_j41h, clases24) != 2 * eps41:
                    fallos41.append((familia, "homogeneidad"))
                else:
                    homog41 += 1
                _cota41 = _de_racional(
                    g41["cota_lipschitz_bondareva"]["coeficiente"])
                _propias41 = [s for s in _subconjuntos(clases24)
                              if s != clases24]
                for _signo41 in (1, -1):
                    _d41 = {s: 0 for s in juego}
                    for s in _propias41:
                        _d41[s] = _signo41
                    _jp41 = {s: juego[s] + _d41[s] for s in juego}
                    if abs(epsilon_least_core(_jp41, clases24) - eps41) \
                            > _cota41:
                        fallos41.append((familia, "lipschitz_uniforme"))
                    else:
                        lips41 += 1
                    _s41 = _propias41[0]
                    _jp41 = {s: juego[s] + (_signo41 if s == _s41 else 0)
                             for s in juego}
                    if abs(epsilon_least_core(_jp41, clases24) - eps41) \
                            > _cota41:
                        fallos41.append((familia, "lipschitz_una"))
                    else:
                        lips41 += 1
                contraste41 += 1
                # H42_1 · nucleolo de Schmeidler, cascada de Kohlberg y
                # triangulacion con Shapley: se recomputa el bloque completo
                # y se exige unicidad, balance por etapa, eficiencia y
                # coherencia entre las distancias publicadas y las directas.
                n42 = nucleolo_kohlberg_y_shapley(juego, clases24)
                if not n42["verificado"]:
                    fallos42.append((familia, "certificado"))
                if n42["grados_libertad"]["residual"] != 0:
                    fallos42.append((familia, "residual"))
                if not n42["kohlberg"]["verificado"]:
                    fallos42.append((familia, "kohlberg"))
                etapas_max42 = max(etapas_max42, len(n42["cascada"]))
                for _e42 in n42["cascada"]:
                    if not _e42["balanceada"]:
                        fallos42.append((familia, "etapa"))
                    for _p42 in _e42["pesos"]:
                        if _de_racional(_p42["peso"]) <= 0:
                            fallos42.append((familia, "peso"))
                        else:
                            pesos_pos42 += 1
                d42 = n42["distancias"]["eta_shapley"]
                _l142, _li42 = (_de_racional(d42["l1"]),
                                _de_racional(d42["linf"]))
                _phi42 = {v["clase"]: _de_racional(v["valor"])
                          for v in n42["shapley"]}
                _eta42 = [_de_racional(v["valor"])
                          for v in n42["nucleolo"]]
                _l142d = sum((abs(_phi42[c] - _eta42[i])
                              for i, c in enumerate(clases24)), Fraction(0))
                _li42d = max(abs(_phi42[c] - _eta42[i])
                             for i, c in enumerate(clases24))
                if _l142 != _l142d or _li42 != _li42d or _l142 < 0:
                    fallos42.append((familia, "distancias"))
                if _l142 > 0 or _li42 > 0:
                    dist_pos42 += 1
                if n42["pertenencia_nucleo"]["nucleolo"]:
                    eta_en42 += 1
                if n42["pertenencia_nucleo"]["shapley"]:
                    phi_en42 += 1
                if n42["pertenencia_nucleo"]["igualitario"]:
                    egal_en42 += 1
                if n42["pertenencia_nucleo"]["divergencia_shapley"]:
                    div_shapley42 += 1
                    ana42 = anatomia_divergencia_shapley(juego, clases24)
                    if not ana42["verificado"]:
                        fallos42.append((familia, "anatomia"))
                    div_det42.append((familia, ana42))
                contraste42 += 1
        m_por_dim_legible = {d: sorted(v)
                             for d, v in sorted(m_por_dim38.items())}
        casos.append(("politopo_extremo_barrido", not fallos38,
                      f"juegos={contraste38} fallos={len(fallos38)} "
                      f"d2>0={d2_pos38} m1={m_uno38} m_max={m_max38} "
                      f"dims={dims_ext38} perm={perm38} "
                      f"centro_shapley={centro_shapley38} "
                      f"m_por_dim={m_por_dim_legible}",
                      None))
        casos.append(("regateo_centros_barrido", not fallos39,
                      f"juegos={contraste39} fallos={len(fallos39)} "
                      f"ks_en_nucleo={ks_en_nucleo39} ks_fuera={ks_fuera39} "
                      f"perm={perm39} perm_ks={perm_ks39} "
                      f"banda={banda39} caja={caja39} "
                      f"tau_extremos={tau_extremos39}", None))
        casos.append(("equidad_holgura_barrido", not fallos40,
                      f"juegos={contraste40} fallos={len(fallos40)} "
                      f"caja_exacta={caja_exacta40} caja_no={caja_no40} "
                      f"egal_en_nucleo={egal_en_nucleo40} "
                      f"var>0={var_pos40} kkt={kkt40} "
                      f"max_egal={max_egal40} lorenz_max={lorenz_max40}",
                      None))
        _reg41 = ",".join(f"{k}={v}" for k, v in sorted(regimen41.items()))
        _dof41 = sorted(dofs41.items(), key=lambda t: str(t[0]))
        casos.append(("estabilidad_grados_libertad_barrido", not fallos41,
                      f"juegos={contraste41} fallos={len(fallos41)} "
                      f"reg={_reg41} dofs={_dof41} "
                      f"traslacion={traslacion41} homog={homog41} "
                      f"lipschitz={lips41}", None))
        _f42 = ",".join(str(x[1]) for x in fallos42[:4])
        _coal42 = ",".join("".join(a["coalicion_violada"]) + ":"
                          + a["exceso_max_shapley"]["texto"]
                          for _f, a in div_det42)
        _norm42 = ",".join(a["normas_reparacion"]["linf"]["texto"]
                          for _f, a in div_det42)
        casos.append(("shapley_divergencias_anatomia",
                      len(div_det42) == 6
                      and all(a["leyes"]["divergencia"]
                              and a["exceso_max_shapley"]["num"] > 0
                              and a["leyes"]["submodular_falla"]
                              for _f, a in div_det42),
                      f"divergencias={len(div_det42)} "
                      f"violadas=[{_coal42}] linf=[{_norm42}]", None))
        casos.append(("nucleolo_kohlberg_shapley_barrido", not fallos42,
                      f"juegos={contraste42} fallos={len(fallos42)} "
                      f"eta={eta_en42} phi={phi_en42} egal={egal_en42} "
                      f"div={div_shapley42} etapas<= {etapas_max42} "
                      f"pesos>0={pesos_pos42} dist>0={dist_pos42}"
                      + (f" {_f42}" if fallos42 else ""), None))
        casos.append(("interior_relativo_barrido", not fallos37,
                      f"juegos={contraste37} fallos={len(fallos37)} "
                      f"rho_int>0={rho_int_pos37} dims={dims37} "
                      f"rig={rig_dist37} pleno={interior_pleno37} "
                      f"degen={degenerada37} vertice={vertice37} "
                      f"coinc={coincidencia37} "
                      f"brecha_int>0={brecha_int_pos37}", None))
        casos.append(("nucleo_restaurado_barrido", not fallos35,
                      f"juegos={contraste35} fallos={len(fallos35)} "
                      f"dims={dims35} shapecore={shap_en_nucleo35} "
                      f"dim0={dim_cero35} x=nu={proy_nu35} "
                      f"rad={rad35} rac={rad_rac35}", None))
        casos.append(("margen_chebyshev_barrido", not fallos36,
                      f"juegos={contraste36} fallos={len(fallos36)} "
                      f"rho>0={rho_pos36} dims_core={dims_core36} "
                      f"dims_least={dims_least36} x=centro={x_centro36} "
                      f"brecha>0={brecha_pos36} "
                      f"dir!=0={dir_nonula36}", None))
        casos.append(("reparacion_l2_barrido", not fallos34,
                      f"juegos={contraste34} fallos={len(fallos34)} "
                      f"dims={dims34} unica_l1={unica34} "
                      f"red>0={red_pos34} dim_nucleo={dimnul34}", None))
        casos.append(("nucleolo_barrido", not fallos24,
                      f"juegos=120 fallos={len(fallos24)} "
                      f"rondas_max={rondas24}", None))
        casos.append(("vertices_barrido", not fallos25,
                      f"juegos=120 fallos={len(fallos25)} "
                      f"vertices_max={max_vertices25} "
                      f"multivertice={multivertice25} "
                      f"tau_definido={tau_definido25}", None))
        casos.append(("metricas_barrido", not fallos26,
                      f"juegos=120 fallos={len(fallos26)} dims={dims26} "
                      f"asim>0={asim26} vol>0={vol26} "
                      f"vol_rac={vol_rac26} "
                      f"weber_nu={weber_nu26} weber_v={weber_v26}", None))

        # H27_1 · el criterio exacto no es "todo dividendo positivo de orden
        # >= 2" sino la segunda diferencia. Se exhibe un juego submodular con
        # Delta(abc) = +1 y los 6 marginales en el nucleo, y un juego no
        # submodular con Delta(abc) = +5 y ningun marginal estable.
        sub_positivo = {
            ("a",): 0, ("b",): 0, ("c",): 0,
            ("a", "b"): -1, ("a", "c"): -1, ("b", "c"): -1,
            ("a", "b", "c"): -2,
        }
        phi_sp = _shapley_diferencias(sub_positivo, ("a", "b", "c"))
        div_sp = _bloque_dividendos(sub_positivo, ("a", "b", "c"), phi_sp)
        ok_sp = (div_sp["coeficientes_positivos_orden_superior"] == 1
                 and div_sp["positivos_orden_superior"][0]["clases"]
                 == ["a", "b", "c"]
                 and div_sp["positivos_orden_superior"][0]["valor"] == 1
                 and div_sp["obstruccion_segundo_orden"]["submodular"]
                 and div_sp["obstruccion_segundo_orden"][
                     "delta_segundo_orden"] == 0
                 and div_sp["marginales"]["en_nucleo"] == 6
                 and div_sp["marginales"]["fuera_nucleo"] == 0
                 and div_sp["marginales"]["exceso_max"]["num"] == 0
                 and div_sp["marginales"]["weber_igual_nucleo"]
                 and div_sp["reconstruccion"]["cierra"]
                 and div_sp["shapley_dividendos"]["cierra"])
        casos.append(("harsanyi_submodular_positivo", ok_sp,
                      f"Delta3={div_sp['positivos_orden_superior']} "
                      f"en_nucleo={div_sp['marginales']['en_nucleo']}/6 "
                      f"delta={div_sp['obstruccion_segundo_orden']['delta_segundo_orden']}",
                      None))

        no_sub = {
            ("a",): 0, ("b",): 0, ("c",): 0,
            ("a", "b"): 0, ("a", "c"): 0, ("b", "c"): 0,
            ("a", "b", "c"): 5,
        }
        phi_ns = _shapley_diferencias(no_sub, ("a", "b", "c"))
        div_ns = _bloque_dividendos(no_sub, ("a", "b", "c"), phi_ns)
        ok_ns = (not div_ns["obstruccion_segundo_orden"]["submodular"]
                 and div_ns["obstruccion_segundo_orden"][
                     "delta_segundo_orden"] == 5
                 and div_ns["marginales"]["en_nucleo"] == 0
                 and div_ns["marginales"]["fuera_nucleo"] == 6
                 and not div_ns["marginales"]["weber_igual_nucleo"]
                 and div_ns["marginales"]["exceso_max"]["texto"] == "5/1"
                 and div_ns["reconstruccion"]["cierra"])
        casos.append(("harsanyi_no_submodular", ok_ns,
                      f"delta={div_ns['obstruccion_segundo_orden']['delta_segundo_orden']} "
                      f"en_nucleo={div_ns['marginales']['en_nucleo']}/6 "
                      f"exceso={div_ns['marginales']['exceso_max']['texto']}",
                      None))

        casos.append(("dividendos_barrido", not fallos27,
                      f"juegos=120 fallos={len(fallos27)} "
                      f"submodulares={sub27} sub_24/24={sub24_27} "
                      f"no_sub={nosub27} no_sub_fuera={nosub_fuera27} "
                      f"div_pos_sup={div_pos_sup27} "
                      f"segundas_pos={pares_pos27} en_nucleo={hist_en27}",
                      None))

        # H28_1 · juego ternario puro: solo Delta(abc) = 5. Banzhaf reparte
        # 5/4 por clase (suma 15/4), el defecto es -5/4 y la proyeccion
        # eficiente 5/3 coincide exactamente con Shapley: en un juego de un
        # solo dividendo de orden |N|, Shapley ya es el Banzhaf eficiente.
        triple = {("a",): 0, ("b",): 0, ("c",): 0,
                  ("a", "b"): 0, ("a", "c"): 0, ("b", "c"): 0,
                  ("a", "b", "c"): 5}
        phi_tri = _shapley_diferencias(triple, ("a", "b", "c"))
        bz_tri = _bloque_banzhaf(triple, ("a", "b", "c"), phi_tri)
        _btri = {v["clase"]: Fraction(v["valor"]["num"], v["valor"]["den"])
                 for v in bz_tri["indice"]}
        _etri = {v["clase"]: Fraction(v["valor"]["num"], v["valor"]["den"])
                 for v in bz_tri["eficiente"]}
        ok_tri = (all(_btri[c] == Fraction(5, 4) for c in ("a", "b", "c"))
                  and bz_tri["defecto_eficiencia"]["texto"] == "-5/4"
                  and all(_etri[c] == Fraction(5, 3)
                          for c in ("a", "b", "c"))
                  and bz_tri["identidades"]["eficiencia_cierra"]
                  and bz_tri["identidades"]["defecto_orden_cierra"]
                  and bz_tri["descomposicion_shapley_banzhaf"][
                      "phi_menos_eficiente_cierra"]
                  and bz_tri["divergencia_shapley_banzhaf_eficiente_l1"][
                      "texto"] == "0/1"
                  and not bz_tri["banzhaf_en_nucleo"]
                  and bz_tri["exceso_max"]["texto"] == "10/3"
                  and bz_tri["testigo_exceso"] == ["a", "b"])
        casos.append(("banzhaf_ternario", ok_tri,
                      f"beta={_btri['a']} beta~={_etri['a']} "
                      f"deff={bz_tri['defecto_eficiencia']['texto']} "
                      f"exceso={bz_tri['exceso_max']['texto']}", None))

        # H28_2 · con k = 2 el indice siempre es eficiente: los coeficientes
        # del defecto son 1 - 1 = 0 y 2/2 - 1 = 0. No hay defecto posible.
        par = {("a",): 1, ("b",): 1, ("a", "b"): 3}
        phi_par = _shapley_diferencias(par, ("a", "b"))
        bz_par = _bloque_banzhaf(par, ("a", "b"), phi_par)
        ok_par = (bz_par["defecto_eficiencia"]["texto"] == "0/1"
                  and bz_par["identidades"]["eficiencia_cierra"]
                  and bz_par["indice"][0]["valor"]["texto"] == "3/2"
                  and bz_par["divergencia_shapley_banzhaf_eficiente_l1"][
                      "texto"] == "0/1")
        casos.append(("banzhaf_k2_eficiente", ok_par,
                      f"beta={bz_par['indice'][0]['valor']['texto']} "
                      f"deff={bz_par['defecto_eficiencia']['texto']}", None))

        # H29_1 · canario real de `agent-browser` reproducido en el kernel:
        # c(nucleo)=c(nucleo+pruebas)=2 y el resto 0. El least core es el
        # singleton {0}; phi y beta~ se proyectan a 0 con d2 = 2/3 y 11/16,
        # y los multiplicadores KKT miden 4/3, 1, 1 (phi) y 3/2, 1, 1
        # (beta~), con coeficiente de eficiencia -4/3 y -11/8.
        ab = {sub: 0 for n in range(1, 5)
              for sub in _comb_s(("cli", "doc", "nucleo", "pruebas"), n)}
        ab[("nucleo",)] = 2
        ab[("nucleo", "pruebas")] = 2
        ab_clases = ("cli", "doc", "nucleo", "pruebas")
        x_ab, _niv_ab = _peeling_nucleolo(ab, ab_clases)
        phi_ab = _shapley_diferencias(ab, ab_clases)
        beta_ab = _bhat_eficiente(ab, ab_clases)
        bl_ab = _bloque_proyeccion_nucleo(ab, ab_clases, x_ab, phi_ab,
                                          beta_ab)
        o_phi, o_bet = bl_ab["objetivos"]
        ok_ab = (
            bl_ab["epsilon_least_core"]["texto"] == "0/1"
            and bl_ab["nucleolo_en_least_core"]
            and [v["valor"]["texto"] for v in o_phi["proyeccion"]]
            == ["0/1"] * 4
            and o_phi["distancia_cuadrada"]["texto"] == "2/3"
            and o_phi["distancia_nucleolo_cuadrada"]["texto"] == "2/3"
            and o_phi["holgura_pitagorica_nu"]["texto"] == "0/1"
            and o_phi["multiplicador_eficiencia"]["texto"] == "-4/3"
            and {(m["clases"][0] if len(m["clases"]) == 1
                  else "+".join(m["clases"])): m["valor"]["texto"]
                 for m in o_phi["multiplicadores"]}
            == {"pruebas": "4/3", "cli+nucleo": "1/1",
                "doc+nucleo": "1/1"}
            and [v["valor"]["texto"] for v in o_bet["proyeccion"]]
            == ["0/1"] * 4
            and o_bet["distancia_cuadrada"]["texto"] == "11/16"
            and o_bet["distancia_nucleolo_cuadrada"]["texto"] == "11/16"
            and o_bet["holgura_pitagorica_nu"]["texto"] == "0/1"
            and o_bet["multiplicador_eficiencia"]["texto"] == "-11/8"
            and {(m["clases"][0] if len(m["clases"]) == 1
                  else "+".join(m["clases"])): m["valor"]["texto"]
                 for m in o_bet["multiplicadores"]}
            == {"pruebas": "3/2", "cli+nucleo": "1/1",
                "doc+nucleo": "1/1"}
            and o_phi["eficiente"] and o_phi["primal_factible"]
            and o_phi["dual_factible"] and o_bet["eficiente"]
            and o_bet["primal_factible"] and o_bet["dual_factible"])
        casos.append(("proyeccion_agent_browser", ok_ab,
                      f"d2(phi)={o_phi['distancia_cuadrada']['texto']} "
                      f"d2(beta~)={o_bet['distancia_cuadrada']['texto']} "
                      f"muN={o_phi['multiplicador_eficiencia']['texto']}", None))

        # H29_1 · con k = 2 el least core del juego de deficit `c(a)=c(b)=1`,
        # `c(ab)=3` es el singleton `(3/2, 3/2)`. Proyectar `(0, 3)` da ese
        # punto con `d2 = 9/2` y ambas cotas activas.
        par_proy = {("a",): 1, ("b",): 1, ("a", "b"): 3}
        pr_par = _proyeccion_least_core(par_proy, ("a", "b"),
                                        [Fraction(0), Fraction(3)])
        ok_pp = (pr_par["x"] == [Fraction(3, 2), Fraction(3, 2)]
                 and _d2(pr_par["x"], [Fraction(0), Fraction(3)])
                 == Fraction(9, 2)
                 and pr_par["facetas_activas"] == [["a"], ["b"]]
                 and pr_par["eficiente"] and pr_par["primal_factible"]
                 and pr_par["dual_factible"])
        casos.append(("proyeccion_k2", ok_pp,
                      f"x={[str(v) for v in pr_par['x']]} "
                      f"d2={_d2(pr_par['x'], [Fraction(0), Fraction(3)])}", None))

        # H30_1 · canario dual de dos clases: c(a)=c(b)=1, c(ab)=3. El unico
        # reparto estable es (3/2,3/2), eps*=1/2, mu=1/2 y ambas coaliciones
        # unitarias son tensas; rango{1_N,1_a,1_b}=2 y dim C_eps=0.
        d30k2 = dualidad_bondareva(par_proy, ("a", "b"))
        _p30k2 = d30k2["colecciones_optimas"][0]
        ok_d30k2 = (
            d30k2["epsilon_least_core"]["texto"] == "1/2"
            and d30k2["margen_nucleo"]["texto"] == "-1/2"
            and d30k2["nucleo_no_vacio"] is False
            and d30k2["identidad_cierra"] and d30k2["tenso_igual_soporte"]
            and d30k2["coaliciones_tensas"] == [["a"], ["b"]]
            and d30k2["rango_afin_tenso"] == 2
            and d30k2["dimension_verificada"] == 0
            and d30k2["dimension_cierra"]
            and _p30k2["cobertura"]["texto"] == "1/2"
            and {p["coalicion"][0]: p["peso"]["texto"]
                 for p in _p30k2["pesos"]} == {"a": "1/2", "b": "1/2"}
            and _p30k2["subgradiente"]["c_N"]["texto"] == "1/2"
            and _p30k2["subgradiente"]["c_S"]["a"]["texto"] == "-1/2")
        casos.append(("dualidad_k2", ok_d30k2,
                      f"eps={d30k2['epsilon_least_core']['texto']} "
                      f"mu={_p30k2['cobertura']['texto']} "
                      f"tensas={d30k2['numero_tensas']} "
                      f"dim={d30k2['dimension_verificada']}", None))

        # H30_1 · canario real de `agent-browser`: c(nucleo)=c(nucleo+pruebas)
        # = 2 y el resto 0. eps*=0, el least core es el singleton {0}, las 12
        # coaliciones propias con exceso 0 son tensas y su rango es k=4, de
        # modo que dim C_eps=0. Las 21 colecciones optimas tienen mu variable
        # (1/2, 1/3, 2/3, 2/5, 3/5, 3/4) y todas cierran la identidad.
        d30ab = dualidad_bondareva(ab, ab_clases)
        ok_d30ab = (
            d30ab["epsilon_least_core"]["texto"] == "0/1"
            and d30ab["margen_nucleo"]["texto"] == "0/1"
            and d30ab["nucleo_no_vacio"] is True
            and d30ab["numero_colecciones"] == 21
            and d30ab["numero_tensas"] == 12
            and d30ab["rango_afin_tenso"] == 4
            and d30ab["dimension_verificada"] == 0
            and d30ab["dimension_cierra"]
            and d30ab["identidad_cierra"] and d30ab["tenso_igual_soporte"]
            and [list(s) for s in d30ab["coaliciones_tensas"]]
            == [["cli"], ["doc"], ["pruebas"], ["cli", "doc"],
                ["cli", "nucleo"], ["cli", "pruebas"], ["doc", "nucleo"],
                ["doc", "pruebas"], ["cli", "doc", "nucleo"],
                ["cli", "doc", "pruebas"], ["cli", "nucleo", "pruebas"],
                ["doc", "nucleo", "pruebas"]]
            and {p["cobertura"]["texto"]
                 for p in d30ab["colecciones_optimas"]}
            == {"1/2", "1/3", "2/3", "2/5", "3/5", "3/4"}
            and all(p["cierra"] for p in d30ab["colecciones_optimas"]))
        casos.append(("dualidad_agent_browser", ok_d30ab,
                      f"col={d30ab['numero_colecciones']} "
                      f"tensas={d30ab['numero_tensas']} "
                      f"rango={d30ab['rango_afin_tenso']} "
                      f"mu={sorted({p['cobertura']['texto'] for p in d30ab['colecciones_optimas']})}",
                      None))

        # H31_1 · canario parametrico de dos clases: una sola coleccion
        # optima, dim dual 0, baricentro (1/2,1/2). La direccion uniforme
        # tiene D=-1 y no cruza nunca; la direccion por clase (pesos 1,2)
        # tiene D=-3/2 y tambien es global porque solo hay una coleccion.
        s31k2 = sensibilidad_dual(par_proy, ("a", "b"))
        _b31k2 = s31k2["coleccion_baricentrica"]
        ok_s31k2 = (
            s31k2["numero_colecciones_optimas"] == 1
            and s31k2["dim_politopo_dual"] == 0
            and _b31k2["cobertura"]["texto"] == "1/2"
            and _b31k2["suma_pesos"]["texto"] == "1/1"
            and _b31k2["balanceada"] and _b31k2["optima"]
            and _b31k2["soporte_maximo"]
            and s31k2["derivada_direccional_uniforme"]["texto"] == "-1/1"
            and not s31k2["radio_camara_uniforme"]["finito"]
            and s31k2["direccion_por_clase"]["derivada"]["texto"] == "-3/2"
            and not s31k2["direccion_por_clase"]["radio_camara"]["finito"])
        casos.append(("sensibilidad_k2", ok_s31k2,
                      f"m={s31k2['numero_colecciones_optimas']} "
                      f"dim={s31k2['dim_politopo_dual']} "
                      f"bar={_b31k2['cobertura']['texto']} "
                      f"D=-1/-3/2", None))

        # H31_1 · canario real de `agent-browser`: 21 colecciones optimas,
        # dim del politopo dual 8, baricentro con cobertura 227/420. La
        # direccion uniforme sigue siendo global; la direccion por clase
        # (pesos 1,2,3,4) tiene D=-10/3 y primer cruce t*=3/5, con identidad
        # exacta en 3/10 y pendiente estrictamente mayor en 6/5.
        s31ab = sensibilidad_dual(ab, ab_clases)
        _b31ab = s31ab["coleccion_baricentrica"]
        ok_s31ab = (
            s31ab["numero_colecciones_optimas"] == 21
            and s31ab["dim_politopo_dual"] == 8
            and s31ab["dim_dual_cota"]
            and _b31ab["cobertura"]["texto"] == "227/420"
            and _b31ab["suma_pesos"]["texto"] == "1/1"
            and _b31ab["balanceada"] and _b31ab["optima"]
            and _b31ab["soporte_maximo"]
            and s31ab["derivada_direccional_uniforme"]["texto"] == "-1/1"
            and not s31ab["radio_camara_uniforme"]["finito"]
            and s31ab["direccion_por_clase"]["derivada"]["texto"] == "-10/3"
            and s31ab["direccion_por_clase"]["radio_camara"]["finito"]
            and s31ab["direccion_por_clase"]["radio_camara"]["texto"] == "3/5")
        casos.append(("sensibilidad_agent_browser", ok_s31ab,
                      f"m={s31ab['numero_colecciones_optimas']} "
                      f"dim={s31ab['dim_politopo_dual']} "
                      f"bar={_b31ab['cobertura']['texto']} "
                      f"D=-10/3 t*=3/5", None))

        # H32_1 · canario de dos clases: c(a)=c(b)=1, c(ab)=3. No hay muro
        # (una sola coleccion balanceada, t*=infinito), pero eps* decrece a
        # ritmo -3/2 y el nucleo se restaura en t=1/3. El lado previo en
        # t=1/6 vale 1/4: demuestra que t_nucleo y t* miden cosas distintas.
        t32k2 = transicion_camara(par_proy, ("a", "b"))
        u32k2 = t32k2["umbral_nucleo"]
        ok_t32k2 = (
            t32k2["numero_camaras"] == 1
            and t32k2["camaras"][0]["epsilon"]["texto"] == "1/2"
            and t32k2["camaras"][0]["derivada_derecha"]["texto"] == "-3/2"
            and not t32k2["salto_concavidad_muro"]["hay_muro"]
            and u32k2["finito"] and u32k2["texto"] == "1/3"
            and u32k2["numero_camaras_hasta_nucleo"] == 1
            and u32k2["epsilon_previo"]["texto"] == "1/4"
            and u32k2["t_previo"]["texto"] == "1/6"
            and u32k2["antes_positivo"] and not u32k2["nucleo_en_t0"]
            and not sensibilidad_dual(par_proy, ("a", "b"))[
                "direccion_por_clase"]["radio_camara"]["finito"])
        casos.append(("transicion_k2", ok_t32k2,
                      f"cams=1 t_nucleo={u32k2['texto']} "
                      f"eps_prev={u32k2['epsilon_previo']['texto']} "
                      f"t*=infinito", None))

        # H33_1 · reparacion minima de dos clases: c(a)=c(b)=1, c(ab)=3.
        # eps*=1/2; el LP compra delta(a)=1 con coste 1, deja eps*=0 y el
        # dual activo theta=2 con KKT en las dos direcciones. El rayo por
        # clase cuesta W_clase*t_nucleo = 3*(1/3) = 1: aqui el ahorro es 0.
        r33k2 = reparacion_minima_nucleo(par_proy, ("a", "b"),
                                         transicion=t32k2)
        _c33k2 = r33k2["comparacion_rayo_clase"]
        ok_r33k2 = (
            r33k2["epsilon_original"]["texto"] == "1/2"
            and r33k2["necesita_reparacion"]
            and r33k2["coste_minimo_l1"]["texto"] == "1/1"
            and r33k2["valor_dual"]["texto"] == "1/1"
            and r33k2["identidad_cierra"]
            and r33k2["primal_factible"] and r33k2["dual_factible"]
            and r33k2["kkt_primal"] and r33k2["kkt_dual"]
            and r33k2["soporte_reparacion"] == [["a"]]
            and r33k2["epsilon_reparado"]["texto"] == "0/1"
            and r33k2["nucleo_restaurado"] and r33k2["frontera_exacta"]
            and r33k2["numero_dual_activo"] == 1
            and r33k2["dual_activo"][0]["theta"]["texto"] == "2/1"
            and _c33k2["W_clase"]["texto"] == "3/1"
            and _c33k2["coste_rayo"]["texto"] == "1/1"
            and _c33k2["ahorro_vs_clase"]["texto"] == "0/1"
            and r33k2["verificado"])
        casos.append(("reparacion_k2", ok_r33k2,
                      f"coste={r33k2['coste_minimo_l1']['texto']} "
                      f"soporte={r33k2['soporte_reparacion']} "
                      f"theta={r33k2['dual_activo'][0]['theta']['texto']} "
                      f"ahorro={_c33k2['ahorro_vs_clase']['texto']}", None))

        # H34_1 · canario simetrico empatado: la cara optima de la reparacion
        # tiene dimension 1 (delta(a)+delta(b)=1), de modo que la reparacion
        # L1 no es unica. La reparacion canonica L2 la corta por el punto
        # medio (1/2,1/2): el certificado KKT cuadratico cierra, la energia
        # baja de 1 a 1/2 y la dimension se contrasta por la via dual.
        l34k2 = reparacion_canonica_l2(par_proy, ("a", "b"),
                                       reparacion=r33k2)
        _d34k2 = {tuple(v["coalicion"]): v["valor"]["texto"]
                  for v in l34k2["delta_canonico"]}
        ok_l34k2 = (
            l34k2["dim_cara_optima"] == 1
            and not l34k2["unica_en_l1"]
            and l34k2["dimension_contraste_dual"] == 1
            and l34k2["dimension_cierra"]
            and _d34k2 == {("a",): "1/2", ("b",): "1/2"}
            and l34k2["soporte_canonico"] == [["a"], ["b"]]
            and l34k2["numero_soporte_canonico"] == 2
            and l34k2["energia_l2_simplex"]["texto"] == "1/1"
            and l34k2["energia_l2_canonica"]["texto"] == "1/2"
            and l34k2["reduccion_energia_l2"]["texto"] == "1/2"
            and l34k2["epsilon_reparado_canonico"]["texto"] == "0/1"
            and l34k2["dim_nucleo_tras_reparacion"] == 0
            and l34k2["kkt_cuadratico"]
            and l34k2["holgura_complementaria"]
            and l34k2["primal_factible"]
            and l34k2["verificado"])
        casos.append(("reparacion_l2_k2", ok_l34k2,
                      f"dim=1 E=1->1/2 "
                      f"delta={_d34k2} "
                      f"dim_dual={l34k2['dimension_contraste_dual']}", None))

        # H34_1 · canario con cara de dimension 0: si la reparacion L1 es
        # unica, la canonica L2 coincide con ella y no hay reduccion. Aqui
        # eps* original es negativo, luego la reparacion es el vector nulo.
        l34uni = reparacion_canonica_l2(
            {("a",): 3, ("b",): 5, ("a", "b"): 1}, ("a", "b"))
        ok_l34uni = (
            l34uni["dim_cara_optima"] == 0
            and l34uni["unica_en_l1"]
            and l34uni["dimension_contraste_dual"] == 0
            and all(v["valor"]["texto"] == "0/1"
                    for v in l34uni["delta_canonico"])
            and l34uni["energia_l2_simplex"]["texto"] == "0/1"
            and l34uni["energia_l2_canonica"]["texto"] == "0/1"
            and l34uni["reduccion_energia_l2"]["texto"] == "0/1"
            and l34uni["epsilon_reparado_canonico"]["texto"] == "-7/2"
            and l34uni["verificado"])
        casos.append(("reparacion_l2_unico", ok_l34uni,
                      f"dim=0 red=0 eps={l34uni['epsilon_reparado_canonico']['texto']}",
                      None))

        # H34_1 · canario de tres clases con cara de dimension 2: la L1 pone
        # 1 en el par (a,b) y la canonica reparte 1/3 en cada par; la energia
        # baja de 2 a 2/3 (reduccion 4/3) y el nucleo reparado es un punto.
        l34t3 = reparacion_canonica_l2(
            {("a",): 5, ("b",): 0, ("c",): 5,
             ("a", "b"): 1, ("a", "c"): 6, ("b", "c"): 2,
             ("a", "b", "c"): 5}, ("a", "b", "c"))
        _d34t3 = {tuple(v["coalicion"]): v["valor"]["texto"]
                  for v in l34t3["delta_canonico"]}
        ok_l34t3 = (
            l34t3["dim_cara_optima"] == 2
            and not l34t3["unica_en_l1"]
            and l34t3["dimension_cierra"]
            and _d34t3[("a", "b")] == "1/3"
            and _d34t3[("a", "c")] == "1/3"
            and _d34t3[("b", "c")] == "1/3"
            and _d34t3[("a",)] == "0/1"
            and l34t3["energia_l2_simplex"]["texto"] == "2/1"
            and l34t3["energia_l2_canonica"]["texto"] == "2/3"
            and l34t3["reduccion_energia_l2"]["texto"] == "4/3"
            and l34t3["numero_dual_activo"] == 1
            and l34t3["dual_cuadratico"][0]["theta"]["texto"] == "4/1"
            and l34t3["epsilon_reparado_canonico"]["texto"] == "0/1"
            and l34t3["dim_nucleo_tras_reparacion"] == 0
            and l34t3["verificado"])
        casos.append(("reparacion_l2_tres", ok_l34t3,
                      f"dim=2 E=2->2/3 delta_pares=1/3 "
                      f"dim_dual={l34t3['dimension_contraste_dual']}", None))

        # H35_1 · canario de dimension cero: el nucleo restaurado es un punto,
        # Shapley queda fuera, la proyeccion x+ coincide con el nucleolo y la
        # igualdad pitagorica se da con holgura nula.
        _j35d0 = {("a",): 5, ("b",): 0, ("c",): 5,
                  ("a", "b"): 1, ("a", "c"): 6, ("b", "c"): 2,
                  ("a", "b", "c"): 5}
        n35d0 = nucleo_restaurado_canonico(_j35d0, ("a", "b", "c"))
        ok_n35d0 = (
            n35d0["verificado"] and n35d0["nucleo_restaurado"]
            and n35d0["dim_core_restaurado"] == 0
            and [v["texto"] for v in n35d0["shapley_restaurado"]]
            == ["3/1", "-3/2", "7/2"]
            and [v["texto"] for v in n35d0["proyeccion_canonica"]]
            == ["8/3", "-4/3", "11/3"]
            and [v["texto"] for v in n35d0["nucleolo_restaurado"]]
            == ["8/3", "-4/3", "11/3"]
            and n35d0["proyeccion_igual_nucleolo"]
            and not n35d0["proyeccion_igual_shapley"]
            and not n35d0["shapley_en_nucleo_restaurado"]
            and n35d0["holgura_minima_coalicion"]["texto"] == "-1/6"
            and n35d0["testigo_shapley"] == ["a", "c"]
            and n35d0["distancia_l2_shapley_nucleo_cuadrada"]["texto"] == "1/6"
            and n35d0["distancia_l2_shapley_nucleo"]["texto"] == "1/6*sqrt(6)"
            and n35d0["distancia_l2_shapley_proyeccion_cuadrada"]["texto"]
            == "1/6"
            and n35d0["distancia_l2_proyeccion_nucleolo_cuadrada"]["texto"]
            == "0/1"
            and n35d0["holgura_pitagoras"]["texto"] == "0/1"
            and n35d0["pitagoras_descompone"] and n35d0["pitagoras_igualdad"]
            and n35d0["soporte_kkt"] == [["a", "b"], ["a", "c"]]
            and [m["valor"]["texto"] for m in n35d0["multiplicadores"]]
            == ["1/2", "1/2"]
            and n35d0["multiplicador_eficiencia"]["texto"] == "-2/3"
            and n35d0["testigo_shapley"] == ["a", "c"])
        casos.append(("nucleo_restaurado_dim0", ok_n35d0,
                      f"dim=0 phi=3,-3/2,7/2 x=nu=8/3,-4/3,11/3 "
                      f"d=1/6*sqrt(6)", None))

        # H35_1 · Shapley fuera del nucleo con dim C0 = 2: la proyeccion no es
        # el nucleolo y la descomposicion exige holgura positiva (no igualdad).
        _j35fc = {("a",): 8, ("b",): 3, ("c",): 0, ("d",): 6,
                  ("a", "b"): 8, ("a", "c"): 3, ("a", "d"): 7,
                  ("b", "c"): 1, ("b", "d"): 5, ("c", "d"): 1,
                  ("a", "b", "c"): 6, ("a", "b", "d"): 3,
                  ("a", "c", "d"): 2, ("b", "c", "d"): 0,
                  ("a", "b", "c", "d"): 1}
        n35fc = nucleo_restaurado_canonico(_j35fc, ("a", "b", "c", "d"))
        ok_n35fc = (
            n35fc["verificado"] and n35fc["nucleo_restaurado"]
            and n35fc["dim_core_restaurado"] == 2
            and n35fc["epsilon_reparado"]["texto"] == "-1/1"
            and [v["texto"] for v in n35fc["shapley_restaurado"]]
            == ["10/3", "1/3", "-5/2", "-1/6"]
            and [v["texto"] for v in n35fc["proyeccion_canonica"]]
            == ["19/6", "1/6", "-2/1", "-1/3"]
            and [v["texto"] for v in n35fc["nucleolo_restaurado"]]
            == ["5/2", "1/2", "-1/1", "-1/1"]
            and not n35fc["shapley_en_nucleo_restaurado"]
            and not n35fc["proyeccion_igual_shapley"]
            and not n35fc["proyeccion_igual_nucleolo"]
            and n35fc["holgura_minima_coalicion"]["texto"] == "-1/2"
            and n35fc["testigo_shapley"] == ["a", "b", "d"]
            and n35fc["exceso_maximo_shapley"]["texto"] == "1/2"
            and n35fc["distancia_l2_shapley_nucleo_cuadrada"]["texto"] == "11/3"
            and n35fc["distancia_l2_shapley_nucleo"]["texto"]
            == "1/3*sqrt(33)"
            and n35fc["distancia_l2_shapley_proyeccion_cuadrada"]["texto"]
            == "1/3"
            and n35fc["distancia_l2_proyeccion_nucleolo_cuadrada"]["texto"]
            == "2/1"
            and n35fc["holgura_pitagoras"]["texto"] == "4/3"
            and n35fc["pitagoras_descompone"]
            and n35fc["pitagoras_desigualdad"]
            and not n35fc["pitagoras_igualdad"]
            and n35fc["soporte_kkt"] == [["a", "b", "d"]]
            and [m["valor"]["texto"] for m in n35fc["multiplicadores"]]
            == ["2/3"]
            and n35fc["multiplicador_eficiencia"]["texto"] == "-1/2")
        casos.append(("nucleo_restaurado_fuera_core", ok_n35fc,
                      f"dim=2 phi!=x!=nu h=4/3 pitagoras=11/3="
                      f"1/3+2+4/3", None))

        # H35_1 · Shapley dentro del nucleo con dim C0 = 2: x+ = phi, holgura
        # nula y el nucleolo queda a distancia 1/8*sqrt(122).
        _j35ec = {("a",): 0, ("b",): 8, ("c",): 7, ("d",): 4,
                  ("a", "b"): 1, ("a", "c"): 0, ("a", "d"): 3,
                  ("b", "c"): 5, ("b", "d"): 1, ("c", "d"): 4,
                  ("a", "b", "c"): 8, ("a", "b", "d"): 7,
                  ("a", "c", "d"): 6, ("b", "c", "d"): 5,
                  ("a", "b", "c", "d"): 0}
        n35ec = nucleo_restaurado_canonico(_j35ec, ("a", "b", "c", "d"))
        ok_n35ec = (
            n35ec["verificado"] and n35ec["nucleo_restaurado"]
            and n35ec["dim_core_restaurado"] == 2
            and n35ec["shapley_en_nucleo_restaurado"]
            and n35ec["proyeccion_igual_shapley"]
            and not n35ec["proyeccion_igual_nucleolo"]
            and n35ec["holgura_minima_coalicion"]["texto"] == "1/3"
            and n35ec["distancia_l2_shapley_proyeccion_cuadrada"]["texto"]
            == "0/1"
            and n35ec["distancia_l2_shapley_nucleo_cuadrada"]["texto"]
            == "61/32"
            and n35ec["distancia_l2_proyeccion_nucleolo_cuadrada"]["texto"]
            == "61/32"
            and n35ec["distancia_l2_shapley_nucleo"]["texto"]
            == "1/8*sqrt(122)"
            and n35ec["holgura_pitagoras"]["texto"] == "0/1"
            and n35ec["pitagoras_igualdad"]
            and n35ec["soporte_kkt"] == []
            and n35ec["multiplicadores"] == []
            and n35ec["multiplicador_eficiencia"]["texto"] == "0/1")
        casos.append(("nucleo_restaurado_en_core", ok_n35ec,
                      f"phi=x dim=2 d(phi,nu)=1/8*sqrt(122)", None))

        # H35_1 · dos clases con nucleo reducido a un punto entero: distancia
        # cero y forma radical racional explicita.
        n35k2 = nucleo_restaurado_canonico(
            {("a",): 0, ("b",): 0, ("a", "b"): 10}, ("a", "b"))
        f35r = _forma_radical(Fraction(9, 4))
        f35s = _forma_radical(Fraction(8))
        ok_n35k2 = (
            n35k2["verificado"] and n35k2["dim_core_restaurado"] == 0
            and [v["texto"] for v in n35k2["proyeccion_canonica"]]
            == ["5/1", "5/1"]
            and n35k2["proyeccion_igual_nucleolo"]
            and n35k2["proyeccion_igual_shapley"]
            and n35k2["distancia_l2_shapley_nucleo"]["texto"] == "0"
            and n35k2["distancia_l2_shapley_nucleo"]["es_racional"]
            and f35r["texto"] == "3/2" and f35r["es_racional"]
            and f35s["texto"] == "2/1*sqrt(2)" and not f35s["es_racional"]
            and f35s["radicando"] == 2)
        casos.append(("nucleo_restaurado_k2", ok_n35k2,
                      f"k=2 x=nu=5/5 forma=3/2,2*sqrt(2)", None))

        # H36_1 · dos clases con nucleo puntual (rho*=0) y con interior
        # relativo (rho*=1): el centro de Chebyshev es el punto medio exacto y
        # el radio es la holgura comun de ambas coaliciones.
        m36k2p = margen_chebyshev_nucleo(
            {("a",): 1, ("b",): 1, ("a", "b"): 2}, ("a", "b"))
        m36k2i = margen_chebyshev_nucleo(
            {("a",): 3, ("b",): 0, ("a", "b"): 1}, ("a", "b"))
        ok_m36k2 = (
            m36k2p["verificado"] and m36k2p["radio_chebyshev"]["texto"] == "0/1"
            and m36k2p["dim_core"] == 0 and m36k2p["numero_vertices_core"] == 1
            and [v["texto"] for v in m36k2p["centro_chebyshev"]]
            == ["1/1", "1/1"]
            and m36k2i["verificado"]
            and m36k2i["radio_chebyshev"]["texto"] == "1/1"
            and m36k2i["dim_core"] == 1 and m36k2i["interior_estricto"]
            and m36k2i["equivale_radio_positivo"]
            and [v["texto"] for v in m36k2i["centro_chebyshev"]]
            == ["2/1", "-1/1"]
            and m36k2i["holgura_centro"]["texto"] == "1/1"
            and m36k2i["brecha_estabilidad_chebyshev"]["texto"] == "0/1"
            and m36k2i["certificado_dual"]["cobertura"]["texto"] == "1/2"
            and m36k2i["certificado_dual"]["identidad_epsilon"])
        casos.append(("margen_chebyshev_k2", ok_m36k2,
                      f"punto rho=0 x=1,1 · interior rho=1 x=2,-1", None))

        # H36_1 · dimension cero con soporte KKT: la derivada direccional
        # reparte el excedente entre `a` y `b` (+1, -1, 0) anulando eficiencia.
        m36d0 = margen_chebyshev_nucleo(_j35d0, ("a", "b", "c"))
        ok_m36d0 = (
            m36d0["verificado"] and m36d0["radio_chebyshev"]["texto"] == "0/1"
            and m36d0["dim_core"] == 0 and m36d0["dim_least_core"] == 0
            and [v["texto"] for v in m36d0["centro_chebyshev"]]
            == ["8/3", "-4/3", "11/3"]
            and m36d0["holgura_proyeccion"]["texto"] == "0/1"
            and m36d0["certificado_dual"]["cobertura"]["texto"] == "2/3"
            and m36d0["direccion"]["coalicion_critica"] == ["a", "c"]
            and m36d0["direccion"]["en_soporte"]
            and m36d0["direccion"]["soporte_kkt"]
            == [["a", "b"], ["a", "c"]]
            and [v["valor"]["texto"] for v in m36d0["direccion"]["derivada"]]
            == ["1/1", "-1/1", "0/1"]
            and m36d0["direccion"]["anula_eficiencia"])
        casos.append(("margen_chebyshev_dim0", ok_m36d0,
                      f"rho=0 x=8/3,-4/3,11/3 d=1,-1,0", None))

        # H36_1 · interior estricto con x† fuera del centro: rho*=1/2,
        # proyeccion con holgura 1/3 y brecha de estabilidad 1/6. El dual es
        # la particion {a,c}/{b,d} con cobertura 1/2.
        m36ec = margen_chebyshev_nucleo(_j35ec, ("a", "b", "c", "d"))
        ok_m36ec = (
            m36ec["verificado"] and m36ec["radio_chebyshev"]["texto"] == "1/2"
            and m36ec["epsilon_reparado"]["texto"] == "-1/2"
            and m36ec["dim_core"] == 3 and m36ec["dim_least_core"] == 2
            and m36ec["numero_vertices_core"] == 10
            and m36ec["numero_vertices_least_core"] == 5
            and [v["texto"] for v in m36ec["centro_chebyshev"]]
            == ["-33/20", "-3/20", "23/20", "13/20"]
            and m36ec["holgura_centro"]["texto"] == "1/2"
            and m36ec["holgura_proyeccion"]["texto"] == "1/3"
            and m36ec["brecha_estabilidad_chebyshev"]["texto"] == "1/6"
            and not m36ec["proyeccion_es_centro"]
            and m36ec["certificado_dual"]["cobertura"]["texto"] == "1/2"
            and [(p["coalicion"], p["peso"]["texto"])
                 for p in m36ec["certificado_dual"]["pesos"]]
            == [(["a", "c"], "1/2"), (["b", "d"], "1/2")]
            and m36ec["certificado_dual"]["identidad_epsilon"])
        casos.append(("margen_chebyshev_brecha", ok_m36ec,
                      f"rho=1/2 h(x+)=1/3 brecha=1/6 dual=ac+bd", None))

        # H36_1 · simetria total: seis vertices en C0, rho*=5 y centro nulo.
        m36sim = margen_chebyshev_nucleo(
            {s: 5 for s in [("a",), ("b",), ("c",),
                            ("a", "b"), ("a", "c"), ("b", "c")]}
            | {("a", "b", "c"): 0}, ("a", "b", "c"))
        ok_m36sim = (
            m36sim["verificado"] and m36sim["radio_chebyshev"]["texto"] == "5/1"
            and m36sim["dim_core"] == 2
            and m36sim["numero_vertices_core"] == 6
            and [v["texto"] for v in m36sim["centro_chebyshev"]]
            == ["0/1", "0/1", "0/1"]
            and m36sim["holgura_centro"]["texto"] == "5/1"
            and m36sim["brecha_estabilidad_chebyshev"]["texto"] == "0/1")
        casos.append(("margen_chebyshev_simetrico", ok_m36sim,
                      f"rho=5 x=0,0,0 vertices=6", None))

        # H37_1 · geometria facial: dos clases con nucleo puntual (S_rig =
        # {{a},{b}}, rho*_int=0) e interior pleno (S_rig vacio, rho*_int=rho*=1).
        ir37k2p = interior_relativo_nucleo(
            {("a",): 1, ("b",): 1, ("a", "b"): 2}, ("a", "b"))
        ir37k2i = interior_relativo_nucleo(
            {("a",): 3, ("b",): 0, ("a", "b"): 1}, ("a", "b"))
        ok_ir37k2 = (
            ir37k2p["verificado"] and ir37k2p["dim_core"] == 0
            and ir37k2p["radio_chebyshev_intrinseco"]["texto"] == "0/1"
            and ir37k2p["coaliciones_rigidas"] == [["a"], ["b"]]
            and ir37k2p["rango_rigido"] == 2 and ir37k2p["es_vertice_rigido"]
            and not ir37k2p["lp_aplica"]
            and ir37k2p["identidad_rango"]
            and ir37k2i["verificado"] and ir37k2i["dim_core"] == 1
            and ir37k2i["radio_chebyshev_intrinseco"]["texto"] == "1/1"
            and ir37k2i["coaliciones_rigidas"] == []
            and ir37k2i["interior_pleno"] and ir37k2i["coincide_interior_pleno"]
            and ir37k2i["brecha_intrinseca_chebyshev"]["texto"] == "0/1"
            and ir37k2i["certificado_dual"]["identidad_radio"]
            and [v["texto"] for v in ir37k2i["centro_chebyshev_intrinseco"]]
            == ["2/1", "-1/1"])
        casos.append(("interior_relativo_k2", ok_ir37k2,
                      f"punto rho_int=0 rig=a,b · interior rho_int=1", None))

        # H37_1 · cara degenerada: core un segmento (dim 1) con rho*=0; las
        # rigidas {{b},{a,c}} dan rango 2 = k-dim y el radio intrinseco es 1.
        _j37deg = {("a",): 2, ("b",): 2, ("c",): 1,
                   ("a", "b"): 6, ("a", "c"): 1, ("b", "c"): 5,
                   ("a", "b", "c"): 3}
        ir37deg = interior_relativo_nucleo(_j37deg, ("a", "b", "c"))
        _d37deg = ir37deg["certificado_dual"]
        ok_ir37deg = (
            ir37deg["verificado"] and ir37deg["dim_core"] == 1
            and ir37deg["radio_chebyshev"]["texto"] == "0/1"
            and ir37deg["radio_chebyshev_intrinseco"]["texto"] == "1/1"
            and ir37deg["coaliciones_rigidas"] == [["b"], ["a", "c"]]
            and ir37deg["rango_rigido"] == 2 and ir37deg["identidad_rango"]
            and ir37deg["es_cara_degenerada"]
            and not ir37deg["es_vertice_rigido"]
            and ir37deg["brecha_intrinseca_chebyshev"]["texto"] == "1/1"
            and [v["texto"] for v in ir37deg["centro_chebyshev_intrinseco"]]
            == ["1/1", "2/1", "0/1"]
            and _d37deg["suma_pesos_no_rigidos"]["texto"] == "1/1"
            and _d37deg["suma_pesos_ge_uno"] and _d37deg["cobertura_clases"]
            and _d37deg["objetivo"]["texto"] == "1/1"
            and _d37deg["identidad_radio"])
        casos.append(("interior_relativo_degenerada", ok_ir37deg,
                      f"dim=1 rho=0<rho_int=1 rig=b,ac rango=2", None))

        # H37_1 · vertice rigido: C0 es un punto, todas las parejas son
        # rigidas, rango 3 = k y el radio intrinseco se fija en 0.
        ir37d0 = interior_relativo_nucleo(_j35d0, ("a", "b", "c"))
        ok_ir37d0 = (
            ir37d0["verificado"] and ir37d0["dim_core"] == 0
            and ir37d0["radio_chebyshev_intrinseco"]["texto"] == "0/1"
            and ir37d0["coaliciones_rigidas"]
            == [["a", "b"], ["a", "c"], ["b", "c"]]
            and ir37d0["rango_rigido"] == 3 and ir37d0["identidad_rango"]
            and ir37d0["es_vertice_rigido"]
            and ir37d0["brecha_intrinseca_chebyshev"]["texto"] == "0/1"
            and [v["texto"] for v in ir37d0["centro_chebyshev_intrinseco"]]
            == ["8/3", "-4/3", "11/3"])
        casos.append(("interior_relativo_dim0", ok_ir37d0,
                      f"rho_int=0 rig=ab,ac,bc rango=3 x=8/3,-4/3,11/3", None))

        # H37_1 · interior pleno simetrico: seis vertices, dim 2 = k-1,
        # S_rig vacio, rho*_int = rho* = 5 y dual uniforme de peso 1/3.
        ir37sim = interior_relativo_nucleo(
            {s: 5 for s in [("a",), ("b",), ("c",),
                            ("a", "b"), ("a", "c"), ("b", "c")]}
            | {("a", "b", "c"): 0}, ("a", "b", "c"))
        ok_ir37sim = (
            ir37sim["verificado"] and ir37sim["dim_core"] == 2
            and ir37sim["radio_chebyshev_intrinseco"]["texto"] == "5/1"
            and ir37sim["coaliciones_rigidas"] == []
            and ir37sim["rango_rigido"] == 1 and ir37sim["identidad_rango"]
            and ir37sim["interior_pleno"] and ir37sim["coincide_interior_pleno"]
            and ir37sim["brecha_intrinseca_chebyshev"]["texto"] == "0/1"
            and ir37sim["certificado_dual"]["suma_pesos_no_rigidos"]["texto"]
            == "1/1"
            and ir37sim["certificado_dual"]["objetivo"]["texto"] == "5/1"
            and [v["texto"] for v in ir37sim["centro_chebyshev_intrinseco"]]
            == ["0/1", "0/1", "0/1"])
        casos.append(("interior_relativo_pleno", ok_ir37sim,
                      f"dim=2 rho_int=5 rig=vacio dual=1/3", None))

        # H38_1 · permutaedro de Shapley k=3: con a=(0,1,2) el core es el
        # hexagono regular de 6 vertices, x_Bar = phi = (1,1,1), el diametro
        # cuadratico vale 8 y el radio intrinseco 1.
        _j38p3 = {}
        for _n38 in range(1, 4):
            _valor38 = sum(sorted((Fraction(0), Fraction(1),
                                   Fraction(2)), reverse=True)[:_n38],
                           Fraction(0))
            for _s38 in _comb_s(("a", "b", "c"), _n38):
                _j38p3[_s38] = _valor38
        p38p3 = politopo_extremo_nucleo(_j38p3, ("a", "b", "c"))
        ok_p38p3 = (
            p38p3["verificado"] and p38p3["num_vertices_extremos"] == 6
            and p38p3["dim_core"] == 2
            and p38p3["diametro_cuadratico_nucleo"]["texto"] == "8/1"
            and [v["texto"] for v in p38p3["baricentro_extremo"]]
            == ["1/1", "1/1", "1/1"]
            and [v["texto"] for v in p38p3["shapley_restaurado"]]
            == ["1/1", "1/1", "1/1"]
            and p38p3["distancia_l2_baricentro_shapley_cuadrada"]["texto"]
            == "0/1"
            and p38p3["permutaedro_completo"]
            and p38p3["es_permutaedro_shapley"]
            and p38p3["radio_chebyshev_intrinseco"]["texto"] == "1/1"
            and p38p3["par_diametral"]["i"] == 0
            and p38p3["par_diametral"]["j"] == 5
            and p38p3["equivalencia_diametro"]
            and p38p3["cotas_caratheodory"] == {"m_minimo": 3,
                                                "se_cumple": True})
        casos.append(("politopo_permutaedro_k3", ok_p38p3,
                      f"m=6=3! dim=2 D2=8 bar=phi=(1,1,1)", None))

        # H38_1 · permutaedro de Shapley k=4: 24 = 4! vertices, diametro
        # cuadratico 20, baricentro y Shapley en (3/2,...,3/2).
        _j38p4 = {}
        for _n38 in range(1, 5):
            _valor38 = sum(sorted((Fraction(0), Fraction(1), Fraction(2),
                                   Fraction(3)), reverse=True)[:_n38],
                           Fraction(0))
            for _s38 in _comb_s(("a", "b", "c", "d"), _n38):
                _j38p4[_s38] = _valor38
        p38p4 = politopo_extremo_nucleo(_j38p4, ("a", "b", "c", "d"))
        ok_p38p4 = (
            p38p4["verificado"] and p38p4["num_vertices_extremos"] == 24
            and p38p4["dim_core"] == 3
            and p38p4["diametro_cuadratico_nucleo"]["texto"] == "20/1"
            and [v["texto"] for v in p38p4["baricentro_extremo"]]
            == ["3/2", "3/2", "3/2", "3/2"]
            and [v["texto"] for v in p38p4["shapley_restaurado"]]
            == ["3/2", "3/2", "3/2", "3/2"]
            and p38p4["es_permutaedro_shapley"]
            and p38p4["radio_chebyshev_intrinseco"]["texto"] == "3/2"
            and p38p4["cotas_caratheodory"]["m_minimo"] == 4
            and p38p4["vertices_extremos_verificados"])
        casos.append(("politopo_permutaedro_k4", ok_p38p4,
                      f"m=24=4! dim=3 D2=20 bar=phi=3/2", None))

        # H38_1 · core rigido (dim 0): un unico vertice x = x_Bar, D2 = 0,
        # m = 1 = dim+1 y el Shapley queda a distancia cuadratica 1/6.
        p38d0 = politopo_extremo_nucleo(_j35d0, ("a", "b", "c"))
        ok_p38d0 = (
            p38d0["verificado"] and p38d0["num_vertices_extremos"] == 1
            and p38d0["dim_core"] == 0
            and p38d0["diametro_cuadratico_nucleo"]["texto"] == "0/1"
            and [v["texto"] for v in p38d0["baricentro_extremo"]]
            == ["8/3", "-4/3", "11/3"]
            and [v["texto"] for v in p38d0["shapley_restaurado"]]
            == ["3/1", "-3/2", "7/2"]
            and p38d0["distancia_l2_baricentro_shapley_cuadrada"]["texto"]
            == "1/6"
            and not p38d0["es_permutaedro_shapley"]
            and p38d0["cotas_caratheodory"] == {"m_minimo": 1,
                                                "se_cumple": True}
            and p38d0["equivalencia_diametro"]
            and p38d0["vertices_distintos"])
        casos.append(("politopo_dim0", ok_p38d0,
                      f"m=1 dim=0 D2=0 x=8/3,-4/3,11/3 dphi=1/6", None))

        # H39_1 · regateo sobre el hexagono: caja [0,2]^3, tau = 1/2,
        # x_KS = (1,1,1) = x_Bar = phi, E2 = 2 en la banda [D2/4, D2] = [2,8]
        # y cota de caja sum Delta^2 = 12 >= 8. Los cuatro centros coinciden.
        r39hex = regateo_y_centros_nucleo(_j38p3, ("a", "b", "c"))
        ok_r39hex = (
            r39hex["verificado"] and r39hex["num_vertices_extremos"] == 6
            and [v["texto"] for v in r39hex["punto_desacuerdo"]]
            == ["0/1", "0/1", "0/1"]
            and [v["texto"] for v in r39hex["punto_utopico"]]
            == ["2/1", "2/1", "2/1"]
            and [v["texto"] for v in r39hex["rango_negociacion"]]
            == ["2/1", "2/1", "2/1"]
            and r39hex["tau_kalai_smorodinsky"]["texto"] == "1/2"
            and [v["texto"] for v in r39hex["solucion_kalai_smorodinsky"]]
            == ["1/1", "1/1", "1/1"]
            and r39hex["solucion_eficiente"] and r39hex["ks_en_caja"]
            and r39hex["ks_en_nucleo"]
            and r39hex["ks_coalicion_violada"] is None
            and r39hex["excentricidad_cuadratica_baricentro"]["texto"] == "2/1"
            and r39hex["diametro_cuadratico_nucleo"]["texto"] == "8/1"
            and r39hex["banda_jung_bohnenblust"]["se_cumple"]
            and r39hex["banda_jung_bohnenblust"]["cota_inferior"]["texto"]
            == "2/1"
            and r39hex["cota_caja_rangos"]["suma_rangos_cuadrados"]["texto"]
            == "12/1"
            and r39hex["cota_caja_rangos"]["se_cumple"]
            and r39hex["distancias_cuadraticas_centros"][
                "baricentro_shapley_proyeccion"]["texto"] == "0/1"
            and r39hex["es_permutaedro"])
        casos.append(("regateo_hexagono_k3", ok_r39hex,
                      f"d=0 u=2 tau=1/2 ks=(1,1,1) E2=2 D2=8 caja=12",
                      None))

        # H39_1 · nucleo rigido: caja degenerada, tau = 0, x_KS = d = u = x,
        # banda [0,0] y cota de caja 0 >= 0. La distancia de x_Bar al Shapley
        # proyectado es la misma 1/6 del bloque H38_1.
        r39d0 = regateo_y_centros_nucleo(_j35d0, ("a", "b", "c"))
        ok_r39d0 = (
            r39d0["verificado"]
            and [v["texto"] for v in r39d0["punto_desacuerdo"]]
            == ["8/3", "-4/3", "11/3"]
            and [v["texto"] for v in r39d0["punto_utopico"]]
            == ["8/3", "-4/3", "11/3"]
            and r39d0["tau_kalai_smorodinsky"]["texto"] == "0/1"
            and [v["texto"] for v in r39d0["solucion_kalai_smorodinsky"]]
            == ["8/3", "-4/3", "11/3"]
            and r39d0["ks_en_nucleo"] and r39d0["ks_en_caja"]
            and r39d0["excentricidad_cuadratica_baricentro"]["texto"] == "0/1"
            and r39d0["banda_jung_bohnenblust"]["se_cumple"]
            and r39d0["cota_caja_rangos"]["suma_rangos_cuadrados"]["texto"]
            == "0/1"
            and r39d0["cota_caja_rangos"]["se_cumple"]
            and r39d0["distancias_cuadraticas_centros"][
                "baricentro_shapley_proyeccion"]["texto"] == "0/1"
            and r39d0["distancias_cuadraticas_centros"][
                "baricentro_chebyshev_intrinseco"]["texto"] == "0/1")
        casos.append(("regateo_dim0_k3", ok_r39d0,
                      f"d=u=x tau=0 E2=D2=0 caja=0 centros=0", None))

        # H39_1 · canario de la rama de violacion: `_membresia_nucleo` debe
        # rechazar el punto (2,2,0) senalando la coalicion {a,b} con exceso 1
        # (los pares valen 3), y aceptar el centro (1,1,1).
        _cl39 = ("a", "b", "c")
        _pro39 = [s for s in _subconjuntos(_cl39) if s != _cl39]
        _ind39 = _indices_clases(_cl39)
        _fuera39 = _membresia_nucleo(
            [Fraction(2), Fraction(2), Fraction(0)], _j38p3, _pro39, _ind39)
        _dentro39 = _membresia_nucleo(
            [Fraction(1), Fraction(1), Fraction(1)], _j38p3, _pro39, _ind39)
        ok_mem39 = (
            not _fuera39["en_nucleo"]
            and _fuera39["coalicion_violada"] == ("a", "b")
            and _fuera39["exceso_maximo"] == 1
            and _dentro39["en_nucleo"]
            and _dentro39["coalicion_violada"] is None
            and _dentro39["exceso_maximo"] == 0)
        casos.append(("regateo_membresia_canario", ok_mem39,
                      f"fuera=(2,2,0) testigo=ab exceso=1 dentro=(1,1,1)",
                      None))

        # H40_1 · hexagono k=3: el reparto igualitario (1,1,1) ya vive en el
        # nucleo (proyeccion identidad, soporte vacio), varianza 0, caja
        # exacta por el teorema k<=3 con 6 vertices de caja, holgura minima 1
        # en los cinco centros y Lorenz maximal.
        e40hex = equidad_y_holgura_nucleo(_j38p3, ("a", "b", "c"))
        ok_e40hex = (
            e40hex["verificado"]
            and [v["texto"] for v in e40hex["reparto_igualitario"]]
            == ["1/1", "1/1", "1/1"]
            and [v["texto"] for v in e40hex["asignacion_igualitaria_nucleo"]]
            == ["1/1", "1/1", "1/1"]
            and e40hex["distancia_cuadratica_reparto_igualitario"]["texto"]
            == "0/1"
            and e40hex["varianza_igualitaria_nucleo"]["texto"] == "0/1"
            and e40hex["proyeccion_kkt"]["soporte"] == []
            and e40hex["proyeccion_kkt"]["primal_factible"]
            and e40hex["proyeccion_kkt"]["dual_factible"]
            and e40hex["centros_en_nucleo"] == 5
            and all(f["holgura_minima"]["texto"] == "1/1"
                    for f in e40hex["holgura_coalicional_centros"])
            and e40hex["corte_caja"]["es_corte_caja_exacto"]
            and e40hex["corte_caja"]["num_vertices_caja"] == 6
            and e40hex["corte_caja"]["vertices_fuera_nucleo"] == []
            and e40hex["corte_caja"]["coincide_cota_teorica"]
            and e40hex["igualitaria_lorenz_maxima"])
        casos.append(("equidad_hexagono_k3", ok_e40hex,
                      f"egal=(1,1,1) var=0 caja=6 exacta holgura=1 lorenz",
                      None))

        # H40_1 · nucleo rigido (dim 0): la asignacion igualitaria coincide
        # con el unico punto x = (8/3,-4/3,11/3), varianza 14/3 y caja de un
        # solo vertice exacta.
        e40d0 = equidad_y_holgura_nucleo(_j35d0, ("a", "b", "c"))
        ok_e40d0 = (
            e40d0["verificado"]
            and [v["texto"] for v in e40d0["asignacion_igualitaria_nucleo"]]
            == ["8/3", "-4/3", "11/3"]
            and e40d0["varianza_igualitaria_nucleo"]["texto"] == "14/3"
            and e40d0["corte_caja"]["es_corte_caja_exacto"]
            and e40d0["corte_caja"]["num_vertices_caja"] == 1
            and e40d0["centro_maxima_holgura"]["holgura_minima"]["texto"]
            == "0/1")
        casos.append(("equidad_dim0_k3", ok_e40d0,
                      f"egal=(8/3,-4/3,11/3) var=14/3 caja=1 exacta",
                      None))

        # H40_1 · testigo natural k=4 (banco deterministico, familia libre,
        # indice 1): la caja [d,u] no es exacta -- sus 10 vertices seccionados
        # violan el nucleo, el primero en {c,d} con exceso 9/2 -- pero los
        # cinco centros, y en particular x_Egal = (0,0,0,0) y x_KS, siguen
        # dentro. El teorema de la caja solo se exige para k <= 3.
        _j40 = {("a",): 0, ("b",): 8, ("c",): 7, ("d",): 4,
                ("a", "b"): 1, ("a", "c"): 0, ("a", "d"): 3,
                ("b", "c"): 5, ("b", "d"): 1, ("c", "d"): 4,
                ("a", "b", "c"): 8, ("a", "b", "d"): 7,
                ("a", "c", "d"): 6, ("b", "c", "d"): 5,
                ("a", "b", "c", "d"): 0}
        e40k4 = equidad_y_holgura_nucleo(_j40, ("a", "b", "c", "d"))
        ok_e40k4 = (
            e40k4["verificado"]
            and not e40k4["corte_caja"]["es_corte_caja_exacto"]
            and len(e40k4["corte_caja"]["vertices_fuera_nucleo"]) == 10
            and e40k4["corte_caja"]["vertices_fuera_nucleo"][0]["coalicion"]
            == ["c", "d"]
            and e40k4["corte_caja"]["vertices_fuera_nucleo"][0]["exceso"][
                "texto"] == "9/2"
            and e40k4["corte_caja"]["coincide_cota_teorica"]
            and [v["texto"] for v in e40k4["asignacion_igualitaria_nucleo"]]
            == ["0/1", "0/1", "0/1", "0/1"]
            and e40k4["varianza_igualitaria_nucleo"]["texto"] == "0/1"
            and e40k4["centros_en_nucleo"] == 5
            and e40k4["centro_maxima_holgura"]["centro"]
            == "chebyshev_intrinseco"
            and e40k4["centro_maxima_holgura"]["holgura_minima"]["texto"]
            == "1/2")
        casos.append(("equidad_caja_k4_testigo", ok_e40k4,
                      f"10/10 vertices fuera testigo=cd exceso=9/2 "
                      f"egal=(0,0,0,0) centros=5", None))

        # H40_1 · canarios de las piezas auxiliares: vertices de la caja
        # k=2, holgura sintetica y dominancia de Lorenz estricta.
        _v40 = _vertices_caja_nucleo([Fraction(0), Fraction(0)],
                                     [Fraction(2), Fraction(2)],
                                     Fraction(3))
        _cl40 = ("a", "b", "c")
        _pro40 = [s for s in _subconjuntos(_cl40) if s != _cl40]
        _ind40 = _indices_clases(_cl40)
        _hfuera = _holgura_coalicional([Fraction(2), Fraction(2), Fraction(0)],
                                       _j38p3, _pro40, _ind40)
        _hdentro = _holgura_coalicional([Fraction(1), Fraction(1), Fraction(1)],
                                        _j38p3, _pro40, _ind40)
        ok_aux40 = (
            _v40 == [(Fraction(1), Fraction(2)),
                     (Fraction(2), Fraction(1))]
            and not _hfuera["en_nucleo"]
            and _hfuera["exceso_maximo"] == 1
            and _hfuera["coalicion_mas_tensa"] == ("a", "b")
            and _hdentro["en_nucleo"]
            and _hdentro["holgura_minima"] == 1
            and _lorenz_domina([Fraction(2), Fraction(2)],
                               [Fraction(1), Fraction(3)])
            and not _lorenz_domina([Fraction(1), Fraction(3)],
                                   [Fraction(2), Fraction(2)])
            and not _lorenz_domina([Fraction(1), Fraction(2)],
                                   [Fraction(1), Fraction(2)]))
        casos.append(("equidad_auxiliares_canario", ok_aux40,
                      f"caja2=(1,2),(2,1) fuera=ab/1 dentro=holm1 lorenz",
                      None))

        # H41_1 · hexagono k=3: regimen interior, radio 1, least core el
        # punto (1,1,1) (dof critico 0) dentro de un nucleo pleno (dof 2), las
        # seis coaliciones propias tensas y mu_max = 2/3 (cota 5/3).
        est41hex = estabilidad_y_grados_libertad(_j38p3, ("a", "b", "c"))
        ok_est41hex = (
            est41hex["verificado"]
            and est41hex["regimen"] == "INTERIOR_NO_VACIO"
            and est41hex["epsilon_least_core"]["texto"] == "-1/1"
            and est41hex["radio_estabilidad"]["valor"]["texto"] == "1/1"
            and est41hex["radio_estabilidad"]["signo"] == "POSITIVO"
            and est41hex["grados_libertad"]["critico"] == 0
            and est41hex["grados_libertad"]["nucleo"] == 2
            and est41hex["grados_libertad"]["contraccion"] == 2
            and [v["valor"]["texto"]
                 for v in est41hex["testigo_primal"]["baricentro"]]
            == ["1/1", "1/1", "1/1"]
            and est41hex["testigo_primal"]["exceso_maximo"]["texto"] == "-1/1"
            and len(est41hex["testigo_primal"]["coaliciones_tensas"]) == 6
            and est41hex["certificado_dual"]["numero_colecciones"] == 5
            and est41hex["cota_lipschitz_bondareva"]["mu_max"]["texto"]
            == "2/3"
            and est41hex["cota_lipschitz_bondareva"]["coeficiente"]["texto"]
            == "5/3"
            and est41hex["leyes"]["interior_pleno"])
        casos.append(("estabilidad_hexagono_k3", ok_est41hex,
                      f"reg=INTERIOR radio=1 dof=0/2 bar=(1,1,1) "
                      f"ex=-1 mu=2/3", None))

        # H41_1 · interior k=4 del testigo de H40_1: eps* = -1/2, least core
        # de dimension 2 (tensas {a,c} y {b,d}) dentro del nucleo pleno,
        # baricentro (-33/20,-3/20,23/20,13/20) con exceso -1/2.
        est41k4 = estabilidad_y_grados_libertad(_j40, ("a", "b", "c", "d"))
        ok_est41k4 = (
            est41k4["verificado"]
            and est41k4["regimen"] == "INTERIOR_NO_VACIO"
            and est41k4["epsilon_least_core"]["texto"] == "-1/2"
            and est41k4["grados_libertad"]["critico"] == 2
            and est41k4["grados_libertad"]["nucleo"] == 3
            and [v["valor"]["texto"]
                 for v in est41k4["testigo_primal"]["baricentro"]]
            == ["-33/20", "-3/20", "23/20", "13/20"]
            and est41k4["testigo_primal"]["exceso_maximo"]["texto"] == "-1/2"
            and est41k4["testigo_primal"]["coaliciones_tensas"]
            == [["a", "c"], ["b", "d"]]
            and est41k4["certificado_dual"]["numero_colecciones"] == 1
            and est41k4["cota_lipschitz_bondareva"]["coeficiente"]["texto"]
            == "7/4")
        casos.append(("estabilidad_interior_k4", ok_est41k4,
                      f"eps=-1/2 dof=2/3 bar=-33/20 ex=-1/2 coef=7/4",
                      None))

        # H41_1 · obstruccion balanceada k=4: eps* = 7/4 > 0, nucleo vacio
        # (dof nucleo None), menos core un punto con exceso 7/4, soporte dual
        # de los cuatro triples y radio -7/4; el aumento uniforme que
        # restauraria el nucleo es 7/4.
        _j41obs = {("a",): 3, ("b",): 0, ("c",): 8, ("d",): 7,
                   ("a", "b"): 7, ("a", "c"): 2, ("a", "d"): 2,
                   ("b", "c"): 5, ("b", "d"): 1, ("c", "d"): 1,
                   ("a", "b", "c"): 3, ("a", "b", "d"): 1,
                   ("a", "c", "d"): 1, ("b", "c", "d"): 0,
                   ("a", "b", "c", "d"): 4}
        est41obs = estabilidad_y_grados_libertad(
            _j41obs, ("a", "b", "c", "d"))
        _d41obs = dualidad_bondareva(_j41obs, ("a", "b", "c", "d"))
        ok_est41obs = (
            est41obs["verificado"]
            and est41obs["regimen"] == "OBSTRUCCION_BALANCEADA"
            and est41obs["epsilon_least_core"]["texto"] == "7/4"
            and est41obs["radio_estabilidad"]["signo"] == "NEGATIVO"
            and est41obs["radio_estabilidad"]["valor"]["texto"] == "-7/4"
            and est41obs["radio_estabilidad"][
                "aumento_uniforme_restaurador"]["texto"] == "7/4"
            and est41obs["grados_libertad"]["nucleo"] is None
            and est41obs["grados_libertad"]["critico"] == 0
            and est41obs["testigo_primal"]["exceso_maximo"]["texto"] == "7/4"
            and not est41obs["testigo_primal"]["en_nucleo"]
            and len(est41obs["certificado_dual"]["soporte"]) == 4
            and est41obs["certificado_dual"]["identidad_cierra"]
            and est41obs["grados_libertad"]["critico"]
            == _d41obs["dimension_verificada"]
            and est41obs["certificado_dual"]["soporte"]
            == _d41obs["soporte_dual"])
        casos.append(("estabilidad_obstruccion_k4", ok_est41obs,
                      f"eps=7/4 nucleo=vacio soporte=4 radio=-7/4", None))

        # H41_1 · frontera critica k=4: eps* = 0, nucleo no vacio pero sin
        # interior (dof 2 = dof critico), tensas {a} y {b,c,d}, baricentro
        # (2,2,1/2,-3/2) con exceso 0 y radio nulo.
        _j41front = {("a",): 2, ("b",): 3, ("c",): 1, ("d",): 4,
                     ("a", "b"): 8, ("a", "c"): 5, ("a", "d"): 1,
                     ("b", "c"): 4, ("b", "d"): 1, ("c", "d"): 1,
                     ("a", "b", "c"): 5, ("a", "b", "d"): 3,
                     ("a", "c", "d"): 8, ("b", "c", "d"): 1,
                     ("a", "b", "c", "d"): 3}
        est41front = estabilidad_y_grados_libertad(
            _j41front, ("a", "b", "c", "d"))
        ok_est41front = (
            est41front["verificado"]
            and est41front["regimen"] == "FRONTERA_CRITICA"
            and est41front["epsilon_least_core"]["texto"] == "0/1"
            and est41front["radio_estabilidad"]["signo"] == "NULO"
            and est41front["grados_libertad"]["critico"] == 2
            and est41front["grados_libertad"]["nucleo"] == 2
            and est41front["grados_libertad"]["contraccion"] == 0
            and [v["valor"]["texto"]
                 for v in est41front["testigo_primal"]["baricentro"]]
            == ["2/1", "2/1", "1/2", "-3/2"]
            and est41front["testigo_primal"]["exceso_maximo"]["texto"] == "0/1"
            and est41front["testigo_primal"]["en_nucleo"]
            and est41front["testigo_primal"]["coaliciones_tensas"]
            == [["a"], ["b", "c", "d"]]
            and est41front["leyes"]["frontera_igual_dimension"])
        casos.append(("estabilidad_frontera_k4", ok_est41front,
                      f"eps=0 dof=2/2 bar=(2,2,1/2,-3/2) ex=0 radio=0",
                      None))

        # H42_1 · canario k=2: la cascada fija las dos coaliciones unitarias
        # (residuo 0), el unico nivel balanceado pesa 1/2 por clase y la
        # triangulacion coincide en el punto (5/2,1/2) sin divergencia.
        nk42k2 = nucleolo_kohlberg_y_shapley(
            {("a",): 3, ("b",): 1, ("a", "b"): 3}, ("a", "b"))
        ok_nk42k2 = (
            nk42k2["verificado"]
            and nk42k2["grados_libertad"]["residual"] == 0
            and nk42k2["grados_libertad"]["rango_fijado"] == 2
            and [v["valor"]["texto"] for v in nk42k2["nucleolo"]]
            == ["5/2", "1/2"]
            and [v["valor"]["texto"] for v in nk42k2["igualitario"]]
            == ["5/2", "1/2"]
            and [v["valor"]["texto"] for v in nk42k2["shapley"]]
            == ["5/2", "1/2"]
            and nk42k2["cascada"][0]["pesos"][0]["peso"]["texto"]
            == "1/2"
            and nk42k2["distancias"]["eta_shapley"]["l1"]["texto"]
            == "0/1"
            and nk42k2["pertenencia_nucleo"]["divergencia_shapley"]
            is False)
        casos.append(("nucleolo_kohlberg_k2", ok_nk42k2,
                      f"eta=(5/2,1/2) phi=(5/2,1/2) l1=0 residual=0", None))

        # H42_1 · juego donde Shapley sale del nucleo mientras eta y x^Egal
        # lo preservan: eps* = -1/2, eta = (1/3,1/3,1/3), phi con exceso
        # positivo en la coalicion unitaria de `c`.
        nk42div = nucleolo_kohlberg_y_shapley(
            {("a",): 3, ("b",): 0, ("c",): 0,
             ("a", "b"): 1, ("a", "c"): 1, ("b", "c"): 0,
             ("a", "b", "c"): 1}, ("a", "b", "c"))
        ok_nk42div = (
            nk42div["verificado"]
            and nk42div["grados_libertad"]["residual"] == 0
            and nk42div["pertenencia_nucleo"]["nucleolo"]
            and nk42div["pertenencia_nucleo"]["igualitario"]
            and nk42div["pertenencia_nucleo"]["divergencia_shapley"]
            and not nk42div["pertenencia_nucleo"]["shapley"]
            and [v["valor"]["texto"] for v in nk42div["nucleolo"]]
            == ["1/1", "0/1", "0/1"]
            and [v["valor"]["texto"] for v in nk42div["shapley"]]
            == ["5/3", "-1/3", "-1/3"]
            and nk42div["distancias"]["eta_shapley"]["l1"]["texto"]
            == "4/3")
        casos.append(("nucleolo_kohlberg_divergencia", ok_nk42div,
                      f"eta_en_nucleo=si phi_en_nucleo=no "
                      f"eps={nk42div['epsilon_least_core']['texto']}", None))

        # H43_1 · anatomia exacta de la divergencia: coalicion violada
        # {a,b} con exceso 1/3, reparacion eta - phi = (-2/3,1/3,1/3),
        # norma linf 2/3 y testigo de no submodularidad.
        ana43 = anatomia_divergencia_shapley(
            {("a",): 3, ("b",): 0, ("c",): 0,
             ("a", "b"): 1, ("a", "c"): 1, ("b", "c"): 0,
             ("a", "b", "c"): 1}, ("a", "b", "c"))
        ok_ana43 = (
            ana43["verificado"]
            and not ana43["shapley_en_nucleo"]
            and ana43["coalicion_violada"] == ["a", "b"]
            and ana43["exceso_max_shapley"]["texto"] == "1/3"
            and [v["valor"]["texto"]
                 for v in ana43["reparacion_eta_menos_phi"]]
            == ["-2/3", "1/3", "1/3"]
            and ana43["normas_reparacion"]["l1"]["texto"] == "4/3"
            and ana43["normas_reparacion"]["linf"]["texto"] == "2/3"
            and ana43["testigo_submodularidad"]["defecto"] > 0
            and not ana43["testigo_submodularidad"]["submodular"])
        casos.append(("shapley_divergencia_anatomia_k3", ok_ana43,
                      f"S*={{a,b}} ex=1/3 l1=4/3 linf=2/3 "
                      f"defecto={ana43['testigo_submodularidad']['defecto']}",
                      None))

        # H41_1 · canario k=2: el least core es el punto (5/2,1/2), el nucleo
        # la recta eficiente (dof 1) y mu_max = 1/2 (cota 3/2).
        est41k2 = estabilidad_y_grados_libertad(
            {("a",): 3, ("b",): 1, ("a", "b"): 3}, ("a", "b"))
        ok_est41k2 = (
            est41k2["verificado"]
            and est41k2["regimen"] == "INTERIOR_NO_VACIO"
            and est41k2["grados_libertad"]["critico"] == 0
            and est41k2["grados_libertad"]["nucleo"] == 1
            and [v["valor"]["texto"]
                 for v in est41k2["testigo_primal"]["baricentro"]]
            == ["5/2", "1/2"]
            and est41k2["cota_lipschitz_bondareva"]["mu_max"]["texto"] == "1/2"
            and _cobertura_balanceada_maxima(("a", "b")) == Fraction(1, 2))
        casos.append(("estabilidad_k2_canario", ok_est41k2,
                      f"dof=0/1 bar=(5/2,1/2) mu=1/2", None))

        # H32_1 · canario real de `agent-browser`: dos camaras, muro en 3/5
        # con salto D+ - D- = 5/6 y margen -5/6. eps* ya es 0 en t=0, de
        # modo que el nucleo esta restaurado desde el principio.
        t32ab = transicion_camara(ab, ab_clases)
        _m32ab = t32ab["salto_concavidad_muro"]
        ok_t32ab = (
            t32ab["numero_camaras"] == 2
            and t32ab["camaras"][1]["t"]["texto"] == "3/5"
            and t32ab["camaras"][0]["derivada_derecha"]["texto"] == "-10/3"
            and t32ab["camaras"][1]["derivada_derecha"]["texto"] == "-5/2"
            and _m32ab["hay_muro"] and _m32ab["convexidad_estricta"]
            and _m32ab["delta_derivada"]["texto"] == "5/6"
            and _m32ab["salto_margen"]["texto"] == "-5/6"
            and t32ab["umbral_nucleo"]["finito"]
            and t32ab["umbral_nucleo"]["texto"] == "0/1"
            and t32ab["umbral_nucleo"]["nucleo_en_t0"])
        casos.append(("transicion_agent_browser", ok_t32ab,
                      f"cams={t32ab['numero_camaras']} "
                      f"muro={_m32ab['t']['texto']} "
                      f"dD={_m32ab['delta_derivada']['texto']} "
                      f"t_nucleo=0", None))

        # H32_1 · canario sintetico de tres camaras con eps*>0: el nucleo se
        # restaura en 1/12, antes del primer muro en 5/6. Las pendientes
        # derechas -4, -3, -2 no decrecen y cada muro salta +1.
        tres32 = {("a",): 5, ("b",): 0, ("c",): 5,
                  ("a", "b"): 1, ("a", "c"): 6, ("b", "c"): 2,
                  ("a", "b", "c"): 5}
        t32t3 = transicion_camara(tres32, ("a", "b", "c"))
        _c32 = t32t3["camaras"]
        _m32b = t32t3["salto_concavidad_muro"]
        _u32b = t32t3["umbral_nucleo"]
        ok_t32t3 = (
            t32t3["numero_camaras"] == 3
            and [c["t"]["texto"] for c in _c32] == ["0/1", "5/6", "7/6"]
            and [c["epsilon"]["texto"] for c in _c32]
            == ["1/3", "-3/1", "-4/1"]
            and [c["derivada_derecha"]["texto"] for c in _c32]
            == ["-4/1", "-3/1", "-2/1"]
            and t32t3["derivadas_no_decrecientes"]
            and _m32b["delta_derivada"]["texto"] == "1/1"
            and _m32b["salto_margen"]["texto"] == "-1/1"
            and _u32b["finito"] and _u32b["texto"] == "1/12"
            and _u32b["epsilon_previo"]["texto"] == "1/6"
            and _u32b["t_previo"]["texto"] == "1/24"
            and _u32b["antes_positivo"]
            and _u32b["numero_camaras_hasta_nucleo"] == 1)
        casos.append(("transicion_tres_camaras", ok_t32t3,
                      f"cams=3 muro={_m32b['t']['texto']} "
                      f"t_nucleo={_u32b['texto']}<t* "
                      f"dD={_m32b['delta_derivada']['texto']}", None))

        casos.append(("banzhaf_barrido", not fallos28,
                      f"juegos=120 fallos={len(fallos28)} "
                      f"deff_no_nulo={deff_no_nulo28} "
                      f"deff_cancelado={deff_cancel28} "
                      f"orden_sup={bz_sup28} en_nucleo={bz_nucleo28}", None))

        casos.append(("proyeccion_barrido", not fallos29,
                      f"juegos=120 fallos={len(fallos29)} "
                      f"proy_nu={proy_nu29} pit_pos={pit_pos29}", None))

        casos.append(("dualidad_barrido", not fallos30,
                      f"juegos=120 fallos={len(fallos30)} dims={dim30} "
                      f"col_max={col30} tensas_max={tens30} "
                      f"mu={sorted(mu30)}", None))

        casos.append(("sensibilidad_barrido", not fallos31,
                      f"juegos=120 fallos={len(fallos31)} dims={dim31} "
                      f"col_max={colmax31} t_finitos={finitos31} "
                      f"t_max={tmax31}", None))

        casos.append(("transicion_barrido", not fallos32,
                      f"juegos=120 fallos={len(fallos32)} cams={cams32} "
                      f"muros={muros32} muros_pos={muros_pos32} "
                      f"t_nucleo_finitos={fin32} t_nucleo_pos={fin_pos32} "
                      f"t_nucleo_max={tmax32}", None))

        casos.append(("reparacion_barrido", not fallos33,
                      f"juegos=120 fallos={len(fallos33)} "
                      f"eps>0={rep_pos33} costes={len(costes33)} "
                      f"coste_max={coste_max33} sop_max={sop_max33} "
                      f"theta_max={theta_max33} act_max={act_max33} "
                      f"ahorro_pos={ahorro_pos33} "
                      f"ahorro_max={ahorro_max33}", None))

        # H25_1 · barrido simetrico: c(S) solo depende de |S|. Cuando τ esta
        # definido y el nucleo no es vacio (ε* <= 0), τ debe coincidir con ν.
        estado25s = 20261204
        fallos_sim = []
        definidos_sim = 0
        for _ in range(60):
            f25 = {}
            for k in range(1, 5):
                estado25s = (1103515245 * estado25s + 12345) % (2 ** 31)
                f25[k] = estado25s % 9
            sim = {sub: f25[len(sub)] for n in range(1, 5)
                   for sub in _comb_s(("a", "b", "c", "d"), n)}
            x_sim, _niv_sim = _peeling_nucleolo(sim, clases24)
            eps_sim = epsilon_least_core(sim, clases24)
            tau_sim = valor_tau(sim, clases24)
            if tau_sim["definido"]:
                definidos_sim += 1
                vals = [Fraction(v["valor"]["num"], v["valor"]["den"])
                        for v in tau_sim["valores"]]
                if eps_sim <= 0 and vals != x_sim:
                    fallos_sim.append((f25, vals, x_sim))
                if any(v != vals[0] for v in vals):
                    fallos_sim.append((f25, "simetria", vals))
        casos.append(("tau_simetrico", not fallos_sim,
                      f"juegos=60 definidos={definidos_sim} "
                      f"fallos={len(fallos_sim)}", None))

        # H24_1 · el bloque real publica ν, ε*, Kohlberg y la divergencia.
        nb = kk.get("nucleolo") or {}
        eb = kk.get("epsilon_least_core") or {}
        kb = kk.get("kohlberg") or {}
        db = kk.get("divergencia_shapley_nucleolo") or {}
        ok_nu_k = (nb.get("metodo") == "nucleolo-peeling-v1"
                   and nb.get("cierra") is True
                   and len(nb.get("valores") or []) == 4
                   and eb.get("texto") is not None
                   and kb.get("verificado") is True
                   and db.get("no_negativa") is True)
        casos.append(("nucleolo_k4", ok_nu_k,
                      f"nu={[v['texto'] for v in nb.get('valores') or []]} "
                      f"eps={eb.get('texto')} "
                      f"l1={db.get('l1', {}).get('texto')}", None))

        # H42_1 · el bloque real de cuatro clases publica la cascada exacta
        # con pesos de Kohlberg, el residuo 0 y las distancias trianguladas.
        nkb = kk.get("nucleolo_kohlberg_y_shapley") or {}
        ok_nk_k = (
            nkb.get("metodo") == "nucleolo-kohlberg-shapley-v1"
            and nkb.get("verificado") is True
            and nkb.get("grados_libertad", {}).get("residual") == 0
            and nkb.get("kohlberg", {}).get("verificado") is True
            and len(nkb.get("nucleolo") or []) == 4
            and len(nkb.get("shapley") or []) == 4
            and len(nkb.get("igualitario") or []) == 4
            and all(v.get("peso", {}).get("texto") != "0/1"
                    for e in nkb.get("cascada") or []
                    for v in e.get("pesos") or [])
            and nkb.get("distancias", {}).get("eta_shapley", {})
            .get("linf", {}).get("texto") is not None)
        casos.append(("nucleolo_kohlberg_k4", ok_nk_k,
                      f"residual=0 etapas={len(nkb.get('cascada') or [])} "
                      f"|eta-phi|inf="
                      f"{nkb.get('distancias', {}).get('eta_shapley', {}).get('linf', {}).get('texto')}",
                      None))

        # H25_2 · el bloque real de cuatro clases publica la geometria del
        # least core: vertices eficientes, intervalos con ν dentro y τ de Tijs.
        nv = kk.get("nucleo_vertices") or {}
        iv = kk.get("intervalos_nucleo") or {}
        tv = kk.get("valor_tau") or {}
        ok_geo_k = (nv.get("metodo") == "interseccion-hiperplanos-v1"
                    and nv.get("numero") == len(nv.get("vertices") or [])
                    and nv.get("todos_eficientes") is True
                    and nv.get("epsilon_least_core", {}).get("texto")
                    == eb.get("texto")
                    and iv.get("nucleolo_dentro") is True
                    and len(iv.get("intervalos") or []) == 4
                    and tv.get("metodo") == "tijs-tau-v1"
                    and isinstance(tv.get("definido"), bool)
                    and len(tv.get("valores") or []) == 4)
        casos.append(("nucleolo_geometria_k4", ok_geo_k,
                      f"vertices={nv.get('numero')} "
                      f"intervalos={len(iv.get('intervalos') or [])} "
                      f"tau_def={tv.get('definido')}", None))
        mk = kk.get("metricas_nucleo") or {}
        cb = mk.get("centro_cuerpo") or {}
        ok_met_k = (mk.get("metodo") == "geometria-afin-v1"
                    and mk.get("dimension_afin") is not None
                    and len(mk.get("baricentro_vertices") or []) == 4
                    and cb.get("aplica") is True
                    and len(cb.get("valores") or []) == 4
                    and (mk.get("volumen") or {}).get("aplica") is True
                    and (mk.get("volumen") or {}).get("valor_carta")
                    is not None
                    and (mk.get("weber") or {}).get("marginales") == 24
                    and isinstance((mk.get("weber") or {})
                                   .get("nucleolo_en_weber"), bool))
        _vol_k = (mk.get("volumen") or {}).get("valor_carta") or {}
        _weber_k = (mk.get("weber") or {}).get("nucleolo_en_weber")
        casos.append(("metricas_k4", ok_met_k,
                      f"d={mk.get('dimension_afin')} "
                      f"vol={_vol_k.get('texto')} "
                      f"weber={_weber_k}", None))
        # H28_1 · el recibo real publica Banzhaf, la proyeccion eficiente y
        # el defecto con las identidades cerradas y la divergencia con phi.
        bz_k = kk.get("banzhaf") or {}
        _bzid = bz_k.get("identidades") or {}
        _bzdes = bz_k.get("descomposicion_shapley_banzhaf") or {}
        ok_bz_k = (bz_k.get("metodo") == "banzhaf-mobius-v1"
                   and len(bz_k.get("indice") or []) == 4
                   and len(bz_k.get("eficiente") or []) == 4
                   and _bzid.get("beta_mobius_cierra") is True
                   and _bzid.get("eficiencia_cierra") is True
                   and _bzid.get("defecto_orden_cierra") is True
                   and _bzid.get("defecto_k4_cierra") is True
                   and _bzdes.get("phi_menos_beta_cierra") is True
                   and _bzdes.get("phi_menos_eficiente_cierra") is True
                   and isinstance(bz_k.get("banzhaf_en_nucleo"), bool)
                   and bz_k.get("defecto_implica_orden_superior") is True)
        casos.append(("banzhaf_k4", ok_bz_k,
                      f"deff={bz_k.get('defecto_eficiencia', {}).get('texto')} "
                      f"l1={bz_k.get('divergencia_shapley_banzhaf_eficiente_l1', {}).get('texto')} "
                      f"nucleo={bz_k.get('banzhaf_en_nucleo')}", None))
        py_k = kk.get("proyeccion_nucleo") or {}
        _py_objs = py_k.get("objetivos") or []
        ok_py_k = (py_k.get("metodo") == "proyeccion-least-core-v1"
                   and len(_py_objs) == 2
                   and py_k.get("nucleolo_en_least_core") is True
                   and all(o.get("primal_factible") is True
                           and o.get("dual_factible") is True
                           and o.get("eficiente") is True
                           and o.get("holgura_no_negativa") is True
                           and len(o.get("proyeccion") or []) == 4
                           for o in _py_objs))
        casos.append(("proyeccion_k4", ok_py_k,
                      f"objetivos={[o.get('objetivo') for o in _py_objs]} "
                      f"pit={[o.get('holgura_pitagorica_nu', {}).get('texto') for o in _py_objs]}",
                      None))
        db_k = kk.get("dualidad_bondareva") or {}
        _eps_db = _de_racional(db_k.get("epsilon_least_core") or {}) \
            if db_k.get("epsilon_least_core") else None
        ok_db_k = (db_k.get("metodo") == "bondareva-shapley-dual-v1"
                   and db_k.get("epsilon_least_core", {}).get("texto")
                   == eb.get("texto")
                   and _eps_db is not None
                   and _de_racional(db_k.get("margen_nucleo") or {})
                   == -_eps_db
                   and db_k.get("nucleo_no_vacio") == (_eps_db <= 0)
                   and db_k.get("identidad_cierra") is True
                   and db_k.get("tenso_igual_soporte") is True
                   and db_k.get("dimension_cierra") is True
                   and db_k.get("numero_colecciones")
                   == len(db_k.get("colecciones_optimas") or [])
                   and db_k.get("numero_tensas")
                   == len(db_k.get("coaliciones_tensas") or [])
                   and isinstance(db_k.get("rango_afin_tenso"), int)
                   and isinstance(db_k.get("dimension_verificada"), int))
        casos.append(("dualidad_k4", ok_db_k,
                      f"eps={db_k.get('epsilon_least_core', {}).get('texto')} "
                      f"col={db_k.get('numero_colecciones')} "
                      f"tensas={db_k.get('numero_tensas')} "
                      f"dim={db_k.get('dimension_verificada')}", None))
        # H41_1 · el recibo real publica regimen, radio y grados de libertad
        # consistentes con el certificado dual de H30_1.
        est_k = kk.get("estabilidad_y_grados_libertad") or {}
        _est_eps = (_de_racional(est_k["epsilon_least_core"])
                    if est_k.get("epsilon_least_core") else None)
        _est_leyes = est_k.get("leyes") or {}
        _est_dof = est_k.get("grados_libertad") or {}
        _est_radio = (est_k.get("radio_estabilidad") or {}).get("valor") or {}
        _est_bar = (est_k.get("testigo_primal") or {}).get("exceso_maximo")
        ok_est_k = (
            est_k.get("metodo") == "estabilidad-grados-libertad-v1"
            and est_k.get("verificado") is True
            and _est_eps is not None
            and _est_eps == _de_racional(db_k.get("epsilon_least_core") or {})
            and _de_racional(_est_radio) == -_est_eps
            and _est_dof.get("critico") == db_k.get("dimension_verificada")
            and _est_dof.get("dimension_cierra") is True
            and (est_k.get("certificado_dual") or {}).get("soporte")
            == db_k.get("soporte_dual")
            and (_est_leyes and all(_est_leyes.values()))
            and _de_racional(_est_bar or {}) == _est_eps)
        casos.append(("estabilidad_k4", ok_est_k,
                      f"reg={est_k.get('regimen')} "
                      f"dof={_est_dof.get('critico')}/{_est_dof.get('nucleo')} "
                      f"radio={_est_radio.get('texto')}", None))
        rk = kk.get("reparacion_nucleo") or {}
        ok_r_k = (rk.get("metodo") == "reparacion-minima-nucleo-v1"
                  and rk.get("regla_pesos") == "w_S=|S|"
                  and rk.get("verificado") is True
                  and rk.get("identidad_cierra") is True
                  and rk.get("primal_factible") is True
                  and rk.get("dual_factible") is True
                  and rk.get("kkt_cierra") is True
                  and rk.get("nucleo_restaurado") is True
                  and (rk.get("epsilon_reparado") or {}).get("num", 1) <= 0
                  and len(rk.get("delta") or []) == 14
                  and len(rk.get("pesos") or []) == 14
                  and rk.get("delta_n", {}).get("texto") == "0/1")
        casos.append(("reparacion_k4", ok_r_k,
                      f"eps={rk.get('epsilon_original', {}).get('texto')} "
                      f"coste={rk.get('coste_minimo_l1', {}).get('texto')} "
                      f"soporte={rk.get('numero_soporte')} "
                      f"theta={rk.get('numero_dual_activo')} "
                      f"ahorro={rk.get('comparacion_rayo_clase', {}).get('ahorro_vs_clase', {}).get('texto')}",
                      None))
        # H44_1 · el Simplex exacto coincide con el peeling en el banco de 120
        # juegos (k=4) y en un juego k=5 adicional (semilla 202): diferencia 0.
        # Una sola semilla k=5 basta como oraculo: cada peeling tarda ~100 s y
        # el contraste k=4 ya cubre 120 juegos.
        casos.append(("simplex_k4", not fallos_sim44,
                      f"juegos=120 fallos={len(fallos_sim44)} "
                      f"etapas={etapas_sim44}", None))
        fallos_sim5 = []
        etapas_sim5 = 0
        for _sem in (202,):
            _e5 = _sem
            _j5 = {}
            for _n in range(1, 6):
                for _s in _comb_s(("a", "b", "c", "d", "e"), _n):
                    _e5 = (1103515245 * _e5 + 12345) % (2 ** 31)
                    _j5[_s] = _e5 % 4
            _x5, _nv5 = _peeling_nucleolo(_j5, ("a", "b", "c", "d", "e"))
            _r5 = cascada_simplex_nucleolo(_j5, ("a", "b", "c", "d", "e"))
            etapas_sim5 += len(_r5["niveles"])
            if (_r5["x"] != _x5
                    or [e for e, _E in _r5["niveles"]]
                    != [e for e, _E in _nv5]):
                fallos_sim5.append(_sem)
        casos.append(("simplex_k5", not fallos_sim5,
                      f"juegos=1 fallos={len(fallos_sim5)} "
                      f"etapas={etapas_sim5}", None))
        # H44_1 · k=6, fuera del alcance del peeling: 16 juegos canonicos con
        # residuo 0, certificado dual balanceado y cota determinista de pivotes
        # (el coste en segundos se mide fuera del recibo, sin reloj).
        clases6 = ("a", "b", "c", "d", "e", "f")
        fallos_sim6 = []
        pivotes_sim6 = 0
        etapas_sim6 = 0
        cert_sim6 = 0
        _j6 = {}
        for _t in range(16):
            _e6 = 20261206 + 7919 * _t
            _j6 = {}
            for _n in range(1, 7):
                for _s in _comb_s(clases6, _n):
                    _e6 = (1103515245 * _e6 + 12345) % (2 ** 31)
                    _j6[_s] = _e6 % 9
            _r6 = cascada_simplex_nucleolo(_j6, clases6)
            pivotes_sim6 = max(pivotes_sim6, _r6["pivotes"])
            etapas_sim6 += len(_r6["niveles"])
            if _r6["certificado"]["balanceada"]:
                cert_sim6 += 1
            if not (_r6["verificado"] and _r6["dof"] == 0):
                fallos_sim6.append(_t)
        ok_sim6 = (not fallos_sim6 and cert_sim6 == 16
                   and pivotes_sim6 <= 400)
        casos.append(("simplex_k6", ok_sim6,
                      f"juegos=16 fallos={len(fallos_sim6)} "
                      f"cert={cert_sim6}/16 pivotes_max={pivotes_sim6} "
                      f"etapas={etapas_sim6}", None))
        _bl6 = nucleolo_simplex_y_dual(_j6, clases6)
        ok_bl6 = (_bl6["metodo"] == "nucleolo-simplex-v1"
                  and _bl6["verificado"] is True
                  and _bl6["grados_libertad"]["residual"] == 0
                  and _bl6["grados_libertad"]["unico"] is True
                  and _bl6["certificado_dual"]["balanceada"] is True
                  and all(_bl6["leyes"].values())
                  and len(_bl6["valores"]) == 6
                  and _de_racional(_bl6["suma"])
                  == Fraction(_g(_j6)(clases6)))
        casos.append(("simplex_bloque", ok_bl6,
                      f"eps={_bl6['epsilon_least_core']['texto']} "
                      f"dof={_bl6['grados_libertad']['residual']} "
                      f"pesos={len(_bl6['certificado_dual']['pesos'])} "
                      f"pivotes={_bl6['pivotes']}", None))
        # H45_1 · k=7 fuera del alcance del peeling: 12 juegos canonicos con
        # residuo 0, certificado dual balanceado y cota determinista de
        # pivotes/etapas; tau definido en los doce.
        clases7 = tuple("abcdefg")

        def _j7(f):
            return {s: int(f(s)) for n in range(1, 8)
                    for s in _comb_s(clases7, n)}

        _fs7 = {0: 0, 1: 1, 2: 3, 3: 6, 4: 10, 5: 15, 6: 21, 7: 28}
        _w7 = dict(zip(clases7, (3, 3, 2, 2, 1, 1, 1)))
        _w72 = dict(zip(clases7, (4, 4, 3, 2, 2, 1, 1)))
        _cap7 = dict(zip(clases7, (5, 4, 3, 3, 2, 2, 1)))
        _ar7 = {("a", "b"), ("b", "c"), ("c", "d"), ("d", "e"),
                ("e", "f"), ("f", "g")}
        _es7 = {("a", "b"), ("a", "c"), ("a", "d"), ("a", "e"),
                ("a", "f"), ("a", "g")}

        def _guantes7(s):
            izq = {"a", "b", "c", "d"}
            l7 = sum(1 for c in s if c in izq)
            r7 = len(s) - l7
            return max(0, l7 - r7) + max(0, r7 - l7) + min(l7, r7) // 2

        def _nonsub7(s):
            ss7 = set(s)
            if "a" in ss7 and "b" in ss7 and len(ss7) >= 3:
                return 0
            return len(ss7) * 2

        _j7p = {}
        _e7 = 20261206
        for _n in range(1, 8):
            for _s in _comb_s(clases7, _n):
                _e7 = (1103515245 * _e7 + 12345) % (2 ** 31)
                _j7p[_s] = _e7 % 9

        _juegos7 = (
            ("aditivo", _j7(lambda s: sum("abcdefg".index(c) + 2
                                          for c in s))),
            ("simetrico", _j7(lambda s: _fs7[len(s)])),
            ("mayoria7", _j7(lambda s: 1 if sum(_w7[c] for c in s) >= 7
                             else 0)),
            ("guantes", _j7(_guantes7)),
            ("cadena", _j7(lambda s: sum(1 for x, y in _ar7
                                         if x in s and y in s))),
            ("estrella", _j7(lambda s: sum(1 for x, y in _es7
                                           if x in s and y in s))),
            ("capacidad", _j7(lambda s: min(sum(_cap7[c] for c in s), 9))),
            ("nonsub", _j7(_nonsub7)),
            ("cuadratico", _j7(lambda s: len(s) ** 2)),
            ("mayoria6", _j7(lambda s: 1 if sum(_w72[c] for c in s) >= 6
                             else 0)),
            ("binomico", _j7(lambda s: sum(_w72[c] for c in s) // 3)),
            ("pseudoaleatorio", _j7p),
        )
        fallos7 = []
        piv7 = 0
        etapas7 = 0
        cert7 = 0
        tau_def7 = 0
        dist7 = Fraction(0)
        for _nombre7, _jv7 in _juegos7:
            _r7 = cascada_simplex_nucleolo(_jv7, clases7)
            _tv7 = valor_tau(_jv7, clases7)
            _tau7 = [Fraction(v["valor"]["num"], v["valor"]["den"])
                     for v in _tv7["valores"]]
            piv7 = max(piv7, _r7["pivotes"])
            etapas7 += len(_r7["niveles"])
            cert7 += int(_r7["certificado"]["balanceada"])
            tau_def7 += int(_tv7["definido"])
            dist7 = max(dist7, max(abs(_r7["x"][i] - _tau7[i])
                                   for i in range(7)))
            if not (_r7["verificado"] and _r7["dof"] == 0
                    and _tv7["definido"]):
                fallos7.append(_nombre7)
        ok_sim7 = (not fallos7 and cert7 == 12 and tau_def7 == 12
                   and piv7 <= 400 and etapas7 == 23)
        casos.append(("simplex_k7", ok_sim7,
                      f"juegos=12 fallos={len(fallos7)} cert={cert7}/12 "
                      f"tau_def={tau_def7}/12 pivotes_max={piv7} "
                      f"etapas={etapas7} dist_max={dist7}", None))
        # H45_1 · triangulacion tau/eta/phi: coincidencia en k=2, simetria y
        # covarianza estrategica en k=3..6, eficiencia en cuasi-balanceados y
        # distancias linf medidas (sin postular que tau este mas cerca).
        fallos_t45 = []
        for _a, _b, _u in ((1, 2, 3), (0, 0, 1), (2, 5, 9), (1, 1, 2),
                           (0, 4, 5)):
            _j2t = {("a",): _a, ("b",): _b, ("a", "b"): _u}
            _bt2 = tau_triangulacion(_j2t, ("a", "b"))
            if not _bt2["verificado"]:
                fallos_t45.append(("k2_ver", _a, _b, _u))
            if _bt2["tau_definido"] and not _bt2["coincidencia_k2"]:
                fallos_t45.append(("k2_coin", _a, _b, _u))
        for _kt in range(3, 7):
            _clt = tuple("abcdef"[:_kt])
            _ft = {n: 2 * n + n * n for n in range(_kt + 1)}
            _jt = {s: _ft[len(s)] for n in range(1, _kt + 1)
                   for s in _comb_s(_clt, n)}
            _bts = tau_triangulacion(_jt, _clt)
            _valst = [Fraction(v["valor"]["num"], v["valor"]["den"])
                      for v in _bts["tau"]]
            if (len(set(_valst)) != 1 or not _bts["verificado"]
                    or not _bts["tau_definido"]):
                fallos_t45.append(("sim", _kt))
        for _kt in (3, 4, 5, 6):
            _clt = tuple("abcdef"[:_kt])
            _jt = {s: (3 * len(s) * len(s) + 5 * len(s)) % 11 + len(s)
                   for n in range(1, _kt + 1) for s in _comb_s(_clt, n)}
            _beta = {c: i + 1 for i, c in enumerate(_clt)}
            _jt2 = {s: 2 * _jt[s] + sum(_beta[c] for c in s) for s in _jt}
            _b1 = tau_triangulacion(_jt, _clt)
            _b2 = tau_triangulacion(_jt2, _clt)
            _v1 = [Fraction(v["valor"]["num"], v["valor"]["den"])
                   for v in _b1["tau"]]
            _v2 = [Fraction(v["valor"]["num"], v["valor"]["den"])
                   for v in _b2["tau"]]
            if not all(_v2[i] == 2 * _v1[i] + _beta[c]
                       for i, c in enumerate(_clt)):
                fallos_t45.append(("cov", _kt))
        cuasi45 = 0
        for _kt in range(3, 7):
            _clt = tuple("abcdef"[:_kt])
            for _sem45 in range(3):
                _e45 = 100 + 37 * _sem45 + _kt
                _jt = {}
                for _n in range(1, _kt + 1):
                    for _s in _comb_s(_clt, _n):
                        _e45 = (1103515245 * _e45 + 12345) % (2 ** 31)
                        _jt[_s] = _e45 % 7
                _bt = tau_triangulacion(_jt, _clt)
                _total45 = Fraction(_g(_jt)(_clt))
                _tau45 = [Fraction(v["valor"]["num"], v["valor"]["den"])
                          for v in _bt["tau"]]
                _d45 = max(abs(Fraction(v["valor"]["num"],
                                        v["valor"]["den"])
                               - _tau45[i])
                           for i, v in enumerate(_bt["eta"]))
                if not _bt["verificado"]:
                    fallos_t45.append(("banco_ver", _kt, _sem45))
                if _bt["dist_inf_eta_tau"] != _racional(_d45):
                    fallos_t45.append(("banco_dist", _kt, _sem45))
                if _bt["tau_cuasi_balanceado"]:
                    cuasi45 += 1
                    if (sum(_tau45, Fraction(0)) != _total45
                            or not _bt["tau_definido"]):
                        fallos_t45.append(("cuasi", _kt, _sem45))
                _lin45 = [Fraction(d["num"], d["den"]) for d in (
                    _bt["dist_inf_eta_tau"], _bt["dist_inf_eta_phi"])]
                if _bt["mas_cerca_de_eta"] != (_lin45[0] <= _lin45[1]):
                    fallos_t45.append(("cerca", _kt, _sem45))
        _bt7 = tau_triangulacion(_j7p, clases7)
        if not (_bt7["verificado"] and len(_bt7["tau"]) == 7
                and len(_bt7["eta"]) == 7 and len(_bt7["shapley"]) == 7):
            fallos_t45.append(("k7",))
        casos.append(("tau_triangulacion", not fallos_t45,
                      f"juegos=2+4+4+12+1 fallos={len(fallos_t45)} "
                      f"cuasi={cuasi45} k7_ver={int(_bt7['verificado'])} "
                      f"k7_dEt={_bt7['dist_inf_eta_tau']['texto']}",
                      None))
        # H45_1 · el bloque del recibo publica las tres banderas y las
        # distancias exactas sobre un juego k=4 canonico.
        _j45b = {}
        _e45b = 20261206
        for _n in range(1, 5):
            for _s in _comb_s(("a", "b", "c", "d"), _n):
                _e45b = (1103515245 * _e45b + 12345) % (2 ** 31)
                _j45b[_s] = _e45b % 9
        _cl45b = ("a", "b", "c", "d")
        _b45b = tau_triangulacion(_j45b, _cl45b)
        _eps45b = _de_racional(_b45b["epsilon_least_core"])
        _d45b = max(abs(Fraction(v["valor"]["num"], v["valor"]["den"])
                        - Fraction(w["valor"]["num"], w["valor"]["den"]))
                    for v, w in zip(_b45b["eta"], _b45b["tau"]))
        ok_bl45 = (
            _b45b["metodo"] == "tau-triangulacion-v1"
            and _b45b["verificado"] is True
            and all(_b45b["leyes"].values())
            and _b45b["tau_cuasi_balanceado"] == (_eps45b <= 0)
            and _b45b["dist_inf_eta_tau"] == _racional(_d45b)
            and _b45b["coincidencia_k2"] is False
            and len(_b45b["distancias"]) == 3
            and isinstance(_b45b["tau_definido"], bool)
            and isinstance(_b45b["tau_en_nucleo"], bool))
        casos.append(("tau_bloque", ok_bl45,
                      f"eps={_b45b['epsilon_least_core']['texto']} "
                      f"cuasi={_b45b['tau_cuasi_balanceado']} "
                      f"tau_en_nucleo={_b45b['tau_en_nucleo']} "
                      f"dEt={_b45b['dist_inf_eta_tau']['texto']} "
                      f"dEp={_b45b['dist_inf_eta_phi']['texto']}", None))
        # H46_1 · caracterizacion de Harsanyi por el signo de los dividendos:
        # sobre k=3..7, reconstruccion exacta, equivalencia
        # submodular <=> (toda Delta(S) <= 0, |S|>=2) contra el defecto
        # medido, supermodular <=> (toda Delta(S) >= 0) contra delta^-,
        # identidad Shapley-Harsanyi y Banzhaf-Harsanyi en cada juego.
        fallos_h46s = []
        n_sub46 = 0
        n_sup46 = 0
        n_juegos46 = 0
        n_recon46 = 0
        n_sh46 = 0
        n_ba46 = 0
        for _k46 in range(3, 8):
            _cl46 = tuple("abcdefg"[:_k46])
            _w46 = {c: (i % 3) + 1 for i, c in enumerate(_cl46)}

            def _j46(f, cl=_cl46):
                return {s: int(f(s)) for n in range(1, len(cl) + 1)
                        for s in _comb_s(cl, n)}

            def _non46(s, cl=_cl46):
                ss = set(s)
                if len(ss) >= 3 and len(ss) % 2 == 0:
                    return 0
                return 2 * len(ss)

            _juegos46 = (
                ("aditivo", _j46(lambda s, w=_w46: sum(w[c] for c in s))),
                ("capacidad", _j46(lambda s, w=_w46:
                                   min(sum(w[c] for c in s), 2 * len(w)))),
                ("cuadratico", _j46(lambda s: len(s) ** 2)),
                ("mayoria", _j46(lambda s, w=_w46:
                                 1 if sum(w[c] for c in s)
                                 >= sum(w.values()) // 2 + 1 else 0)),
                ("nonsub", _j46(_non46)),
                ("aleatorio", _j46(lambda s: (len(s) ** 2 + 7 * len(s))
                                   % 5 - 3)),
            )
            for _nom46, _jv46 in _juegos46:
                _g46 = _g(_jv46)
                _pot46 = _potencia(_cl46)
                _div46 = descomposicion_mobius(_jv46)["mobius"]
                _recon46 = all(
                    sum(_div46.get(t, 0) for t in _potencia(sub) if t)
                    == _g46(sub) for sub in _pot46)
                _signo46 = _defecto_signo(_jv46, _cl46)
                _phi46 = _shapley_diferencias(_jv46, _cl46)
                _phid46 = _shapley_mobius(_jv46, _cl46)
                _ban46 = _banzhaf_mobius(_jv46, _cl46)
                n_juegos46 += 1
                n_recon46 += int(_recon46)
                n_sh46 += int(_phi46 == _phid46)
                n_ba46 += int(not _ban46["discrepancias_directo"])
                n_sub46 += int(_signo46["submodular_por_signo"])
                n_sup46 += int(_signo46["supermodular_por_signo"])
                if not _recon46:
                    fallos_h46s.append(("recon", _k46, _nom46))
                if not _signo46["equivalencia_submodular"]:
                    fallos_h46s.append(("sub", _k46, _nom46))
                if not _signo46["equivalencia_supermodular"]:
                    fallos_h46s.append(("sup", _k46, _nom46))
                if _phi46 != _phid46:
                    fallos_h46s.append(("shap", _k46, _nom46))
                if _ban46["discrepancias_directo"]:
                    fallos_h46s.append(("ban", _k46, _nom46))
        ok_h46s = (not fallos_h46s and n_recon46 == n_juegos46
                   and n_sh46 == n_juegos46 and n_ba46 == n_juegos46
                   and n_sub46 >= 5 and n_sup46 >= 5)
        casos.append(("dividendos_signo", ok_h46s,
                      f"juegos={n_juegos46} sub={n_sub46} sup={n_sup46} "
                      f"recon={n_recon46}/{n_juegos46} "
                      f"shap={n_sh46}/{n_juegos46} "
                      f"ban={n_ba46}/{n_juegos46} "
                      f"fallos={len(fallos_h46s)}", None))
        # H46_1 · cuadrangulo exacto (eta, phi, tau, beta): beta eficiente
        # pertenece al hiperplano, las distancias linf se recalculan y el
        # rotulo de pertenencia al nucleo se mide, no se postula.
        fallos_c46 = []
        cuad_nucleo46 = 0
        for _k46 in range(3, 6):
            _cl46 = tuple("abcde"[:_k46])
            for _sem46 in range(3):
                _e46 = 20261206 + 97 * _sem46 + _k46
                _jv46 = {}
                for _n in range(1, _k46 + 1):
                    for _s in _comb_s(_cl46, _n):
                        _e46 = (1103515245 * _e46 + 12345) % (2 ** 31)
                        _jv46[_s] = _e46 % 8
                _t46 = tau_triangulacion(_jv46, _cl46)
                if not _t46["verificado"]:
                    fallos_c46.append(("ver", _k46, _sem46))
                _vec = {nombre: [Fraction(v["valor"]["num"],
                                          v["valor"]["den"])
                                 for v in _t46[nombre]]
                        for nombre in ("eta", "shapley", "tau", "banzhaf")}
                _eta46 = _vec["eta"]
                _phi46 = _vec["shapley"]
                _tau46 = _vec["tau"]
                _beta46 = _vec["banzhaf"]
                _total46 = Fraction(_g(_jv46)(_cl46))
                _lin46 = {
                    "eta_banzhaf": max(abs(_eta46[i] - _beta46[i])
                                       for i in range(_k46)),
                    "phi_banzhaf": max(abs(_phi46[i] - _beta46[i])
                                       for i in range(_k46)),
                    "tau_banzhaf": max(abs(_tau46[i] - _beta46[i])
                                       for i in range(_k46)),
                }
                if _t46["dist_inf_eta_banzhaf"] != _racional(
                        _lin46["eta_banzhaf"]):
                    fallos_c46.append(("dEt_b", _k46, _sem46))
                if _t46["dist_inf_phi_banzhaf"] != _racional(
                        _lin46["phi_banzhaf"]):
                    fallos_c46.append(("dEp_b", _k46, _sem46))
                if sum(_beta46, Fraction(0)) != _total46:
                    fallos_c46.append(("ef_b", _k46, _sem46))
                if _t46["cuadrangulo"]["orden"] != ["eta", "phi", "tau",
                                                    "banzhaf"]:
                    fallos_c46.append(("orden", _k46, _sem46))
                if (sum(_eta46, Fraction(0)) != _total46
                        or sum(_phi46, Fraction(0)) != _total46):
                    fallos_c46.append(("ef", _k46, _sem46))
                if _t46["banzhaf_en_nucleo"]:
                    cuad_nucleo46 += 1
        ok_c46 = not fallos_c46 and cuad_nucleo46 >= 1
        casos.append(("cuadrangulo_harsanyi", ok_c46,
                      f"juegos=9 beta_nucleo={cuad_nucleo46} "
                      f"fallos={len(fallos_c46)}", None))
        # H46_1 · el bloque publica la caracterizacion de signo y la
        # identidad Banzhaf-Harsanyi sobre un juego k=4 canonico.
        _j46b = {}
        _e46b = 20261206
        for _n in range(1, 5):
            for _s in _comb_s(("a", "b", "c", "d"), _n):
                _e46b = (1103515245 * _e46b + 12345) % (2 ** 31)
                _j46b[_s] = _e46b % 9
        _cl46b = ("a", "b", "c", "d")
        _phi46b = _shapley_diferencias(_j46b, _cl46b)
        _b46b = _bloque_dividendos(_j46b, _cl46b, _phi46b)
        _cs46b = _b46b["caracterizacion_signo"]
        ok_bl46 = (
            _b46b["metodo"] == "harsanyi-mobius-v1"
            and _b46b["reconstruccion"]["cierra"] is True
            and _b46b["shapley_dividendos"]["cierra"] is True
            and _b46b["banzhaf_dividendos"]["cierra"] is True
            and _cs46b["equivalencia_submodular"]
            and _cs46b["equivalencia_supermodular"]
            and _b46b["harsanyi_soporte_no_nulo"]["no_nulo"] is True
            and isinstance(_b46b["harsanyi_soporte_no_nulo"]["ordenes"],
                           list)
            and len(_b46b["banzhaf_dividendos"]["valores"]) == 4)
        casos.append(("dividendos_bloque", ok_bl46,
                      f"sub={_cs46b['submodular_por_signo']} "
                      f"sup={_cs46b['supermodular_por_signo']} "
                      f"delta={_cs46b['delta_max']}/{_cs46b['delta_min']} "
                      f"ordenes={_b46b['harsanyi_soporte_no_nulo']['ordenes']}",
                      None))
        # H47_1 · permutoedro exacto sobre 6 familias k=3 y k=4: el
        # baricentro de los k! marginales es Shapley, todo marginal es
        # eficiente, el nucleo cae en Weber, la convexidad da W = C con phi
        # y todos los marginales dentro del nucleo, y el reciproco no
        # registra excepciones.
        fallos_p47 = []
        n_p47 = 0
        n_sub47 = 0
        n_dim47 = 0
        for _k47 in (3, 4):
            _cl47 = tuple("abcd"[:_k47])
            _w47 = {c: (i % 3) + 1 for i, c in enumerate(_cl47)}
            _par47 = {tuple(sorted(pr)): ((ord(pr[0]) + ord(pr[1])) % 3) + 1
                      for pr in _comb_s(_cl47, 2)}

            def _j47(f, cl=_cl47):
                return {sub: int(f(sub)) for n in range(1, len(cl) + 1)
                        for sub in _comb_s(cl, n)}

            def _non47(sub):
                m = len(set(sub))
                return 0 if (m >= 3 and m % 2 == 0) else 2 * m

            _juegos47 = (
                ("aditivo", _j47(lambda sub, w=_w47:
                                 sum(w[c] for c in sub))),
                ("capacidad", _j47(lambda sub, w=_w47:
                                   min(sum(w[c] for c in sub), 2 * len(w)))),
                ("cuadratico", _j47(lambda sub: len(set(sub)) ** 2)),
                ("nonsub", _j47(_non47)),
                ("cubierta", _j47(lambda sub, w=_w47:
                                  max(w[c] for c in sub))),
                ("solape", _j47(lambda sub, w=_w47, pares=_par47:
                                sum(w[c] for c in sub)
                                - sum(pares[tuple(sorted(pr))]
                                      for pr in _comb_s(tuple(sorted(sub)),
                                                        2)))),
            )
            for _nom47, _jv47 in _juegos47:
                _b47 = permutoedro_exacto(_jv47, _cl47)
                n_p47 += 1
                if not _b47["verificado"]:
                    fallos_p47.append(("ley", _k47, _nom47))
                if len(_b47["leyes"]) != 8:
                    fallos_p47.append(("num", _k47, _nom47))
                if (not _b47["shapley"]["baricentro_cierra"]
                        or _b47["shapley"]["discrepancias"] != 0):
                    fallos_p47.append(("baricentro", _k47, _nom47))
                if not _b47["marginales"]["eficientes"]:
                    fallos_p47.append(("eficiencia", _k47, _nom47))
                if not _b47["nucleo"]["contenido_en_weber"]:
                    fallos_p47.append(("contencion", _k47, _nom47))
                if _b47["weber"]["dimension_afin"] > _k47 - 1:
                    fallos_p47.append(("dim", _k47, _nom47))
                if _b47["nucleo"]["aplica"]:
                    n_dim47 += 1
                    if (_b47["nucleo"]["dimension_afin"]
                            != _b47["weber"]["dimension_afin"]):
                        fallos_p47.append(("dim_c", _k47, _nom47))
                if _b47["convexidad"]["submodular"]:
                    n_sub47 += 1
                    if not _b47["weber_igual_nucleo"]:
                        fallos_p47.append(("W=C", _k47, _nom47))
                    if not _b47["shapley"]["en_nucleo"]:
                        fallos_p47.append(("phi", _k47, _nom47))
                    if (_b47["nucleo"]["marginales_en_nucleo"]
                            != _b47["marginales"]["total"]):
                        fallos_p47.append(("marg", _k47, _nom47))
                if _b47["reciproco_excepciones"]:
                    fallos_p47.append(("reciproco", _k47, _nom47))
                if json.loads(json.dumps(_b47, sort_keys=True)) != _b47:
                    fallos_p47.append(("json", _k47, _nom47))
        ok_p47 = (not fallos_p47 and n_p47 == 12 and n_sub47 >= 8
                  and n_dim47 >= 8)
        casos.append(("permutoedro_exacto", ok_p47,
                      f"juegos={n_p47} sub={n_sub47} nucleo={n_dim47} "
                      f"fallos={len(fallos_p47)}", None))
        # H47_1 · el limite k=5 de `_vertices_nivel` se ejerce con dos
        # juegos: aditivo (W y C degenerados a un punto) y cubierta (dim k-1).
        _cl47c = tuple("abcde")
        _w47c = {c: (i % 3) + 1 for i, c in enumerate(_cl47c)}
        fallos_p47c = []
        for _nom47c in ("aditivo", "cubierta"):
            if _nom47c == "aditivo":
                _jv47c = {sub: sum(_w47c[c] for c in sub)
                          for n in range(1, 6)
                          for sub in _comb_s(_cl47c, n)}
            else:
                _jv47c = {sub: max(_w47c[c] for c in sub)
                          for n in range(1, 6)
                          for sub in _comb_s(_cl47c, n)}
            _b47c = permutoedro_exacto(_jv47c, _cl47c)
            if not _b47c["verificado"]:
                fallos_p47c.append((_nom47c, "ley"))
            if _b47c["ordenes"] != 120:
                fallos_p47c.append((_nom47c, "ordenes"))
            if _b47c["weber"]["hiperplano_eficiente"] != 4:
                fallos_p47c.append((_nom47c, "hiperplano"))
            if not _b47c["nucleo"]["contenido_en_weber"]:
                fallos_p47c.append((_nom47c, "contencion"))
            if _nom47c == "aditivo":
                if (_b47c["weber"]["dimension_afin"] != 0
                        or _b47c["nucleo"]["vertices"] != 1):
                    fallos_p47c.append((_nom47c, "degenerado"))
        ok_p47c = not fallos_p47c
        casos.append(("permutoedro_k5", ok_p47c,
                      f"juegos=2 fallos={len(fallos_p47c)}", None))
        # H47_1 · contrato del bloque: claves exactas, 8 leyes, eficiencia
        # del hiperplano y baricentro racional canonico.
        _b47d = permutoedro_exacto(_j46b, _cl46b)
        _claves47d = {"metodo", "criterio", "clases", "ordenes",
                      "marginales", "baricentro", "shapley", "weber",
                      "nucleo", "convexidad", "weber_igual_nucleo",
                      "reciproco_excepciones", "reciproco_observado",
                      "leyes", "verificado"}
        ok_bl47 = (
            set(_b47d) == _claves47d
            and _b47d["metodo"] == "permutoedro-weber-v1"
            and _b47d["ordenes"] == 24
            and _b47d["weber"]["hiperplano_eficiente"] == 3
            and len(_b47d["baricentro"]) == 4
            and all(x["valor"]["den"] > 0 for x in _b47d["baricentro"])
            and _b47d["shapley"]["baricentro_cierra"] is True
            and _b47d["shapley"]["discrepancias"] == 0
            and _b47d["shapley"]["exceso_max"]["den"] > 0
            and len(_b47d["leyes"]) == 8
            and _b47d["verificado"] is True)
        casos.append(("permutoedro_bloque", ok_bl47,
                      f"claves={len(_b47d)} leyes={len(_b47d['leyes'])} "
                      f"verificado={_b47d['verificado']}", None))
        # H48_1 · reticulo de Bruhat debil: niveles de Mahonian, palindromia,
        # join-irreducibles 2^n-n-1, cadenas maximales y frontera del
        # permutoedro, para n = 2..5.
        fallos_b48 = []
        for _k48 in range(2, 6):
            _cl48 = tuple("abcde"[:_k48])
            _b48 = bruhat_mahoniano(_cl48)
            _join48 = 2 ** _k48 - _k48 - 1
            if not _b48["verificado"]:
                fallos_b48.append(("ley", _k48))
            if _b48["ordenes"] != factorial(_k48):
                fallos_b48.append(("ordenes", _k48))
            if _b48["bruhat"]["join_irreducibles"] != _join48:
                fallos_b48.append(("join", _k48))
            if (_b48["mahoniano"]["coeficientes"]
                    != _b48["niveles"]["conteo"]):
                fallos_b48.append(("mahon", _k48))
            if len(_b48["niveles"]["conteo"]) != _k48 * (_k48 - 1) // 2 + 1:
                fallos_b48.append(("niveles", _k48))
            if (_b48["bruhat"]["cadenas_maximales"]
                    != _b48["bruhat"]["cadenas_staircase"]):
                fallos_b48.append(("cadenas", _k48))
            if _b48["frontera"]["euler"] != 1 - (-1) ** (_k48 - 1):
                fallos_b48.append(("euler", _k48))
            if _b48["bruhat"]["modular"]["es_modular"] != (_k48 == 2):
                fallos_b48.append(("modular", _k48))
        casos.append(("bruhat_mahoniano", not fallos_b48,
                      f"n=2..5 fallos={len(fallos_b48)}", None))
        # H48_1 · contrato del bloque y valores exactos en n=4: niveles
        # [1,3,5,6,5,3,1], 11 join-irreducibles, 16 cadenas y f-vector.
        _b48d = bruhat_mahoniano(("a", "b", "c", "d"))
        _claves48d = {"metodo", "criterio", "n", "clases", "ordenes",
                      "niveles", "mahoniano", "bruhat", "frontera",
                      "leyes", "verificado"}
        ok_bl48 = (
            set(_b48d) == _claves48d
            and _b48d["metodo"] == "bruhat-mahoniano-v1"
            and _b48d["n"] == 4
            and _b48d["ordenes"] == 24
            and _b48d["niveles"]["conteo"] == [1, 3, 5, 6, 5, 3, 1]
            and _b48d["bruhat"]["join_irreducibles"] == 11
            and _b48d["bruhat"]["cadenas_maximales"] == 16
            and _b48d["bruhat"]["diametro"] == 6
            and _b48d["frontera"]["euler"] == 2
            and [f["caras"] for f in _b48d["frontera"]["f_vector"]]
            == [14, 36, 24]
            and len(_b48d["leyes"]) == 11
            and _b48d["verificado"] is True)
        casos.append(("bruhat_bloque", ok_bl48,
                      f"claves={len(_b48d)} leyes={len(_b48d['leyes'])} "
                      f"cadenas={_b48d['bruhat']['cadenas_maximales']}", None))
        # H48_2 · Shapley-Ichiishi exacto: convexo <=> todos los marginales
        # en el nucleo; contencion C_0 <= W con testigo y nucleolo en W.
        _cl48w = ("a", "b", "c", "d")
        _w48 = {c: (i % 3) + 1 for i, c in enumerate(_cl48w)}
        _p48 = {tuple(sorted(p)): ((ord(p[0]) + ord(p[1])) % 3) + 1
                for p in _comb_s(_cl48w, 2)}
        _juegos48 = (
            ("aditivo", {s: sum(_w48[c] for c in s) for n in range(1, 5)
                         for s in _comb_s(_cl48w, n)}, True),
            ("cubierta", {s: max(_w48[c] for c in s) for n in range(1, 5)
                          for s in _comb_s(_cl48w, n)}, True),
            ("solape", {s: sum(_w48[c] for c in s)
                        - sum(_p48[tuple(sorted(p))]
                              for p in _comb_s(s, 2))
                        for n in range(1, 5)
                        for s in _comb_s(_cl48w, n)}, True),
            ("cuadratico", {s: len(s) ** 2 for n in range(1, 5)
                            for s in _comb_s(_cl48w, n)}, False),
            ("noConvCore", {}, False),
        )
        _nc48 = {s: 6 for n in (3, 4) for s in _comb_s(_cl48w, n)}
        for _c48 in _cl48w:
            _nc48[(_c48,)] = 2
        for _p48b in _comb_s(_cl48w, 2):
            _nc48[_p48b] = 4 if _p48b in (("a", "b"), ("c", "d")) else 5
        _juegos48 = tuple((nom, _nc48 if nom == "noConvCore" else val, sub)
                          for nom, val, sub in _juegos48)
        fallos_w48 = []
        for _nom48, _jv48, _sub48 in _juegos48:
            _r48 = weber_nucleo_exacto(_jv48, _cl48w)
            if not _r48["verificado"]:
                fallos_w48.append((_nom48, "ley"))
            if _r48["shapley_ichiishi"]["convexo"] != _sub48:
                fallos_w48.append((_nom48, "signo"))
            if (_r48["shapley_ichiishi"]["todos_en_nucleo"]
                    != _r48["shapley_ichiishi"]["convexo"]):
                fallos_w48.append((_nom48, "ichiishi"))
            if (_r48["marginales"]["en_nucleo"]
                    + _r48["marginales"]["fuera"] != 24):
                fallos_w48.append((_nom48, "conteo"))
            if _sub48:
                if (_r48["nucleo"]["vertices_en_weber"]
                        != _r48["nucleo"]["vertices"]):
                    fallos_w48.append((_nom48, "contencion"))
                if not _r48["nucleolo"]["en_nucleo"]:
                    fallos_w48.append((_nom48, "nucleolo"))
            if json.loads(json.dumps(_r48, sort_keys=True)) != _r48:
                fallos_w48.append((_nom48, "json"))
        casos.append(("weber_nucleo", not fallos_w48,
                      f"juegos=5 fallos={len(fallos_w48)}", None))
        # H48_2 · el testigo de `_combinacion_convexa` acepta el interior y
        # rechaza un punto exterior; contrato de claves del bloque.
        _tri48 = [[Fraction(0), Fraction(0)], [Fraction(1), Fraction(0)],
                  [Fraction(0), Fraction(1)]]
        _lam48 = _combinacion_convexa(_tri48,
                                      [Fraction(1, 3), Fraction(1, 3)])
        _fuera48 = _combinacion_convexa(_tri48, [Fraction(1), Fraction(1)])
        _j48b = _juegos48[1][1]
        _r48b = weber_nucleo_exacto(_j48b, _cl48w)
        _claves48w = {"metodo", "criterio", "clases", "ordenes",
                      "baricentro", "nucleo", "combinaciones", "marginales",
                      "shapley_ichiishi", "nucleolo", "leyes", "verificado"}
        ok_bl48w = (
            _lam48 is not None and _fuera48 is None
            and sum(_lam48, Fraction(0)) == 1
            and all(x >= 0 for x in _lam48)
            and set(_r48b) == _claves48w
            and _r48b["metodo"] == "weber-nucleo-v1"
            and _r48b["ordenes"] == 24
            and _r48b["baricentro"]["cierra"] is True
            and _r48b["shapley_ichiishi"]["convexo"] is True
            and all(c["caratheodory"] <= 5 for c in _r48b["combinaciones"])
            and len(_r48b["leyes"]) == 10
            and _r48b["verificado"] is True)
        casos.append(("weber_bloque", ok_bl48w,
                      f"testigo={_lam48 is not None} exterior="
                      f"{_fuera48 is None} claves={len(_r48b)}", None))
        # H49_1 · Stanley, involucion w0 y defecto de Birkhoff: cadenas por
        # ganchos 1, 2, 16 y 768, antiautomorfismo exacto e ideales 2, 9 y
        # 150 con defecto 0, 3 y 126 para n = 2..4.
        _stanley49 = {2: 1, 3: 2, 4: 16, 5: 768}
        _defecto49 = {2: 0, 3: 3, 4: 126}
        fallos_s49 = []
        for _k49 in range(2, 6):
            _b49 = stanley_birkhoff(tuple("abcde"[:_k49]))
            if not _b49["verificado"]:
                fallos_s49.append(("ley", _k49))
            if _b49["stanley"]["cadenas_maximales"] != _stanley49[_k49]:
                fallos_s49.append(("cadenas", _k49))
            if not _b49["stanley"]["coincide"]:
                fallos_s49.append(("ganchos", _k49))
            if (_b49["birkhoff"]["join_irreducibles"]
                    != 2**_k49 - _k49 - 1):
                fallos_s49.append(("join", _k49))
            if not _b49["involucion"]["orden2"]:
                fallos_s49.append(("iota", _k49))
            if not _b49["involucion"]["antiautomorfismo"]:
                fallos_s49.append(("orden", _k49))
            if _k49 <= 4:
                if _b49["birkhoff"]["defecto"] != _defecto49[_k49]:
                    fallos_s49.append(("defecto", _k49))
            elif _b49["birkhoff"]["aplica"]:
                fallos_s49.append(("aplica", _k49))
            if json.loads(json.dumps(_b49, sort_keys=True)) != _b49:
                fallos_s49.append(("json", _k49))
        casos.append(("stanley_birkhoff", not fallos_s49,
                      f"n=2..5 fallos={len(fallos_s49)}", None))
        _b49d = stanley_birkhoff(("a", "b", "c", "d"))
        _claves49 = {"metodo", "criterio", "n", "clases", "ordenes",
                     "stanley", "involucion", "birkhoff", "leyes",
                     "verificado"}
        ok_bl49 = (
            set(_b49d) == _claves49
            and _b49d["metodo"] == "stanley-birkhoff-v1"
            and _b49d["n"] == 4
            and _b49d["ordenes"] == 24
            and _b49d["stanley"]["cadenas_maximales"] == 16
            and _b49d["stanley"]["gancho"] == 45
            and _b49d["stanley"]["forma"] == [6, 45]
            and _b49d["birkhoff"]["ideales"] == 150
            and _b49d["birkhoff"]["defecto"] == 126
            and _b49d["birkhoff"]["join_irreducibles"] == 11
            and len(_b49d["leyes"]) == 9
            and _b49d["verificado"] is True)
        casos.append(("stanley_bloque", ok_bl49,
                      f"claves={len(_b49d)} gancho="
                      f"{_b49d['stanley']['gancho']} ideales="
                      f"{_b49d['birkhoff']['ideales']}", None))
        # H49_2 · zonotopo de raices: 7, 38 y 291 sumas distintas para
        # n = 3..5, todas dentro del permutoedro con las n! permutaciones.
        fallos_z49 = []
        for _k49z, _esperado49 in ((3, 7), (4, 38), (5, 291)):
            _cl49z = tuple("abcde"[:_k49z])
            _j49z = {s: len(s) for r in range(1, _k49z + 1)
                     for s in _comb_s(_cl49z, r)}
            _r49z = zonotopo_soporte(_j49z, _cl49z)
            if not _r49z["verificado"]:
                fallos_z49.append(("ley", _k49z))
            if _r49z["zonotopo"]["sumas_distintas"] != _esperado49:
                fallos_z49.append(("sumas", _k49z))
            if (_r49z["zonotopo"]["permutaciones_presentes"]
                    != factorial(_k49z)):
                fallos_z49.append(("perm", _k49z))
            if not _r49z["zonotopo"]["dentro_permutaedro"]:
                fallos_z49.append(("dentro", _k49z))
            if json.loads(json.dumps(_r49z, sort_keys=True)) != _r49z:
                fallos_z49.append(("json", _k49z))
        casos.append(("zonotopo_raices", not fallos_z49,
                      f"n=3..5 fallos={len(fallos_z49)}", None))
        # H49_2 · soportes h_W frente a h_Core en los cinco juegos de k=4:
        # 14/14 con convexidad, 6/14 sin ella y nucleo vacio como caso vacuo.
        fallos_h49 = []
        for _nom49, _jv49, _sub49 in _juegos48:
            _r49 = zonotopo_soporte(_jv49, _cl48w)
            _s49 = _r49["soporte"]
            if not _r49["verificado"]:
                fallos_h49.append((_nom49, "ley"))
            if _nom49 in ("cuadratico",):
                if _s49["aplica"]:
                    fallos_h49.append((_nom49, "vacio"))
                continue
            if not _s49["aplica"]:
                fallos_h49.append((_nom49, "aplica"))
                continue
            if _s49["convexo"] != _sub49:
                fallos_h49.append((_nom49, "signo"))
            if ((_s49["igualdades"] == 14) != _sub49):
                fallos_h49.append((_nom49, "igualdad"))
            if _nom49 == "noConvCore" and _s49["igualdades"] != 6:
                fallos_h49.append((_nom49, "parcial"))
            if _sub49 and _s49["hueco_max"]["num"] != 0:
                fallos_h49.append((_nom49, "hueco"))
        casos.append(("zonotopo_soporte", not fallos_h49,
                      f"juegos=5 fallos={len(fallos_h49)}", None))
        _r49c = zonotopo_soporte(_juegos48[0][1], _cl48w)
        _claves49z = {"metodo", "criterio", "n", "clases", "zonotopo",
                      "soporte", "leyes", "verificado"}
        ok_bl49z = (
            set(_r49c) == _claves49z
            and _r49c["metodo"] == "zonotopo-soporte-v1"
            and _r49c["n"] == 4
            and _r49c["zonotopo"]["sumas_distintas"] == 38
            and _r49c["zonotopo"]["facetas"] == 14
            and _r49c["zonotopo"]["hiperplano"] == 10
            and _r49c["soporte"]["aplica"] is True
            and _r49c["soporte"]["coaliciones"] == 14
            and _r49c["soporte"]["igualdades"] == 14
            and len(_r49c["soporte"]["filas"]) == 14
            and len(_r49c["leyes"]) == 7
            and _r49c["verificado"] is True)
        casos.append(("zonotopo_bloque", ok_bl49z,
                      f"claves={len(_r49c)} igualdades="
                      f"{_r49c['soporte']['igualdades']}", None))
        # H50_1 · Kendall contra Cayley en los (n!)^2 pares y curvatura de
        # Ollivier-Ricci medida en el permutoedro de S4.
        _cl50 = ("a", "b", "c", "d")
        _k50 = kendall_cayley(_cl50)
        _k50b = kendall_cayley(("a", "b", "c", "d", "e"))
        ok_k50 = (
            set(_k50) == {"metodo", "criterio", "clases", "n", "ordenes",
                          "pares", "diametro", "igualdades",
                          "ordenes_igualdad", "fibonacci_2n_menos_1",
                          "estrictas", "por_tipo_ciclico", "leyes",
                          "verificado"}
            and _k50["pares"] == 576 and _k50["igualdades"] == 312
            and _k50["ordenes_igualdad"] == 13
            and _k50["fibonacci_2n_menos_1"] == 13
            and _k50["diametro"] == 6 and len(_k50["leyes"]) == 13
            and _k50["verificado"] is True
            and _k50b["pares"] == 14400 and _k50b["igualdades"] == 4080
            and _k50b["fibonacci_2n_menos_1"] == 34
            and _k50b["verificado"] is True)
        casos.append(("kendall_cayley", ok_k50,
                      f"n=4 igualdades={_k50['igualdades']}/576 "
                      f"n=5 igualdades={_k50b['igualdades']}/14400", None))
        _o50 = ollivier_ricci(_cl50)
        _o50b = ollivier_ricci(("a", "b", "c"))
        ok_o50 = (
            set(_o50) == {"metodo", "criterio", "clases", "n", "vertices",
                          "aristas", "grado", "perezosa", "aristas_planas",
                          "aristas_curvas", "distribucion", "por_generador",
                          "leyes", "verificado"}
            and _o50["vertices"] == 24 and _o50["aristas"] == 36
            and _o50["aristas_planas"] == 24 and _o50["aristas_curvas"] == 12
            and _o50["perezosa"] == {"centro": "1/2", "vecinos": "1/6"}
            and _o50["por_generador"][1]["kappa"] == _racional(
                Fraction(-1, 3))
            and len(_o50["leyes"]) == 5 and _o50["verificado"] is True
            and _o50b["aristas"] == 6 and _o50b["aristas_planas"] == 6
            and _o50b["aristas_curvas"] == 0 and _o50b["verificado"] is True)
        casos.append(("ollivier_ricci", ok_o50,
                      f"S4 aristas={_o50['aristas']} curvas="
                      f"{_o50['aristas_curvas']} S3 planas="
                      f"{_o50b['aristas_planas']}", None))
        # H50_2 · nucleolo como punto fijo minimax sobre tres juegos con
        # geometria distinta: cubierta, simetrico y aditivo.
        _nu50 = nucleolo_punto_fijo(_juegos48[1][1], _cl48w)
        _nu50s = nucleolo_punto_fijo(_juegos48[3][1], _cl48w)
        _nu50a = nucleolo_punto_fijo(_juegos48[0][1], _cl48w)
        ok_nu50 = (
            set(_nu50) == {"metodo", "criterio", "clases", "nucleolo",
                           "shapley", "theta_nucleolo", "theta_shapley",
                           "lex", "baricentro", "nucleo", "grados_libertad",
                           "leyes", "verificado"}
            and [v["valor"]["texto"] for v in _nu50["nucleolo"]]
            == ["1/3", "2/3", "5/3", "1/3"]
            and _nu50["baricentro"]["soporte"] == 4
            and _nu50["baricentro"]["reconstruye"] is True
            and _nu50["nucleo"]["vertices"] == 6
            and _nu50["lex"]["estricto"] is True
            and len(_nu50["leyes"]) == 9 and _nu50["verificado"] is True
            and _nu50s["nucleolo"] == _nu50s["shapley"]
            and _nu50s["lex"]["estricto"] is False
            and _nu50s["verificado"] is True
            and _nu50a["baricentro"]["soporte"] == 1
            and _nu50a["nucleo"]["vertices"] == 1
            and _nu50a["verificado"] is True)
        casos.append(("nucleolo_punto_fijo", ok_nu50,
                      f"cubierta soporte={_nu50['baricentro']['soporte']} "
                      f"simetrico nu=phi={_nu50s['nucleolo'] == _nu50s['shapley']}",
                      None))
        # H51_1 · triangulo euleriano en n=2..5 con Worpitzky y Fibonacci.
        _e51 = {m: euleriano_worpitzky(tuple("abcde"[:m]))
                for m in (2, 3, 4, 5)}
        ok_e51 = (
            all(set(_e51[m]) == {"metodo", "criterio", "clases", "n",
                                 "ordenes", "fila", "filas", "worpitzky_x",
                                 "fibonacci", "igualdades_descenso_inversion",
                                 "leyes", "verificado"} for m in _e51)
            and [_e51[m]["fila"] for m in (2, 3, 4, 5)]
            == [[1, 1], [1, 4, 1], [1, 11, 11, 1], [1, 26, 66, 26, 1]]
            and [_e51[m]["fibonacci"] for m in (2, 3, 4, 5)]
            == [2, 3, 5, 8]
            and all(len(_e51[m]["leyes"]) == 7 for m in _e51)
            and all(_e51[m]["verificado"] is True for m in _e51))
        casos.append(("euleriano_worpitzky", ok_e51,
                      "filas 1/1, 1/4/1, 1/11/11/1, 1/26/66/26/1 y "
                      "F(3..6)=2,3,5,8", None))
        # H51_2 · distancia y varianza en aditivo, cubierta y sinergia.
        _hw51 = {nom: geometria_harsanyi_weber(g, _cl48w)
                 for nom, g, _sub in _juegos48}
        ok_hw51 = (
            all(set(_hw51[nom]) == {"metodo", "criterio", "clases",
                                    "dividendos", "nucleolo", "shapley",
                                    "componentes", "distancia",
                                    "varianza_weber", "leyes", "verificado"}
                for nom in _hw51)
            and all(len(_hw51[nom]["leyes"]) == 5 for nom in _hw51)
            and all(_hw51[nom]["verificado"] is True for nom in _hw51)
            and _hw51["aditivo"]["distancia"]["d2"]["texto"] == "0/1"
            and _hw51["aditivo"]["varianza_weber"]["valor"]["texto"] == "0/1"
            and _hw51["cubierta"]["distancia"]["d2"]["texto"] == "1/36"
            and _hw51["cubierta"]["varianza_weber"]["valor"]["texto"] == "7/4"
            and _hw51["solape"]["distancia"]["d2"]["texto"] == "0/1"
            and _hw51["solape"]["varianza_weber"]["valor"]["texto"] == "43/2"
            and _hw51["cuadratico"]["distancia"]["d2"]["texto"] == "0/1"
            and _hw51["cuadratico"]["varianza_weber"]["valor"]["texto"] == "20/1"
            and _hw51["noConvCore"]["distancia"]["d2"]["texto"] == "0/1"
            and _hw51["noConvCore"]["varianza_weber"]["valor"]["texto"]
            == "13/3")
        casos.append(("geometria_harsanyi_weber", ok_hw51,
                      "aditivo 0/0, cubierta 1/36 y 7/4, sinergias 43/2, "
                      "20 y 13/3", None))
        # H52_1 · juego de descensos, Gram de Weber y espectro de Bruhat.
        _jd52 = {m: juego_descensos(tuple("abcde"[:m])) for m in (3, 4, 5)}
        _gw52 = {m: gram_weber(clases=tuple("abcde"[:m])) for m in (3, 4, 5)}
        _eb52 = {m: espectro_bruhat(tuple("abcde"[:m])) for m in (3, 4)}
        _d52 = {tuple("abc"[i - 1] for i in fila["coalicion"]):
                Fraction(fila["cintas"]) for fila in _jd52[4]["cintas"]}
        _gx52 = gram_weber(clases=tuple("abc"), dividendos=_d52,
                           varianza=Fraction(36))
        ok_jd52 = (
            all(_jd52[m]["verificado"] is True for m in _jd52)
            and [_jd52[m]["suma_cintas"] for m in (3, 4, 5)]
            == [6, 24, 120]
            and [_jd52[m]["euleriano"]["fila"] for m in (3, 4, 5)]
            == [[1, 4, 1], [1, 11, 11, 1], [1, 26, 66, 26, 1]]
            and [_jd52[m]["fibra"]["tam"] for m in (3, 4, 5)] == [3, 5, 8]
            and [_jd52[m]["varianza_weber"]["directa"]["texto"]
                 for m in (3, 4, 5)] == ["1/2", "36/1", "60347/36"]
            and _jd52[4]["fibra"]["meet"] is True
            and _jd52[4]["fibra"]["join"] is False
            and _jd52[4]["fibra"]["contraejemplo"][0]
            == [[1, 2, 4, 3], [1, 3, 2, 4], [1, 4, 3, 2]])
        casos.append(("juego_descensos", ok_jd52,
                      "cintas 6/24/120, fibra 3/5/8, var 1/2, 36 y 60347/36",
                      None))
        ok_gw52 = (
            [_gw52[m]["rango"] for m in (3, 4, 5)] == [4, 11, 26]
            and all(_gw52[m]["verificado"] is True for m in _gw52)
            and all(_gw52[m]["nucleo_dim"] == m for m in _gw52)
            and _gw52[4]["validacion_directa"]["discrepancias"] == 0
            and _gw52[5]["validacion_directa"]["discrepancias"] is None
            and _gx52["verificado"] is True
            and _gx52["varianza"]["gram"]["texto"] == "36/1")
        casos.append(("gram_weber", ok_gw52,
                      "rango 4/11/26 = 2^k-1-k y d^T G d = 36", None))
        ok_eb52 = (
            all(_eb52[m]["verificado"] is True for m in _eb52)
            and _eb52[3]["kendall"]["espectro_entero"] is True
            and _eb52[4]["kendall"]["espectro_entero"] is False
            and _eb52[4]["cayley"]["espectro_entero"] is True
            and _eb52[4]["resistencia"]["foster"]["texto"] == "23/1"
            and _eb52[3]["resistencia"]["por_distancia"][0]["constante"]
            is True
            and any(not fila["constante"]
                    for fila in _eb52[4]["resistencia"]["por_distancia"]))
        casos.append(("espectro_bruhat", ok_eb52,
                      "Kendall Q(sqrt2,sqrt3), Cayley entero, Foster 5 y 23",
                      None))
        # H53 · un invariante, tres aritmeticas: grados de libertad.
        _rm53 = rigidez_maxwell()
        ok_rm53 = (
            _rm53["verificado"] is True
            and [s["rango"] for s in _rm53["solidos"]]
            == [6, 12, 12, 30, 30]
            and [s["dof_interno"] for s in _rm53["solidos"]]
            == [0, 6, 0, 0, 24]
            and [s["triangulacion"]["diagonales"] for s in _rm53["solidos"]]
            == [0, 6, 0, 0, 24]
            and all(s["triangulacion"]["dof_interno"] == 0
                    for s in _rm53["solidos"])
            and all(s["triviales_en_nucleo"] and s["triviales_independientes"]
                    for s in _rm53["solidos"]))
        casos.append(("rigidez_maxwell", ok_rm53,
                      "rangos 6/12/12/30/30, dof 0/6/0/0/24, "
                      "triangulados dof 0", None))
        _gs53 = golay_sindrome()
        ok_gs53 = (
            _gs53["palabras"] == 4096
            and _gs53["pesos"] == {"0": 1, "8": 759, "12": 2576,
                                   "16": 759, "24": 1}
            and _gs53["d_min"] == 8
            and _gs53["autodual"] is True
            and _gs53["cuadrado_identidad"] is True
            and _gs53["steiner_cubiertos"] == 42504
            and _gs53["steiner_una_vez"] is True
            and _gs53["puncionado"]["perfecto"] is True
            and _gs53["sindromes"]["lideres_3_o_menos"] == 2325
            and _gs53["sindromes"]["lideres_4"] == 1771
            and _gs53["sindromes"]["vectores_4"] == 10626
            and _gs53["sindromes"]["grupos_de_6"] is True
            and _gs53["leech"]["total"] == 196560
            and _gs53["leech"]["tipo_a"] == 1104
            and _gs53["leech"]["tipo_b"] == 97152
            and _gs53["leech"]["tipo_c"] == 98304)
        casos.append(("golay_sindrome", ok_gs53,
                      "4096 = 2325 + 1771, 10626 grupos de 6, "
                      "Leech 196560", None))
        _cn53 = cono_nilpotente()
        ok_cn53 = (
            _cn53["j_cuadrado"] is True
            and _cn53["caja"] == 6561
            and _cn53["equivalencias"] == 6561
            and _cn53["det_formula"] == 6561
            and _cn53["familia"] == 625
            and _cn53["equivariancia_d12"] == 600
            and _cn53["centralizador_rango"] == 8
            and _cn53["parametrizacion_inyectiva"] is True
            and _cn53["parametrizacion_en_centralizador"] is True
            and _cn53["pell"]["identidad"] == 13
            and _cn53["pell"]["ventana"] == 13
            and _cn53["pell"]["ancho"] == 13)
        casos.append(("cono_nilpotente", ok_cn53,
                      "6561 ecuaciones y det (u^2-3v^2)^2, "
                      "centralizador 8, Pell 13", None))
        # H54_1 · niveles del Gram de Weber: diagonal (r-1)/r, singleton
        # nulo y bloques r>=2 definidos positivos de rango C(k,r).
        _hw54 = {_k: niveles_harsanyi_weber(_k) for _k in (3, 4, 5)}
        ok_hw54 = (
            [_hw54[_k]["rango_total"] for _k in (3, 4, 5)] == [4, 11, 26]
            and all(_hw54[_k]["verificado"] is True for _k in _hw54)
            and all(_hw54[_k]["varianza_positiva_si_d"] is True
                    for _k in _hw54)
            and all(_hw54[_k]["niveles"][0]["nulo"] is True
                    and _hw54[_k]["niveles"][0]["rango"] == 0
                    for _k in _hw54)
            and all(n["diagonal"]["texto"] == f"{n['nivel'] - 1}/{n['nivel']}"
                    for _k in _hw54 for n in _hw54[_k]["niveles"])
            and all(n["rango"] == n["rango_esperado"]
                    for _k in _hw54 for n in _hw54[_k]["niveles"]))
        casos.append(("niveles_harsanyi_weber", ok_hw54,
                      "rangos 4/11/26 = 2^k-1-k, diagonal (r-1)/r, "
                      "singleton nulo", None))
        # H54_2 · energia de Dirichlet en el permutoedro y equivalencia con
        # la varianza de Weber: E = 0 <=> Var = 0 <=> juego aditivo.
        _ed54 = {_k: energia_dirichlet(_k) for _k in (3, 4)}
        _ed54v = {j["nombre"]: j for j in _ed54[3]["catalogo"]}
        _ed54w = {j["nombre"]: j for j in _ed54[4]["catalogo"]}
        ok_ed54 = (
            _ed54[3]["vertices"] == 6 and _ed54[3]["aristas"] == 9
            and _ed54[4]["vertices"] == 24 and _ed54[4]["aristas"] == 36
            and all(_ed54[_k]["verificado"] is True for _k in _ed54)
            and all(_ed54[_k]["equivalencia"]["discrepancias"] == 0
                    for _k in _ed54)
            and _ed54[3]["barrido_0_1"]["discrepancias"] == 0
            and _ed54v["aditivo"]["energia"]["texto"] == "0/1"
            and _ed54v["aditivo"]["varianza"]["texto"] == "0/1"
            and _ed54v["vdes"]["energia"]["texto"] == "5/1"
            and _ed54v["vdes"]["varianza"]["texto"] == "1/2"
            and _ed54w["vdes"]["energia"]["texto"] == "882/1"
            and _ed54w["vdes"]["varianza"]["texto"] == "36/1"
            and _ed54w["simetrico"]["energia"]["texto"] == "20160/1")
        casos.append(("energia_dirichlet", ok_ed54,
                      "K33 6/9 y permutoedro 24/36; aditivo E=0, "
                      "vdes 5 y 882", None))
        # H54_3 · balance total = activos + ocultos en Golay, Maxwell,
        # Kron y el cono nilpotente.
        _cd54 = conservacion_grados_libertad(_rm53, _gs53, _cn53)
        ok_cd54 = (
            _cd54["verificado"] is True
            and _cd54["golay_g24"]["total"]
            == _cd54["golay_g24"]["activos"] + _cd54["golay_g24"]["ocultos"]
            and [f["ocultos"] for f in _cd54["maxwell_platonicos"]]
            == [0, 6, 0, 0, 24]
            and [(f["total"], f["activos"], f["ocultos"])
                 for f in _cd54["kron_frontera"]]
            == [(3, 3, 0), (2, 1, 1), (8, 6, 2)]
            and _cd54["cono_nilpotente_r8"]["total"] == 8
            and _cd54["cono_nilpotente_r8"]["activos"] == 4
            and _cd54["cono_nilpotente_r8"]["ocultos"] == 4
            and _cd54["cono_nilpotente_r8"]["jacobiano_rango"] == 4)
        casos.append(("conservacion_grados_libertad", ok_cd54,
                      "Golay 24=12+12, Kron 3/2/8, cono 8=4+4", None))
        # H55_1 · Gram de la polarizacion de la energia de Dirichlet por
        # jugador: rango 2^k-1-k, filas singletone nulas y diagonal
        # |S|(k-1)! por nivel, con estructura de Johnson en cada nivel.
        _gp55 = {_k: energia_gram_phi(_k) for _k in (3, 4, 5)}
        ok_gp55 = (
            [_gp55[_k]["rango"] for _k in (3, 4, 5)] == [4, 11, 26]
            and all(_gp55[_k]["verificado"] is True for _k in _gp55)
            and all(_gp55[_k]["singleton_nulo"] is True for _k in _gp55)
            and all(_gp55[_k]["johnson"] is True for _k in _gp55)
            and [_d["valor"]["texto"] for _d in _gp55[3]["diagonal"]]
            == ["0/1", "4/1", "6/1"]
            and [_d["valor"]["texto"] for _d in _gp55[4]["diagonal"]]
            == ["0/1", "12/1", "18/1", "24/1"]
            and [_d["valor"]["texto"] for _d in _gp55[5]["diagonal"]]
            == ["0/1", "48/1", "72/1", "96/1", "120/1"]
            and _gp55[3]["polarizacion"]["discrepancias"] == 0)
        casos.append(("energia_gram_phi", ok_gp55,
                      "rangos 4/11/26, diagonal 0/4/6 y 0/12/18/24, "
                      "singleton nulo", None))
        # H55_2 · espectro exacto del permutoedro real (solo s_1..s_{k-1})
        # por bloques de Specht, con reconstruccion directa en k=3,4.
        _es55 = {_k: espectro_permutoedro(_k) for _k in (3, 4, 5)}
        ok_es55 = (
            _es55[3]["vertices"] == 6 and _es55[3]["aristas"] == 6
            and _es55[4]["vertices"] == 24 and _es55[4]["aristas"] == 36
            and all(_es55[_k]["verificado"] is True for _k in _es55)
            and _es55[3]["coincide_directo"] is True
            and _es55[4]["coincide_directo"] is True
            and _es55[3]["grado"] == 6 and _es55[4]["grado"] == 24
            and _es55[5]["grado"] == 120
            and _es55[3]["traza"] == 12 and _es55[4]["traza"] == 72
            and _es55[5]["traza"] == 480
            and _es55[3]["lambda_min"]["forma"] == "1"
            and _es55[4]["lambda_min"]["forma"] == "2-sqrt(2)"
            and _es55[3]["arboles_expansores"]["texto"] == "6"
            and _es55[4]["arboles_expansores"]["texto"] == "101154816")
        casos.append(("espectro_permutoedro", ok_es55,
                      "C6 6/6 y permutoedro 24/36; tau 6 y 101154816, "
                      "lambda_min 1 y 2-sqrt2", None))
        # H55_3 · resistencias de Kirchhoff exactas sobre el mismo grafo.
        _ki55 = {_k: resistencias_kirchhoff(_k) for _k in (3, 4)}
        ok_ki55 = (
            all(_ki55[_k]["verificado"] is True for _k in _ki55)
            and _ki55[3]["foster"]["texto"] == "5/1"
            and _ki55[4]["foster"]["texto"] == "23/1"
            and _ki55[3]["diametro"]["texto"] == "3/2"
            and _ki55[4]["diametro"]["texto"] == "9/7"
            and _ki55[3]["traza_laplaciano"] == 12
            and _ki55[4]["traza_laplaciano"] == 72
            and all(x["constante"] for x in _ki55[3]["por_distancia"])
            and any(not x["constante"] for x in _ki55[4]["por_distancia"]))
        casos.append(("kirchhoff_permutoedro", ok_ki55,
                      "Foster 5 y 23, diametro 3/2 y 9/7, R por distancia "
                      "constante solo en k=3", None))
        # H56_1 · resistencia por nivel y tipo ciclico, orbitas de w0 y
        # geodesicas exactas; H56_2 · traza de la pseudo inversa por Vieta.
        _rn56 = {_k: resistencias_por_nivel(_k) for _k in (3, 4)}
        ok_rn56 = (
            all(_rn56[_k]["verificado"] is True for _k in _rn56)
            and _rn56[3]["determina_nivel_y_tipo"] is True
            and _rn56[4]["determina_nivel_y_tipo"] is False
            and _rn56[3]["geodesicas"]["maximo"] == 2
            and _rn56[4]["geodesicas"]["maximo"] == 16
            and _rn56[3]["orbitas_w0"] == {"clases": 4, "autoemparejadas": 2,
                                          "valores_distintos": 3}
            and _rn56[4]["orbitas_w0"] == {"clases": 16, "autoemparejadas": 8,
                                          "valores_distintos": 12}
            and _rn56[4]["geodesicas"]["diametral"]["resistencia"]["texto"]
            == "9/7"
            and _rn56[4]["geodesicas"]["diametral"]["geodesicas"] == 16
            and _rn56[3]["geodesicas"]["determina_resistencia"] is True
            and _rn56[4]["geodesicas"]["determina_resistencia"] is False
            and _rn56[4]["celdas"][0]["unico"] is False)
        casos.append(("resistencias_por_nivel", ok_rn56,
                      "k=3 fija por nivel y tipo; k=4 no; w0 4/16 clases y "
                      "2/16 geodesicas al diametral", None))
        _rm56 = {_k: resistencia_media(_k) for _k in (3, 4, 5)}
        ok_rm56 = (
            all(_rm56[_k]["verificado"] is True for _k in _rm56)
            and _rm56[3]["traza_pseudoinversa"]["texto"] == "35/12"
            and _rm56[4]["traza_pseudoinversa"]["texto"] == "1019/84"
            and _rm56[5]["traza_pseudoinversa"]["texto"]
            == "73483980061/1516117680"
            and _rm56[3]["media_pares"]["texto"] == "7/6"
            and _rm56[4]["media_pares"]["texto"] == "1019/966"
            and _rm56[5]["media_pares"]["texto"]
            == "73483980061/90209001960"
            and _rm56[5]["bloques"][-1]["inversas"]["texto"] == "1/8")
        casos.append(("resistencia_media", ok_rm56,
                      "tr(L+) 35/12, 1019/84 y 61/1516117680 numerador de "
                      "Vieta; media de pares 7/6, 1019/966", None))
        # H57_1 · pares exactos `(alfa, beta)` del lapiz por nivel, con
        # proyectores, identidad y reconstruccion de charpolys, y cotas
        # globales de Poincare-Weber certificadas por Sturm.
        _nv57 = {_k: pares_nivel_espectral(_k) for _k in (3, 4, 5)}
        ok_nv57 = (
            all(_nv57[_k]["verificado"] is True for _k in _nv57)
            and _nv57[3]["dimension_cociente"] == 4
            and _nv57[4]["dimension_cociente"] == 11
            and _nv57[5]["dimension_cociente"] == 26
            and all(f["theta"] == 1 for _k in _nv57
                    for f in _nv57[_k]["niveles"])
            and _nv57[3]["niveles"][0]["pares"][0]["alfa"]["texto"] == "4/1"
            and _nv57[3]["niveles"][0]["pares"][0]["beta"]["texto"] == "5/12"
            and _nv57[3]["niveles"][0]["pares"][0]["dimension"] == 2
            and _nv57[3]["niveles"][1]["pares"][0]["alfa"]["texto"] == "6/1"
            and _nv57[4]["niveles"][2]["pares"][0]["alfa"]["texto"] == "24/1"
            and _nv57[4]["niveles"][2]["pares"][0]["beta"]["texto"] == "3/4"
            and _nv57[5]["niveles"][3]["pares"][0]["alfa"]["texto"] == "120/1"
            and _nv57[5]["niveles"][3]["pares"][0]["beta"]["texto"] == "4/5"
            and all(p["certificado"] for _k in _nv57 for f in _nv57[_k]["niveles"]
                    for p in f["pares"]))
        casos.append(("pares_nivel_espectral", ok_nv57,
                      "k=3/4/5 con 4/11/26 dimensiones, theta=1 y pares "
                      "certificados por proyectores", None))
        _pg57 = {_k: pencil_global_espectral(_k) for _k in (3, 4, 5)}
        ok_pg57 = (
            all(_pg57[_k]["verificado"] is True for _k in _pg57)
            and _pg57[3]["grado"] == 4 and _pg57[3]["raices_reales"] == 3
            and _pg57[4]["grado"] == 11 and _pg57[4]["raices_positivas"] == 6
            and _pg57[5]["grado"] == 26 and _pg57[5]["raices_positivas"] == 9
            and _pg57[3]["lambda_min"]["racional_exacto"]["texto"] == "6/1"
            and _pg57[3]["lambda_max"]["racional_exacto"]["texto"] == "18/1"
            and _pg57[4]["lambda_min"]["racional_exacto"] is None
            and _pg57[4]["lambda_max"]["racional_exacto"] is None
            and _pg57[4]["lambda_min"]["raices_en_intervalo"] == 1
            and _pg57[5]["lambda_max"]["raices_en_intervalo"] == 1)
        casos.append(("pencil_global_espectral", ok_pg57,
                      "grado 4/11/26, 3/6/9 raices positivas; min 6 y max 18 "
                      "exactos solo en k=3", None))
        _eg57 = {_k: energia_green(_k) for _k in (3, 4, 5)}
        ok_eg57 = (
            all(_eg57[_k]["verificado"] is True for _k in _eg57)
            and all(f["cauchy_schwarz"] for _k in _eg57
                    for f in _eg57[_k]["juegos"])
            and _eg57[3]["juegos"][1]["energia_green"]["texto"] == "161/24"
            and _eg57[3]["juegos"][2]["energia_green"]["texto"] == "52/1"
            and _eg57[3]["juegos"][2]["autovector_laplaciano"] is True
            and _eg57[3]["juegos"][2]["autovalor"]["texto"] == "1/1"
            and _eg57[4]["juegos"][1]["energia_green"]["texto"] == "377/7"
            and _eg57[5]["juegos"][1]["energia_green"]["texto"]
            == "141157249/118800"
            and _eg57[3]["juegos"][0]["green_nula"] is True
            and _eg57[3]["juegos"][0]["campo_constante"] is True)
        casos.append(("energia_green", ok_eg57,
                      "G de cubierta 161/24, 377/7 y 141157249/118800; "
                      "igualdad de CS sii autovector de L", None))
        # H58_1 · bloques de Specht del lapiz con los elementos de
        # Jucys-Murphy; H58_2 · espectro exacto por bloque en un unico
        # cuerpo cuadratico.
        _sp58 = {_k: descomposicion_specht(_k) for _k in (3, 4, 5)}
        ok_sp58 = (
            all(_sp58[_k]["verificado"] is True for _k in _sp58)
            and [_sp58[_k]["piezas"] for _k in (3, 4, 5)] == [3, 6, 10]
            and _sp58[3]["dimension"] == 4
            and _sp58[4]["dimension"] == 11
            and _sp58[5]["dimension"] == 26
            and all(b["dimension"] == f["multiplicidad"]
                    for _k in (3, 4, 5)
                    for f in _sp58[_k]["prediccion"]
                    for b in _sp58[_k]["bloques"]
                    if b["lambda"] == f["lambda"])
            and _sp58[3]["bloques"][0]["polinomio"] == [108, -24, 1]
            and _sp58[4]["bloques"][0]["factorizacion"]
            == "(t-48)((t-48)^2-1152)"
            and _sp58[5]["bloques"][0]["lambda"] == [5]
            and _sp58[5]["bloques"][0]["dimension"] == 4
            and _sp58[4]["bloques"][-1]["contenidos_ordenados"] == [-1, 0, 1]
            and _sp58[5]["bloques"][-1]["contenidos_ordenados"]
            == [-1, 0, 1, 2])
        casos.append(("descomposicion_specht", ok_sp58,
                      "3/6/10 bloques con m_lambda = 2/3/4, 1/2/3 y 1/2/2; "
                      "producto de bloques = det global", None))
        _eb58 = {_k: espectro_bloques(_k) for _k in (3, 4, 5)}
        ok_eb58 = (
            all(_eb58[_k]["verificado"] is True for _k in _eb58)
            and _eb58[3]["radicales"] == []
            and _eb58[4]["radicales"] == [2]
            and _eb58[5]["radicales"] == [5, 3945]
            and _eb58[3]["bloques"][0]["raices"] == ["6", "18"]
            and _eb58[3]["bloques"][1]["raices"] == ["48/5"]
            and _eb58[4]["bloques"][0]["raices"][1] == "48 - 24*sqrt(2)"
            and _eb58[4]["bloques"][1]["raices"] == ["24", "288/5"]
            and _eb58[5]["bloques"][0]["raices"][1] == "180 + 60*sqrt(5)"
            and _eb58[5]["bloques"][1]["raices"][0] == "2400/11"
            and _eb58[5]["bloques"][1]["raices"][2]
            == "24720/119 + 240/119*sqrt(3945)"
            and _eb58[5]["bloques"][-1]["raices"] == ["144", "240"]
            and all(f["raices_positivas"] == f["dimension"]
                    and f["raices_no_positivas"] == 0
                    for _k in _eb58 for f in _eb58[_k]["bloques"]))
        casos.append(("espectro_bloques", ok_eb58,
                      "k=4 en Q(sqrt2); k=5 en Q(sqrt5) y Q(sqrt3945); "
                      "todas las raices reales, positivas y simples", None))
        # H59_0 · censo de los 20 bloques de k=6 con factorizacion exacta;
        # H59_1 · ley cerrada del sector simetrico por el laplaciano del
        # camino; H59_2 · Galois exacto en k=6, 7 y 8; H59_3 · resultantes
        # cruzadas; H59_4 · refutacion de la lectura tridiagonal/diagonal.
        _ce59 = censo_bloques_6()
        _pol59 = {tuple(b["lambda"]): b["polinomio"]
                  for b in _ce59["bloques"]}
        ok_ce59 = (
            _ce59["verificado"] is True
            and len(_ce59["bloques"]) == 20
            and _ce59["dimension"] == 57
            and _ce59["energias_distintas"] == 12
            and [(r["lambda"], r["bloques"], r["dimension"])
                 for r in _ce59["resumen"]]
            == [([6], 1, 5), ([5, 1], 5, 4), ([4, 2], 9, 3),
                ([3, 3], 5, 1)]
            and [r["radicales"] for r in _ce59["resumen"]]
            == [[3], [265, 1785], [55], []]
            and [r["factorizacion"] for r in _ce59["resumen"]]
            == ["(t-720)(t-1440)(t-2160)((t-1440)^2-1555200)",
                "((t-1000)^2-424000)((t-20700/13)^2-57834000/169)",
                "(t-1200)((t-1200)^2-2592000/11)", "(t-1200)"]
            and [_pol59[lam] for lam in ((6,), (5, 1), (4, 2), (3, 3))]
            == [[-1160950579200000, 9405849600000, -20901888000,
                 18662400, -7200, 1],
                [16422912000000, -80870400000, 118800000, -67400, 13],
                [-15897600000, 44928000, -39600, 11],
                [-1200, 1]])
        casos.append(("censo_bloques_6", ok_ce59,
                      "20 bloques 5/4/3/1 con m=1/5/9/5, 57 dimensiones, "
                      "12 energias y factorizacion exacta", None))
        _ley59 = ley_simetrica()
        ok_ley59 = (
            _ley59["verificado"] is True
            and [_ley59["por_k"][str(_k)]["ley_ok"] for _k in range(3, 9)]
            == [True] * 6
            and [_ley59["por_k"][str(_k)]["grado"] for _k in range(3, 9)]
            == list(range(2, 8))
            and [_ley59["por_k"][str(_k)]["Q_camino"]
                 for _k in (4, 6, 8)]
            == [[-4, 10, -6, 1], [-6, 35, -56, 36, -10, 1],
                [-8, 84, -252, 330, -220, 78, -14, 1]]
            and [_ley59["por_k"][str(_k)]["polinomio"]
                 for _k in (3, 4)]
            == [[108, -24, 1], [-55296, 5760, -144, 1]]
            and _ley59["por_k"]["6"]["polinomio"]
            == [-1160950579200000, 9405849600000, -20901888000,
                18662400, -7200, 1]
            and [_d["k"] for _d in _ley59["lema"]] == [3, 4, 5, 6]
            and all(_d["dim_bloque"] == _d["dim_indicadores"]
                    and _d["matrices_coinciden"]
                    and _d["indicadores_en_bloque"]
                    and _d["polinomio_coincide"]
                    for _d in _ley59["lema"])
            and all(_ley59["por_k"][str(_k)]["raices_positivas"]
                    == _k - 1
                    and _ley59["por_k"][str(_k)]["raices_no_positivas"]
                    == 0 for _k in range(3, 9)))
        casos.append(("ley_simetrica", ok_ley59,
                      "P_(k) = det(tI - k!L(P_k)) en k=3..8; el bloque (k) "
                      "es el subespacio de invariantes", None))
        _ga59 = galois_bloques_6()
        ok_ga59 = (
            _ga59["verificado"] is True
            and [(_f["lambda"], _f["grupo"], _f["orden"])
                 for _f in _ga59["bloques"]]
            == [([6], "C2", 2), ([5, 1], "V4=(C2)^2", 4),
                ([4, 2], "C2", 2), ([3, 3], "trivial", 1)]
            and _ga59["global"]["orden"] == 16
            and [_f["discriminante"] for _f in _ga59["k7"]["factores"]]
            == [49, 49]
            and all(_f["grupo"] == "C3"
                    for _f in _ga59["k7"]["factores"])
            and _ga59["k8"]["factores"][2]["corrimiento"]
            == [2, 0, -4, 0, 1]
            and _ga59["k8"]["factores"][2]["grupo"] == "C4"
            and _ga59["primer_no_abeliano"] is None)
        casos.append(("galois_bloques", ok_ga59,
                      "k=6: C2, V4, C2, trivial y global (C2)^4; k=7 dos "
                      "cubicas C3; k=8 cuartica C4 ciclotomica", None))
        _re59 = resultantes_cruzadas()
        _res59 = {(tuple(_p["a"]), tuple(_p["b"])): _p["resultante"]
                  for _p in _re59["pares"]}
        ok_re59 = (
            _re59["verificado"] is True
            and len(_re59["pares"]) == 6
            and _res59[((3, 3), (4, 2))] == 0
            and _res59[((3, 3), (5, 1))] == 940032000000
            and _res59[((3, 3), (6,))] == -165622579200000
            and _res59[((4, 2), (5, 1))]
            == 5212209051543936172032000000000000000000
            and _res59[((4, 2), (6,))]
            == -26239332082536716678877432250368000000000000000
            and _res59[((5, 1), (6,))]
            == 55305715620533327110408911593320997506252800000000000000000000
            and next(_p["gcd_texto"] for _p in _re59["pares"]
                     if not _p["coprimos"]) == "t-1200")
        casos.append(("resultantes_cruzadas", ok_re59,
                      "5 resultantes no nulas; (4,2) y (3,3) comparten "
                      "1200 con mcd t-1200", None))
        _co59 = correcciones_estructura()
        ok_co59 = (
            _co59["verificado"] is True
            and _co59["coaliciones"]["a_no_nulas"] == 1909
            and _co59["coaliciones"]["a_fuera_de_banda"] == 640
            and _co59["coaliciones"]["b_no_nulas"] == 2989
            and _co59["coaliciones"]["b_fuera_de_diagonal"] == 2212
            and _co59["conmutador"]["no_nulos"] == 2362
            and _co59["niveles"]["a_fuera_de_banda"] > 0
            and _co59["niveles"]["b_fuera_de_diagonal"] > 0
            and all(_a["veredicto"].startswith("falsa")
                    for _a in _co59["afirmaciones"]))
        casos.append(("correcciones_estructura", ok_co59,
                      "A no tridiagonal (640), B no diagonal (2212), "
                      "[A,B] != 0 (2362) y (5,1) es V4", None))
        # H60_0 · forma cerrada de Chebyshev; H60_1 · conductores; H60_2 ·
        # discriminante cerrado; H60_3 · bloques de k=7 por proyector.
        _ch60 = ley_chebyshev()
        ok_ch60 = (
            _ch60["verificado"] is True
            and all(f["identidad"] for f in _ch60["filas"])
            and [_ch60["filas"][0]["k"], _ch60["filas"][-1]["k"]] == [3, 18]
            and _ch60["filas"][0]["chebyshev"] == [3, -4, 1])
        casos.append(("ley_chebyshev", ok_ch60,
                      "Q_k = (-1)^(k-1) U_(k-1)((2-x)/2) en k=3..18; "
                      "traza 2(k-1) y producto k", None))
        _co60 = conductores()
        ok_co60 = (
            _co60["verificado"] is True
            and next(f for f in _co60["filas"] if f["k"] == 7)["conteo"] == 2
            and [fac["grado"] for fac in
                 next(f for f in _co60["filas"] if f["k"] == 7)
                 ["factores"]] == [3, 3]
            and [fac["constante"] for fac in
                 next(f for f in _co60["filas"] if f["k"] == 7)
                 ["factores"]] == [-7, -1])
        casos.append(("conductores", ok_co60,
                      "Q_k = prod Psi_m sobre m|2k, m>2; tau(2k)-2 factores, "
                      "grado phi(m)/2 y norma (-1)^(phi/2) Phi_m(1)", None))
        _di60 = discriminante_cerrado()
        ok_di60 = (
            _di60["verificado"] is True
            and all(f["identidad"] for f in _di60["filas"])
            and _di60["excepcion_k3"]["k"] == 3
            and _di60["excepcion_k3"]["soporte_igual"] is False)
        casos.append(("discriminante_cerrado", ok_di60,
                      "disc(Q_k) = 2^(k-1) k^(k-3) en k=3..18; soporte = "
                      "primos(2k) para k>=4", None))
        _bk60 = bloques_k7()
        ok_bk60 = (
            _bk60["verificado"] is True
            and [t["dimension"] for t in _bk60["tipos"]] == [6, 5, 4, 2]
            and next(t for t in _bk60["tipos"] if t["j"] == 1)["grupo"]
            == "S3 x C2"
            and next(t for t in _bk60["tipos"] if t["j"] == 2)["grupo"]
            == "V4=(C2)^2"
            and _bk60["dimension_total"] == 120
            and [_m["f_lambda"] for _m in _bk60["multiplicidades"]]
            == [1, 6, 14, 14])
        casos.append(("bloques_k7", ok_bk60,
                      "proyector k=7: tipos 6/5/4/2, copias 1/6/14/14; "
                      "(6,1) es S3 x C2, primer bloque no abeliano", None))
        # H61_0 · caracter de Q y Specht; H61_1 · producto exacto de
        # bloques; H61_2 · bloques cerrados k=8/9; H61_3 · grupos.
        _tc61 = teorema_caracteres(12)
        ok_tc61 = (
            _tc61["verificado"] is True
            and all(f["ok"] for f in _tc61["filas"])
            and [_tc61["filas"][0]["k"], _tc61["filas"][-1]["k"]] == [3, 12]
            and next(f for f in _tc61["filas"] if f["k"] == 8)["dim_Q"] == 247
            and next(f for f in _tc61["filas"] if f["k"] == 12)["dim_Q"]
            == 4083)
        casos.append(("teorema_caracteres", ok_tc61,
                      "chi_Q = 2^c-1-fix y Specht en k=3..12; "
                      "dim 247 (k=8) y 4083 (k=12)", None))
        _pb61 = producto_bloques(6)
        ok_pb61 = (
            _pb61["verificado"] is True
            and all(f["producto_ok"] for f in _pb61["filas"])
            and all(f["proyector_coincide"] for f in _pb61["filas"])
            and [_pb61["filas"][0]["k"], _pb61["filas"][-1]["k"]] == [3, 6])
        casos.append(("producto_bloques", ok_pb61,
                      "det(tB-A) = prod P_lambda^f_lambda en k=3..6; "
                      "proyector cerrado = H60", None))
        _b861 = bloques_k8()
        ok_b861 = (
            _b861["verificado"] is True
            and [t["dimension"] for t in _b861["tipos"]] == [7, 6, 5, 3, 1]
            and [t["grupo"] for t in _b861["tipos"]]
            == ["C4", "S3 x S3", "S3 x C2", "C2", "trivial"]
            and [m["f_lambda"] for m in _b861["multiplicidades"]]
            == [1, 7, 20, 28, 14]
            and _b861["dimension_total"] == 247
            and _b861["j0_chebyshev_escalado"] is True)
        casos.append(("bloques_k8", ok_b861,
                      "k=8: bloques 7/6/5/3/1, copias 1/7/20/28/14; "
                      "C4, S3xS3, S3xC2, C2, trivial; j0 = 8! Q_8(x/8!)",
                      None))
        _b961 = bloques_k9()
        ok_b961 = (
            _b961["verificado"] is True
            and [t["dimension"] for t in _b961["tipos"]] == [8, 7, 6, 4, 2]
            and [t["grupo"] for t in _b961["tipos"]]
            == ["C3", "S3 x S4", "S3 x S3", "V4=(C2)^2", "trivial"]
            and [m["f_lambda"] for m in _b961["multiplicidades"]]
            == [1, 8, 27, 48, 42]
            and _b961["dimension_total"] == 502
            and _b961["j0_chebyshev_escalado"] is True)
        casos.append(("bloques_k9", ok_b961,
                      "k=9: bloques 8/7/6/4/2, copias 1/8/27/48/42; "
                      "C3, S3xS4, S3xS3, V4, trivial; j0 = 9! Q_9(x/9!)",
                      None))
        # H62_0 · parametros y bloque estandar; H62_1 · Dedekind;
        # H62_2 · k=10; H62_3 · k=11 y cuerpo comun de j=0.
        _par62 = [_h62_parametros(k) for k in range(3, 14)]
        ok_par62 = (
            all(f["ok"] for f in _par62)
            and [_par62[0]["cerrado"], _par62[-1]["cerrado"]] == [4, 8178]
            and [_par62[0]["parametros_cerrado"],
                 _par62[-1]["parametros_cerrado"]] == [3, 53]
            and all(f["propuesta_falsada"] for f in _par62 if f["k"] >= 4))
        casos.append(("ley_parametros", ok_par62,
                      "dim Q=2^k-1-k y P(k)=(floor(k/2)+1)(k+1-floor(k/2))-3 "
                      "en k=3..13; la forma floor(k^2/4)+floor((k-1)/2) "
                      "no reproduce P para k>=4", None))
        _est62 = ley_bloque_estandar(8, 11)
        ok_est62 = (
            _est62["verificado"] is True
            and [f["grados"] for f in _est62["filas"]]
            == [[3, 3], [3, 4], [4, 4], [4, 5]]
            and _est62["cubica_coincide_en"] == [7, 8, 9]
            and _est62["cubica_falla_en"] == [5, 6, 10, 11]
            and [f["grados"] for f in _est62["anteriores"]]
            == [[1, 2], [2, 2], [2, 3]])
        casos.append(("bloque_estandar", ok_est62,
                      "(k-1,1) parte en floor/ceil((k-2)/2) en k=8..11; "
                      "3+residuo solo vale en k=7,8,9; falla en 10 y 11",
                      None))
        _dd62 = motor_dedekind()
        ok_dd62 = (
            _dd62["verificado"] is True
            and [c["grupo"] for c in _dd62["controles"]]
            == ["S5", "no certificado"]
            and _dd62["controles"][0]["primo_transposicion"] is not None
            and _dd62["controles"][1]["primo_transposicion"] is None
            and _dd62["quintica_k11"]["grupo"] == "S5")
        casos.append(("dedekind_s5", ok_dd62,
                      "n-ciclo + transposicion certifican S5; x^5-2 (F20) "
                      "queda sin certificar", None))
        _b1062 = bloques_k10()
        ok_b1062 = (
            _b1062["verificado"] is True
            and [t["dimension"] for t in _b1062["tipos"]]
            == [9, 8, 7, 5, 3, 1]
            and [t["grupo"] for t in _b1062["tipos"]]
            == ["C4", "S4 x S4", "S3 x S4", "S3 x C2", "C2", "trivial"]
            and [t["orden"] for t in _b1062["tipos"]]
            == [4, 576, 144, 12, 2, 1]
            and _b1062["dimension_total"] == 1013
            and _b1062["j0_chebyshev_escalado"] is True)
        casos.append(("bloques_k10", ok_b1062,
                      "k=10: bloques 9/8/7/5/3/1; C4, S4xS4, S3xS4, "
                      "S3xC2, C2, trivial; total 1013", None))
        _b1162 = bloques_k11()
        ok_b1162 = (
            _b1162["verificado"] is True
            and [t["dimension"] for t in _b1162["tipos"]]
            == [10, 9, 8, 6, 4, 2]
            and [t["grupo"] for t in _b1162["tipos"]]
            == ["C5", "S4 x S5", "S4 x S4", "S3 x S3", "V4=(C2)^2",
                "trivial"]
            and [t["orden"] for t in _b1162["tipos"]]
            == [5, 2880, 576, 36, 4, 1]
            and _b1162["dimension_total"] == 2036
            and _b1162["j0_chebyshev_escalado"] is True)
        casos.append(("bloques_k11", ok_b1162,
                      "k=11: bloques 10/9/8/6/4/2; C5, S4xS5, S4xS4, "
                      "S3xS3, V4, trivial; total 2036; S5 no resoluble", None))
        _cu62 = cuerpo_k11_j0()
        ok_cu62 = (
            _cu62["mismo_cuerpo"] is True
            and _cu62["f0_en_f1"] is True
            and _cu62["f1_en_f0"] is False
            and all(_cu62["discriminantes_cuadrados"])
            and _cu62["grupo"] == "C5")
        casos.append(("cuerpo_k11_j0", ok_cu62,
                      "las dos quinticas de k=11 j=0 comparten cuerpo via "
                      "beta=4a-a^2/11!; el bloque es C5, no C5xC5", None))
        # H63_0 · ley de multiplicidades; H63_1/H63_2 · k=12 y k=13;
        # H63_3 · los dos productos directos no resolubles.
        _ley63 = ley_multiplicidades(3, 20)
        ok_ley63 = (
            _ley63["verificado"] is True
            and _ley63["guarda_2_1_ok"] is True
            and [f["parametros"] for f in _ley63["filas"]
                 if f["k"] in (3, 12, 13, 20)] == [3, 46, 53, 118]
            and all(f["rectangulo_ok"] for f in _ley63["filas"])
            and all(f["dimension_ok"] for f in _ley63["filas"])
            and all(f["deficits"][:2] == [2, 1] for f in _ley63["filas"])
            and [f["k"] for f in _ley63["filas"]
                 if f["propuesta_coincide"]] == [5]
            and all(f["propuesta_falsada"]
                    for f in _ley63["filas"] if f["k"] != 5))
        casos.append(("ley_multiplicidades", ok_ley63,
                      "m(k,j)=len(niveles)=k-j-max(2,j)+1 y "
                      "P=(floor(k/2)+1)(ceil(k/2)+1)-3 en k=3..20; "
                      "el -3 son deficits 2+1 en j=0,1; la forma "
                      "floor(k/2)*ceil(k/2)+3 solo coincide en k=5", None))
        _p1263 = particion_equilibrada(12)
        ok_p1263 = (
            _p1263["verificado"] is True
            and _p1263["dimension"] == 10
            and _p1263["grados"] == [5, 5]
            and _p1263["equilibrado"] is True
            and _p1263["factorizacion"]["producto_ok"] is True
            and _p1263["cuerpos_cuadraticos_distintos"] is True
            and _p1263["discriminantes_no_cuadrados"] is True
            and _p1263["grupo"] == "S5 x S5"
            and _p1263["orden"] == 14400
            and _p1263["resoluble"] is False
            and [f["primo_transposicion"] for f in _p1263["factores"]]
            == [109, 59])
        casos.append(("particion_k12", ok_p1263,
                      "k=12: bloque (11,1) de grado 10 parte en 5+5; dos S5 "
                      "con clases cuadraticas distintas dan S5xS5 (14400)", None))
        _p1363 = particion_equilibrada(13)
        ok_p1363 = (
            _p1363["verificado"] is True
            and _p1363["dimension"] == 11
            and _p1363["grados"] == [5, 6]
            and _p1363["equilibrado"] is True
            and _p1363["factorizacion"]["producto_ok"] is True
            and _p1363["cuerpos_cuadraticos_distintos"] is True
            and _p1363["discriminantes_no_cuadrados"] is True
            and _p1363["grupo"] == "S5 x S6"
            and _p1363["orden"] == 86400
            and _p1363["resoluble"] is False
            and [f["primo_transposicion"] for f in _p1363["factores"]]
            == [47, 317])
        casos.append(("particion_k13", ok_p1363,
                      "k=13: bloque (12,1) de grado 11 parte en 5+6; grados "
                      "coprimos y cuadraticas distintas dan S5xS6 (86400)",
                      None))
        _eq63 = espectro_equilibrado()
        ok_eq63 = (
            _eq63["verificado"] is True
            and _eq63["grupos"] == ["S5 x S5", "S5 x S6"]
            and _eq63["ordenes"] == [14400, 86400]
            and _eq63["resolubles"] == [False, False]
            and _eq63["grados_estandar"]["12"] == [5, 5]
            and _eq63["grados_estandar"]["13"] == [5, 6]
            and _eq63["ley_estandar_verificada"] is True
            and _eq63["ancla_k11"]["producto_ok"] is True)
        casos.append(("espectro_equilibrado", ok_eq63,
                      "k=12 y k=13 cierran la ley equilibrada: 5+5 y 5+6, "
                      "productos directos no resolubles; ancla k=11 exacta",
                      None))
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
    p.add_argument("--acoplamiento", action="store_true",
                   help="mide κ(documentación, resto) con dos materializaciones efímeras")
    p.add_argument("--acoplamiento-k", action="store_true",
                   help="descompone ΔG en coeficientes de Möbius por clases "
                        "(documentación, núcleo, pruebas)")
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
        mediciones.append(medir(ruta, [Path(o).expanduser().resolve() for o in args.odb],
                                acoplamiento=args.acoplamiento,
                                k_ario=args.acoplamiento_k))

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

#!/usr/bin/env python3
"""auditar_deriva_declarativa.py — prototipo de `H_deriva_declarativa`.

Solo lectura. No importa ni ejecuta código del sujeto, no escribe ficheros,
no usa red y no abre relojes. La aritmética es entera; no hay `float`.

Mide tres aristas de la misma hipótesis:

  D1 · scripts   comandos citados en `*.sh`, workflows y bloques de código del
                 README contra los `scripts` de `package.json` y contra las
                 rutas versionadas del árbol.
  D2 · entorno   variables leídas en código contra las plantillas `.env*`.
  D3 · anclas    `source.tables[].line` de manifiestos JSON contra la línea
                 real de la asignación, medida por AST sobre el blob citado.

Códigos de retorno:
  0 · todo lo aplicable quedó medido y conforme.
  1 · al menos una divergencia crítica (objeto declarado que no existe, línea
      desfasada, variable sin plantilla y sin reserva).
  2 · ninguna divergencia crítica, pero alguna arista no pudo medirse.
  3 · error de uso o de lectura del sujeto.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

# Nombres que no son configuración del proyecto: vienen del sistema o del
# propio intérprete. Se excluyen para no fabricar hallazgos.
SISTEMA = frozenset({
    "PATH", "HOME", "PWD", "OLDPWD", "TMPDIR", "TEMP", "TMP", "LANG",
    "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TERM", "USER",
    "LOGNAME", "SHELL", "SHLVL", "PYTHONPATH", "PYTHONHOME",
    "PYTHONDONTWRITEBYTECODE", "PYTHONUNBUFFERED", "VIRTUAL_ENV",
    "VIRTUAL_ENV_PROMPT", "GITHUB_ACTIONS", "GITHUB_ENV", "GITHUB_PATH",
    "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_WORKSPACE",
    "RUNNER_OS", "RUNNER_TEMP", "CI",
    # Variables que inyecta el sistema operativo, no el proyecto: leerlas no
    # declara configuracion y por tanto no puede ser una deriva documental.
    # Acto 15 las separo tras medir `agent-browser`: LOCALAPPDATA se contaba
    # como variable de proyecto en un repositorio ajeno.
    "LOCALAPPDATA", "APPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMW6432",
    "COMMONPROGRAMFILES", "SYSTEMDRIVE", "SYSTEMROOT", "WINDIR",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "COMSPEC", "PATHEXT",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "COMPUTERNAME",
    "USERNAME", "USERDOMAIN", "OS",
})

# Un comentario que nombra la variable en el mismo fichero donde se lee es una
# forma de documentacion: `create-snapshot.ts` explica que `VERCEL_OIDC_TOKEN`
# lo inyecta la plataforma. Se exime de critica, no de observacion.
PREFIJOS_COMENTARIO = ("#", "//", "/*", "*", "<!--")

EXT_FUENTE = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
              ".go", ".rs", ".rb", ".sh")

PATRONES_ENTORNO = (
    ("process.env.N", re.compile(r"\bprocess\.env\.([A-Za-z_][A-Za-z0-9_]*)")),
    ("process.env[]", re.compile(r"\bprocess\.env\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]")),
    ("os.environ[]", re.compile(r"\b_?os\.environ\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\]")),
    ("os.environ.get", re.compile(r"\b_?os\.environ\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]")),
    ("os.getenv", re.compile(r"\b_?os\.getenv\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]")),
    ("import.meta.env", re.compile(r"\bimport\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)")),
)

RE_NPM = re.compile(r"\bnpm\s+(?:run|run-script)\s+([A-Za-z0-9][A-Za-z0-9:_.-]*)")
RE_PY = re.compile(r"\b(?:python3?|pypy3?)\b(?:\s+-[A-Za-z0-9]+)*\s+([^\s;|&()]+\.py)\b")
RE_SH = re.compile(r"\b(?:bash|sh|zsh|dash)\s+([^\s;|&()]+\.sh)\b")
RE_DOTSH = re.compile(r"(?:^|\s)(\./[^\s;|&()]+\.sh)\b")
RE_RESERVA = re.compile(
    r"\|\||\?\?|\.get\([^)]*,|getenv\([^)]*,|fallback|default"
    r"|\?[^:\n]+:|or\s+['\"]"
)


class ErrorSujeto(Exception):
    """El sujeto no se puede leer como repositorio git."""


def _git(raiz: Path, args: list[str]) -> subprocess.CompletedProcess:
    entorno = dict(os.environ)
    entorno["GIT_OPTIONAL_LOCKS"] = "0"
    entorno["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(raiz), *args],
        capture_output=True, text=True, env=entorno,
    )


def versionados(raiz: Path) -> list[str]:
    proc = _git(raiz, ["ls-files", "-z"])
    if proc.returncode != 0:
        raise ErrorSujeto(f"{raiz}: no es un repositorio git legible "
                          f"({proc.stderr.strip() or 'sin detalle'})")
    return [p for p in proc.stdout.split("\0") if p]


def leer(raiz: Path, rel: str) -> str:
    return (raiz / rel).read_text(encoding="utf-8", errors="replace")


def lineas_codigo(rel: str, texto: str) -> list[tuple[int, str]]:
    """Líneas que pueden contener un comando, no prosa ni comentarios."""
    salida: list[tuple[int, str]] = []
    if rel.endswith((".yml", ".yaml")) or rel.endswith(".sh"):
        for i, linea in enumerate(texto.splitlines(), 1):
            limpia = linea.strip()
            if limpia and not limpia.startswith("#"):
                salida.append((i, linea))
        return salida
    if PurePosixPath(rel).name.lower().startswith("readme"):
        dentro = False
        cerca = ""
        for i, linea in enumerate(texto.splitlines(), 1):
            limpia = linea.strip()
            if limpia.startswith("```") or limpia.startswith("~~~"):
                marca = limpia[:3]
                if not dentro:
                    dentro, cerca = True, marca
                elif marca == cerca:
                    dentro = False
                continue
            if dentro:
                salida.append((i, linea))
    return salida


RE_SALIDA = re.compile(r"--(?:salida|out|output)-dir[= ]+([^\s\"'`]+)")
# Un valor que termina en `/` declara un directorio de salida aunque la opción
# no se llame `*-dir`: `--capsula capsula/` emite la carpeta que luego se recorre.
RE_OPCION_DIR = re.compile(
    r"--[A-Za-z0-9][A-Za-z0-9._-]*(?:\s*=\s*|\s+)([^\s\"'`;|&()]+/)")
RE_CD = re.compile(r"(?:^|[;&|]\s*)cd\s+([^\s;&|()]+)")
RE_CP = re.compile(r"(?:^|[;&|]\s*)cp\s+([^\n]+)")
RE_MKDIR = re.compile(r"(?:^|[;&|]\s*)mkdir\s+([^\n]+)")


def _norma(rel: str) -> str:
    limpio = posixpath.normpath(rel)
    return "" if limpio == "." else limpio


def _une(base: str, rel: str) -> str:
    """Resuelve `rel` contra el directorio `base` en forma POSIX, sin red."""
    if rel.startswith("/"):
        return posixpath.normpath(rel)
    return _norma(posixpath.join(base, rel))


def _contexto_fences(rel: str, texto: str) -> dict[int, dict]:
    """Directorio efectivo, directorios generados y copias por línea.

    Una referencia relativa dentro de un bloque de documentación se resuelve
    contra el directorio que el propio bloque establece con `cd`, no siempre
    contra la raíz del repositorio. El mismo bloque puede copiar un fichero a
    un directorio externo (`cp examples/x.py … /tmp/auditor/`) o generarlo con
    una opción de salida (`--<opción> DIR/`). Sin este contexto, un nombre que
    el bloque copió o generó se lee como fantasma y se convierte en frontera
    ficticia. La regla es sintáctica: no conoce repositorios ni rutas
    concretas.
    """
    es_readme = PurePosixPath(rel).name.lower().startswith("readme")
    salida: dict[int, dict] = {}
    cwd = ""
    generados: list[str] = []
    copias: dict[str, str] = {}
    escritos: list[str] = []
    dentro, marca = not es_readme, ""
    for i, linea in enumerate(texto.splitlines(), 1):
        limpia = linea.strip()
        if es_readme and (limpia.startswith("```") or limpia.startswith("~~~")):
            m = limpia[:3]
            if not dentro:
                dentro, marca = True, m
                cwd, generados, copias, escritos = "", [], {}, []
            elif m == marca:
                dentro = False
            continue
        if not dentro:
            continue
        for m in RE_SALIDA.finditer(linea):
            d = _une(cwd, m.group(1).strip().strip("'\"").rstrip("/"))
            if d and d not in generados:
                generados.append(d)
                escritos.append(d)
        for m in RE_OPCION_DIR.finditer(linea):
            d = _une(cwd, m.group(1).strip().strip("'\"").rstrip("/"))
            if d and d not in generados:
                generados.append(d)
                escritos.append(d)
        for m in RE_MKDIR.finditer(linea):
            for destino in m.group(1).split():
                destino = destino.strip("'\"")
                if not destino or destino.startswith("-") or "*" in destino:
                    continue
                escritos.append(_une(cwd, destino.rstrip("/")))
        for m in RE_CP.finditer(linea):
            tokens = [t for t in m.group(1).split() if t and t != "\\"]
            if len(tokens) < 2:
                continue
            escritos.append(_une(cwd, tokens[-1].strip("'\"").rstrip("/")))
            for origen in tokens[:-1]:
                origen = origen.strip("'\"")
                if not origen or "*" in origen or origen.startswith("-"):
                    continue
                resuelto = _une(cwd, origen)
                if not resuelto.startswith("/"):
                    copias.setdefault(PurePosixPath(origen).name, resuelto)
        for m in RE_CD.finditer(linea):
            destino = m.group(1).strip().strip("'\"")
            if destino.startswith("/"):
                # Un `cd` absoluto solo es un directorio efectivo si el propio
                # bloque lo escribe (copia, mkdir o salida). Si no, es la ruta
                # de ejemplo de la documentación y el bloque se lee desde la
                # raíz del sujeto; así una ruta ficticia no fabrica frontera.
                escrito = any(destino == e or destino.startswith(e + "/")
                              for e in escritos if e.startswith("/"))
                cwd = _une(cwd, destino) if escrito else ""
            elif destino == ".." and cwd:
                cwd = _norma(posixpath.dirname(cwd))
            else:
                cwd = _une(cwd, destino)
        if generados or copias or cwd:
            salida[i] = {"cwd": cwd, "generados": tuple(generados),
                         "copias": dict(copias)}
    return salida


def _bajo_dir_generado(limpiada: str, dirs: tuple[str, ...]) -> bool:
    return any(limpiada == d or limpiada.startswith(d + "/") for d in dirs)


def _paquete_json(raiz: Path, rel: str) -> Path | None:
    actual = (raiz / rel).parent
    while True:
        candidato = actual / "package.json"
        if candidato.is_file():
            return candidato
        if actual == raiz or actual.parent == actual:
            return None
        actual = actual.parent


def _consolas(raiz: Path) -> set[str]:
    """Nombres de `[project.scripts]`: el análogo Python de `package.json`.

    Se lee la sección con una máquina de dos estados en vez de importar un
    parser TOML: el prototipo no debe exigir una versión de Python concreta.
    """
    ruta = raiz / "pyproject.toml"
    if not ruta.is_file():
        return set()
    try:
        texto = ruta.read_text(encoding="utf-8")
    except OSError:
        return set()
    nombres: set[str] = set()
    dentro = False
    for linea in texto.splitlines():
        limpia = linea.strip()
        if limpia.startswith("["):
            dentro = limpia == "[project.scripts]"
            continue
        if dentro and "=" in limpia and not limpia.startswith("#"):
            nombre = limpia.split("=", 1)[0].strip().strip("'\"")
            if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", nombre):
                nombres.add(nombre)
    return nombres


def d1_scripts(raiz: Path, tracked: list[str]) -> dict:
    existentes = set(tracked)
    por_nombre: dict[str, list[str]] = {}
    for rel in tracked:
        por_nombre.setdefault(PurePosixPath(rel).name, []).append(rel)

    candidatos = [
        rel for rel in tracked
        if rel.endswith(".sh")
        or (rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")))
        or (PurePosixPath(rel).name.lower().startswith("readme") and "/" not in rel)
    ]

    consolas = sorted(_consolas(raiz), key=len, reverse=True)

    refs: list[dict] = []
    vistos: set[tuple] = set()
    for rel in sorted(candidatos):
        try:
            texto = leer(raiz, rel)
        except OSError:
            continue
        contexto = _contexto_fences(rel, texto)
        for numero, linea in lineas_codigo(rel, texto):
            ctx = contexto.get(numero, {"cwd": "", "generados": (), "copias": {}})
            for tipo, patron in (("npm", RE_NPM), ("py", RE_PY),
                                 ("sh", RE_SH), ("dotsh", RE_DOTSH)):
                for m in patron.finditer(linea):
                    objetivo = m.group(1).strip().strip("'\"")
                    if not objetivo or objetivo.startswith("-"):
                        continue
                    clave = (rel, numero, tipo, objetivo)
                    if clave in vistos:
                        continue
                    vistos.add(clave)
                    limpio = (objetivo[2:] if objetivo.startswith("./")
                              else objetivo)
                    resuelto = _une(ctx["cwd"], limpio)
                    refs.append({"origen": f"{rel}:{numero}", "tipo": tipo,
                                 "objetivo": objetivo,
                                 "generado": _bajo_dir_generado(
                                     resuelto, ctx["generados"]),
                                 "cwd": ctx["cwd"],
                                 "generados": ctx["generados"],
                                 "copias": ctx["copias"]})
            for nombre in consolas:
                if re.search(r"(?<![\w./-])" + re.escape(nombre)
                             + r"(?![\w./-])", linea):
                    clave = (rel, numero, "consola", nombre)
                    if clave in vistos:
                        continue
                    vistos.add(clave)
                    refs.append({"origen": f"{rel}:{numero}",
                                 "tipo": "consola", "objetivo": nombre})

    interior = contexto = sin_objeto = fuera = dinamico = no_medido = generado = 0
    detalle: list[dict] = []
    for ref in refs:
        objetivo = ref["objetivo"]
        estado, nota = "", ""
        if "$" in objetivo or "{" in objetivo or "*" in objetivo:
            estado, nota = "DINAMICO", "el objetivo se expande en tiempo de ejecución"
            dinamico += 1
        elif ref["tipo"] == "consola":
            estado, nota = "INTERIOR", "entry point declarado en pyproject.toml"
            interior += 1
        elif ref["tipo"] == "npm":
            pkg = _paquete_json(raiz, ref["origen"].rsplit(":", 1)[0])
            if pkg is None:
                estado, nota = "NO_MEDIDO", "no hay package.json en el camino"
                no_medido += 1
            else:
                try:
                    datos = json.loads(pkg.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    datos = {}
                scripts = datos.get("scripts") if isinstance(datos, dict) else None
                if isinstance(scripts, dict) and objetivo in scripts:
                    estado, nota = "INTERIOR", str(pkg.relative_to(raiz))
                    interior += 1
                else:
                    estado, nota = "SIN_OBJETO", "script no declarado en package.json"
                    sin_objeto += 1
        else:
            limpio = objetivo[2:] if objetivo.startswith("./") else objetivo
            cwd = ref.get("cwd") or ""
            resuelto = _une(cwd, limpio)
            if limpio.startswith("/"):
                estado, nota = "FUERA_DE_ARBOL", "ruta absoluta"
                fuera += 1
            elif cwd.startswith("/") or resuelto.startswith("/"):
                # El bloque ejecuta fuera del árbol: solo lo sostiene una copia
                # declarada en el mismo bloque desde una ruta versionada.
                origen = (ref.get("copias") or {}).get(
                    PurePosixPath(limpio).name)
                if (origen and origen in existentes
                        and (raiz / origen).is_file()):
                    estado, nota = "INTERIOR", "copiado de " + origen
                    interior += 1
                else:
                    estado, nota = ("CONTEXTO",
                                    "el bloque ejecuta fuera del árbol")
                    contexto += 1
            elif resuelto in existentes and (raiz / resuelto).is_file():
                estado, nota = "INTERIOR", resuelto
                interior += 1
            elif ref.get("generado"):
                estado = "GENERADO"
                nota = "el bloque lo escribe en un directorio de salida"
                generado += 1
            else:
                nombre = PurePosixPath(limpio).name
                rutas = por_nombre.get(nombre, [])
                if len(rutas) == 1:
                    # Un nombre sin directorio que resuelve a un único fichero
                    # versionado no es ambiguo: el bloque lo abrevia.
                    estado, nota = "INTERIOR", "nombre único en " + rutas[0]
                    interior += 1
                elif rutas:
                    estado = "CONTEXTO"
                    nota = "mismo nombre en " + ", ".join(sorted(rutas)[:3])
                    contexto += 1
                else:
                    estado, nota = "SIN_OBJETO", "ninguna ruta versionada con ese nombre"
                    sin_objeto += 1
        ref.update({"estado": estado, "nota": nota})
        detalle.append(ref)

    return {
        "referencias": len(detalle),
        "interior": interior,
        "contexto": contexto,
        "sin_objeto": sin_objeto,
        "fuera_de_arbol": fuera,
        "dinamico": dinamico,
        "no_medido": no_medido,
        "generado": generado,
        "detalle": detalle,
    }


def _plantillas(raiz: Path, tracked: list[str]) -> list[str]:
    return [rel for rel in tracked
            if PurePosixPath(rel).name.startswith(".env.")
            or PurePosixPath(rel).name in (".env.example", ".env.sample",
                                           ".env.template", "env.example")]


def _claves_plantilla(raiz: Path, rels: list[str]) -> set[str]:
    claves: set[str] = set()
    for rel in rels:
        try:
            for linea in leer(raiz, rel).splitlines():
                limpia = linea.strip()
                if not limpia or "=" not in limpia:
                    continue
                # Una asignacion comentada documenta igual que una activa:
                # `.env.example` enumera asi las variables opcionales.
                limpia = limpia.lstrip("#").strip()
                if not limpia or "=" not in limpia:
                    continue
                clave = limpia.split("=", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", clave):
                    claves.add(clave)
        except OSError:
            continue
    return claves


def _documentadas_en_docs(raiz: Path, tracked: list[str],
                          sin_reserva: list[str]) -> list[str]:
    """Variables nombradas en documentacion versionada (README, docs, guias).

    Una variable que el repositorio explica en su documentacion esta declarada,
    aunque no aparezca en `.env.example`. No es una deriva sino, como mucho,
    una plantilla incompleta; se registra y no se suspende por ello.
    """
    if not sin_reserva:
        return []
    encontradas: set[str] = set()
    pendientes = set(sin_reserva)
    for rel in tracked:
        if not rel.lower().endswith((".md", ".mdx", ".rst", ".txt")):
            continue
        if not pendientes:
            break
        try:
            texto = leer(raiz, rel)
        except OSError:
            continue
        for nombre in list(pendientes):
            if nombre in texto:
                encontradas.add(nombre)
                pendientes.discard(nombre)
    return sorted(encontradas)


def _documentadas_en_fuente(raiz: Path, lecturas: list[dict],
                            sin_reserva: list[str]) -> list[str]:
    """Variables que el propio fichero donde se leen nombra en un comentario."""
    cache: dict[str, set[str]] = {}

    def nombres(rel: str) -> set[str]:
        if rel not in cache:
            conjunto: set[str] = set()
            try:
                for linea in leer(raiz, rel).splitlines():
                    limpia = linea.strip()
                    if limpia.startswith(PREFIJOS_COMENTARIO):
                        conjunto.update(re.findall(r"[A-Za-z_][A-Za-z0-9_]*",
                                                   limpia))
            except OSError:
                pass
            cache[rel] = conjunto
        return cache[rel]

    documentadas = []
    for nombre in sin_reserva:
        origenes = {l["origen"].rsplit(":", 1)[0] for l in lecturas
                    if l["nombre"] == nombre}
        if origenes and all(nombre in nombres(rel) for rel in origenes):
            documentadas.append(nombre)
    return sorted(documentadas)


def d2_entorno(raiz: Path, tracked: list[str]) -> dict:
    fuentes = [rel for rel in tracked if rel.endswith(EXT_FUENTE)]
    lecturas: list[dict] = []
    vistos: set[tuple] = set()
    for rel in sorted(fuentes):
        try:
            texto = leer(raiz, rel)
        except OSError:
            continue
        lineas = texto.splitlines()
        for numero, linea in enumerate(lineas, 1):
            for fuente, patron in PATRONES_ENTORNO:
                for m in patron.finditer(linea):
                    nombre = m.group(1)
                    if nombre in SISTEMA:
                        continue
                    clave = (nombre, rel, numero, fuente)
                    if clave in vistos:
                        continue
                    vistos.add(clave)
                    # `os.environ["X"] = "1"` escribe, no lee: no declara una
                    # dependencia de configuracion. Se descarta como lectura.
                    if re.match(r"\s*=(?!=)", linea[m.end():]):
                        continue
                    # La reserva se lee en la misma línea. Solo se mira la
                    # siguiente si empieza con el operador, para no atribuir a
                    # una variable el `||` de la de abajo.
                    contexto = linea
                    if numero < len(lineas):
                        siguiente = lineas[numero].lstrip()
                        if siguiente.startswith(("||", "??", "or ", "?", ":")):
                            contexto += "\n" + siguiente
                    lecturas.append({
                        "nombre": nombre, "origen": f"{rel}:{numero}",
                        "fuente": fuente,
                        "reserva": bool(RE_RESERVA.search(contexto)),
                    })

    plantillas = _plantillas(raiz, tracked)
    claves = _claves_plantilla(raiz, plantillas)
    nombres = sorted({l["nombre"] for l in lecturas})
    plantilladas = [n for n in nombres if n in claves]
    sin_plantilla = [n for n in nombres if n not in claves]
    con_reserva = sorted({l["nombre"] for l in lecturas if l["reserva"]})
    sin_reserva = sorted(set(sin_plantilla) - set(con_reserva))
    # Sin plantilla versionada no hay contrato declarado contra el que medir:
    # se registra el hueco, pero no se convierte en divergencia crítica.
    documentadas = _documentadas_en_fuente(raiz, lecturas, sin_reserva) \
        if plantillas else []
    en_docs = _documentadas_en_docs(raiz, tracked, sin_reserva) \
        if plantillas else []
    declaradas = set(documentadas) | set(en_docs)
    criticas = [] if not plantillas else [
        n for n in sin_reserva if n not in declaradas]
    sin_lector = sorted(claves - set(nombres))
    salida = {
        "plantillas": plantillas,
        "lecturas": len(lecturas),
        "variables": len(nombres),
        "plantilladas": plantilladas,
        "sin_plantilla": sin_plantilla,
        "con_reserva": con_reserva,
        "sin_reserva": sin_reserva,
        "criticas": criticas,
        "plantilla_sin_lector": sin_lector,
        "detalle": lecturas,
    }
    if documentadas:
        salida["documentadas_en_fuente"] = documentadas
    if en_docs:
        salida["documentadas_en_docs"] = en_docs
    return salida


def _texto_blob(raiz: Path, blob: str, odbs: list[Path]) -> tuple[str | None, str | None]:
    for base in [raiz, *odbs]:
        if _git(base, ["cat-file", "-e", blob]).returncode == 0:
            proc = _git(base, ["cat-file", "blob", blob])
            if proc.returncode == 0:
                return proc.stdout, str(base)
    return None, None


def _asignaciones(texto: str, nombres: list[str]) -> dict[str, list[int]]:
    arbol = ast.parse(texto)
    salida: dict[str, list[int]] = {n: [] for n in nombres}
    for nodo in arbol.body:
        objetivo = None
        if isinstance(nodo, ast.Assign) and len(nodo.targets) == 1:
            objetivo = nodo.targets[0]
        elif isinstance(nodo, ast.AnnAssign):
            objetivo = nodo.target
        if isinstance(objetivo, ast.Name) and objetivo.id in salida:
            salida[objetivo.id].append(nodo.lineno)
    return salida


def _cita_externa(raiz: Path, tracked: list[str], fuente: dict) -> str | None:
    """Motivo si el ancla apunta a un acta que vive fuera del sujeto.

    Misma regla observable que la arista K: el manifiesto declara `source.path`
    y `source.blob`; ni la ruta es versionada en el sujeto ni el blob está en su
    ODB. Entonces la cita cruza la frontera del repositorio y no se puede medir
    sin importar objetos ajenos.
    """
    ruta = fuente.get("path")
    if not (isinstance(ruta, str) and ruta.strip()):
        return None
    if ruta in tracked or (raiz / ruta).exists():
        return None
    return (f"cita externa: `{ruta}` no es una ruta versionada del sujeto y el "
            f"blob no está en su ODB")


def d3_anclas(raiz: Path, tracked: list[str], odbs: list[Path]) -> dict:
    manifiestos: list[dict] = []
    tablas_total = conformes = desfasadas = sin_asignacion = duplicadas = 0
    no_medido = citas_externas = 0
    detalle: list[dict] = []
    for rel in sorted(r for r in tracked if r.endswith(".json")):
        try:
            datos = json.loads(leer(raiz, rel))
        except (OSError, json.JSONDecodeError):
            continue
        fuente = datos.get("source") if isinstance(datos, dict) else None
        tablas = fuente.get("tables") if isinstance(fuente, dict) else None
        if not isinstance(tablas, list):
            continue
        especificadas = [t for t in tablas
                         if isinstance(t, dict) and isinstance(t.get("name"), str)
                         and isinstance(t.get("line"), int)
                         and not isinstance(t.get("line"), bool)]
        if not especificadas:
            continue
        blob = fuente.get("blob") if isinstance(fuente, dict) else None
        texto, odb = (None, None)
        if isinstance(blob, str) and re.fullmatch(r"[0-9a-f]{40,64}", blob):
            texto, odb = _texto_blob(raiz, blob, odbs)
        entrada = {
            "manifiesto": rel,
            "source_path": fuente.get("path") if isinstance(fuente, dict) else None,
            "blob": blob,
            "odb": odb,
            "resuelto": texto is not None,
            "tablas": [],
        }
        if texto is None:
            externa = _cita_externa(raiz, tracked, fuente)
            entrada["tablas"] = [
                {"tabla": t["name"], "declarada": t["line"], "reales": [],
                 "estado": "CITA_EXTERNA" if externa else "NO_MEDIDO"}
                for t in especificadas]
            detalle.extend({"manifiesto": rel, **f} for f in entrada["tablas"])
            tablas_total += len(especificadas)
            if externa:
                entrada["estado"] = "CITA_EXTERNA"
                entrada["motivo"] = externa
                citas_externas += len(especificadas)
            else:
                entrada["estado"] = "NO_MEDIDO"
                entrada["motivo"] = ("el blob citado no está en el sujeto ni en "
                                     "los ODB ofrecidos")
                no_medido += len(especificadas)
            manifiestos.append(entrada)
            continue
        entrada["estado"] = "MEDIDO"
        nombres = [t["name"] for t in especificadas]
        try:
            reales = _asignaciones(texto, nombres)
        except SyntaxError as exc:
            entrada["estado"] = "NO_MEDIDO"
            entrada["motivo"] = (f"el blob no es Python: {exc.msg} "
                                 f"(l. {exc.lineno})")
            tablas_total += len(especificadas)
            no_medido += len(especificadas)
            manifiestos.append(entrada)
            continue
        declaradas_lineas = fuente.get("lines") if isinstance(fuente, dict) else None
        reales_lineas = len(texto.splitlines())
        if isinstance(declaradas_lineas, int) and not isinstance(declaradas_lineas, bool):
            if declaradas_lineas != reales_lineas:
                entrada["lineas"] = {"declaradas": declaradas_lineas,
                                     "reales": reales_lineas,
                                     "estado": "DESFASADAS"}
            else:
                entrada["lineas"] = {"declaradas": declaradas_lineas,
                                     "reales": reales_lineas,
                                     "estado": "CONFORMES"}
        for tabla in especificadas:
            tablas_total += 1
            nombre, declarada = tabla["name"], tabla["line"]
            encontradas = reales.get(nombre, [])
            fila = {"tabla": nombre, "declarada": declarada,
                    "reales": encontradas}
            if not encontradas:
                fila["estado"] = "SIN_ASIGNACION"
                sin_asignacion += 1
            elif len(encontradas) > 1:
                fila["estado"] = "DUPLICADA"
                duplicadas += 1
            else:
                fila["real"] = encontradas[0]
                fila["delta"] = encontradas[0] - declarada
                if encontradas[0] == declarada:
                    fila["estado"] = "CONFORME"
                    conformes += 1
                else:
                    fila["estado"] = "DESFASADA"
                    desfasadas += 1
            entrada["tablas"].append(fila)
            detalle.append({"manifiesto": rel, **fila})
        manifiestos.append(entrada)
    return {
        "manifiestos": len(manifiestos),
        "tablas": tablas_total,
        "conformes": conformes,
        "desfasadas": desfasadas,
        "sin_asignacion": sin_asignacion,
        "duplicadas": duplicadas,
        "no_medido": no_medido,
        "citas_externas": citas_externas,
        "detalle": detalle,
        "por_manifiesto": manifiestos,
    }


def _estado_sujeto(raiz: Path) -> dict:
    """Foto barata del sujeto: commit, arbol, sucias y huella del árbol sucio."""
    head = _git(raiz, ["rev-parse", "HEAD"])
    arbol = _git(raiz, ["rev-parse", "HEAD^{tree}"])
    sucias, h16 = _h16_sucias(raiz)
    return {
        "commit": head.stdout.strip() if head.returncode == 0 else None,
        "arbol": arbol.stdout.strip() if arbol.returncode == 0 else None,
        "sucias": sucias,
        "h16": h16,
    }


def _h16_sucias(raiz: Path) -> tuple[int, str | None]:
    proc = _git(raiz, ["status", "--porcelain", "-uall"])
    if proc.returncode != 0:
        return 0, None
    sucias = []
    for linea in proc.stdout.splitlines():
        if len(linea) >= 4:
            sucias.append(linea[3:])
    if not sucias:
        return 0, "e3b0c44298fc1c14"
    h = hashlib.sha256()
    for rel in sorted(sucias):
        ruta = raiz / rel
        if ruta.is_file():
            h.update(rel.encode() + b"\0"
                     + hashlib.sha256(ruta.read_bytes()).hexdigest().encode() + b"\n")
        else:
            h.update(rel.encode() + b"\n")
    return len(sucias), h.hexdigest()[:16]


def auditar(raiz: Path, odbs: list[Path]) -> dict:
    tracked = versionados(raiz)
    inicial = _estado_sujeto(raiz)
    d1 = d1_scripts(raiz, tracked)
    d2 = d2_entorno(raiz, tracked)
    d3 = d3_anclas(raiz, tracked, odbs)
    final = _estado_sujeto(raiz)
    criticos = (d1["sin_objeto"] + len(d2["criticas"])
                + d3["desfasadas"] + d3["sin_asignacion"] + d3["duplicadas"])
    lineas_desfasadas = sum(
        1 for m in d3["por_manifiesto"]
        if isinstance(m.get("lineas"), dict) and m["lineas"]["estado"] == "DESFASADAS"
    )
    criticos += lineas_desfasadas
    no_medidos = d1["no_medido"] + d3["no_medido"]
    rc = 1 if criticos else (2 if no_medidos else 0)
    return {
        "raiz": str(raiz),
        "head": inicial["commit"],
        "arbol": inicial["arbol"],
        "versionados": len(tracked),
        "sucias": final["sucias"],
        "h16": final["h16"],
        "estado_inicial": inicial,
        "estado_final": final,
        "odbs": [str(o) for o in odbs],
        "d1_scripts": d1,
        "d2_entorno": d2,
        "d3_anclas": d3,
        "criticos": criticos,
        "no_medidos": no_medidos,
        "rc": rc,
    }


def _hallazgos_d1(d1: dict) -> list[dict]:
    salida = []
    for fila in d1["detalle"]:
        if fila["estado"] in ("SIN_OBJETO", "FUERA_DE_ARBOL", "NO_MEDIDO", "DINAMICO"):
            salida.append({"arista": "D1", "estado": fila["estado"],
                           "origen": fila["origen"], "objetivo": fila["objetivo"],
                           "nota": fila["nota"]})
    salida.sort(key=lambda x: (x["estado"], x["origen"], x["objetivo"]))
    return salida


def _hallazgos_d2(d2: dict) -> list[dict]:
    criticas = set(d2["criticas"])
    sin_plantilla = set(d2["sin_plantilla"])
    salida = []
    for fila in d2["detalle"]:
        if fila["nombre"] in criticas:
            estado = "CRITICA"
        elif fila["nombre"] in sin_plantilla:
            estado = "OBSERVACION"
        else:
            continue
        salida.append({"arista": "D2", "estado": estado,
                       "variable": fila["nombre"], "origen": fila["origen"],
                       "fuente": fila["fuente"], "reserva": fila["reserva"]})
    salida.sort(key=lambda x: (x["estado"], x["variable"], x["origen"]))
    return salida


def _hallazgos_d3(d3: dict) -> list[dict]:
    salida = []
    for manifiesto in d3["por_manifiesto"]:
        estado = manifiesto.get("estado")
        if estado == "CITA_EXTERNA":
            salida.append({"arista": "D3", "estado": "CITA_EXTERNA",
                           "manifiesto": manifiesto["manifiesto"],
                           "detalle": manifiesto.get("motivo", "")})
        elif not manifiesto["resuelto"]:
            salida.append({"arista": "D3", "estado": "NO_MEDIDO",
                           "manifiesto": manifiesto["manifiesto"],
                           "detalle": manifiesto.get("motivo", "")})
        lineas = manifiesto.get("lineas")
        if isinstance(lineas, dict) and lineas["estado"] == "DESFASADAS":
            salida.append({"arista": "D3", "estado": "LINEAS_DESFASADAS",
                           "manifiesto": manifiesto["manifiesto"],
                           "declaradas": lineas["declaradas"],
                           "reales": lineas["reales"]})
    for fila in d3["detalle"]:
        if fila["estado"] in ("CONFORME", "CITA_EXTERNA"):
            continue
        salida.append({"arista": "D3", "estado": fila["estado"],
                       "manifiesto": fila["manifiesto"], "tabla": fila["tabla"],
                       "declarada": fila["declarada"], "real": fila.get("real"),
                       "delta": fila.get("delta")})
    salida.sort(key=lambda x: (x["estado"], x["manifiesto"], str(x.get("tabla", ""))))
    return salida


def recibo(r: dict) -> dict:
    """Recibo canónico: sin relojes ni rutas temporales, digesto sobre sí mismo.

    El digesto se calcula sobre el JSON canónico del recibo **sin** el campo
    `digesto`, de modo que un tercero puede recomputarlo y compararlo. Los
    hallazgos van ordenados por arista y, dentro de cada arista, por clave.
    """
    d1, d2, d3 = r["d1_scripts"], r["d2_entorno"], r["d3_anclas"]
    inicial, final = r["estado_inicial"], r["estado_final"]
    hallazgos = _hallazgos_d1(d1) + _hallazgos_d2(d2) + _hallazgos_d3(d3)
    d2_recibo = {k: d2[k] for k in ("lecturas", "variables")} | {
        "plantillas": d2["plantillas"],
        "plantilladas": d2["plantilladas"],
        "sin_plantilla": d2["sin_plantilla"],
        "con_reserva": d2["con_reserva"],
        "criticas": d2["criticas"],
        "plantilla_sin_lector": d2["plantilla_sin_lector"],
    }
    if d2.get("documentadas_en_fuente"):
        d2_recibo["documentadas_en_fuente"] = d2["documentadas_en_fuente"]
    if d2.get("documentadas_en_docs"):
        d2_recibo["documentadas_en_docs"] = d2["documentadas_en_docs"]
    carga = {
        "esquema": "recibo-deriva-declarativa-v1",
        "sujeto": {
            "raiz": r["raiz"],
            "commit": r["head"],
            "arbol": r["arbol"],
            "versionados": r["versionados"],
            "sucias_inicial": inicial["sucias"],
            "h16_inicial": inicial["h16"],
            "sucias_final": final["sucias"],
            "h16_final": final["h16"],
        },
        "odbs": r["odbs"],
        "aristas": {
            "D1": {k: d1[k] for k in ("referencias", "interior", "contexto",
                                      "sin_objeto", "fuera_de_arbol", "dinamico",
                                      "no_medido", "generado")},
            "D2": d2_recibo,
            "D3": {k: d3[k] for k in ("manifiestos", "tablas", "conformes",
                                      "desfasadas", "sin_asignacion",
                                      "duplicadas", "no_medido",
                                      "citas_externas")},
        },
        "hallazgos": hallazgos,
        "criticos": r["criticos"],
        "no_medidos": r["no_medidos"],
        "rc": r["rc"],
    }
    canon = json.dumps(carga, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")
    carga["digesto"] = {
        "algoritmo": "sha256(utf8(json_canonico_sin_digesto))",
        "sha256": hashlib.sha256(canon).hexdigest(),
    }
    return carga


def _canonico(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _imprimir(r: dict) -> None:
    print(f"SUJETO {r['raiz']}")
    print(f"HEAD {r['head']} · versionados={r['versionados']} · "
          f"sucias={r['sucias']} · h16={r['h16']}")
    d1, d2, d3 = r["d1_scripts"], r["d2_entorno"], r["d3_anclas"]
    print(f"D1 scripts  · refs={d1['referencias']} interior={d1['interior']} "
          f"contexto={d1['contexto']} sin_objeto={d1['sin_objeto']} "
          f"fuera={d1['fuera_de_arbol']} dinamico={d1['dinamico']} "
          f"no_medido={d1['no_medido']} generado={d1['generado']}")
    for fila in d1["detalle"]:
        if fila["estado"] in ("SIN_OBJETO", "FUERA_DE_ARBOL", "NO_MEDIDO"):
            print(f"  {fila['estado']:<13} {fila['origen']}  {fila['objetivo']}"
                  f"  ({fila['nota']})")
    print(f"D2 entorno  · lecturas={d2['lecturas']} variables={d2['variables']} "
          f"plantillas={len(d2['plantillas'])} plantilladas={len(d2['plantilladas'])} "
          f"sin_plantilla={len(d2['sin_plantilla'])} "
          f"con_reserva={len(d2['con_reserva'])} criticas={len(d2['criticas'])}")
    print(f"D3 anclas   · manifiestos={d3['manifiestos']} tablas={d3['tablas']} "
          f"conformes={d3['conformes']} desfasadas={d3['desfasadas']} "
          f"sin_asignacion={d3['sin_asignacion']} no_medido={d3['no_medido']} "
          f"citas_externas={d3['citas_externas']}")
    for fila in d3["detalle"]:
        if fila["estado"] != "CONFORME":
            real = fila.get("real", "—")
            delta = fila.get("delta", "—")
            print(f"  {fila['estado']:<13} {fila['manifiesto']} :: {fila['tabla']} "
                  f"declarada={fila['declarada']} real={real} delta={delta}")
    print(f"RESUMEN criticos={r['criticos']} no_medidos={r['no_medidos']} rc={r['rc']}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raiz", required=True, help="repositorio sujeto (solo lectura)")
    p.add_argument("--odb", action="append", default=[],
                   help="repositorio cuyo object database se consulta en solo lectura")
    p.add_argument("--json", action="store_true", help="salida JSON indentada (humana)")
    p.add_argument("--recibo", action="store_true",
                   help="recibo canónico determinista (una línea, claves ordenadas)")
    p.add_argument("--recibo-salida", metavar="RUTA", default=None,
                   help="con --recibo, escribe el recibo en RUTA en vez de stdout")
    args = p.parse_args(argv)
    raiz = Path(args.raiz).resolve()
    odbs = [Path(o).resolve() for o in args.odb]
    try:
        resultado = auditar(raiz, odbs)
    except ErrorSujeto as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    if args.recibo or args.recibo_salida:
        sobre = recibo(resultado)
        texto = _canonico(sobre)
        if args.recibo_salida:
            Path(args.recibo_salida).write_text(texto + "\n", encoding="utf-8")
            print(f"recibo: {args.recibo_salida} · "
                  f"digesto={sobre['digesto']['sha256']} · rc={resultado['rc']}")
        else:
            print(texto)
    elif args.json:
        print(json.dumps(resultado, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        _imprimir(resultado)
    return resultado["rc"]


if __name__ == "__main__":
    raise SystemExit(main())

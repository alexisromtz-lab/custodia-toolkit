#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Auditor portable de citas criptograficas (Modulo VII, pieza M7.3).

Taxonomia de 12 clases de 64 hex del Modulo VI mas el verificador de preimagen
de ids de fila de 16 hex. Stdlib pura, cero red, cero escrituras: corre en CI.

Un id de fila solo es citable si `sha256(preimagen_canonica)[:16]` coincide con
el token y la preimagen esta en la tabla: un id inventado no se distingue de uno
real por su forma, solo por su preimagen. Sin tabla o sin coincidencia: RC 1.

    auditor_citas_merkle.py --auditar-markdown RUTA [--tabla T.json]
                            [--raiz D]... [--resolucion D]...
    auditor_citas_merkle.py --self-test
RC: 0 limpio · 1 cita no sustentada o id no derivable · 20 argumentos.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sys
from pathlib import Path

RC_OK, RC_FALLA, RC_ARGS = 0, 1, 20
RUN_HEX = re.compile(r"[0-9a-f]{16,}")
FILA_ID = re.compile(r"\b[A-Z][A-Z0-9]*(?:\.[0-9]+)*[-.][FCH][0-9]+\b")
RUTA_LOCAL = re.compile(r"`((?:[A-Za-z0-9_.\-]+/)*[A-Za-z0-9_.\-]+"
                        r"\.(?:py|json|md|csv|yml|yaml|txt|sh|env))`")
ETIQ = {"cuerpo": re.compile(r"sha256_cuerpo|digest_cuerpo|cuerpo del certificado", re.I),
        "raiz": re.compile(r"merkle|\braiz\b|\braiz:|root", re.I),
        "historico": re.compile(r"^\s*[<>]|previa\s+declarada|\bantes\b|anterior", re.I),
        "efimero": re.compile(r"\bsalida\b|stdout|--self-test|comprobaciones|corrida"
                              r"|/tmp/|prediccion\s+declarada|huella|sello|compromiso"
                              r"|en\s+las\s+dos|previa\s+(declarada|recalculada)"
                              r"|digest[_ ]de[_ ]la[_ ]corrida", re.I)}
#: Precedencia de etiquetas de 64 hex: la primera que casa manda.
RAMAS_64 = (("historico", "HEX64_HISTORICO"), ("cuerpo", "HEX64_CUERPO_AUSENTE"),
            ("raiz", "HEX64_RAIZ_AUSENTE"), ("efimero", "HEX64_EFIMERO"))
FANTASMA = ("HEX64_FANTASMA", "HEX64_CUERPO_AUSENTE", "HEX64_RAIZ_AUSENTE")
CLAVES = {"cuerpos": ("sha256_cuerpo", "digest_cuerpo"),
          "raices": ("merkle_root_64hex", "merkle_root", "raiz")}


def sha256_bytes(datos):
    return hashlib.sha256(datos).hexdigest()


def canonico(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def id16_de_preimagen(preimagen):
    return sha256_bytes(preimagen.encode("utf-8"))[:16]


def iter_archivos(base):
    for raiz, dirs, ficheros in os.walk(str(base)):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git"))
        for f in sorted(ficheros):
            if f != ".DS_Store" and not f.endswith(".pyc"):
                yield Path(raiz) / f


def cargar_indice(raices, resolucion=()):
    """Digestos de archivo, de cuerpo y de raiz del universo de resolucion."""
    idx = {"archivos": {}, "cuerpos": {}, "raices": {}, "ext": {}, "nombres": {}}
    ajenas = {str(b) for b in resolucion}
    for base in sorted({str(b) for b in list(raices) + list(resolucion)}):
        if not Path(base).is_dir():
            continue
        for p in iter_archivos(base):
            try:
                datos = p.read_bytes()
            except OSError:
                continue
            d = sha256_bytes(datos)
            if base in ajenas:
                idx["ext"].setdefault(d, str(p))
                idx["nombres"].setdefault(p.name, []).append(str(p))
                continue
            idx["archivos"].setdefault(d, str(p))
            if p.suffix != ".json":
                continue
            try:
                obj = json.loads(datos.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            for destino, claves in CLAVES.items():
                for k in claves:
                    v = obj.get(k)
                    if isinstance(v, str) and len(v) == 64:
                        idx[destino].setdefault(v, str(p))
    for k in idx["nombres"]:
        idx["nombres"][k].sort()
    return idx


def resolver_externo(tok, linea, idx, resolucion):
    """RESUELVE / DIVERGE / AUSENTE para una cita con nombre de archivo ajeno."""
    if tok in idx["ext"]:
        return "RESUELVE"
    m = RUTA_LOCAL.search(linea)
    if not m:
        return "AUSENTE"
    escrito = m.group(1).rstrip("`'\" ")
    cands = [str(Path(b) / escrito) for b in resolucion if (Path(b) / escrito).is_file()]
    cands = cands or idx["nombres"].get(os.path.basename(escrito)) or []
    for c in cands:
        try:
            if sha256_bytes(Path(c).read_bytes()) == tok:
                return "RESUELVE"
        except OSError:
            continue
    return "DIVERGE" if cands else "AUSENTE"


def clase_de(tok, linea, filas, idx, resolucion, elipsis):
    """Clase de la cita, derivada del objeto y no del sintoma."""
    n = len(tok)
    if not any(ch in "abcdef" for ch in tok):
        return "NUMERICO_NO_CITA"
    if n == 64:
        for tabla, clase in (("archivos", "HEX64_ARCHIVO"), ("cuerpos", "HEX64_CUERPO"),
                             ("raices", "HEX64_RAIZ")):
            if tok in idx[tabla]:
                return clase
        for etiqueta, clase in RAMAS_64:
            if ETIQ[etiqueta].search(linea):
                return clase
        if RUTA_LOCAL.search(linea):
            estado = resolver_externo(tok, linea, idx, resolucion)
            if estado == "RESUELVE":
                return "HEX64_EXTERNO_RESUELVE"
            return "HEX64_EXTERNO_DIVERGE" if estado == "DIVERGE" else "HEX64_FANTASMA"
        return "HEX64_SIN_RESOLVER"
    if n == 40:
        return "HEX40_COMMIT"
    if elipsis:
        return "TRUNCADO_MARCADO"
    return "ID_DE_FILA" if (n == 16 and filas) else "ABREVIATURA_NO_MARCADA"


def corridas(texto):
    for m in RUN_HEX.finditer(texto):
        ini, tok = m.start(), m.group(0)[:64]
        fin = ini + len(tok)
        i = texto.rfind("\n", 0, ini) + 1
        f = texto.find("\n", fin)
        linea = texto[i:f if f != -1 else len(texto)]
        yield tok, linea, FILA_ID.findall(linea), texto[fin:fin + 3].startswith(("…", "..."))


def censo(texto, idx, tabla=None, resolucion=()):
    """Conteo por clase y hallazgos. `tabla` = {id16: preimagen canonica}."""
    tabla = tabla or {}
    conteo = {}
    out = {"fantasmas": [], "divergentes": [], "sin_resolver": [], "truncados": [],
           "id_no_derivable": []}
    for tok, linea, filas, elipsis in corridas(texto):
        cl = clase_de(tok, linea, filas, idx, resolucion, elipsis)
        conteo[cl] = conteo.get(cl, 0) + 1
        if cl in FANTASMA:
            out["fantasmas"].append(tok)
        elif cl == "HEX64_EXTERNO_DIVERGE":
            out["divergentes"].append(tok)
        elif cl == "HEX64_SIN_RESOLVER":
            out["sin_resolver"].append(tok)
        elif cl == "TRUNCADO_MARCADO":
            out["truncados"].append({"tok": tok, "n": len(tok)})
        elif cl == "ID_DE_FILA":
            pre = tabla.get(tok)
            if pre is None or id16_de_preimagen(pre) != tok:
                motivo = "SIN_PREIMAGEN" if pre is None else "PREIMAGEN_NO_COINCIDE"
                out["id_no_derivable"].append({"tok": tok, "filas": filas, "motivo": motivo})
    for k in ("fantasmas", "divergentes", "sin_resolver"):
        out[k] = sorted(set(out[k]))
    out["conteo"] = dict(sorted(conteo.items()))
    return out


def auditar_markdown(ruta, idx, tabla=None, resolucion=()):
    texto = Path(ruta).read_text(encoding="utf-8", errors="replace")
    r = censo(texto, idx, tabla, resolucion)
    r["ruta"] = str(ruta)
    r["limpio"] = not (r["fantasmas"] or r["divergentes"] or r["id_no_derivable"])
    return r


def _self_test():
    idx = {"archivos": {}, "cuerpos": {}, "raices": {}, "ext": {}, "nombres": {}}
    fila = {"id": "T1-F1", "tesis": "t", "esperado": "e", "obtenido": "o",
            "veredicto": "SEPARA"}
    pre = canonico(fila)
    bueno = id16_de_preimagen(pre)
    tabla = {bueno: pre}
    a = "a" * 64
    casos = (
        ("id16_derivable", "| T1-F1 | `%s` |" % bueno, "ID_DE_FILA", 1, 0),
        ("id16_inventado", "| T1-F1 | `0123456789abcdef` |", "ID_DE_FILA", 1, 1),
        ("commit_40", "commit " + "a" * 40, "HEX40_COMMIT", 1, 0),
        ("fantasma", "ver `x.py` con " + a, "HEX64_FANTASMA", 1, 0),
        ("sin_resolver", "desnudo " + a, "HEX64_SIN_RESOLVER", 1, 0),
        ("truncado", "`" + "b" * 20 + "…`", "TRUNCADO_MARCADO", 1, 0),
        ("efimero", "comprobaciones " + "c" * 64, "HEX64_EFIMERO", 1, 0),
        ("historico", "- previa declarada " + "d" * 64, "HEX64_HISTORICO", 1, 0),
        ("raiz_ausente", "raiz merkle " + "e" * 64, "HEX64_RAIZ_AUSENTE", 1, 0),
        ("abreviatura", "blob " + "f" * 20, "ABREVIATURA_NO_MARCADA", 1, 0),
        ("corrida_corta", "10.1145/3292500.3330701", None, 0, 0),
    )
    fallos = []
    for nombre, texto, clase, n, nd in casos:
        r = censo(texto, idx, tabla)
        ok = (r["conteo"].get(clase, 0) == n if clase else not r["conteo"])
        ok = ok and sum(r["conteo"].values()) == n and len(r["id_no_derivable"]) == nd
        sys.stdout.write("%-16s %s\n" % (nombre, "OK" if ok else "FALLA"))
        if not ok:
            fallos.append(nombre)
    sys.stdout.write("casos=%d fallos=%d\n" % (len(casos), len(fallos)))
    return RC_OK if not fallos else RC_FALLA


def main(argv=None):
    ap = argparse.ArgumentParser(description="Auditor portable de citas criptograficas.")
    ap.add_argument("--auditar-markdown")
    ap.add_argument("--tabla")
    ap.add_argument("--raiz", action="append", default=[])
    ap.add_argument("--resolucion", action="append", default=[])
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    if a.self_test:
        return _self_test()
    if not a.auditar_markdown:
        sys.stderr.write("uso: --auditar-markdown RUTA | --self-test\n")
        return RC_ARGS
    tabla = {}
    if a.tabla:
        crudo = json.loads(Path(a.tabla).read_text(encoding="utf-8"))
        tabla = crudo.get("tabla", crudo) if isinstance(crudo, dict) else {}
    r = auditar_markdown(a.auditar_markdown, cargar_indice(a.raiz, a.resolucion),
                         tabla, a.resolucion)
    claves = ("ruta", "conteo", "fantasmas", "divergentes", "id_no_derivable")
    sys.stdout.write(canonico({k: r[k] for k in claves}) + "\n")
    if r["id_no_derivable"]:
        sys.stdout.write("ID_FILA_NO_DERIVABLE\n")
        return RC_FALLA
    if not r["limpio"]:
        sys.stdout.write("CITA_NO_SUSTENTADA\n")
        return RC_FALLA
    return RC_OK


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Auditor portable de deficit: `mu - pi = externas + duplicados`, stdlib sola.

HUELLA-AUDITOR-DEFICIT-PORTABLE-20261201. Residuo cero cuando lector y medidor hablan del mismo
sujeto; discrepancia exacta cuando no. TRES VEREDICTOS: `0` residuo cero y frontera cerrada ·
`2` discrepancia o frontera abierta · `3` NO_MEDIDO, porque un objeto ausente no puede devolver
verde. Sin imports del repositorio ni de terceros.
"""
import csv
import hashlib
import json
import os
import sys

RC_OK = 0
RC_DISCREPANCIA = 2
RC_NO_MEDIDO = 3
RC_ARGUMENTOS = 20


def sha256_archivo(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def medir_csv(ruta):
    """Cuenta filas de datos y columnas reales, no las declaradas."""
    with open(ruta, "rb") as f:
        crudo = f.read()
    filas = list(csv.reader(crudo.decode("utf-8").splitlines()))
    if not filas:
        return {"filas": 0, "columnas": 0, "bytes": len(crudo), "sha256": sha256_archivo(ruta), "anchos": []}
    return {"filas": len(filas) - 1, "columnas": len(filas[0]), "bytes": len(crudo),
            "sha256": sha256_archivo(ruta), "anchos": sorted({len(f) for f in filas})}


def descomponer(mu_bruto, arcos_internos, externas, duplicados):
    """mu - pi = externas + duplicados; el residuo es lo que la identidad no explica."""
    pi = arcos_internos
    return {"mu_bruto": mu_bruto, "pi_arcos": pi, "externas": externas, "duplicados": duplicados,
            "izquierda": mu_bruto - pi, "derecha": externas + duplicados,
            "residuo": (mu_bruto - pi) - (externas + duplicados)}  # identidad, no definicion


def perfil(n, E):
    sal = [0] * n
    ent = [0] * n
    for a, b in E:
        sal[a] += 1
        ent[b] += 1
    return {"n": n, "arcos": len(E), "min_salida": min(sal) if n else 0,
            "sumideros": sum(1 for x in sal if x == 0), "fuentes": sum(1 for x in ent if x == 0)}


def alcanzables(n, E, s):
    A = [[] for _ in range(n)]
    for a, b in E:
        A[a].append(b)
    visto = [False] * n
    visto[s] = True
    pila = [s]
    while pila:
        u = pila.pop()
        for v in A[u]:
            if not visto[v]:
                visto[v] = True
                pila.append(v)
    return {i for i in range(n) if visto[i]}


def guarda_raiz(n, E, U, r0):
    """Frontera orientada de U y alcance desde la raiz declarada; cerrada = sin salidas."""
    sub = set(U)
    salida = [(a, b) for a, b in E if a in sub and b not in sub]
    entrada = [(a, b) for a, b in E if b in sub and a not in sub]
    alcance = len(alcanzables(n, E, r0) & sub) if n else 0
    return {"frontera_salida": len(salida), "frontera_entrada": len(entrada),
            "referencias_externas": len(set(b for _, b in salida)),
            "alcance_desde_raiz": alcance, "cerrada": not salida}


def auditar_manifiesto(objeto, declarado):
    if not os.path.isfile(objeto):
        return {"veredicto": "NO_MEDIDO", "rc": RC_NO_MEDIDO, "ruta_ausente": os.path.abspath(objeto)}
    if objeto.endswith(".csv"):
        medido = medir_csv(objeto)
    else:
        medido = {"bytes": os.path.getsize(objeto), "sha256": sha256_archivo(objeto)}
    discrepancias = [k for k in sorted(declarado) if medido.get(k) != declarado[k]]
    if medido.get("anchos") and len(medido["anchos"]) > 1:
        discrepancias.append("anchos_de_fila")
    return {"veredicto": "RESIDUO_CERO" if not discrepancias else "DESCRIPCION_DIVERGENTE",
            "rc": RC_OK if not discrepancias else RC_DISCREPANCIA,
            "medido": {k: medido[k] for k in ("filas", "columnas", "bytes", "sha256") if k in medido},
            "discrepancias": discrepancias, "campos_comparados": len(declarado)}


def auditar_grafo(n, E, U, r0, declarado):
    graduado = perfil(n, E)
    discrepadas = [k for k in sorted(declarado) if graduado.get(k) != declarado[k]]
    frontera = guarda_raiz(n, E, U, r0) if U is not None else {"cerrada": True}
    ok = not discrepadas and frontera["cerrada"]
    return {"veredicto": "RESIDUO_CERO" if ok else "GRAFO_DIVERGENTE",
            "rc": RC_OK if ok else RC_DISCREPANCIA, "perfil": graduado, "frontera": frontera,
            "discrepancias": discrepadas}


def auditar_json(ruta):
    with open(ruta, "r", encoding="utf-8") as f:
        spec = json.load(f)
    tipo = spec.get("tipo")
    if tipo == "manifiesto":
        return auditar_manifiesto(spec["objeto"], spec.get("declarado", {}))
    if tipo == "grafo":
        return auditar_grafo(int(spec["n"]), [tuple(a) for a in spec.get("arcos", [])],
                             spec.get("u"), int(spec.get("r0", 0)), spec.get("declarado", {}))
    return {"veredicto": "TIPO_DESCONOCIDO", "rc": RC_ARGUMENTOS}


def _self_test():
    """Cinco canarios: identidad, su negacion, frontera abierta, cerrada y ausencia."""
    fallos = []
    d = descomponer(1250, 211, 905, 134)
    if d["residuo"] != 0 or d["izquierda"] != d["derecha"]:
        fallos.append("identidad del entorno")
    if descomponer(1250, 211, 905, 133)["residuo"] != 1:
        fallos.append("negacion de la identidad")
    g = auditar_grafo(4, [(0, 1), (1, 2), (2, 0)], [0, 1], 0, {"n": 4, "arcos": 3})
    if g["rc"] != RC_DISCREPANCIA or g["frontera"]["cerrada"] or g["frontera"]["frontera_salida"] != 1:
        fallos.append("frontera abierta")
    gc = auditar_grafo(4, [(0, 1), (1, 2), (2, 0)], [0, 1, 2], 0, {"n": 4, "arcos": 3})
    if gc["rc"] != RC_OK:
        fallos.append("frontera cerrada no da verde")
    if auditar_manifiesto("/ningun/sitio/objeto.csv", {"filas": 1})["rc"] != RC_NO_MEDIDO:
        fallos.append("ausencia degradada a verde")
    print("AUDITOR DEFICIT · canarios %d/5 · %s" % (5 - len(fallos), "OK" if not fallos else fallos))
    return RC_OK if not fallos else 1


def main(argv):
    if len(argv) < 2:
        print("uso: auditor_deficit_grafo.py --self-test | --auditar-json <ruta>"); return RC_ARGUMENTOS
    if argv[1] == "--self-test":
        return _self_test()
    if argv[1] == "--auditar-json" and len(argv) == 3:
        if not os.path.isfile(argv[2]):
            print("NO_MEDIDO: spec inexistente %s" % os.path.abspath(argv[2]))
            return RC_NO_MEDIDO
        r = auditar_json(argv[2])
        print(json.dumps(r, indent=1, sort_keys=True))
        print("VEREDICTO: %s (RC %d)" % (r["veredicto"], r["rc"]))
        return r["rc"]
    print("argumentos: se esperaba --self-test o --auditar-json <ruta>"); return RC_ARGUMENTOS


if __name__ == "__main__":
    sys.exit(main(sys.argv))

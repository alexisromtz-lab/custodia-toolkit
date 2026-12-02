#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Auditor portable de capacidad 2D con diccionario de Apery exacto (Modulo V).

Por que existe. El oraculo de M3/M4 decide "cabe" o "cabe exacto" dentro de una
ventana, pero no dice POR QUE no cabe. El Modulo V anade un tercer modo,
`--apery`, que publica la estructura: la tabla de residuos minimos de Apery en
1D (capacidad), el numero de Frobenius, el conteo exacto de brechas, y el
diccionario de clases residuales del reticul~o en 2D con su grupo de clases
prohibidas. Con eso un tercero audita la capacidad de un catalogo ajeno sin
arrastrar los 50 KB del verificador formal.

Tres implementaciones distintas, y eso es el punto. La decision exacta de este
auditor es una recursion memoizada sobre celdas; la del verificador M5 es un DP
de bitsets; la del diccionario de Apery es algebra entera. Si las tres
discrepan, `verificador_rango4_apery_m5.py` lo dice: ninguna se certifica
contra una copia de si misma.

Aritmetica: `int` y `math.gcd`. Cero `float`, cero reloj, cero red.

Uso:
    python3 -B auditor_capacidad_2d_m5.py --self-test
    python3 -B auditor_capacidad_2d_m5.py --catalogo "2,1;3,2;5,3" --apery
    python3 -B auditor_capacidad_2d_m5.py --catalogo "2,1;3,2;5,3" \
        --objetivo "6,4" --semantica exacta
    python3 -B auditor_capacidad_2d_m5.py --catalogo "2,1;3,2;5,3" \
        --objetivo "6,4" --semantica dominancia

Salida canonica: JSON con claves ordenadas, enteros, cero float.
RC 0 = cabe y el testigo verifica · RC 2 = no cabe, motivo tipado ·
RC 20 = argumentos mal formados.
"""
import heapq
import json
import math
import sys

MOTIVO_CRUCE = "SIN_GENERADOR_QUE_QUEPA"
MOTIVO_SIN_DESCOMPOSICION = "SIN_DESCOMPOSICION"
MOTIVO_CONO = "FUERA_DE_CONO_PENDIENTES"
SEMANTICAS = ("dominancia", "exacta")


def canonico(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def parse_catalogo(texto):
    """"2,1;3,2" -> ((2,1),(3,2)). Rechaza vacio, no entero y no positivo."""
    if not isinstance(texto, str) or not texto.strip():
        raise ValueError("catalogo vacio")
    out = []
    for trozo in texto.split(";"):
        trozo = trozo.strip()
        if not trozo:
            raise ValueError("generador vacio en %r" % (texto,))
        partes = trozo.split(",")
        if len(partes) != 2:
            raise ValueError("generador %r no es 'c,w'" % (trozo,))
        try:
            c, q = int(partes[0]), int(partes[1])
        except ValueError:
            raise ValueError("generador %r no entero" % (trozo,))
        if c <= 0 or q <= 0:
            raise ValueError("generador %r no positivo" % (trozo,))
        out.append((c, q))
    return tuple(out)


def canonico_catalogo(vs):
    """El diccionario se define contra el par extremal: ordena por pendiente.

    Dos generadores sobre la misma recta son el mismo generador para el
    semigrupo; se conserva el primero y se declara el descarte.
    """
    unicos = []
    vistos = set()
    for c, q in vs:
        g = math.gcd(c, q)
        clave = (c // g, q // g)
        if clave in vistos:
            continue
        vistos.add(clave)
        unicos.append((c, q))
    return tuple(sorted(unicos, key=lambda v: (v[1] * v[0], v[0], v[1])))


def det(a, b):
    return a[0] * b[1] - a[1] * b[0]


def apery_1d(cs):
    """Residuos minimos de Apery por Dijkstra entero sobre Z/m.

    `w[r]` = menor representable congruente con `r` modulo `m = min(cs)`.
    Frobenius `F = max(w) - m` (None si gcd > 1: no acotado). Brechas: cuantos
    enteros positivos <= F no son representables (`s >= w[s % m]` decide).
    """
    m = min(cs)
    w = [None] * m
    dist = [None] * m
    dist[0] = 0
    cola = [(0, 0)]
    while cola:
        d, r = heapq.heappop(cola)
        if dist[r] is not None and d > dist[r]:
            continue
        for c in cs:
            nr = (r + c) % m
            nd = d + c
            if dist[nr] is None or nd < dist[nr]:
                dist[nr] = nd
                heapq.heappush(cola, (nd, nr))
    for r in range(m):
        w[r] = dist[r]
    if any(x is None for x in w):
        return {"m": m, "w": w, "F": None, "brechas": None,
                "acotado": False}
    F = max(w) - m
    brechas = sum(1 for s in range(1, F + 1) if s < w[s % m])
    return {"m": m, "w": w, "F": F, "brechas": brechas, "acotado": True}


def diccionario_2d(vs):
    """Clases residuales mod L(v1,v2) y su grupo de clases alcanzables.

    `D = |det(v1,v2)|`; la clase de un vector t es
    `(det(t,v2) mod D, det(v1,t) mod D)`, que identifica Z^2/L(v1,v2) con D
    clases (no con D^2: el mapa no es sobreyectivo cuando el par no es
    primitivo). El subgrupo H = <[v3],...,[vm]> se enumera por BFS.
    """
    (u, v) = vs[0], vs[1]
    D = det(u, v)
    if D < 0:
        u, v = v, u
        D = -D
    if D == 0:
        raise ValueError("el par extremal es degenerado (det = 0)")
    clases = []
    for w in vs[2:]:
        a, b = det(w, v), det(u, w)
        clases.append(((a % D, b % D), a, b))
    H = {(0, 0)}
    frente = [(0, 0)]
    while frente:
        x, y = frente.pop()
        for (a, b) in [(c[0][0], c[0][1]) for c in clases]:
            n = ((x + a) % D, (y + b) % D)
            if n not in H:
                H.add(n)
                frente.append(n)
    g3 = None
    if clases:
        a, b = clases[0][1], clases[0][2]
        g3 = math.gcd(D, math.gcd(a, b))
    return {"D": D, "par": [[u[0], u[1]], [v[0], v[1]]],
            "generadores": [[c[1], c[2]] for c in clases],
            "H": len(H), "prohibidas": D - len(H), "g3": g3}


def alcanzable_memo(vs, H, W, memo=None):
    if memo is None:
        memo = {}
    clave = (H, W)
    if clave in memo:
        return memo[clave]
    if H == 0 and W == 0:
        memo[clave] = True
        return True
    if H < 0 or W < 0:
        memo[clave] = False
        return False
    memo[clave] = False
    for c, q in vs:
        if c <= H and q <= W and alcanzable_memo(vs, H - c, W - q, memo):
            memo[clave] = True
            return True
    return False


def empacar_exacto(vs, H, W):
    return alcanzable_memo(vs, H, W, {})


def empacar_dominancia(vs, H, W):
    return any(c <= H and q <= W for c, q in vs)


def decidir(vs, H, W, semantica):
    if semantica == "dominancia":
        if empacar_dominancia(vs, H, W):
            return 0, {"modo": "dominancia", "cabe": True}
        return 2, {"modo": "dominancia", "cabe": False,
                   "motivo": MOTIVO_CRUCE}
    if not empacar_dominancia(vs, H, W):
        return 2, {"modo": "exacta", "cabe": False,
                   "motivo": MOTIVO_CRUCE}
    if empacar_exacto(vs, H, W):
        return 0, {"modo": "exacta", "cabe": True}
    return 2, {"modo": "exacta", "cabe": False,
               "motivo": MOTIVO_SIN_DESCOMPOSICION}


def descomponer(vs, H, W):
    """BFS con padres: devuelve las cuentas exactas o None.

    Independiente de la recursion memoizada de `alcanzable_memo`: aqui se
    camina hacia delante y se guarda el padre de cada celda, de modo que el
    testigo se RE-VERIFICA sumando, no se cree.
    """
    padre = {(0, 0): None}
    frente = [(0, 0)]
    while frente:
        h, q = frente.pop(0)
        if (h, q) == (H, W):
            cuentas = [0] * len(vs)
            actual = (h, q)
            while padre[actual] is not None:
                previo, i = padre[actual]
                cuentas[i] += 1
                actual = previo
            return cuentas
        for i, (c, w) in enumerate(vs):
            n = (h + c, q + w)
            if n[0] <= H and n[1] <= W and n not in padre:
                padre[n] = ((h, q), i)
                frente.append(n)
    return None


def _reverificar(vs, H, W, semantica, cuerpo):
    if semantica == "dominancia":
        hallados = [[c, q] for c, q in vs if c <= H and q <= W]
        cuerpo["testigo"] = hallados
        return bool(hallados) == bool(cuerpo["cabe"])
    if not cuerpo["cabe"]:
        return descomponer(vs, H, W) is None
    cuentas = descomponer(vs, H, W)
    if cuentas is None:
        return False
    if sum(k * v[0] for k, v in zip(cuentas, vs)) != H:
        return False
    if sum(k * v[1] for k, v in zip(cuentas, vs)) != W:
        return False
    cuerpo["testigo"] = [[k, list(v)] for k, v in zip(cuentas, vs) if k]
    return True


def construir_apery(texto):
    vs = canonico_catalogo(parse_catalogo(texto))
    if len(vs) < 2:
        raise ValueError("--apery exige al menos dos generadores")
    d = diccionario_2d(vs)
    a1 = apery_1d(tuple(c for c, _ in vs))
    return {"modo": "apery", "catalogo": [list(v) for v in vs],
            "diccionario_2d": d, "apery_1d_tiempo": a1,
            "apery_1d_recurso": apery_1d(tuple(q for _, q in vs))}


def cmd_apery(texto):
    doc = construir_apery(texto)
    print(canonico(doc))
    return 0


def cmd_objetivo(texto, objetivo, semantica):
    vs = canonico_catalogo(parse_catalogo(texto))
    partes = objetivo.split(",")
    if len(partes) != 2:
        raise ValueError("--objetivo no es 'H,W'")
    H, W = int(partes[0]), int(partes[1])
    if H < 0 or W < 0:
        raise ValueError("--objetivo no positivo")
    rc, cuerpo = decidir(vs, H, W, semantica)
    if not _reverificar(vs, H, W, semantica, cuerpo):
        print("RC 2: el testigo no re-verifica", file=sys.stderr)
        return 2
    print(canonico(cuerpo))
    return rc


def cmd_self_test():
    fallos = []
    # Sylvester: para (a,b) coprimos, F = ab-a-b y brechas = (a-1)(b-1)/2.
    for a in range(2, 15):
        for b in range(a + 1, 15):
            if math.gcd(a, b) != 1:
                continue
            r = apery_1d((a, b))
            if r["F"] != a * b - a - b:
                fallos.append(["sylvester_F", a, b, r["F"]])
            if r["brechas"] != (a - 1) * (b - 1) // 2:
                fallos.append(["sylvester_brechas", a, b, r["brechas"]])
    # No acotado si gcd > 1.
    if apery_1d((4, 6))["acotado"]:
        fallos.append(["gcd_mayor_1_deberia_ser_no_acotado"])
    # Diccionario: D - |H| prohibidas, y el par solo prohibe D-1.
    d = diccionario_2d(((2, 1), (3, 2)))
    if (d["D"], d["H"], d["prohibidas"]) != (1, 1, 0):
        fallos.append(["diccionario_par", d])
    d = diccionario_2d(((2, 2), (2, 4)))
    if d["D"] != 4 or d["prohibidas"] != d["D"] - 1:
        fallos.append(["diccionario_no_primitivo", d])
    # Decision exacta: (2,2) no es representable por (2,1),(3,2),(5,3).
    vs = ((2, 1), (3, 2), (5, 3))
    if empacar_exacto(vs, 2, 2):
        fallos.append(["exacto_2_2_deberia_fallar"])
    if not empacar_exacto(vs, 5, 3):
        fallos.append(["exacto_5_3_deberia_caber"])
    if empacar_exacto(vs, 4, 3):
        fallos.append(["exacto_4_3_no_deberia_caber"])
    # Obstruccion 2D: los dos marginales exactos y la esquina no alcanzable.
    mh = apery_1d((2, 3, 5))
    mw = apery_1d((1, 2, 3))
    if not (2 >= mh["w"][2 % mh["m"]] and 2 >= mw["w"][2 % mw["m"]]):
        fallos.append(["marginales_2_2_deberian_pasar", mh, mw])
    if empacar_exacto(vs, 2, 2):
        fallos.append(["esquina_2_2_alcanzable_inesperado"])
    rc, cuerpo = decidir(vs, 2, 2, "exacta")
    if rc != 2 or cuerpo["motivo"] != MOTIVO_SIN_DESCOMPOSICION:
        fallos.append(["rc_obstruccion", rc, cuerpo])
    print(canonico({"self_test": "auditor m5", "fallos": fallos,
                    "ok": not fallos}))
    return 0 if not fallos else 1


def main(argv):
    args = list(argv[1:])
    if not args:
        print(__doc__, file=sys.stderr)
        return 20
    orden = args[0]
    try:
        if orden == "--self-test":
            return cmd_self_test()
        if orden == "--apery":
            if len(args) != 2:
                print("RC 20: --apery requiere un catalogo", file=sys.stderr)
                return 20
            return cmd_apery(args[1])
        if orden == "--catalogo":
            if len(args) < 2:
                print("RC 20: --catalogo requiere un catalogo", file=sys.stderr)
                return 20
            resto = args[2:]
            if resto and resto[0] == "--apery":
                return cmd_apery(args[1])
            if resto and resto[0] == "--objetivo":
                if len(resto) < 2:
                    print('RC 20: --objetivo requiere "H,W"', file=sys.stderr)
                    return 20
                semantica = "dominancia"
                if len(resto) >= 3:
                    if resto[2] in SEMANTICAS:
                        semantica = resto[2]
                    elif resto[2].startswith("--semantica"):
                        semantica = resto[3] if len(resto) > 3 else ""
                        if len(resto) > 3 and resto[3] in SEMANTICAS:
                            semantica = resto[3]
                        else:
                            print("RC 20: --semantica debe ser %s"
                                  % (SEMANTICAS,), file=sys.stderr)
                            return 20
                    else:
                        print("RC 20: argumento sobrante %r" % (resto[2],),
                              file=sys.stderr)
                        return 20
                return cmd_objetivo(args[1], resto[1], semantica)
            print("RC 20: tras --catalogo hace falta --apery o --objetivo",
                  file=sys.stderr)
            return 20
    except ValueError as exc:
        print("RC 20: %s" % (exc,), file=sys.stderr)
        return 20
    print("RC 20: orden desconocida %r" % (orden,), file=sys.stderr)
    return 20


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Oraculo portable de capacidad 2D: "cabe algo" no es "cabe exacto".

Extraido del Modulo III para poder salir del arbol sin arrastrar 60 KB de
certificados. Implementacion **independiente** de la del verificador (aqui el
DP es de bitsets con reconstruccion por retroceso; alli es una matriz de
booleanos con tabla de padres), y por eso sirve como oraculo cruzado: si las
dos discrepan, `verificar_oraculo_m3.py` lo dice.

Dos semanticas, un solo nombre. `dominancia` pregunta si cabe ALGO dentro de la
ventana [0,H] x [0,W]; `exacta` pregunta si la ventana se llena EXACTAMENTE.
Todo `empaca` que no declare su semantica tiene dos referentes (Modulo III,
T2.11): 22630 instancias son factibles solo bajo dominancia.

Uso:
    python3 -B oraculo_capacidad_2d.py --empacar-2d H W "c1,w1;c2,w2;..."
    python3 -B oraculo_capacidad_2d.py --empacar-2d H W "..." --semantica exacta
    python3 -B oraculo_capacidad_2d.py --decidir H W "..."
    python3 -B oraculo_capacidad_2d.py --self-test

Salida canonica (JSON con claves ordenadas, enteros, cero float, cero reloj).
RC 0 = cabe y el testigo verifica · RC 2 = no cabe, con motivo tipado ·
RC 20 = argumentos mal formados. En `--decidir` y `--self-test` siempre RC 0.
"""
import json
import math
import sys

MOTIVO_CONO = "FUERA_DE_CONO_PENDIENTES"
MOTIVO_CRUCE = "SIN_GENERADOR_QUE_QUEPA"
MOTIVO_SIN_DESCOMPOSICION = "SIN_DESCOMPOSICION"
SEMANTICAS = ("dominancia", "exacta")


def canonico(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def parse_servicios(texto):
    """"2,5;5,1" -> ((2,5),(5,1)). Rechaza vacio, no entero y no positivo."""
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
            raise ValueError("generador %r tiene coordenadas no enteras" % (trozo,))
        if c <= 0 or q <= 0:
            raise ValueError("generador %r no es positivo" % (trozo,))
        out.append((c, q))
    return tuple(out)


# --- geometria: cono y par extremal, solo productos cruzados ---------------
def par_extremal(servicios):
    """(pendiente minima, pendiente maxima) por producto cruzado.

    pendiente i < pendiente j  <=>  w_i * c_j < w_j * c_i, sin dividir.
    """
    imin = imax = 0
    for i in range(1, len(servicios)):
        ci, qi = servicios[i]
        if qi * servicios[imin][0] < servicios[imin][1] * ci:
            imin = i
        if qi * servicios[imax][0] > servicios[imax][1] * ci:
            imax = i
    return imin, imax


def indice_reticulo(servicios):
    """D = |det| del par extremal; 0 si el catalogo es colineal."""
    if len(servicios) < 2:
        return 0
    imin, imax = par_extremal(servicios)
    u, v = servicios[imin], servicios[imax]
    return abs(u[0] * v[1] - u[1] * v[0])


def en_cono(servicios, H, W):
    """(H,W) en el cono cerrado que genera el catalogo, en enteros."""
    if len(servicios) == 1:
        c, q = servicios[0]
        return H * q == W * c
    imin, imax = par_extremal(servicios)
    u, v = servicios[imin], servicios[imax]
    return not (W * u[0] < H * u[1] or W * v[0] > H * v[1])


# --- nucleo exacto: DP de bitsets con retroceso -----------------------------
def dp_bitsets(servicios, H, W):
    """Filas alcanzables como enteros de bits: filas[t] tiene el bit u encendido.

    Un generador se puede reusar (semantica de semigrupo), y como t crece
    estrictamente el grafo es un DAG: basta recorrer t de 0 a H.
    """
    mascara = (1 << (W + 1)) - 1
    filas = [0] * (H + 1)
    filas[0] = 1
    for t in range(H + 1):
        fila = filas[t]
        if not fila:
            continue
        for c, q in servicios:
            nt = t + c
            if nt <= H and q <= W:
                nuevo = (fila << q) & mascara
                if nuevo:
                    filas[nt] |= nuevo
    return filas


def testigo_exacto(servicios, H, W):
    """Cuentas por generador que suman (H,W), o None. Reconstitucion por retroceso."""
    if H < 0 or W < 0:
        return None
    filas = dp_bitsets(servicios, H, W)
    if not (filas[H] >> W) & 1:
        return None
    cuenta = [0] * len(servicios)
    t, u = H, W
    while t or u:
        for j, (c, q) in enumerate(servicios):
            pt, pu = t - c, u - q
            if pt >= 0 and pu >= 0 and (filas[pt] >> pu) & 1:
                cuenta[j] += 1
                t, u = pt, pu
                break
        else:  # pragma: no cover - el DP garantiza que la cadena existe
            return None
    return tuple(cuenta)


def factible(servicios, H, W):
    """La decision exacta: existe testigo no trivial que suma (H,W)."""
    return testigo_valido(servicios, H, W, testigo_exacto(servicios, H, W))


def testigo_valido(servicios, H, W, cuenta):
    if cuenta is None or len(cuenta) != len(servicios):
        return False
    if any(x < 0 for x in cuenta):
        return False
    t = sum(x * servicios[j][0] for j, x in enumerate(cuenta))
    u = sum(x * servicios[j][1] for j, x in enumerate(cuenta))
    return (t, u) == (H, W) and sum(cuenta) > 0


# --- las dos semanticas ----------------------------------------------------
def empacar_exacto(servicios, H, W):
    cuenta = testigo_exacto(servicios, H, W)
    salida = {"semantica": "exacta", "ventana": [H, W],
              "servicios": [list(s) for s in servicios],
              "indice_reticulo": indice_reticulo(servicios) or None}
    if testigo_valido(servicios, H, W, cuenta):
        salida["empaca"] = True
        salida["testigo"] = list(cuenta)
        return salida
    salida["empaca"] = False
    salida["testigo"] = None
    salida["motivo"] = (MOTIVO_SIN_DESCOMPOSICION if en_cono(servicios, H, W)
                        else MOTIVO_CONO)
    return salida


def cabeza(servicios, H, W):
    """Primer generador que cabe entero; el testigo de dominancia."""
    for j, (c, q) in enumerate(servicios):
        if c <= H and q <= W:
            return j
    return None


def marginal_tiempo(servicios, H):
    return min(c for c, _ in servicios) <= H


def marginal_recurso(servicios, W):
    return min(q for _, q in servicios) <= W


def cruce(servicios, H, W):
    """Obstruccion de dominancia: marginal en ambos ejes y nada cabe entero."""
    return (marginal_tiempo(servicios, H) and marginal_recurso(servicios, W)
            and cabeza(servicios, H, W) is None)


def empacar_dominancia(servicios, H, W):
    j = cabeza(servicios, H, W)
    salida = {"semantica": "dominancia", "ventana": [H, W],
              "servicios": [list(s) for s in servicios],
              "empaca": j is not None, "testigo": None if j is None else [j],
              "marginal_tiempo": marginal_tiempo(servicios, H),
              "marginal_recurso": marginal_recurso(servicios, W),
              "cruce": cruce(servicios, H, W)}
    if j is None:
        salida["motivo"] = MOTIVO_CRUCE
    return salida


def decidir(servicios, H, W):
    exacto = empacar_exacto(servicios, H, W)
    dom = empacar_dominancia(servicios, H, W)
    return {"exacto": exacto["empaca"], "dominancia": dom["empaca"],
            "marginal_tiempo": dom["marginal_tiempo"],
            "marginal_recurso": dom["marginal_recurso"],
            "cruce": dom["cruce"], "testigo": exacto["testigo"],
            "motivo": exacto.get("motivo"), "ventana": [H, W],
            "servicios": [list(s) for s in servicios]}


# --- falsadores del propio oraculo -----------------------------------------
def fuerza_bruta(servicios, H, W):
    """Tercer oraculo, sin DP: enumera todas las cuentas con tope."""
    topes = [min(H // c, W // q) for c, q in servicios]

    def rec(j, t, u):
        if j == len(servicios):
            return (t, u) == (H, W)
        c, q = servicios[j]
        for x in range(topes[j] + 1):
            if t + x * c > H or u + x * q > W:
                break
            if rec(j + 1, t + x * c, u + x * q):
                return True
        return False

    return (H or W) != 0 and bool(rec(0, 0, 0))


def _familias():
    """Universo deterministico del self-test: pares con 1<=c,w<=4."""
    out = []
    for c1 in range(1, 5):
        for q1 in range(1, 5):
            for c2 in range(1, 5):
                for q2 in range(1, 5):
                    out.append(((c1, q1), (c2, q2)))
    return out


def construir():
    filas = []

    def fila(id_, ok, texto, datos=None):
        f = {"id": id_, "ok": bool(ok), "texto": texto}
        if datos is not None:
            f["datos"] = datos
        filas.append(f)

    # O1 -- el DP de bitsets contra fuerza bruta, celda por celda.
    celdas = 0
    fallos = []
    for servicios in _familias():
        for H in range(1, 7):
            for W in range(1, 7):
                celdas += 1
                a = factible(servicios, H, W)
                b = fuerza_bruta(servicios, H, W)
                if a != b:
                    fallos.append([list(map(list, servicios)), H, W, a, b])
    fila("O1", not fallos,
         "DP de bitsets contra fuerza bruta: %d celdas (256 catalogos x 36 "
         "ventanas), %d discrepancias" % (celdas, len(fallos)),
         {"celdas": celdas, "discrepancias": len(fallos),
          "primeras": fallos[:5]})

    # O2 -- exacto => dominancia (anidamiento estricto).
    viola = 0
    estricto = 0
    for servicios in _familias():
        for H in range(1, 7):
            for W in range(1, 7):
                ex = factible(servicios, H, W)
                do = cabeza(servicios, H, W) is not None
                if ex and not do:
                    viola += 1
                if do and not ex:
                    estricto += 1
    fila("O2", viola == 0,
         "exacto implica dominancia, y al reves NO: %d contraejemplos del "
         "anidamiento, %d celdas solo-dominancia" % (viola, estricto),
         {"contraejemplos": viola, "solo_dominancia": estricto})

    # O3 -- fuera de cono => infactible. El motivo tipado no miente.
    viola = 0
    fuera = 0
    for servicios in _familias():
        for H in range(1, 7):
            for W in range(1, 7):
                if not en_cono(servicios, H, W):
                    fuera += 1
                    if factible(servicios, H, W):
                        viola += 1
    fila("O3", viola == 0,
         "fuera del cono no hay testigo: %d celdas fuera, %d con testigo "
         "(debe ser 0)" % (fuera, viola), {"fuera": fuera, "con_testigo": viola})

    # O4 -- todo testigo publicado verifica al digito.
    n_t = 0
    malos = 0
    for servicios in _familias():
        for H in range(1, 7):
            for W in range(1, 7):
                r = empacar_exacto(servicios, H, W)
                if r["empaca"]:
                    n_t += 1
                    if not testigo_valido(servicios, H, W, tuple(r["testigo"])):
                        malos += 1
    fila("O4", malos == 0 and n_t > 0,
         "%d testigos publicados, %d que no suman el objetivo" % (n_t, malos),
         {"testigos": n_t, "invalidos": malos})

    # O5 -- el testigo del Modulo II: coprimo por pares y aun obstruccion.
    v = ((2, 5), (5, 1))
    r = empacar_dominancia(v, 4, 2)
    ex = empacar_exacto(v, 4, 2)
    coprimo = all(math.gcd(v[i][0], v[j][0]) == 1
                  and math.gcd(v[i][1], v[j][1]) == 1
                  for i in range(len(v)) for j in range(i + 1, len(v)))
    fila("O5", (not r["empaca"]) and r["cruce"] and coprimo and (not ex["empaca"]),
         "[(2,5),(5,1)] en [4,2]: coprimo por pares %s, cruce %s, dominancia "
         "empaca %s, exacta empaca %s" % (coprimo, r["cruce"], r["empaca"],
                                          ex["empaca"]),
         {"coprimo": coprimo, "cruce": r["cruce"], "motivo": r.get("motivo")})

    # O6 -- la refutacion es estructural: familia V_k para k=2..40.
    fallos = []
    for k in range(2, 41):
        vk = ((1, k), (k, 1))
        r = empacar_dominancia(vk, k - 1, k - 1)
        if r["empaca"] or not r["cruce"]:
            fallos.append(k)
        if math.gcd(1, k) != 1 or math.gcd(k, 1) != 1:
            fallos.append(k)
    fila("O6", not fallos,
         "familia V_k={(1,k),(k,1)} en (k-1,k-1): coprima y obstruida en los 39 "
         "valores k=2..40, %d fallos" % len(fallos), {"fallos": fallos[:5]})

    return {"esquema": "ORACULO_CAPACIDAD_2D/v1", "filas": filas,
            "resumen": {"filas": len(filas),
                        "rojas": [f["id"] for f in filas if not f["ok"]]}}


def _construir_con_determinismo():
    a = canonico(construir())
    b = canonico(construir())
    doc = construir()
    doc["resumen"]["determinista"] = (a == b)
    doc["filas"].append({"id": "O7", "ok": a == b and len(a) > 0,
                         "texto": "dos construcciones seguidas dan el mismo "
                         "JSON (%d bytes)" % len(a)})
    doc["resumen"]["filas"] = len(doc["filas"])
    doc["resumen"]["rojas"] = [f["id"] for f in doc["filas"] if not f["ok"]]
    return doc


def main(argv):
    args = list(argv[1:])
    if not args:
        print(__doc__, file=sys.stderr)
        return 20
    orden = args[0]

    if orden == "--self-test":
        doc = _construir_con_determinismo()
        print(canonico(doc))
        if doc["resumen"]["rojas"]:
            print("SELF-TEST ROJO: %d de %d filas"
                  % (len(doc["resumen"]["rojas"]), doc["resumen"]["filas"]),
                  file=sys.stderr)
            return 1
        print("SELF-TEST VERDE: %d filas" % doc["resumen"]["filas"],
              file=sys.stderr)
        return 0

    if orden == "--empacar-2d":
        if len(args) < 4:
            print('RC 20: --empacar-2d H W "c1,w1;c2,w2;..." '
                  '[--semantica dominancia|exacta]', file=sys.stderr)
            return 20
        try:
            H, W = int(args[1]), int(args[2])
        except ValueError:
            print("RC 20: H y W deben ser enteros", file=sys.stderr)
            return 20
        if H < 0 or W < 0:
            print("RC 20: H y W deben ser no negativos", file=sys.stderr)
            return 20
        semantica = "dominancia"
        if len(args) >= 6 and args[4] == "--semantica":
            semantica = args[5]
        elif len(args) > 4:
            print("RC 20: argumento sobrante %r" % (args[4],), file=sys.stderr)
            return 20
        if semantica not in SEMANTICAS:
            print("RC 20: --semantica debe ser dominancia o exacta",
                  file=sys.stderr)
            return 20
        try:
            servicios = parse_servicios(args[3])
        except ValueError as exc:
            print("RC 20: %s" % exc, file=sys.stderr)
            return 20
        salida = (empacar_dominancia(servicios, H, W) if semantica == "dominancia"
                  else empacar_exacto(servicios, H, W))
        print(canonico(salida))
        return 0 if salida["empaca"] else 2

    if orden == "--decidir":
        if len(args) < 4:
            print('RC 20: --decidir H W "c1,w1;c2,w2;..."', file=sys.stderr)
            return 20
        try:
            H, W = int(args[1]), int(args[2])
        except ValueError:
            print("RC 20: H y W deben ser enteros", file=sys.stderr)
            return 20
        try:
            servicios = parse_servicios(args[3])
        except ValueError as exc:
            print("RC 20: %s" % exc, file=sys.stderr)
            return 20
        print(canonico(decidir(servicios, H, W)))
        return 0

    print("RC 20: orden desconocida %r" % (orden,), file=sys.stderr)
    return 20


if __name__ == "__main__":
    sys.exit(main(sys.argv))

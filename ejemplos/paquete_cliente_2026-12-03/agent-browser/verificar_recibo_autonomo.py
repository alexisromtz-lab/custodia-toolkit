#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verificador autonomo de un paquete B2B de UN solo cliente.

Solo stdlib, sin red y sin acceso al sujeto original. Recalcula el digesto del
recibo, las leyes de agregacion, la frontera axiomatica declarada y el
manifiesto. No conoce ni necesita rutas, hashes ni recibos de otros repositorios.

Uso: python3 verificar_recibo_autonomo.py [DIR] [--self-test]
Codigos: 0 APTO, 1 NO_APTO, 2 INDETERMINADO, 3 el paquete no cierra.
"""
import hashlib
import json
import sys
from fractions import Fraction
from itertools import combinations
from math import factorial, gcd
from pathlib import Path

D = {0: "APTO", 1: "NO_APTO", 2: "INDETERMINADO"}
G = ("DICTAMEN_CLIENTE.md", "MANIFIESTO_SHA256.txt",
     "recibo_cliente.json", "verificar_recibo_autonomo.py")
ENTREGADOS = tuple(n for n in G if n != "MANIFIESTO_SHA256.txt")
ARISTAS = ("D", "A", "K")
SUPERFICIE_ARISTAS = ("D1", "D2", "D3", "A", "K")
UMBRAL_M = 32
UMBRAL_L = 128


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def ley(c, n):
    return 1 if c else (2 if n else 0)


def chk(e, c, m):
    if not c:
        e.append(m)


def hash_de(d):
    return (d.get("digesto") or {}).get("sha256")


def frac(n, d):
    if d <= 0:
        return "0/1"
    g = gcd(n, d)
    return "%d/%d" % (n // g, d // g)


def escala(n):
    return "S" if n < UMBRAL_M else ("M" if n < UMBRAL_L else "L")


def sup(c, e):
    """Recomputa la aritmetica de `superficie_frontera` desde sus enteros."""
    s = c.get("superficie_frontera") or {}
    dec, sos = s.get("declarada"), s.get("sostenida")
    brecha = s.get("brecha_delta_g")
    if not all(isinstance(x, int) and not isinstance(x, bool)
               for x in (dec, sos, brecha)):
        e.append("superficie: campos no enteros")
        return
    chk(e, dec >= 0 and sos >= 0, "superficie: negativos")
    chk(e, sos <= dec, "superficie: sostenida > declarada")
    chk(e, brecha == dec - sos, "superficie: brecha")
    chk(e, s.get("cobertura_frac") == frac(sos, dec), "superficie: cobertura")
    chk(e, s.get("escala_superficie") == escala(dec), "superficie: escala")
    fr = c.get("frontera") or {}
    esperado = len(fr.get("axiomas") or []) if fr.get("estado") == "declarada" else 0
    chk(e, s.get("frontera_declarada") == esperado,
        "superficie: frontera_declarada")
    por = s.get("por_arista") or {}
    chk(e, set(por) == set(SUPERFICIE_ARISTAS), "superficie: aristas")
    if set(por) == set(SUPERFICIE_ARISTAS):
        suma_d = suma_s = 0
        for k, f in por.items():
            fd, fs = f.get("declarada"), f.get("sostenida")
            ok = (isinstance(fd, int) and not isinstance(fd, bool)
                  and isinstance(fs, int) and not isinstance(fs, bool)
                  and 0 <= fs <= fd)
            chk(e, ok, "superficie/" + k + ": arista")
            if ok:
                suma_d += fd
                suma_s += fs
        chk(e, suma_d == dec, "superficie: suma declarada")
        chk(e, suma_s == sos, "superficie: suma sostenida")


def sella(d):
    v = hash_de(d)
    return (isinstance(v, str) and len(v) == 64
            and sha(canon({k: x for k, x in d.items() if k != "digesto"})) == v)


def portable(u):
    """`archivo:linea` relativo, sin rutas absolutas, `~` ni `$HOME`."""
    if not isinstance(u, str) or ":" not in u:
        return False
    archivo, _, linea = u.rpartition(":")
    if not archivo or not linea.isdigit() or int(linea) < 1:
        return False
    if archivo.startswith(("/", "~", "$")) or "\\" in archivo:
        return False
    if len(archivo) > 1 and archivo[1] == ":":
        return False
    return all(p not in ("", ".", "..") for p in archivo.split("/"))


def brecha(c, e):
    """Recomputa el desglose de ΔG y la lista de remediaciones portables."""
    s = c.get("superficie_frontera") or {}
    delta = s.get("brecha_delta_g")
    if not isinstance(delta, int) or isinstance(delta, bool):
        return
    cubos = c.get("desglose_brecha")
    rems = c.get("remediaciones")
    sin_ubi = c.get("remediaciones_no_ubicables")
    if not isinstance(cubos, list) or not isinstance(rems, list):
        e.append("brecha: desglose o remediaciones no es lista")
        return
    if not isinstance(sin_ubi, int) or isinstance(sin_ubi, bool) or sin_ubi < 0:
        e.append("brecha: no ubicables")
        return
    categorias = []
    total = 0
    for cubo in cubos:
        if not isinstance(cubo, dict) or set(cubo) != {"categoria", "unidades"}:
            e.append("brecha: cubo mal formado")
            continue
        cat, uni = cubo.get("categoria"), cubo.get("unidades")
        if not isinstance(cat, str) or not cat:
            e.append("brecha: categoria no portable")
            continue
        if not isinstance(uni, int) or isinstance(uni, bool) or uni <= 0:
            e.append("brecha: unidades no positivas")
            continue
        categorias.append(cat)
        total += uni
    chk(e, len(set(categorias)) == len(categorias), "brecha: categorias repetidas")
    chk(e, total == delta, "brecha: suma de cubos != delta G")
    chk(e, len(rems) + sin_ubi == delta, "brecha: remediaciones != delta G")
    claves = []
    for r in rems:
        if not isinstance(r, dict) or set(r) != {"ubicacion", "regla",
                                                 "accion_sugerida"}:
            e.append("brecha: remediacion mal formada")
            continue
        u, regla, accion = r.get("ubicacion"), r.get("regla"), r.get("accion_sugerida")
        chk(e, portable(u), "brecha: ubicacion no portable")
        chk(e, isinstance(regla, str) and regla in categorias,
            "brecha: regla sin cubo")
        chk(e, isinstance(accion, str) and bool(accion),
            "brecha: accion vacia")
        claves.append((u, regla, accion))
    chk(e, claves == sorted(claves), "brecha: remediaciones desordenadas")


def acop(c, e):
    """Verifica κ = ΔG(unión) − ΔG(doc) − ΔG(resto) y su partición."""
    ac = c.get("acoplamiento")
    if ac is None:
        return
    s = c.get("superficie_frontera") or {}
    claves = {"particion", "criterio", "ficheros", "delta_g_union",
              "delta_g_documentacion", "delta_g_resto", "kappa", "cruzadas"}
    if not isinstance(ac, dict) or set(ac) != claves:
        e.append("acoplamiento: bloque mal formado")
        return
    chk(e, ac.get("particion") == ["documentacion", "resto"],
        "acoplamiento: particion")
    fich = ac.get("ficheros")
    chk(e, isinstance(fich, dict) and set(fich) == {"documentacion", "resto"}
        and all(isinstance(v, int) and not isinstance(v, bool) and v >= 0
                for v in (fich or {}).values()),
        "acoplamiento: ficheros")
    uni = ac.get("delta_g_union")
    doc = ac.get("delta_g_documentacion")
    res = ac.get("delta_g_resto")
    kap = ac.get("kappa")
    cru = ac.get("cruzadas")
    if not all(isinstance(x, int) and not isinstance(x, bool)
               for x in (uni, doc, res, kap, cru)):
        e.append("acoplamiento: magnitudes no enteras")
        return
    chk(e, uni == s.get("brecha_delta_g"), "acoplamiento: union != ΔG")
    chk(e, kap == uni - doc - res, "acoplamiento: kappa no cierra")
    chk(e, cru == (-kap if kap < 0 else 0), "acoplamiento: cruzadas")
    chk(e, isinstance(ac.get("criterio"), str) and bool(ac.get("criterio")),
        "acoplamiento: criterio")


def _mobius_de(valores, clases):
    """Recalcula los coeficientes de Möbius desde la tabla declarada."""
    from itertools import combinations
    salida = {}
    for n in range(1, len(clases) + 1):
        for sub in combinations(clases, n):
            v = 0
            for m in range(n + 1):
                for t in combinations(sub, m):
                    v += (-1) ** (n - m) * valores.get("+".join(t), 0)
            salida["+".join(sub)] = v
    return salida


# --------------------------------------------------------------------------
# H24_2 · nucleolo, least core y criterio de Kohlberg
#
# El verificador no confia en el bloque declarado: rehace el *peeling* de
# Maschler-Peleg sobre la tabla `delta_g_subconjuntos` y exige que cada
# racional publicado coincida. Toda la aritmetica es `Fraction`; no se usa
# coma flotante. Las colecciones balanceadas solo dependen del numero de
# clases, de modo que se enumeran una vez por proceso.
# --------------------------------------------------------------------------

CRITERIO_NUCLEOLO = (
    "nu = centro lexicografico de los excesos e_x(S)=x(S)-c(S); "
    "peeling de Maschler-Peleg sobre el least core; "
    "epsilon* = min_x max_{S<N} e_x(S) por dual de colecciones balanceadas")
CRITERIO_KOHLBERG = (
    "D(eps) = {S : e_x(S) >= eps} contiene una coleccion "
    "balanceada para todo nivel de exceso")
CRITERIO_DIVERGENCIA = "l1 = suma_i |phi_i - nu_i|; l1 >= 0 siempre"

_NK_INVERSAS = {}
_NK_MINIMAS = {}
_NK_PEELING = {}


def _nk_rat(v):
    return {"num": v.numerator, "den": v.denominator,
            "texto": "%d/%d" % (v.numerator, v.denominator)}


def _nk_inversa(A):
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


def _nk_sistema(A, b):
    clave = tuple(tuple(fila) for fila in A)
    if clave not in _NK_INVERSAS:
        _NK_INVERSAS[clave] = _nk_inversa(A)
    inv = _NK_INVERSAS[clave]
    if inv is None:
        return None
    n = len(b)
    return [sum((inv[i][j] * b[j] for j in range(n)), Fraction(0))
            for i in range(n)]


def _nk_unico(A, b):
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


def _nk_subs(clases):
    return [tuple(s) for n in range(1, len(clases) + 1)
            for s in combinations(clases, n)]


def _nk_minimas(clases):
    clave = tuple(sorted(clases))
    if clave in _NK_MINIMAS:
        return _NK_MINIMAS[clave]
    n = len(clave)
    pot = _nk_subs(clave)
    salida = []
    for k in range(1, n + 1):
        for sup in combinations(pot, k):
            A = [[1 if c in s else 0 for s in sup] for c in clave]
            sol = _nk_unico(A, [1] * n)
            if sol is None or not all(v > 0 for v in sol):
                continue
            total = sum(sol, Fraction(0))
            salida.append(tuple((s, v / total) for s, v in zip(sup, sol)))
    soportes = [frozenset(s for s, _ in b) for b in salida]
    keep = [b for i, b in enumerate(salida)
            if not any(i != j and soportes[j] < soportes[i]
                       for j in range(len(salida)))]
    _NK_MINIMAS[clave] = tuple(keep)
    return _NK_MINIMAS[clave]


def _nk_eps(g, clases):
    clases = tuple(sorted(clases))
    total = frozenset({clases})
    mejor = None
    for b in _nk_minimas(clases):
        if frozenset(s for s, _ in b) == total:
            continue
        lam = sum((w for s, w in b if clases[0] in s), Fraction(0))
        obj = lam * g(clases) - sum((w * g(s) for s, w in b), Fraction(0))
        if mejor is None or obj > mejor:
            mejor = obj
    return mejor


def _nk_indices(clases):
    return {s: tuple(i for i, c in enumerate(clases) if c in s)
            for s in _nk_subs(clases)}


def _nk_fila(sub, indices, n):
    fila = [0] * n
    for i in indices[sub]:
        fila[i] = 1
    return fila


def _nk_exceso(x, indices, g, sub):
    return sum((x[i] for i in indices[sub]), Fraction(0)) - g(sub)


def _nk_rango(A):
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


def _nk_peeling(g, clases):
    clases = tuple(sorted(clases))
    firma = (clases, tuple(g(s) for s in _nk_subs(clases)))
    if firma in _NK_PEELING:
        return _NK_PEELING[firma]
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("nucleolo requiere entre dos y cinco clases")
    pot = _nk_subs(clases)
    indices = _nk_indices(clases)
    fijas = []
    congeladas = set()
    niveles = []
    x = None
    for _ronda in range(2 * n + 4):
        R = [s for s in pot if s != clases and s not in congeladas]
        f = len(fijas)
        if not niveles:
            eps = _nk_eps(g, clases)
        else:
            d = n - f
            mejor = None
            for combo in combinations(R, d):
                A = [[1] * n + [0]]
                bvec = [g(clases)]
                for s, ee in fijas:
                    A.append(_nk_fila(s, indices, n) + [0])
                    bvec.append(g(s) + ee)
                for s in combo:
                    A.append(_nk_fila(s, indices, n) + [-1])
                    bvec.append(g(s))
                sol = _nk_sistema(A, bvec)
                if sol is None:
                    continue
                xx, e2 = sol[:n], sol[n]
                if all(_nk_exceso(xx, indices, g, s) <= e2 for s in R):
                    if mejor is None or e2 < mejor[1]:
                        mejor = (xx, e2)
            if mejor is None:
                raise ValueError("nucleolo: sin nivel factible")
            eps = mejor[1]
        m = n - 1 - f
        verts = []
        if m == 0:
            A = [[1] * n]
            bvec = [g(clases)]
            for s, ee in fijas:
                A.append(_nk_fila(s, indices, n))
                bvec.append(g(s) + ee)
            sol = _nk_sistema(A, bvec)
            if sol is not None:
                verts.append(sol)
        else:
            for combo in combinations(R, m):
                A = [[1] * n]
                bvec = [g(clases)]
                for s, ee in fijas:
                    A.append(_nk_fila(s, indices, n))
                    bvec.append(g(s) + ee)
                for s in combo:
                    A.append(_nk_fila(s, indices, n))
                    bvec.append(g(s) + eps)
                sol = _nk_sistema(A, bvec)
                if sol is None:
                    continue
                if all(_nk_exceso(sol, indices, g, s) <= eps for s in R):
                    verts.append(sol)
        if not verts:
            raise ValueError("nucleolo: least core sin vertices")
        E = tuple(s for s in R
                  if all(_nk_exceso(v, indices, g, s) == eps for v in verts))
        x = verts[0]
        A = [[1] * n]
        for s, _e in fijas:
            A.append(_nk_fila(s, indices, n))
        rango = _nk_rango(A)
        for s in E:
            fila = _nk_fila(s, indices, n)
            r2 = _nk_rango(A + [fila])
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
    _NK_PEELING[firma] = (x, niveles)
    return _NK_PEELING[firma]


def _nk_bloque(x, niveles, clases, delta_union):
    suma = sum(x, Fraction(0))
    return {
        "metodo": "nucleolo-peeling-v1",
        "clases": list(clases),
        "criterio": CRITERIO_NUCLEOLO,
        "valores": [{"clase": c, **_nk_rat(x[i])}
                    for i, c in enumerate(clases)],
        "suma": _nk_rat(suma),
        "delta_g_union": delta_union,
        "cierra": suma == delta_union,
        "rondas": len(niveles),
        "niveles": [{"nivel": _nk_rat(eps),
                     "coaliciones": [list(s) for s in E]}
                    for eps, E in niveles],
    }


def _nk_kohlberg(g, x, clases):
    clases = tuple(sorted(clases))
    indices = _nk_indices(clases)
    pot = _nk_subs(clases)
    excesos = {s: _nk_exceso(x, indices, g, s) for s in pot}
    minimas = _nk_minimas(clases)
    registro = []
    for eps in sorted(set(excesos.values()), reverse=True):
        D = {s for s in pot if excesos[s] >= eps}
        testigo = None
        for b in minimas:
            if all(s in D for s, _w in b):
                testigo = b
                break
        registro.append({
            "nivel": _nk_rat(eps),
            "coaliciones": len(D),
            "balanceada": testigo is not None,
            "coleccion": [] if testigo is None else [
                {"subconjunto": list(s), "peso": _nk_rat(w)}
                for s, w in testigo],
        })
    return {
        "criterio": CRITERIO_KOHLBERG,
        "niveles": registro,
        "medidos": len(registro),
        "verificado": all(n["balanceada"] for n in registro),
    }


def _nk_divergencia(phi, x, clases):
    clases = tuple(sorted(clases))
    partes = []
    total = Fraction(0)
    for i, c in enumerate(clases):
        d = abs(phi[c] - x[i])
        total += d
        partes.append({"clase": c, "valor": _nk_rat(d)})
    return {
        "criterio": CRITERIO_DIVERGENCIA,
        "por_clase": partes,
        "l1": _nk_rat(total),
        "no_negativa": total >= 0,
    }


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


def _nk_vertices(g, clases):
    """Vertices exactos del least core por interseccion de hiperplanos."""
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("vertices requiere entre dos y cinco clases")
    eps = _nk_eps(g, clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    vertices = []
    vistos = set()
    for combo in combinations(propias, n - 1):
        A = [[1] * n]
        b = [g(clases)]
        for s in combo:
            A.append(_nk_fila(s, indices, n))
            b.append(g(s) + eps)
        sol = _nk_sistema(A, b)
        if sol is None:
            continue
        if any(_nk_exceso(sol, indices, g, s) > eps for s in propias):
            continue
        clave = tuple(sol)
        if clave in vistos:
            continue
        vistos.add(clave)
        vertices.append(sol)
    if not vertices:
        raise ValueError("least core sin vertices")
    return eps, vertices


def _nk_bloque_vertices(eps, vertices, clases, delta_union):
    filas = []
    for v in vertices:
        suma = sum(v, Fraction(0))
        filas.append({
            "valores": [_nk_rat(x) for x in v],
            "suma": _nk_rat(suma),
            "eficiente": suma == delta_union,
        })
    return {
        "metodo": "interseccion-hiperplanos-v1",
        "criterio": CRITERIO_VERTICES,
        "clases": list(clases),
        "epsilon_least_core": _nk_rat(eps),
        "delta_g_union": delta_union,
        "numero": len(filas),
        "vertices": filas,
        "todos_eficientes": all(f["eficiente"] for f in filas),
    }


def _nk_bloque_intervalos(vertices, clases, x_nu):
    filas = []
    for i, c in enumerate(clases):
        valores = [v[i] for v in vertices]
        minimo, maximo = min(valores), max(valores)
        filas.append({
            "clase": c,
            "minimo": _nk_rat(minimo),
            "maximo": _nk_rat(maximo),
            "amplitud": _nk_rat(maximo - minimo),
            "contiene_nucleolo": minimo <= x_nu[i] <= maximo,
        })
    return {
        "criterio": CRITERIO_INTERVALOS,
        "clases": list(clases),
        "vertices": len(vertices),
        "intervalos": filas,
        "nucleolo_dentro": all(f["contiene_nucleolo"] for f in filas),
    }


def _nk_tau(g, clases):
    """Valor tau de Tijs exacto, con bandera `definido`."""
    clases = tuple(sorted(clases))
    if len(clases) < 2:
        raise ValueError("tau requiere al menos dos clases")
    total = g(clases)
    superior = {}
    for c in clases:
        resto = tuple(x for x in clases if x != c)
        superior[c] = total - g(resto)
    inferior = {}
    for c in clases:
        inferior[c] = max(
            g(s) - sum((superior[j] for j in s if j != c), Fraction(0))
            for s in _nk_subs(clases) if c in s)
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
        "vector_superior": [{"clase": c, "valor": _nk_rat(superior[c])}
                            for c in clases],
        "vector_inferior": [{"clase": c, "valor": _nk_rat(inferior[c])}
                            for c in clases],
        "suma_superior": _nk_rat(suma_sup),
        "suma_inferior": _nk_rat(suma_inf),
        "lambda": _nk_rat(lam),
        "valores": [{"clase": c, "valor": _nk_rat(valores[i])}
                    for i, c in enumerate(clases)],
        "eficiente": eficiente,
        "definido": definido,
    }


def nucleolo_k(ak, g, clases, phi, e):
    """Rehace el nucleolo y exige que los bloques geometricos coincidan."""
    n = len(clases)
    nombres = ("nucleolo", "epsilon_least_core", "kohlberg",
               "divergencia_shapley_nucleolo", "nucleo_vertices",
               "intervalos_nucleo", "valor_tau")
    if n > 5:
        chk(e, all(ak.get(k) is None for k in nombres),
            "nucleolo: bloque inesperado")
        return
    if any(not isinstance(ak.get(k), dict) for k in nombres):
        e.append("nucleolo: bloques ausentes")
        return
    x, niveles = _nk_peeling(g, clases)
    if ak.get("nucleolo") != _nk_bloque(x, niveles, clases, g(clases)):
        e.append("nucleolo: bloque no coincide")
    if ak.get("epsilon_least_core") != _nk_rat(_nk_eps(g, clases)):
        e.append("epsilon_least_core: no coincide")
    if ak.get("kohlberg") != _nk_kohlberg(g, x, clases):
        e.append("kohlberg: no coincide")
    if ak.get("divergencia_shapley_nucleolo") != _nk_divergencia(
            phi, x, clases):
        e.append("divergencia_shapley_nucleolo: no coincide")
    eps, vertices = _nk_vertices(g, clases)
    if ak.get("nucleo_vertices") != _nk_bloque_vertices(
            eps, vertices, clases, g(clases)):
        e.append("nucleo_vertices: no coincide")
    if ak.get("intervalos_nucleo") != _nk_bloque_intervalos(
            vertices, clases, x):
        e.append("intervalos_nucleo: no coincide")
    if ak.get("valor_tau") != _nk_tau(g, clases):
        e.append("valor_tau: no coincide")


def acop_k(c, e):
    """Verifica el bloque k-ario: tabla, Möbius exacto e identidad."""
    ak = c.get("acoplamiento_k")
    if ak is None:
        return
    s = c.get("superficie_frontera") or {}
    claves = {"clases", "criterio", "ficheros", "delta_g_subconjuntos",
              "delta_g_union", "pares", "mobius",
              "sinergia_orden_superior", "kappa_total", "identidad",
              "reparto", "nucleo", "submodularidad"}
    if not isinstance(ak, dict):
        e.append("acoplamiento_k: bloque mal formado")
        return
    clases = ak.get("clases")
    if (not isinstance(clases, list) or not (2 <= len(clases) <= 8)
            or not all(isinstance(x, str) and x for x in clases)
            or len(set(clases)) != len(clases)):
        e.append("acoplamiento_k: clases")
        return
    chk(e, clases == sorted(clases), "acoplamiento_k: orden de clases")
    extra = {"nucleolo", "epsilon_least_core", "kohlberg",
             "divergencia_shapley_nucleolo", "nucleo_vertices",
             "intervalos_nucleo", "valor_tau"}
    chk(e, set(ak) == claves | (extra if len(clases) <= 5 else set()),
        "acoplamiento_k: claves")
    from itertools import combinations
    subs = ["+".join(sub) for n in range(1, len(clases) + 1)
            for sub in combinations(clases, n)]
    g = ak.get("delta_g_subconjuntos")
    if (not isinstance(g, dict) or set(g) != set(subs)
            or not all(isinstance(v, int) and not isinstance(v, bool)
                       for v in g.values())):
        e.append("acoplamiento_k: tabla de subconjuntos")
        return
    fich = ak.get("ficheros")
    chk(e, isinstance(fich, dict) and set(fich) == set(subs)
        and all(isinstance(v, int) and not isinstance(v, bool) and v >= 0
                for v in (fich or {}).values()),
        "acoplamiento_k: ficheros")
    union = "+".join(clases)
    chk(e, ak.get("delta_g_union") == g.get(union)
        and ak.get("delta_g_union") == s.get("brecha_delta_g"),
        "acoplamiento_k: union")
    mob = _mobius_de(g, clases)
    declarado = ak.get("mobius")
    if not isinstance(declarado, list):
        e.append("acoplamiento_k: mobius")
        return
    por_clave = {}
    for fila in declarado:
        if (not isinstance(fila, dict)
                or set(fila) != {"clases", "orden", "valor"}
                or not isinstance(fila.get("clases"), list)
                or not all(isinstance(x, str) for x in fila["clases"])
                or not isinstance(fila.get("valor"), int)
                or isinstance(fila.get("valor"), bool)
                or fila.get("orden") != len(fila["clases"])):
            e.append("acoplamiento_k: fila mobius")
            return
        por_clave["+".join(fila["clases"])] = fila["valor"]
    esperadas = {k for k in subs if "+" in k}
    chk(e, set(por_clave) == esperadas, "acoplamiento_k: cobertura mobius")
    for k in esperadas:
        chk(e, por_clave.get(k) == mob[k], "acoplamiento_k: mobius " + k)
    sinergia = sum(v for k, v in mob.items() if "+" in k and
                   k.count("+") >= 2)
    kappa_tot = sum(v for k, v in mob.items() if "+" in k)
    chk(e, ak.get("sinergia_orden_superior") == sinergia,
        "acoplamiento_k: sinergia")
    chk(e, ak.get("kappa_total") == kappa_tot, "acoplamiento_k: kappa_total")
    pares = ak.get("pares")
    if not isinstance(pares, list):
        e.append("acoplamiento_k: pares")
        return
    vistos = []
    for p in pares:
        if (not isinstance(p, dict)
                or set(p) != {"clase_a", "clase_b", "delta_g_union",
                              "delta_g_a", "delta_g_b", "kappa"}):
            e.append("acoplamiento_k: par mal formado")
            continue
        a, b = p["clase_a"], p["clase_b"]
        if a not in clases or b not in clases or a == b:
            e.append("acoplamiento_k: par fuera de clases")
            continue
        clave = "+".join(sorted((a, b)))
        vistos.append(clave)
        chk(e, p["delta_g_union"] == g.get(clave),
            "acoplamiento_k: par union " + clave)
        chk(e, p["delta_g_a"] == g.get(a) and p["delta_g_b"] == g.get(b),
            "acoplamiento_k: par partes " + clave)
        chk(e, p["kappa"] == mob[clave], "acoplamiento_k: par kappa " + clave)
    esperados_pares = {"+".join(sorted(sb)) for sb in combinations(clases, 2)}
    chk(e, len(vistos) == len(set(vistos))
        and set(vistos) == esperados_pares,
        "acoplamiento_k: cobertura de pares")
    idt = ak.get("identidad")
    if not isinstance(idt, dict):
        e.append("acoplamiento_k: identidad")
        return
    chk(e, set(idt) == {"suma_componentes", "delta_g_union", "cierra"},
        "acoplamiento_k: identidad claves")
    total = sum(mob.values())
    chk(e, idt.get("suma_componentes") == total,
        "acoplamiento_k: suma de componentes")
    chk(e, idt.get("delta_g_union") == g.get(union),
        "acoplamiento_k: identidad union")
    chk(e, idt.get("cierra") is (total == g.get(union)),
        "acoplamiento_k: identidad cierra")
    reparto_k(ak, g, clases, e)


def _rat(v, e, et):
    """Valida un racional canónico `{num,den,texto}` y lo devuelve exacto."""
    if (not isinstance(v, dict) or set(v) != {"num", "den", "texto"}
            or not isinstance(v.get("num"), int) or isinstance(v.get("num"), bool)
            or not isinstance(v.get("den"), int) or isinstance(v.get("den"), bool)
            or v["den"] <= 0 or gcd(v["num"], v["den"]) != 1
            or v.get("texto") != "%d/%d" % (v["num"], v["den"])):
        e.append(et + ": racional mal formado")
        return None
    return Fraction(v["num"], v["den"])


def _pot(clases):
    return [tuple(s) for n in range(len(clases) + 1)
            for s in combinations(clases, n)]


def reparto_k(ak, g, clases, e):
    """Verifica el reparto de Shapley, el núcleo y el defecto submodular.

    Recalcula φ por dos vías independientes —diferencias marginales y
    `φ_i = Σ_{S∋i} m(S)/|S|`— y exige que ambas coincidan con lo declarado.
    Después recompone el exceso máximo sobre todas las coaliciones y el defecto
    `c(A∪B)+c(A∩B)-c(A)-c(B)`, comprobando que cada testigo alcanza el valor
    publicado. Todo con `Fraction`; no se evalúa ninguna coma flotante.
    """
    rep = ak.get("reparto")
    nu = ak.get("nucleo")
    su = ak.get("submodularidad")
    if (not isinstance(rep, dict) or not isinstance(nu, dict)
            or not isinstance(su, dict)):
        e.append("reparto: bloques ausentes")
        return
    if (set(rep) != {"metodo", "clases", "criterio", "valores", "suma",
                     "delta_g_union", "cierra", "identidad_mobius"}
            or set(nu) != {"criterio", "exceso_max", "testigo", "pertenece"}
            or set(su) != {"criterio", "defecto", "testigo_a", "testigo_b",
                           "defecto_segundo_orden", "testigo_segundo_orden",
                           "submodular", "equivalencia_segundo_orden"}):
        e.append("reparto: claves")
        return
    if (rep.get("metodo") != "shapley-deficit-v1"
            or rep.get("clases") != clases):
        e.append("reparto: metodo o clases")
        return
    gv = lambda s: g.get("+".join(sorted(s)), 0)  # noqa: E731
    k = len(clases)
    phi = {}
    for i in clases:
        resto = [c for c in clases if c != i]
        total = Fraction(0)
        for n in range(k):
            w = Fraction(factorial(n) * factorial(k - n - 1), factorial(k))
            for sub in combinations(resto, n):
                total += w * (gv(set(sub) | {i}) - gv(sub))
        phi[i] = total
    mob = _mobius_de(g, clases)
    phi_m = {c: Fraction(0) for c in clases}
    for clave, valor in mob.items():
        partes = clave.split("+")
        for c in partes:
            phi_m[c] += Fraction(valor, len(partes))
    chk(e, phi == phi_m, "reparto: identidad mobius interna")
    valores = rep.get("valores")
    if (not isinstance(valores, list) or len(valores) != k
            or not all(isinstance(v, dict) and set(v) ==
                       {"clase", "num", "den", "texto"} for v in valores)
            or [v["clase"] for v in valores] != list(clases)):
        e.append("reparto: valores")
        return
    declarado = {}
    for v in valores:
        r = _rat({"num": v["num"], "den": v["den"], "texto": v["texto"]},
                 e, "reparto: valor " + str(v.get("clase")))
        if r is None:
            return
        declarado[v["clase"]] = r
    for c in clases:
        chk(e, declarado[c] == phi[c], "reparto: phi " + c)
    suma = sum(phi.values(), Fraction(0))
    r_suma = _rat(rep.get("suma"), e, "reparto: suma")
    if r_suma is None:
        return
    chk(e, r_suma == suma, "reparto: suma")
    chk(e, rep.get("delta_g_union") == gv(clases), "reparto: union")
    chk(e, rep.get("cierra") is (suma == gv(clases)), "reparto: cierra")
    chk(e, rep.get("identidad_mobius") is (phi == phi_m),
        "reparto: identidad_mobius")

    mejor = None
    for sub in _pot(clases):
        ex = sum((phi[c] for c in sub), Fraction(0)) - gv(sub)
        if mejor is None or ex > mejor:
            mejor = ex
    r_ex = _rat(nu.get("exceso_max"), e, "nucleo: exceso_max")
    if r_ex is None:
        return
    chk(e, r_ex == mejor, "nucleo: exceso_max")
    chk(e, nu.get("pertenece") is (mejor <= 0), "nucleo: pertenece")
    testigo = nu.get("testigo")
    if (not isinstance(testigo, list)
            or not all(isinstance(x, str) and x in clases for x in testigo)
            or len(set(testigo)) != len(testigo)):
        e.append("nucleo: testigo")
        return
    carga = sum((phi[c] for c in testigo), Fraction(0)) - gv(testigo)
    chk(e, carga == mejor, "nucleo: testigo no alcanza el exceso")

    def defecto(a, b):
        return gv(set(a) | set(b)) + gv(set(a) & set(b)) - gv(a) - gv(b)

    delta = None
    for a in _pot(clases):
        for b in _pot(clases):
            v = defecto(a, b)
            if delta is None or v > delta:
                delta = v
    chk(e, su.get("defecto") == delta, "submodularidad: defecto")
    chk(e, su.get("submodular") is (delta <= 0), "submodularidad: veredicto")
    for nombre, otro in (("testigo_a", "testigo_b"), ("testigo_b", "testigo_a")):
        w = su.get(nombre)
        if (not isinstance(w, list)
                or not all(isinstance(x, str) and x in clases for x in w)):
            e.append("submodularidad: " + nombre)
            return
    chk(e, defecto(su["testigo_a"], su["testigo_b"]) == delta,
        "submodularidad: testigo no alcanza el defecto")
    delta2 = None
    testigo2 = None
    for i, j in combinations(clases, 2):
        resto = [c for c in clases if c not in (i, j)]
        for n in range(len(resto) + 1):
            for sub in combinations(resto, n):
                r = tuple(sorted(sub))
                v = (gv(set(r) | {i, j}) + gv(r)
                     - gv(set(r) | {i}) - gv(set(r) | {j}))
                if delta2 is None or v > delta2:
                    delta2, testigo2 = v, (r, i, j)
    chk(e, su.get("defecto_segundo_orden") == delta2,
        "submodularidad: defecto segundo orden")
    w2 = su.get("testigo_segundo_orden")
    if (not isinstance(w2, dict) or set(w2) != {"r", "i", "j"}
            or not isinstance(w2.get("r"), list)
            or not all(isinstance(x, str) and x in clases for x in w2["r"])
            or w2.get("i") not in clases or w2.get("j") not in clases
            or w2.get("i") == w2.get("j")):
        e.append("submodularidad: testigo segundo orden")
        return
    r = tuple(sorted(w2["r"]))
    i, j = w2["i"], w2["j"]
    v2 = (gv(set(r) | {i, j}) + gv(r)
          - gv(set(r) | {i}) - gv(set(r) | {j}))
    chk(e, v2 == delta2, "submodularidad: testigo2 no alcanza")
    chk(e, su.get("equivalencia_segundo_orden") is ((delta <= 0) == (delta2 <= 0)),
        "submodularidad: equivalencia")
    nucleolo_k(ak, gv, clases, phi, e)


def cliente(c, e):
    chk(e, c.get("esquema") == "recibo-cliente-v1", "cliente: esquema")
    su = c.get("sujeto") or {}
    for k in ("etiqueta", "commit", "arbol", "sucias", "h16", "versionados"):
        chk(e, k in su, "cliente: sujeto sin " + k)
    etiqueta = su.get("etiqueta")
    chk(e, isinstance(etiqueta, str) and etiqueta not in ("", ".", "..")
        and "/" not in etiqueta and "\\" not in etiqueta,
        "cliente: etiqueta no portable")
    ar = c.get("aristas") or {}
    chk(e, set(ar) == set(ARISTAS), "cliente: aristas != D,A,K")
    for k, a in ar.items():
        rc = a.get("rc")
        esperado = ley(a.get("criticos", 0), a.get("no_medidos", 0)) \
            if a.get("aplica") else 0
        chk(e, rc == esperado, "cliente/" + k + ": rc")
        chk(e, a.get("aplica") or not (a.get("criticos")
                                       or a.get("no_medidos")),
            "cliente/" + k + ": no aplica con medicion")
        chk(e, isinstance(a.get("digesto"), str)
            and len(a.get("digesto", "")) == 64,
            "cliente/" + k + ": digesto")
    criticos = sum(a.get("criticos", 0) for a in ar.values()
                   if a.get("aplica"))
    no_medidos = sum(a.get("no_medidos", 0) for a in ar.values()
                     if a.get("aplica"))
    penal = int(bool(c.get("materia_vacia"))) \
        + (0 if c.get("identidad_cierra") else 1)
    chk(e, c.get("criticos") == criticos, "cliente: criticos")
    chk(e, c.get("no_medidos") == no_medidos + penal, "cliente: no_medidos")
    chk(e, c.get("no_aplica") == sum(1 for a in ar.values()
                                     if not a.get("aplica")),
        "cliente: no_aplica")
    rc = c.get("rc")
    dictamen = c.get("dictamen")
    chk(e, isinstance(rc, int) and rc in D
        and (dictamen == D[rc]
             or (rc == 0 and dictamen == "APTO_CON_FRONTERA")),
        "cliente: rc/dictamen")
    fr = c.get("frontera") or {}
    estado = fr.get("estado")
    chk(e, estado in ("sin_frontera", "declarada", "rota"),
        "cliente: frontera estado")
    chk(e, fr.get("sorry") == 0 or estado != "declarada",
        "cliente: frontera declarada con sorry")
    if dictamen == "APTO_CON_FRONTERA":
        chk(e, rc == 0 and estado == "declarada"
            and fr.get("sorry") == 0 and bool(fr.get("axiomas")),
            "cliente: frontera no sostiene APTO_CON_FRONTERA")
    elif dictamen == "APTO":
        chk(e, estado == "sin_frontera", "cliente: APTO con frontera")
    sup(c, e)
    brecha(c, e)
    acop(c, e)
    acop_k(c, e)
    chk(e, sella(c), "cliente: digesto")


def man(a, e):
    b = a.get("MANIFIESTO_SHA256.txt")
    if b is None:
        return
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        e.append("manifiesto: no es UTF-8")
        return
    v = {}
    for ln in t.splitlines():
        q = ln.split("  ")
        if len(q) != 2 or len(q[0]) != 64:
            e.append("manifiesto: linea mal formada")
            return
        v[q[1]] = q[0]
    chk(e, set(v) == set(ENTREGADOS), "manifiesto: ficheros")
    for n, d in v.items():
        chk(e, n not in a or sha(a[n]) == d,
            "manifiesto: %s no coincide" % n)


def ver(a):
    e = []
    chk(e, set(a) == set(G), "el paquete no tiene exactamente sus cuatro ficheros")
    if "recibo_cliente.json" not in a:
        return e + ["falta recibo_cliente.json"]
    try:
        doc = json.loads(a["recibo_cliente.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return e + ["recibo_cliente.json: no es JSON UTF-8"]
    cliente(doc, e)
    man(a, e)
    return e


def auto(base):
    a = {n: (base / n).read_bytes() for n in G if (base / n).is_file()}
    fallos, total = len(ver(a)), 0
    for n, b in a.items():
        for i in range(len(b)):
            m = bytearray(b)
            m[i] ^= 0xFF
            total += 1
            fallos += 0 if ver({**a, n: bytes(m)}) else 1
    print("SELF-TEST %s · mutaciones %d/%d"
          % ("OK" if not fallos else "FALLO", total - fallos, total))
    return 0 if not fallos else 1


def main(argv=None):
    args = list(argv if argv is not None else sys.argv[1:])
    test = "--self-test" in args
    args = [x for x in args if x != "--self-test"]
    base = Path(args[0] if args else ".").resolve()
    if test:
        return auto(base)
    a = {n: (base / n).read_bytes() for n in G if (base / n).is_file()}
    e = ver(a)
    for x in e:
        print("NO CIERRA · " + x)
    if e:
        print("VEREDICTO: el paquete no cierra (3)")
        return 3
    c = json.loads(a["recibo_cliente.json"].decode("utf-8"))
    print("PAQUETE CIERRA · cliente %s · digesto %s"
          % (c["sujeto"]["etiqueta"], c["digesto"]["sha256"][:16]))
    print("VEREDICTO: %s (%d)" % (c["dictamen"], c["rc"]))
    return c["rc"]


if __name__ == "__main__":
    sys.exit(main())

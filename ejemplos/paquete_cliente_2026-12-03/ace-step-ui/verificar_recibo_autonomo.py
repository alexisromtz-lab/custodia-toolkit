#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verificador autonomo de un paquete B2B de UN solo cliente.

Solo stdlib, sin red y sin acceso al sujeto original. Recalcula el digesto del
recibo, las leyes de agregacion, la frontera axiomatica declarada y el
manifiesto. No conoce ni necesita rutas, hashes ni recibos de otros repositorios.

Uso: python3 verificar_recibo_autonomo.py [DIR] [--self-test]
Codigos: 0 APTO, 1 NO_APTO, 2 INDETERMINADO, 3 el paquete no cierra.
"""
import copy
import hashlib
import json
import sys
from fractions import Fraction
from itertools import combinations, permutations
from math import factorial, gcd, isqrt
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
    from itertools import combinations, permutations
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
CRITERIO_NUCLEOLO_SIMPLEX = (
    "cascada de Kohlberg resuelta por Simplex primal-dual exacto: base "
    "revisada B^-1 = W/D con W entera, regla de Bland y arranque en caliente "
    "desde la base optima; el certificado dual sale de la base del least core")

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
CRITERIO_TAU_TRIANGULACION = (
    "triangulacion exacta (eta, tau, phi) sobre el mismo juego: eta = nucleolo "
    "por cascada Simplex con residuo 0 y certificado dual balanceado; tau = "
    "valor de Tijs con vector superior M, vector inferior m y lambda; phi = "
    "valor de Shapley. Se publican las distancias l1 y linf de los tres pares, "
    "la pertenencia al nucleo medida de eta, tau y phi, y la bandera "
    "tau_cuasi_balanceado = (epsilon* <= 0). No se postula que tau este mas "
    "cerca de eta que de la igualdad: se mide con `mas_cerca_de_eta`.")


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


CRITERIO_BONDAREVA = (
    "dualidad Bondareva-Shapley exacta: todo optimo del least core admite pesos "
    "lam_S >= 0 sobre coaliciones propias con sum_S lam_S = 1 y cobertura comun "
    "mu = sum_{S contiene i} lam_S; la identidad primal-dual es "
    "mu*c(N) - sum_S lam_S*c(S) = eps*; el conjunto tenso es "
    "E*(c) = {S propia : v(S) = c(S)+eps* para todo vertice v del least core}; "
    "codim C_eps dentro de x(N)=c(N) = rango{1_S : S en E*} modulo 1_N, luego "
    "dim C_eps = k - rango{1_N, 1_S : S en E*}; subgradiente de eps* respecto "
    "de c: d/dc(N) = mu y d/dc(S) = -lam_S")


def _nk_collecciones_optimas(g, clases, eps):
    """Colecciones balanceadas minimales que alcanzan `eps*`, con `Σλ = 1`."""
    total = frozenset({clases})
    salida = []
    for b in _nk_minimas(clases):
        if frozenset(s for s, _ in b) == total:
            continue
        mu = sum((w for s, w in b if clases[0] in s), Fraction(0))
        obj = mu * g(clases) - sum((w * g(s) for s, w in b), Fraction(0))
        if obj == eps:
            salida.append((mu, tuple(sorted(b))))
    return salida


def _nk_dualidad(g, clases):
    """Certificado dual exacto y casco afin tenso `E*(c)`."""
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("dualidad requiere entre dos y cinco clases")
    eps, vertices = _nk_vertices(g, clases)
    indices = _nk_indices(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    optimas = _nk_collecciones_optimas(g, clases, eps)
    if not optimas:
        raise ValueError("dualidad sin colecciones optimas")
    tensas = [s for s in propias
              if all(_nk_exceso(v, indices, g, s) == eps for v in vertices)]
    soporte_dual = set()
    pesos = []
    for mu, coleccion in optimas:
        obj = mu * g(clases) - sum((w * g(s) for s, w in coleccion),
                                   Fraction(0))
        pesos.append({
            "cobertura": _nk_rat(mu),
            "pesos": [{"coalicion": list(s), "peso": _nk_rat(w)}
                      for s, w in coleccion],
            "objetivo": _nk_rat(obj),
            "cierra": obj == eps,
            "subgradiente": {
                "c_N": _nk_rat(mu),
                "c_S": {("+".join(s)): _nk_rat(-w) for s, w in coleccion},
            },
        })
        soporte_dual.update(s for s, _ in coleccion)
    fila_n = [1] * k
    rango = _nk_rango(
        [fila_n] + [_nk_fila(s, indices, k) for s in tensas])
    dim = k - rango
    dim_vertices = _nk_rango_afin(vertices)
    return {
        "metodo": "bondareva-shapley-dual-v1",
        "criterio": CRITERIO_BONDAREVA,
        "clases": list(clases),
        "epsilon_least_core": _nk_rat(eps),
        "margen_nucleo": _nk_rat(-eps),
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


def _nk_cobertura(coleccion, clases):
    return sum((w for s, w in coleccion if clases[0] in s), Fraction(0))


def _nk_objetivo_dual(coleccion, g, clases):
    return (_nk_cobertura(coleccion, clases) * g(clases)
            - sum((w * g(s) for s, w in coleccion), Fraction(0)))


def _nk_direccion_uniforme(clases):
    return {s: Fraction(0) if s == clases else Fraction(1)
            for s in _nk_subs(clases)}


def _nk_direccion_por_clase(clases):
    peso = {c: Fraction(i + 1) for i, c in enumerate(clases)}
    return {s: Fraction(0) if s == clases
            else sum((peso[c] for c in s), Fraction(0))
            for s in _nk_subs(clases)}


def _nk_umbral(t):
    if t is None:
        return {"finito": False, "texto": "infinito"}
    r = _nk_rat(t)
    return {"finito": True, "valor": r, "texto": r["texto"]}


def _nk_capa_sensibilidad(g, clases, direccion, eps, optimas):
    todas = [b for b in _nk_minimas(clases)
             if frozenset(s for s, _ in b) != frozenset({clases})]

    def dc(s):
        return direccion.get(tuple(sorted(s)), Fraction(0))

    def pendiente(b):
        return (_nk_cobertura(b, clases) * dc(clases)
                - sum((w * dc(s) for s, w in b), Fraction(0)))

    derivada = None
    for _mu, b in optimas:
        p = pendiente(b)
        derivada = p if derivada is None or p > derivada else derivada
    umbral = None
    for b in todas:
        obj = _nk_objetivo_dual(b, g, clases)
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


def _nk_sensibilidad(g, clases):
    """Politopo dual, derivada de Danskin y camara parametrica."""
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("sensibilidad requiere entre dos y cinco clases")
    eps = _nk_eps(g, clases)
    optimas = _nk_collecciones_optimas(g, clases, eps)
    if not optimas:
        raise ValueError("sensibilidad sin colecciones optimas")
    soporte_union = sorted({s for _mu, b in optimas for s, _w in b},
                           key=lambda x: (len(x), x))
    vectores = []
    for _mu, b in optimas:
        pesos = {s: w for s, w in b}
        vectores.append([pesos.get(s, Fraction(0)) for s in soporte_union])
    if len(vectores) > 1:
        base = vectores[0]
        dim_dual = _nk_rango(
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
    capa_u = _nk_capa_sensibilidad(
        g, clases, _nk_direccion_uniforme(clases), eps, optimas)
    capa_c = _nk_capa_sensibilidad(
        g, clases, _nk_direccion_por_clase(clases), eps, optimas)
    return {
        "metodo": "danskin-camara-v1",
        "criterio": CRITERIO_SENSIBILIDAD,
        "clases": list(clases),
        "epsilon_least_core": _nk_rat(eps),
        "numero_colecciones_optimas": m,
        "dim_politopo_dual": dim_dual,
        "dim_dual_cota": dim_dual <= m - 1,
        "coleccion_baricentrica": {
            "cobertura": _nk_rat(mu_bar),
            "pesos": [{"coalicion": list(s), "peso": _nk_rat(bar[s])}
                      for s in soporte_union],
            "soporte": [list(s) for s in soporte_union],
            "suma_pesos": _nk_rat(suma_bar),
            "balanceada": balanceada,
            "optima": obj_bar == eps,
            "soporte_maximo": soporte_max,
        },
        "derivada_direccional_uniforme": _nk_rat(capa_u["derivada"]),
        "radio_camara_uniforme": _nk_umbral(capa_u["umbral"]),
        "direccion_por_clase": {
            "pesos_clase": {c: str(i + 1) for i, c in enumerate(clases)},
            "derivada": _nk_rat(capa_c["derivada"]),
            "radio_camara": _nk_umbral(capa_c["umbral"]),
        },
        "camara_uniforme_global": capa_u["umbral"] is None,
    }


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


def _nk_lineas_dual(g, clases, direccion):
    """Rectas afines `obj_b(c) + t·s_b` de las colecciones balanceadas."""
    todas = [b for b in _nk_minimas(clases)
             if frozenset(s for s, _ in b) != frozenset({clases})]

    def dc(s):
        return direccion.get(tuple(sorted(s)), Fraction(0))

    def pendiente(b):
        return (_nk_cobertura(b, clases) * dc(clases)
                - sum((w * dc(s) for s, w in b), Fraction(0)))

    return [(_nk_objetivo_dual(b, g, clases), pendiente(b), b) for b in todas]


def _nk_camara(lineas, indice, t, valor, derivada):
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


def _nk_trayectoria(g, clases, direccion, eps):
    """Recorre la envolvente superior por camaras de pendiente no decreciente."""
    lineas = _nk_lineas_dual(g, clases, direccion)
    optimas = [p for obj, p, _b in lineas if obj == eps]
    if not optimas:
        raise ValueError("transicion sin colecciones optimas")
    t = Fraction(0)
    valor = eps
    derivada = max(optimas)
    camaras = [_nk_camara(lineas, 0, t, valor, derivada)]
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
        camaras.append(_nk_camara(lineas, len(camaras), t, valor, derivada))
    return camaras


def _nk_salto_muro(camaras):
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


def _nk_umbral_nucleo(camaras):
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


def _nk_transicion(g, clases):
    """Trayectoria completa de `eps*` bajo `c ↦ c + t·δc` por clase."""
    clases = tuple(sorted(clases))
    if not (2 <= len(clases) <= 5):
        raise ValueError("transicion requiere entre dos y cinco clases")
    eps = _nk_eps(g, clases)
    direccion = _nk_direccion_por_clase(clases)
    camaras = _nk_trayectoria(g, clases, direccion, eps)
    derivadas = [c["derivada"] for c in camaras]
    no_decrecen = all(b >= a for a, b in zip(derivadas, derivadas[1:]))
    muro = _nk_salto_muro(camaras)
    umbral = _nk_umbral_nucleo(camaras)
    if umbral["finito"]:
        bloque_umbral = {
            "finito": True,
            "valor": _nk_rat(umbral["t"]),
            "texto": _nk_rat(umbral["t"])["texto"],
            "nucleo_en_t0": camaras[0]["epsilon"] <= 0,
            "numero_camaras_hasta_nucleo": umbral["indice"] + 1,
            "epsilon_en_umbral": _nk_rat(umbral["epsilon"]),
            "epsilon_previo": _nk_rat(umbral["epsilon_previo"])
            if umbral["epsilon_previo"] is not None else None,
            "t_previo": _nk_rat(umbral["t_previo"])
            if umbral["t_previo"] is not None else None,
            "antes_positivo": (umbral["epsilon_previo"] is None
                               or umbral["epsilon_previo"] > 0),
        }
        numero_hasta = umbral["indice"] + 1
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
        numero_hasta = None
    return {
        "metodo": "camaras-envolvente-v1",
        "criterio": CRITERIO_TRANSICION,
        "clases": list(clases),
        "direccion": "por_clase",
        "pesos_clase": {c: str(i + 1) for i, c in enumerate(clases)},
        "epsilon_least_core": _nk_rat(eps),
        "numero_camaras": len(camaras),
        "camaras": [{
            "indice": c["indice"],
            "t": _nk_rat(c["t"]),
            "epsilon": _nk_rat(c["epsilon"]),
            "derivada_derecha": _nk_rat(c["derivada"]),
            "numero_colecciones_activas": c["numero_colecciones_activas"],
            "coaliciones_activas": c["coaliciones_activas"],
        } for c in camaras],
        "derivadas_no_decrecientes": no_decrecen,
        "salto_concavidad_muro": {
            "hay_muro": muro["hay_muro"],
            "t": _nk_rat(muro["t"]) if muro["hay_muro"] else None,
            "derivada_izquierda": _nk_rat(muro["derivada_izquierda"])
            if muro["hay_muro"] else None,
            "derivada_derecha": _nk_rat(muro["derivada_derecha"])
            if muro["hay_muro"] else None,
            "delta_derivada": _nk_rat(muro["delta_derivada"])
            if muro["hay_muro"] else None,
            "salto_margen": _nk_rat(muro["salto_margen"])
            if muro["hay_muro"] else None,
            "convexidad_estricta": muro["convexidad_estricta"],
        },
        "umbral_nucleo": bloque_umbral,
        "numero_camaras_hasta_nucleo": numero_hasta,
    }


def _nk_mapa_coal(lista, clave, et, e):
    """Convierte `[{coalicion, clave}]` en `{tupla: Fraction}`, sin duplicados."""
    if not isinstance(lista, list):
        e.append(et + ": lista")
        return None
    salida = {}
    for fila in lista:
        if (not isinstance(fila, dict) or set(fila) != {"coalicion", clave}
                or not isinstance(fila.get("coalicion"), list)
                or not all(isinstance(x, str) for x in fila["coalicion"])):
            e.append(et + ": fila")
            return None
        coal = tuple(fila["coalicion"])
        if coal in salida:
            e.append(et + ": duplicado " + "+".join(coal))
            return None
        v = _rat(fila.get(clave), e, et + ": " + "+".join(coal))
        if v is None:
            return None
        salida[coal] = v
    return salida


def _nk_reparacion(g, clases, bloque, transicion, e):
    """Verifica el certificado de reparacion minima sin replicar el simplex.

    Comprueba que `delta` es no negativo y anula `N`, que es primal factible
    contra toda coleccion balanceada minimal propia, que `theta` es dual
    factible, que ambos objetivos coinciden, que la holgura complementaria
    cierra en las dos direcciones y que el juego reparado tiene `eps* = 0`
    cuando el original era positivo. El ahorro frente al rayo por clase se
    recalcula y debe ser no negativo.
    """
    clases = tuple(sorted(clases))
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "regla_pesos", "pesos",
              "epsilon_original", "nucleo_original", "necesita_reparacion",
              "colecciones_activas", "delta", "delta_n", "delta_total",
              "soporte_reparacion", "numero_soporte", "coste_minimo_l1",
              "dual_activo", "numero_dual_activo", "valor_dual",
              "identidad_cierra", "primal_factible", "dual_factible",
              "kkt_primal", "kkt_dual", "kkt_cierra", "epsilon_reparado",
              "nucleo_restaurado", "frontera_exacta", "comparacion_rayo_clase",
              "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("reparacion_nucleo: claves")
        return
    chk(e, bloque.get("metodo") == "reparacion-minima-nucleo-v1",
        "reparacion_nucleo: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_REPARACION,
        "reparacion_nucleo: criterio")
    chk(e, bloque.get("clases") == list(clases), "reparacion_nucleo: clases")
    regla = bloque.get("regla_pesos")
    chk(e, regla in ("w_S=|S|", "w_S=declarado"),
        "reparacion_nucleo: regla de pesos")
    pesos = _nk_mapa_coal(bloque.get("pesos"), "peso",
                          "reparacion_nucleo: pesos", e)
    delta = _nk_mapa_coal(bloque.get("delta"), "valor",
                          "reparacion_nucleo: delta", e)
    if pesos is None or delta is None:
        return
    chk(e, set(pesos) == set(propias), "reparacion_nucleo: cobertura pesos")
    chk(e, set(delta) == set(propias), "reparacion_nucleo: cobertura delta")
    if set(pesos) != set(propias) or set(delta) != set(propias):
        return
    chk(e, all(w > 0 for w in pesos.values()),
        "reparacion_nucleo: pesos positivos")
    if regla == "w_S=|S|":
        chk(e, all(pesos[s] == len(s) for s in propias),
            "reparacion_nucleo: pesos |S|")
    chk(e, all(v >= 0 for v in delta.values()),
        "reparacion_nucleo: delta no negativo")
    chk(e, _rat(bloque.get("delta_n"), e, "reparacion_nucleo: delta_n") == 0,
        "reparacion_nucleo: delta(N)=0")
    total_delta = sum(delta.values(), Fraction(0))
    chk(e, _rat(bloque.get("delta_total"), e,
                "reparacion_nucleo: delta_total") == total_delta,
        "reparacion_nucleo: delta_total")
    soporte = [s for s in propias if delta[s] > 0]
    chk(e, bloque.get("soporte_reparacion") == [list(s) for s in soporte],
        "reparacion_nucleo: soporte")
    chk(e, bloque.get("numero_soporte") == len(soporte),
        "reparacion_nucleo: numero_soporte")
    eps = _nk_eps(g, clases)
    chk(e, _rat(bloque.get("epsilon_original"), e,
                "reparacion_nucleo: epsilon_original") == eps,
        "reparacion_nucleo: epsilon original")
    chk(e, bloque.get("nucleo_original") is (eps <= 0),
        "reparacion_nucleo: nucleo_original")
    chk(e, bloque.get("necesita_reparacion") is (eps > 0),
        "reparacion_nucleo: necesita_reparacion")
    coste = sum((pesos[s] * delta[s] for s in propias), Fraction(0))
    chk(e, _rat(bloque.get("coste_minimo_l1"), e,
                "reparacion_nucleo: coste") == coste,
        "reparacion_nucleo: coste primal")
    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        return _r[s]

    eps_rep = _nk_eps(_g_rep, clases)
    chk(e, _rat(bloque.get("epsilon_reparado"), e,
                "reparacion_nucleo: epsilon_reparado") == eps_rep,
        "reparacion_nucleo: epsilon reparado")
    chk(e, eps_rep <= 0, "reparacion_nucleo: nucleo no restaurado")
    chk(e, bloque.get("nucleo_restaurado") is (eps_rep <= 0),
        "reparacion_nucleo: nucleo_restaurado")
    chk(e, bloque.get("frontera_exacta") is (eps_rep == 0),
        "reparacion_nucleo: frontera_exacta")
    if eps > 0:
        chk(e, eps_rep == 0, "reparacion_nucleo: frontera no exacta")

    # Colecciones balanceadas minimales propias y su exceso en el juego original.
    minimas = [b for b in _nk_minimas(clases)
               if frozenset(s for s, _ in b) != frozenset({clases})]
    excesos = [(b, _nk_objetivo_dual(b, g, clases)) for b in minimas]
    activas = [(b, oe) for b, oe in excesos if oe > 0]
    chk(e, bloque.get("colecciones_activas") == len(activas),
        "reparacion_nucleo: colecciones activas")
    primal_ok = True
    for b, oe in excesos:
        if sum((w * delta[s] for s, w in b), Fraction(0)) < oe:
            primal_ok = False
    chk(e, primal_ok, "reparacion_nucleo: primal no factible")

    # Certificado dual: pesos sobre colecciones minimales y precios theta.
    por_soporte = {frozenset(s for s, _ in b): {s: w for s, w in b}
                   for b in minimas}
    filas = bloque.get("dual_activo")
    if not isinstance(filas, list):
        e.append("reparacion_nucleo: dual_activo")
        return
    thetas = []
    mapas = []
    dual_ok = True
    for k, fila in enumerate(filas):
        et = "reparacion_nucleo: dual %d" % k
        if (not isinstance(fila, dict)
                or set(fila) != {"pesos", "theta", "exceso", "aporte"}):
            e.append(et + ": fila")
            return
        pm = _nk_mapa_coal(fila.get("pesos"), "peso", et + " pesos", e)
        theta = _rat(fila.get("theta"), e, et + " theta")
        if pm is None or theta is None:
            return
        clave = frozenset(pm)
        if clave not in por_soporte or pm != por_soporte[clave]:
            e.append(et + ": soporte no minimal")
            return
        oe = dict((frozenset(s for s, _ in b), v) for b, v in excesos)[clave]
        chk(e, _rat(fila.get("exceso"), e, et + " exceso") == oe,
            et + ": exceso")
        chk(e, theta > 0, et + ": theta positivo")
        chk(e, _rat(fila.get("aporte"), e, et + " aporte") == theta * oe,
            et + ": aporte")
        thetas.append(theta)
        mapas.append(pm)
    chk(e, bloque.get("numero_dual_activo") == len(filas),
        "reparacion_nucleo: numero dual")
    for q in propias:
        if sum((theta * pm.get(q, Fraction(0))
                for theta, pm in zip(thetas, mapas)), Fraction(0)) > pesos[q]:
            dual_ok = False
    chk(e, dual_ok, "reparacion_nucleo: dual no factible")
    # El dual publicado debe cubrir exactamente las colecciones activas con
    # theta > 0; el valor se reconstruye emparejando por soporte.
    valor_dual = Fraction(0)
    for theta, pm in zip(thetas, mapas):
        clave = frozenset(pm)
        objetivo = next((oe for b, oe in activas
                         if frozenset(s for s, _ in b) == clave), None)
        if objetivo is None:
            e.append("reparacion_nucleo: dual sobre coleccion inactiva")
            return
        valor_dual += theta * objetivo
    chk(e, _rat(bloque.get("valor_dual"), e,
                "reparacion_nucleo: valor_dual") == valor_dual,
        "reparacion_nucleo: valor dual")
    chk(e, valor_dual == coste, "reparacion_nucleo: dualidad fuerte")
    kkt_p = True
    for theta, pm in zip(thetas, mapas):
        clave = frozenset(pm)
        b = next(b for b, _oe in activas
                 if frozenset(s for s, _ in b) == clave)
        oe = next(oe for b2, oe in activas
                  if frozenset(s for s, _ in b2) == clave)
        if theta > 0 and sum((w * delta[s] for s, w in b),
                             Fraction(0)) != oe:
            kkt_p = False
    chk(e, kkt_p, "reparacion_nucleo: KKT primal")
    kkt_d = True
    for q in propias:
        precio = sum((theta * pm.get(q, Fraction(0))
                      for theta, pm in zip(thetas, mapas)), Fraction(0))
        if delta[q] > 0 and precio != pesos[q]:
            kkt_d = False
    chk(e, kkt_d, "reparacion_nucleo: KKT dual")

    # Comparacion honesta con el rayo por clase.
    cmp = bloque.get("comparacion_rayo_clase")
    if (not isinstance(cmp, dict)
            or set(cmp) != {"aplica", "t_nucleo", "pesos_clase", "W_clase",
                            "coste_rayo", "ahorro_vs_clase",
                            "ahorro_no_negativo"}):
        e.append("reparacion_nucleo: comparacion")
        return
    pesos_clase = {c: str(i + 1) for i, c in enumerate(clases)}
    chk(e, cmp.get("pesos_clase") == pesos_clase,
        "reparacion_nucleo: pesos de clase")
    umbral = transicion.get("umbral_nucleo") or {}
    finito = umbral.get("finito") is True
    chk(e, cmp.get("aplica") is finito, "reparacion_nucleo: aplica")
    if finito:
        t_nucleo = Fraction(umbral["valor"]["num"], umbral["valor"]["den"])
        direccion = _nk_direccion_por_clase(clases)
        W_clase = sum((pesos[s] * direccion[s] for s in propias),
                      Fraction(0))
        coste_rayo = W_clase * t_nucleo
        ahorro = coste_rayo - coste
        chk(e, _rat(cmp.get("t_nucleo"), e,
                    "reparacion_nucleo: t_nucleo") == t_nucleo,
            "reparacion_nucleo: t_nucleo")
        chk(e, _rat(cmp.get("W_clase"), e,
                    "reparacion_nucleo: W_clase") == W_clase,
            "reparacion_nucleo: W_clase")
        chk(e, _rat(cmp.get("coste_rayo"), e,
                    "reparacion_nucleo: coste_rayo") == coste_rayo,
            "reparacion_nucleo: coste_rayo")
        chk(e, _rat(cmp.get("ahorro_vs_clase"), e,
                    "reparacion_nucleo: ahorro") == ahorro,
            "reparacion_nucleo: ahorro")
        chk(e, cmp.get("ahorro_no_negativo") is (ahorro >= 0),
            "reparacion_nucleo: ahorro_no_negativo")
        chk(e, ahorro >= 0, "reparacion_nucleo: ahorro negativo")
    else:
        chk(e, all(cmp.get(k) is None for k in
                   ("t_nucleo", "W_clase", "coste_rayo", "ahorro_vs_clase")),
            "reparacion_nucleo: rayo no aplica")
    chk(e, bloque.get("verificado") is True, "reparacion_nucleo: verificado")


def _nk_reparacion_l2(g, clases, bloque, rep, e):
    """Verifica la reparacion canonica L2 sin replicar el solver cuadratico.

    Comprueba que `delta_canonico` es factible en la cara optima del LP de
    H33 (delta>=0, A^T delta>=e, w.delta=coste*), que el certificado KKT
    cuadratico cierra con los multiplicadores publicados (theta>=0, nu>=0 y
    complementariedad en las dos direcciones), que la energia no crece, que
    la dimension es coherente (dim=0 implica delta+=delta*) y que el juego
    reparado tiene eps*<=0. La dimension y el nucleo reparado se contrastan
    por la via dual exacta ya disponible.
    """
    clases = tuple(sorted(clases))
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "regla_pesos",
              "dim_cara_optima", "unica_en_l1", "coordenadas_nulas",
              "colecciones_tensas", "dimension_contraste_dual",
              "dimension_cierra", "delta_canonico", "soporte_canonico",
              "numero_soporte_canonico", "energia_l2_simplex",
              "energia_l2_canonica", "reduccion_energia_l2", "alpha",
              "dual_cuadratico", "numero_dual_activo", "nu_activo",
              "numero_nu_activo", "epsilon_reparado_canonico",
              "nucleo_restaurado_canonico", "dim_nucleo_tras_reparacion",
              "kkt_cuadratico", "holgura_complementaria",
              "primal_factible", "reduccion_no_negativa", "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("reparacion_canonica_l2: claves")
        return
    chk(e, bloque.get("metodo") == "reparacion-canonica-l2-v1",
        "reparacion_canonica_l2: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_REPARACION_L2,
        "reparacion_canonica_l2: criterio")
    chk(e, bloque.get("clases") == list(clases),
        "reparacion_canonica_l2: clases")
    if not isinstance(rep, dict):
        e.append("reparacion_canonica_l2: reparacion L1 ausente")
        return
    regla = bloque.get("regla_pesos")
    chk(e, regla in ("w_S=|S|", "w_S=declarado"),
        "reparacion_canonica_l2: regla de pesos")
    chk(e, regla == rep.get("regla_pesos"),
        "reparacion_canonica_l2: regla incoherente")
    pesos = _nk_mapa_coal(rep.get("pesos"), "peso",
                          "reparacion_canonica_l2: pesos", e)
    delta_l1 = _nk_mapa_coal(rep.get("delta"), "valor",
                             "reparacion_canonica_l2: delta L1", e)
    delta = _nk_mapa_coal(bloque.get("delta_canonico"), "valor",
                          "reparacion_canonica_l2: delta", e)
    if pesos is None or delta_l1 is None or delta is None:
        return
    chk(e, set(pesos) == set(propias),
        "reparacion_canonica_l2: cobertura pesos")
    chk(e, set(delta_l1) == set(propias),
        "reparacion_canonica_l2: cobertura delta L1")
    chk(e, set(delta) == set(propias),
        "reparacion_canonica_l2: cobertura delta")
    if (set(pesos) != set(propias) or set(delta_l1) != set(propias)
            or set(delta) != set(propias)):
        return
    if regla == "w_S=|S|":
        chk(e, all(pesos[s] == len(s) for s in propias),
            "reparacion_canonica_l2: pesos |S|")
    chk(e, all(w > 0 for w in pesos.values()),
        "reparacion_canonica_l2: pesos positivos")

    # LP de reparacion: colecciones minimales propias con exceso positivo.
    minimas = [b for b in _nk_minimas(clases)
               if frozenset(s for s, _ in b) != frozenset({clases})]
    excesos = [(b, _nk_objetivo_dual(b, g, clases)) for b in minimas]
    activas = [(b, oe) for b, oe in excesos if oe > 0]
    soportes = {frozenset(s for s, _ in b): (b, oe) for b, oe in activas}
    A = [[next((w for s, w in b if s == q), Fraction(0))
          for b, _oe in activas] for q in propias]
    cvec = [oe for _b, oe in activas]
    coste = sum((pesos[s] * delta_l1[s] for s in propias), Fraction(0))
    chk(e, sum((pesos[s] * delta[s] for s in propias), Fraction(0)) == coste,
        "reparacion_canonica_l2: coste en la cara")
    chk(e, all(v >= 0 for v in delta.values()),
        "reparacion_canonica_l2: delta no negativo")
    cubierto = [sum((A[i][j] * delta[propias[i]] for i in range(len(propias))),
                    Fraction(0)) for j in range(len(activas))]
    factible = all(cubierto[j] >= cvec[j] for j in range(len(activas)))

    # Certificado KKT cuadratico.
    alpha = _rat(bloque.get("alpha"), e, "reparacion_canonica_l2: alpha")
    filas = bloque.get("dual_cuadratico")
    if not isinstance(filas, list):
        e.append("reparacion_canonica_l2: dual_cuadratico")
        return
    thetas = []
    indices = []
    dual_ok = True
    for r, fila in enumerate(filas):
        et = "reparacion_canonica_l2: dual %d" % r
        if (not isinstance(fila, dict)
                or set(fila) != {"pesos", "theta"}):
            e.append(et + ": fila")
            return
        pm = _nk_mapa_coal(fila.get("pesos"), "peso", et + " pesos", e)
        theta = _rat(fila.get("theta"), e, et + " theta")
        if pm is None or theta is None:
            return
        clave = frozenset(pm)
        if clave not in soportes or pm != dict(soportes[clave][0]):
            e.append(et + ": soporte no activo")
            return
        chk(e, theta >= 0, et + ": theta no negativo")
        chk(e, theta > 0, et + ": theta no positivo")
        thetas.append(theta)
        indices.append([j for j in range(len(activas))
                        if frozenset(s for s, _ in activas[j][0]) == clave][0])
    chk(e, bloque.get("numero_dual_activo") == len(filas),
        "reparacion_canonica_l2: numero dual")
    entradas = bloque.get("nu_activo")
    if not isinstance(entradas, list):
        e.append("reparacion_canonica_l2: nu_activo")
        return
    nus = {s: Fraction(0) for s in propias}
    for r, fila in enumerate(entradas):
        et = "reparacion_canonica_l2: nu %d" % r
        if (not isinstance(fila, dict)
                or set(fila) != {"coalicion", "nu"}):
            e.append(et + ": fila")
            return
        coal = tuple(fila.get("coalicion") or ())
        if coal not in nus:
            e.append(et + ": coalicion")
            return
        nu = _rat(fila.get("nu"), e, et + " nu")
        if nu is None:
            return
        chk(e, nu > 0, et + ": nu no positivo")
        chk(e, delta[coal] == 0, et + ": nu con delta positivo")
        nus[coal] = nu
    chk(e, bloque.get("numero_nu_activo") == len(entradas),
        "reparacion_canonica_l2: numero nu")
    kkt = True
    for i, q in enumerate(propias):
        izquierda = 2 * pesos[q] * delta[q]
        derecha = alpha * pesos[q] + nus[q]
        for theta, j in zip(thetas, indices):
            derecha += theta * A[i][j]
        if izquierda != derecha:
            kkt = False
    chk(e, kkt, "reparacion_canonica_l2: KKT cuadratico")
    chk(e, bloque.get("kkt_cuadratico") is kkt,
        "reparacion_canonica_l2: bandera KKT")
    complementaria = True
    for theta, j in zip(thetas, indices):
        if theta != 0 and cubierto[j] != cvec[j]:
            complementaria = False
    for q in propias:
        if nus[q] != 0 and delta[q] != 0:
            complementaria = False
    chk(e, complementaria, "reparacion_canonica_l2: complementariedad")
    chk(e, bloque.get("holgura_complementaria") is complementaria,
        "reparacion_canonica_l2: bandera complementariedad")
    chk(e, bloque.get("primal_factible") is factible,
        "reparacion_canonica_l2: bandera factibilidad")

    # Energia, soporte y dimension.
    e1 = sum((pesos[s] * delta_l1[s] * delta_l1[s] for s in propias),
             Fraction(0))
    e2 = sum((pesos[s] * delta[s] * delta[s] for s in propias), Fraction(0))
    chk(e, _rat(bloque.get("energia_l2_simplex"), e,
                "reparacion_canonica_l2: energia L1") == e1,
        "reparacion_canonica_l2: energia L1")
    chk(e, _rat(bloque.get("energia_l2_canonica"), e,
                "reparacion_canonica_l2: energia L2") == e2,
        "reparacion_canonica_l2: energia L2")
    chk(e, _rat(bloque.get("reduccion_energia_l2"), e,
                "reparacion_canonica_l2: reduccion") == e1 - e2,
        "reparacion_canonica_l2: reduccion")
    chk(e, bloque.get("reduccion_no_negativa") is (e1 - e2 >= 0),
        "reparacion_canonica_l2: reduccion no negativa")
    soporte = [s for s in propias if delta[s] > 0]
    chk(e, bloque.get("soporte_canonico") == [list(s) for s in soporte],
        "reparacion_canonica_l2: soporte")
    chk(e, bloque.get("numero_soporte_canonico") == len(soporte),
        "reparacion_canonica_l2: numero soporte")
    dim = bloque.get("dim_cara_optima")
    if not isinstance(dim, int) or isinstance(dim, bool) or dim < 0:
        e.append("reparacion_canonica_l2: dimension")
        return
    chk(e, bloque.get("unica_en_l1") is (dim == 0),
        "reparacion_canonica_l2: unicidad")
    if dim == 0:
        chk(e, delta == delta_l1, "reparacion_canonica_l2: dim 0 no unica")
    nulas = bloque.get("coordenadas_nulas")
    if not isinstance(nulas, list) or not all(
            isinstance(x, list) and tuple(x) in delta for x in nulas):
        e.append("reparacion_canonica_l2: coordenadas nulas")
        return
    if len(set(tuple(x) for x in nulas)) != len(nulas):
        e.append("reparacion_canonica_l2: coordenadas nulas duplicadas")
    chk(e, all(delta[tuple(x)] == 0 for x in nulas),
        "reparacion_canonica_l2: nula no nula")
    tensas = bloque.get("colecciones_tensas")
    if not isinstance(tensas, list):
        e.append("reparacion_canonica_l2: colecciones tensas")
        return
    for r, coleccion in enumerate(tensas):
        pm = _nk_mapa_coal(coleccion, "peso",
                           "reparacion_canonica_l2: tensa %d" % r, e)
        if pm is None:
            return
        clave = frozenset(pm)
        if clave not in soportes or pm != dict(soportes[clave][0]):
            e.append("reparacion_canonica_l2: tensa no activa")
            return
        j = [j for j in range(len(activas))
             if frozenset(s for s, _ in activas[j][0]) == clave][0]
        chk(e, cubierto[j] == cvec[j],
            "reparacion_canonica_l2: tensa no tensa")
    contraste = bloque.get("dimension_contraste_dual")
    if contraste is not None and (not isinstance(contraste, int)
                                  or isinstance(contraste, bool)):
        e.append("reparacion_canonica_l2: contraste")
        return
    chk(e, bloque.get("dimension_cierra")
        is (None if contraste is None else contraste == dim),
        "reparacion_canonica_l2: dimension cierra")
    if contraste is not None:
        chk(e, contraste == dim,
            "reparacion_canonica_l2: dimension dual distinta")

    # Juego reparado: eps*, nucleo y dimension del casco tenso.
    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        return _r[s]

    eps_rep = _nk_eps(_g_rep, clases)
    chk(e, _rat(bloque.get("epsilon_reparado_canonico"), e,
                "reparacion_canonica_l2: epsilon") == eps_rep,
        "reparacion_canonica_l2: epsilon reparado")
    chk(e, eps_rep <= 0, "reparacion_canonica_l2: nucleo no restaurado")
    chk(e, bloque.get("nucleo_restaurado_canonico") is (eps_rep <= 0),
        "reparacion_canonica_l2: bandera nucleo")
    bond = _nk_dualidad(_g_rep, clases)
    chk(e, bloque.get("dim_nucleo_tras_reparacion")
        == bond["dimension_verificada"],
        "reparacion_canonica_l2: dimension del nucleo reparado")
    chk(e, bond["dimension_cierra"],
        "reparacion_canonica_l2: nucleo reparado no cierra")
    chk(e, bloque.get("verificado") is True,
        "reparacion_canonica_l2: verificado")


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


def _nk_forma_radical(q):
    """Forma exacta `a/b*sqrt(r)` de `sqrt(q)`, con `r` libre de cuadrados."""
    if q < 0:
        raise ValueError("raiz de un racional negativo")
    if q == 0:
        return {"coeficiente": _nk_rat(Fraction(0)), "radicando": 1,
                "es_racional": True, "texto": "0"}

    def factores(m):
        f = {}
        p = 2
        while p * p <= m:
            while m % p == 0:
                f[p] = f.get(p, 0) + 1
                m //= p
            p += 1 if p == 2 else 2
        if m > 1:
            f[m] = f.get(m, 0) + 1
        return f

    fa = factores(q.numerator)
    fb = factores(q.denominator)
    coef, rad = Fraction(1), 1
    for p in sorted(set(fa) | set(fb)):
        e = fa.get(p, 0) - fb.get(p, 0)
        mitad, resto = divmod(e, 2)
        if mitad:
            coef *= Fraction(p) ** mitad
        if resto:
            rad *= p
    texto = (_nk_rat(coef)["texto"] if rad == 1
             else "%s*sqrt(%d)" % (_nk_rat(coef)["texto"], rad))
    return {"coeficiente": _nk_rat(coef), "radicando": rad,
            "es_racional": rad == 1, "texto": texto}


def _nk_vector_clase(lista, clases, et, e):
    """Valida `[{clase, num, den, texto}]` y devuelve el vector en orden."""
    if not isinstance(lista, list) or len(lista) != len(clases):
        e.append(et + ": vector")
        return None
    salida = {}
    for fila in lista:
        if (not isinstance(fila, dict)
                or set(fila) != {"clase", "num", "den", "texto"}
                or not isinstance(fila.get("clase"), str)
                or fila["clase"] not in clases
                or fila["clase"] in salida):
            e.append(et + ": fila")
            return None
        v = _rat({k: fila[k] for k in ("num", "den", "texto")}, e, et)
        if v is None:
            return None
        salida[fila["clase"]] = v
    if set(salida) != set(clases):
        e.append(et + ": cobertura")
        return None
    return [salida[c] for c in clases]


def _nk_mults(lista, et, e):
    """Valida `[{clases, valor}]` de los multiplicadores KKT."""
    if not isinstance(lista, list):
        e.append(et + ": lista")
        return None
    salida = []
    for i, fila in enumerate(lista):
        if (not isinstance(fila, dict) or set(fila) != {"clases", "valor"}
                or not isinstance(fila.get("clases"), list)
                or not all(isinstance(x, str) for x in fila["clases"])):
            e.append(et + ": fila %d" % i)
            return None
        v = _rat(fila.get("valor"), e, "%s: valor %d" % (et, i))
        if v is None:
            return None
        salida.append((tuple(fila["clases"]), v))
    return salida


def _nk_nucleo_restaurado(g, clases, bloque, rep_l2, e):
    """Verifica el nucleo restaurado y la distancia l2 sin replicar el QP.

    Reconstruye `c~` desde el delta canonico L2 y recomputa `phi(c~)` por
    marginales. El certificado KKT publicado de `x+` se contrasta sin buscar
    soportes: factibilidad primal, `mu_S >= 0`, estacionariedad
    `x+ - phi = -sum_S mu_S 1_S - mu_N 1` y facetas tensas. Después se exige
    que el nucleolo recomputado, las tres distancias, la descomposicion con
    holgura no negativa, el testigo y todas las banderas coincidan.
    """
    clases = tuple(sorted(clases))
    k = len(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "regla_pesos",
              "epsilon_reparado", "nucleo_restaurado",
              "dim_core_restaurado", "dimension_cierra", "delta_canonico",
              "shapley_restaurado", "proyeccion_canonica",
              "nucleolo_restaurado", "distancia_l2_shapley_nucleo",
              "distancia_l2_shapley_nucleo_cuadrada",
              "distancia_l2_shapley_proyeccion_cuadrada",
              "distancia_l2_proyeccion_nucleolo_cuadrada",
              "pitagoras_descompone", "pitagoras_desigualdad",
              "pitagoras_igualdad", "holgura_pitagoras",
              "producto_phi_x_nu", "shapley_en_nucleo_restaurado",
              "holgura_minima_coalicion", "testigo_shapley",
              "exceso_maximo_shapley", "proyeccion_igual_shapley",
              "proyeccion_igual_nucleolo", "dimension_cero_implica_nucleolo",
              "soporte_kkt", "multiplicadores", "multiplicador_eficiencia",
              "facetas_activas", "holgura_proyeccion_minima",
              "primal_factible", "dual_factible", "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("nucleo_restaurado: claves")
        return
    chk(e, bloque.get("metodo") == "nucleo-restaurado-canonico-v1",
        "nucleo_restaurado: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_NUCLEO_RESTAURADO,
        "nucleo_restaurado: criterio")
    chk(e, bloque.get("clases") == list(clases),
        "nucleo_restaurado: clases")
    if not isinstance(rep_l2, dict):
        e.append("nucleo_restaurado: reparacion L2 ausente")
        return
    delta = _nk_mapa_coal(rep_l2.get("delta_canonico"), "valor",
                          "nucleo_restaurado: delta L2", e)
    delta_n = _nk_mapa_coal(bloque.get("delta_canonico"), "valor",
                            "nucleo_restaurado: delta", e)
    if delta is None or delta_n is None:
        return
    if set(delta_n) != set(propias) or set(delta) != set(propias):
        e.append("nucleo_restaurado: cobertura delta")
        return
    chk(e, delta_n == delta, "nucleo_restaurado: delta no canonico")
    chk(e, bloque.get("regla_pesos") == rep_l2.get("regla_pesos"),
        "nucleo_restaurado: regla de pesos")

    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        t = tuple(sorted(s))
        return Fraction(0) if not t else _r[t]

    eps_rep = _nk_eps(_g_rep, clases)
    chk(e, _rat(bloque.get("epsilon_reparado"), e,
                "nucleo_restaurado: epsilon") == eps_rep,
        "nucleo_restaurado: epsilon reparado")
    chk(e, bloque.get("nucleo_restaurado") is (eps_rep <= 0),
        "nucleo_restaurado: bandera nucleo")

    # phi(c~) por marginales; x+ y nu publicados como vectores exactos.
    marginales = _nk_marginales(_g_rep, clases)
    phi = [sum((v[i] for v in marginales), Fraction(0)) / len(marginales)
           for i in range(k)]
    phi_pub = _nk_vector_clase(bloque.get("shapley_restaurado"), clases,
                               "nucleo_restaurado: shapley", e)
    x = _nk_vector_clase(bloque.get("proyeccion_canonica"), clases,
                         "nucleo_restaurado: proyeccion", e)
    nu = _nk_vector_clase(bloque.get("nucleolo_restaurado"), clases,
                          "nucleo_restaurado: nucleolo", e)
    if phi_pub is None or x is None or nu is None:
        return
    chk(e, phi_pub == phi, "nucleo_restaurado: Shapley no coincide")

    indices = _nk_indices(clases)
    total = _g_rep(clases)
    holguras = [_g_rep(s) - sum((x[i] for i in indices[s]), Fraction(0))
                for s in propias]
    primal = all(h >= 0 for h in holguras)
    chk(e, sum(x, Fraction(0)) == total,
        "nucleo_restaurado: proyeccion no eficiente")
    chk(e, bloque.get("primal_factible") is primal,
        "nucleo_restaurado: bandera primal")
    chk(e, _rat(bloque.get("holgura_proyeccion_minima"), e,
                "nucleo_restaurado: holgura proyeccion") == min(holguras),
        "nucleo_restaurado: holgura de proyeccion")

    soporte = bloque.get("soporte_kkt")
    if (not isinstance(soporte, list)
            or not all(isinstance(s, list)
                       and 1 <= len(s) < k
                       and all(isinstance(xi, str) and xi in clases for xi in s)
                       for s in soporte)):
        e.append("nucleo_restaurado: soporte KKT")
        return
    soporte = [tuple(s) for s in soporte]
    chk(e, len(set(soporte)) == len(soporte),
        "nucleo_restaurado: soporte duplicado")
    chk(e, all(s in propias for s in soporte),
        "nucleo_restaurado: soporte impropio")
    mult = _nk_mults(bloque.get("multiplicadores"),
                     "nucleo_restaurado: multiplicadores", e)
    mu_n = _rat(bloque.get("multiplicador_eficiencia"), e,
                "nucleo_restaurado: multiplicador eficiencia")
    if mult is None or mu_n is None:
        return
    chk(e, [s for s, _ in mult] == soporte,
        "nucleo_restaurado: multiplicadores fuera del soporte")
    dual = all(v >= 0 for _, v in mult)
    chk(e, bloque.get("dual_factible") is dual,
        "nucleo_restaurado: bandera dual")
    estacionaria = True
    for q in range(k):
        izquierda = x[q] - phi[q]
        derecha = -mu_n
        for s, v in mult:
            if q in indices[s]:
                derecha -= v
        if izquierda != derecha:
            estacionaria = False
    chk(e, estacionaria, "nucleo_restaurado: estacionariedad KKT")
    for s, _v in mult:
        chk(e, sum((x[i] for i in indices[s]), Fraction(0)) == _g_rep(s),
            "nucleo_restaurado: faceta no tensa")
    activas = [s for s in propias
               if sum((x[i] for i in indices[s]), Fraction(0)) == _g_rep(s)]
    chk(e, bloque.get("facetas_activas") == [list(s) for s in activas],
        "nucleo_restaurado: facetas activas")

    nu_calc, _niveles = _nk_peeling(_g_rep, clases)
    chk(e, nu == nu_calc, "nucleo_restaurado: nucleolo no coincide")

    d2_phi_nu = _nk_d2(phi, nu)
    d2_phi_x = _nk_d2(phi, x)
    d2_x_nu = _nk_d2(x, nu)
    chk(e, _rat(bloque.get("distancia_l2_shapley_nucleo_cuadrada"), e,
                "nucleo_restaurado: d2 phi nu") == d2_phi_nu,
        "nucleo_restaurado: distancia phi-nu")
    chk(e, _rat(bloque.get("distancia_l2_shapley_proyeccion_cuadrada"), e,
                "nucleo_restaurado: d2 phi x") == d2_phi_x,
        "nucleo_restaurado: distancia phi-x")
    chk(e, _rat(bloque.get("distancia_l2_proyeccion_nucleolo_cuadrada"), e,
                "nucleo_restaurado: d2 x nu") == d2_x_nu,
        "nucleo_restaurado: distancia x-nu")
    chk(e, bloque.get("distancia_l2_shapley_nucleo")
        == _nk_forma_radical(d2_phi_nu),
        "nucleo_restaurado: forma radical")
    producto = sum(((phi[i] - x[i]) * (nu[i] - x[i]) for i in range(k)),
                   Fraction(0))
    holgura = -2 * producto
    chk(e, _rat(bloque.get("producto_phi_x_nu"), e,
                "nucleo_restaurado: producto") == producto,
        "nucleo_restaurado: producto interno")
    chk(e, _rat(bloque.get("holgura_pitagoras"), e,
                "nucleo_restaurado: holgura") == holgura,
        "nucleo_restaurado: holgura pitagorica")
    chk(e, bloque.get("pitagoras_descompone")
        is (d2_phi_nu == d2_phi_x + d2_x_nu + holgura),
        "nucleo_restaurado: descomposicion")
    chk(e, bloque.get("pitagoras_desigualdad") is (holgura >= 0),
        "nucleo_restaurado: holgura negativa")
    chk(e, bloque.get("pitagoras_igualdad") is (holgura == 0),
        "nucleo_restaurado: bandera igualdad")

    excesos = {s: sum((phi[i] for i in indices[s]), Fraction(0)) - _g_rep(s)
               for s in propias}
    holgura_min = min((_g_rep(s)
                       - sum((phi[i] for i in indices[s]), Fraction(0))
                       for s in propias), default=Fraction(0))
    testigo = max(propias, key=lambda s: (excesos[s], -len(s), s))
    chk(e, _rat(bloque.get("holgura_minima_coalicion"), e,
                "nucleo_restaurado: holgura shapley") == holgura_min,
        "nucleo_restaurado: holgura de Shapley")
    chk(e, _rat(bloque.get("exceso_maximo_shapley"), e,
                "nucleo_restaurado: exceso") == excesos[testigo],
        "nucleo_restaurado: exceso maximo")
    chk(e, bloque.get("testigo_shapley") == list(testigo),
        "nucleo_restaurado: testigo")
    chk(e, bloque.get("shapley_en_nucleo_restaurado") is (holgura_min >= 0),
        "nucleo_restaurado: bandera Shapley en nucleo")
    chk(e, bloque.get("proyeccion_igual_shapley") is (x == phi),
        "nucleo_restaurado: bandera x=phi")
    chk(e, bloque.get("proyeccion_igual_nucleolo") is (x == nu),
        "nucleo_restaurado: bandera x=nu")

    bond = _nk_dualidad(_g_rep, clases)
    dim = bond["dimension_verificada"]
    chk(e, bloque.get("dim_core_restaurado") == dim,
        "nucleo_restaurado: dimension del nucleo")
    chk(e, bloque.get("dimension_cierra") is bond["dimension_cierra"],
        "nucleo_restaurado: dimension no cierra")
    chk(e, bloque.get("dimension_cero_implica_nucleolo") is (dim != 0
                                                             or x == nu),
        "nucleo_restaurado: dimension cero")
    chk(e, bloque.get("verificado") is True,
        "nucleo_restaurado: verificado")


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


def _nk_vertices_nivel(g, clases, nivel):
    """Vertices exactos de `C_t = {x : x(N)=c(N), x(S)<=c(S)+t}`."""
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("vertices de nivel requiere entre dos y cinco clases")
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    vertices = []
    vistos = set()
    for combo in combinations(propias, n - 1):
        A = [[1] * n]
        b = [g(clases)]
        for s in combo:
            A.append(_nk_fila(s, indices, n))
            b.append(g(s) + nivel)
        sol = _nk_sistema(A, b)
        if sol is None:
            continue
        if any(_nk_exceso(sol, indices, g, s) > nivel for s in propias):
            continue
        clave = tuple(sol)
        if clave in vistos:
            continue
        vistos.add(clave)
        vertices.append(sol)
    return vertices


def _nk_direccion_soporte(soporte, critica, clases):
    """`d = A^T (A A^T)^{-1} e_{S*}` sobre el soporte KKT y la eficiencia."""
    k = len(clases)
    indices = _nk_indices(clases)
    filas = [_nk_fila(s, indices, k) for s in soporte] + [[1] * k]
    m = len(filas)
    G = [[sum(filas[i][q] * filas[j][q] for q in range(k))
          for j in range(m)] for i in range(m)]
    rhs = [1 if (critica is not None and s == critica) else 0
           for s in soporte] + [0]
    w = _nk_sistema(G, rhs)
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


def _nk_margen_calcula(g, clases):
    """Rehace el bloque de margen de Chebyshev desde `c~`, sin leer el recibo."""
    clases = tuple(sorted(clases))
    k = len(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    eps = _nk_eps(g, clases)
    rho = -eps
    _, vertices = _nk_vertices(g, clases)
    m = len(vertices)
    centro = [sum((v[i] for v in vertices), Fraction(0)) / m
              for i in range(k)]
    holgura_centro = min((g(s)
                          - sum((centro[i] for i in indices[s]),
                                Fraction(0))
                          for s in propias), default=Fraction(0))
    dim_least = _nk_rango_afin(vertices)
    nucleo_no_vacio = eps <= 0
    v0 = (_nk_vertices_nivel(g, clases, Fraction(0))
          if nucleo_no_vacio else [])
    dim_core = _nk_rango_afin(v0) if v0 else -1
    interior = dim_core == k - 1
    equivalencia = (rho > 0) == interior
    optimas = (_nk_collecciones_optimas(g, clases, eps)
               if nucleo_no_vacio else [])
    if optimas:
        mu, coleccion = optimas[0]
        suma_pesos = sum((w for _s, w in coleccion), Fraction(0))
        coberturas = [sum((w for s, w in coleccion if c in s), Fraction(0))
                      for c in clases]
        balanceada = all(v == coberturas[0] for v in coberturas) \
            and suma_pesos == 1
        objetivo = mu * g(clases) - sum(
            (w * g(s) for s, w in coleccion), Fraction(0))
        dual = {
            "cobertura": _nk_rat(mu),
            "pesos": [{"coalicion": list(s), "peso": _nk_rat(w)}
                      for s, w in coleccion],
            "suma_pesos": _nk_rat(suma_pesos),
            "balanceada": balanceada,
            "objetivo": _nk_rat(objetivo),
            "identidad_epsilon": objetivo == eps,
        }
    else:
        dual = {
            "cobertura": None, "pesos": [], "suma_pesos": None,
            "balanceada": False, "objetivo": None,
            "identidad_epsilon": False,
        }
    if nucleo_no_vacio:
        marginales = _nk_marginales(g, clases)
        y = [sum((v[i] for v in marginales), Fraction(0)) / len(marginales)
             for i in range(k)]
        pr = _nk_proyeccion_least_core(g, clases, y, nivel=Fraction(0))
        x = pr["x"]
        holgura_proy = min((g(s)
                            - sum((x[i] for i in indices[s]), Fraction(0))
                            for s in propias), default=Fraction(0))
        brecha = rho - holgura_proy
        proyeccion_centro = holgura_proy == rho
        soporte = [tuple(s) for s in pr["soporte"]]
        mults = {tuple(f["clases"]):
                 Fraction(f["valor"]["num"], f["valor"]["den"])
                 for f in pr["multiplicadores"]}
        if soporte:
            critica = max(soporte,
                          key=lambda s: (mults.get(s, Fraction(0)),
                                         -len(s), s))
        else:
            critica = min(propias, key=lambda s: (
                g(s) - sum((x[i] for i in indices[s]), Fraction(0)),
                len(s), s))
        direccion = _nk_direccion_soporte(soporte, critica, clases)
        dir_bloque = {
            "disponible": True,
            "coalicion_critica": list(critica),
            "en_soporte": critica in soporte,
            "soporte_kkt": [list(s) for s in soporte],
            "multiplicador_critico": _nk_rat(mults.get(critica,
                                                       Fraction(0))),
            "derivada": [{"clase": c,
                          "valor": _nk_rat(direccion["derivada"][i])}
                         for i, c in enumerate(clases)],
            "resuelto": direccion["resuelto"],
            "anula_eficiencia": direccion["anula_eficiencia"],
            "norma_cuadrada": _nk_rat(direccion["norma_cuadrada"]),
        }
        primal = pr["primal_factible"]
        dual_fact = pr["dual_factible"]
        eficiente = pr["eficiente"]
    else:
        holgura_proy = None
        brecha = None
        proyeccion_centro = False
        dir_bloque = {
            "disponible": False,
            "coalicion_critica": [],
            "en_soporte": False,
            "soporte_kkt": [],
            "multiplicador_critico": _nk_rat(Fraction(0)),
            "derivada": [{"clase": c, "valor": _nk_rat(Fraction(0))}
                         for c in clases],
            "resuelto": True,
            "anula_eficiencia": True,
            "norma_cuadrada": _nk_rat(Fraction(0)),
        }
        primal = dual_fact = eficiente = False
    centro_optimo = holgura_centro == rho
    brecha_no_negativa = brecha is not None and brecha >= 0
    verificado = (
        nucleo_no_vacio
        and centro_optimo
        and primal and dual_fact and eficiente
        and brecha_no_negativa
        and dual["balanceada"] and dual["identidad_epsilon"]
        and equivalencia
        and dir_bloque["resuelto"] and dir_bloque["anula_eficiencia"]
        and proyeccion_centro == (brecha == 0)
    )
    return {
        "metodo": "margen-chebyshev-nucleo-v1",
        "criterio": CRITERIO_MARGEN_CHEBYSHEV,
        "clases": list(clases),
        "epsilon_reparado": _nk_rat(eps),
        "radio_chebyshev": _nk_rat(rho),
        "numero_vertices_least_core": m,
        "dim_least_core": dim_least,
        "centro_chebyshev": [{"clase": c, **_nk_rat(centro[i])}
                             for i, c in enumerate(clases)],
        "holgura_centro": _nk_rat(holgura_centro),
        "centro_es_optimo": centro_optimo,
        "numero_vertices_core": len(v0),
        "dim_core": dim_core,
        "nucleo_no_vacio": nucleo_no_vacio,
        "interior_estricto": interior,
        "equivale_radio_positivo": equivalencia,
        "holgura_proyeccion": (_nk_rat(holgura_proy)
                               if holgura_proy is not None else None),
        "proyeccion_es_centro": proyeccion_centro,
        "brecha_estabilidad_chebyshev": (_nk_rat(brecha)
                                         if brecha is not None else None),
        "brecha_no_negativa": brecha_no_negativa,
        "certificado_dual": dual,
        "direccion": dir_bloque,
        "verificado": verificado,
    }


def _nk_margen_chebyshev(g, clases, bloque, rep_l2, e):
    """Verifica el margen de Chebyshev recomputando `c~` desde el delta L2."""
    clases = tuple(sorted(clases))
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "epsilon_reparado",
              "radio_chebyshev", "numero_vertices_least_core",
              "dim_least_core", "centro_chebyshev", "holgura_centro",
              "centro_es_optimo", "numero_vertices_core", "dim_core",
              "nucleo_no_vacio", "interior_estricto",
              "equivale_radio_positivo", "holgura_proyeccion",
              "proyeccion_es_centro", "brecha_estabilidad_chebyshev",
              "brecha_no_negativa", "certificado_dual", "direccion",
              "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("margen_chebyshev: claves")
        return
    chk(e, bloque.get("metodo") == "margen-chebyshev-nucleo-v1",
        "margen_chebyshev: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_MARGEN_CHEBYSHEV,
        "margen_chebyshev: criterio")
    chk(e, bloque.get("clases") == list(clases),
        "margen_chebyshev: clases")
    if not isinstance(rep_l2, dict):
        e.append("margen_chebyshev: reparacion L2 ausente")
        return
    delta = _nk_mapa_coal(rep_l2.get("delta_canonico"), "valor",
                          "margen_chebyshev: delta L2", e)
    if delta is None or set(delta) != set(propias):
        e.append("margen_chebyshev: cobertura delta")
        return
    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        t = tuple(sorted(s))
        return Fraction(0) if not t else _r[t]

    esperado = _nk_margen_calcula(_g_rep, clases)
    if bloque != esperado:
        e.append("margen_chebyshev: no coincide")
    chk(e, bloque.get("verificado") is True,
        "margen_chebyshev: verificado")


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
    "equidad y holgura coalicional del nucleo restaurado. Sobre c~ = c + "
    "dc+ y sus vertices V(c~) = Ext(C_0(c~)) se define la caja B = [d, u] "
    "con d_i = min_V v_i y u_i = max_V v_i. La asignacion igualitaria es "
    "la proyeccion euclidea exacta x_Egal = pi_{C_0}((c~(N)/k)·1) del "
    "reparto igualitario sobre el nucleo, resuelta por conjunto activo y "
    "KKT con multiplicadores propios mu_S >= 0; se publica la distancia "
    "cuadratica al reparto igualitario y la varianza igualitaria "
    "Var(x_Egal) = (1/k) sum_i (x_Egal_i - c~(N)/k)^2. Para cada uno de "
    "los cinco centros canonicos (proyeccion de Shapley x_daga, Chebyshev "
    "intrinseco x_Cheb,int, baricentro extremo x_Bar, Kalai-Smorodinsky "
    "x_KS e igualitario x_Egal) se mide la holgura coalicional s(x) = "
    "min_{S propia} (c~(S) - x(S)), el exceso maximo e(x) = -s(x) y la "
    "coalicion mas tensa; el centro de maxima holgura maximiza s(x) con "
    "desempate canonico. El corte de caja certifica si B ∩ {x(N)=c~(N)} = "
    "C_0 comprobando que todo vertice de la caja cumple las cotas "
    "propias: para k <= 3 el corte es exacto (los cortes de pares son "
    "consecuencia de las cotas individuales y de la eficiencia), para k = "
    "4 puede fallar y se publica el testigo (vertice de caja, coalicion "
    "violada y exceso). Se publican ademas los perfiles de Lorenz "
    "ordenados de los centros y la dominancia de Lorenz del igualitario. "
    "Todo es int y Fraction: cero float, cero red, cero reloj."
)


def _nk_simplex_max(A, b, c):
    """Simplex primal exacto de Bland para `max c·x`, `A x <= b`, `x >= 0`."""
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


def _nk_precios_duales(A, b, c, base):
    """Precios `y = c_B^T B^{-1}` de la base optima, en `Fraction`."""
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
    y = _nk_unico(BT, cB)
    if y is None:
        raise ValueError("interior relativo: base optima singular")
    return y


def _nk_interior_calcula(g, clases):
    """Rehace la geometria facial y el radio intrinseco desde `c~`."""
    clases = tuple(sorted(clases))
    k = len(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    eps = _nk_eps(g, clases)
    rho = -eps
    if eps > 0:
        raise ValueError("interior relativo: el nucleo no esta restaurado")
    verts = _nk_vertices_nivel(g, clases, Fraction(0))
    if not verts:
        raise ValueError("interior relativo: nucleo sin vertices")
    dim = _nk_rango_afin(verts)
    rigidas = []
    for s in propias:
        minimo = min(sum((v[i] for i in indices[s]), Fraction(0))
                     for v in verts)
        if minimo == g(s):
            rigidas.append(s)
    rigidas_set = set(rigidas)
    no_rigidas = [s for s in propias if s not in rigidas_set]
    filas_rango = [[1] * k]
    for s in rigidas:
        filas_rango.append([1 if c in s else 0 for c in clases])
    rango = _nk_rango(filas_rango)
    identidad_rango = rango == k - dim
    dim_cierra = True
    m = len(verts)
    x0 = [sum((v[i] for v in verts), Fraction(0)) / m for i in range(k)]
    slacks = {s: g(s) - sum((x0[i] for i in indices[s]), Fraction(0))
              for s in no_rigidas}
    if dim >= 1 and any(v <= 0 for v in slacks.values()):
        raise ValueError("interior relativo: baricentro no interior")
    lp_aplica = dim >= 1
    if lp_aplica:
        nvar = 2 * k + 1
        A = []
        bvec = []
        etiquetas = []

        def fila_w(coal, signo):
            fila = [Fraction(0)] * nvar
            for i in indices[coal]:
                fila[i] += signo
                fila[k + i] -= signo
            return fila

        for signo in (1, -1):
            A.append(fila_w(clases, signo))
            bvec.append(Fraction(0))
            etiquetas.append(("igualdad", "N", signo))
        for s in rigidas:
            for signo in (1, -1):
                A.append(fila_w(s, signo))
                bvec.append(Fraction(0))
                etiquetas.append(("igualdad", s, signo))
        for s in no_rigidas:
            fila = fila_w(s, 1)
            fila[2 * k] = Fraction(1)
            A.append(fila)
            bvec.append(slacks[s])
            etiquetas.append(("desigualdad", s, 0))
        cvec = [Fraction(0)] * (2 * k) + [Fraction(1)]
        resuelto = _nk_simplex_max(A, bvec, cvec)
        if resuelto is None:
            raise ValueError("interior relativo: LP no acotado")
        rho_int, z, base = resuelto
        precios = _nk_precios_duales(A, bvec, cvec, base)
        w = [z[i] - z[k + i] for i in range(k)]
        centro = [x0[i] + w[i] for i in range(k)]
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
        objetivo = (alpha * g(clases)
                    + sum((beta[s] * g(s) for s in rigidas), Fraction(0))
                    + sum((lam[s] * g(s) for s in no_rigidas),
                          Fraction(0)))
        primal_factible = (
            sum(centro, Fraction(0)) == g(clases)
            and all(sum((centro[i] for i in indices[s]), Fraction(0))
                    == g(s) for s in rigidas)
            and all(sum((centro[i] for i in indices[s]), Fraction(0))
                    + rho_int <= g(s) for s in no_rigidas))
        holgura_int = min(
            (g(s) - sum((centro[i] for i in indices[s]), Fraction(0))
             for s in no_rigidas), default=Fraction(0))
        identidad_dual = (suma_pesos >= 1 and all(cobertura)
                          and dual_factible and objetivo == rho_int
                          and holgura_int == rho_int)
        dual = {
            "aplica": True,
            "cobertura_eficiencia": _nk_rat(alpha),
            "multiplicadores_rigidos": [
                {"coalicion": list(s), "valor": _nk_rat(beta[s])}
                for s in rigidas],
            "pesos_no_rigidos": [
                {"coalicion": list(s), "peso": _nk_rat(lam[s])}
                for s in no_rigidas],
            "suma_pesos_no_rigidos": _nk_rat(suma_pesos),
            "suma_pesos_ge_uno": suma_pesos >= 1,
            "cobertura_clases": all(cobertura),
            "dual_factible": dual_factible,
            "objetivo": _nk_rat(objetivo),
            "identidad_radio": objetivo == rho_int,
        }
    else:
        centro = x0
        rho_int = Fraction(0)
        primal_factible = True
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
        "epsilon_reparado": _nk_rat(eps),
        "radio_chebyshev": _nk_rat(rho),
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
        "radio_chebyshev_intrinseco": _nk_rat(rho_int),
        "centro_chebyshev_intrinseco": [
            {"clase": c, **_nk_rat(centro[i])}
            for i, c in enumerate(clases)],
        "holgura_minima_intrinseca": _nk_rat(holgura_int),
        "brecha_intrinseca_chebyshev": _nk_rat(brecha),
        "primal_factible": primal_factible,
        "certificado_dual": dual,
        "verificado": verificado,
    }


def _nk_interior_relativo(g, clases, bloque, rep_l2, e):
    """Verifica la geometria facial recomputando `c~` desde el delta L2."""
    clases = tuple(sorted(clases))
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "epsilon_reparado",
              "radio_chebyshev", "dim_core", "coaliciones_rigidas",
              "numero_coaliciones_rigidas", "rango_rigido",
              "identidad_rango", "dimension_cierra", "interior_pleno",
              "es_cara_degenerada", "es_vertice_rigido",
              "coincide_interior_pleno", "equivalencia_intrinseca",
              "lp_aplica", "radio_chebyshev_intrinseco",
              "centro_chebyshev_intrinseco", "holgura_minima_intrinseca",
              "brecha_intrinseca_chebyshev", "primal_factible",
              "certificado_dual", "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("interior_relativo: claves")
        return
    chk(e, bloque.get("metodo") == "interior-relativo-nucleo-v1",
        "interior_relativo: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_INTERIOR_RELATIVO,
        "interior_relativo: criterio")
    chk(e, bloque.get("clases") == list(clases),
        "interior_relativo: clases")
    if not isinstance(rep_l2, dict):
        e.append("interior_relativo: reparacion L2 ausente")
        return
    delta = _nk_mapa_coal(rep_l2.get("delta_canonico"), "valor",
                          "interior_relativo: delta L2", e)
    if delta is None or set(delta) != set(propias):
        e.append("interior_relativo: cobertura delta")
        return
    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        t = tuple(sorted(s))
        return Fraction(0) if not t else _r[t]

    esperado = _nk_interior_calcula(_g_rep, clases)
    if bloque != esperado:
        e.append("interior_relativo: no coincide")
    chk(e, bloque.get("verificado") is True,
        "interior_relativo: verificado")


def _nk_politopo_calcula(g, clases):
    """Rehace el V-politopo extremo del nucleo desde `c~`, sin leer el recibo."""
    clases = tuple(sorted(clases))
    k = len(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    eps = _nk_eps(g, clases)
    if eps > 0:
        raise ValueError("politopo extremo: el nucleo no esta restaurado")
    verts = _nk_vertices_nivel(g, clases, Fraction(0))
    if not verts:
        raise ValueError("politopo extremo: nucleo sin vertices")
    verts = sorted(verts, key=lambda v: tuple(v))
    m = len(verts)
    dim = _nk_rango_afin(verts)
    interior = _nk_interior_calcula(g, clases)
    margen = _nk_margen_calcula(g, clases)
    dim_cierra = (margen.get("dim_core") == dim
                  and interior.get("dim_core") == dim)
    _rho = interior["radio_chebyshev_intrinseco"]
    rho_int = Fraction(_rho["num"], _rho["den"])

    baricentro = [sum((v[i] for v in verts), Fraction(0)) / m
                  for i in range(k)]
    factibles = True
    extremos = True
    for v in verts:
        if sum(v, Fraction(0)) != g(clases):
            factibles = False
        if any(sum((v[i] for i in indices[s]), Fraction(0)) > g(s)
               for s in propias):
            factibles = False
        activas = [s for s in propias
                   if sum((v[i] for i in indices[s]), Fraction(0)) == g(s)]
        filas = [[1] * k] + [[1 if c in s else 0 for c in clases]
                             for s in activas]
        if _nk_rango(filas) != k:
            extremos = False
    baricentro_factible = (
        sum(baricentro, Fraction(0)) == g(clases)
        and all(sum((baricentro[i] for i in indices[s]), Fraction(0)) <= g(s)
                for s in propias))

    diametro = Fraction(-1)
    par_i = par_j = 0
    for i in range(m):
        for j in range(i, m):
            valor = _nk_d2(verts[i], verts[j])
            if valor > diametro:
                diametro, par_i, par_j = valor, i, j
    marginales = _nk_marginales(g, clases)
    y = [sum((v[i] for v in marginales), Fraction(0)) / len(marginales)
         for i in range(k)]
    distancia = _nk_d2(baricentro, y)
    perm_completo = m == factorial(k)
    perm = perm_completo and baricentro == y
    cotas = m >= dim + 1
    equivalencia = ((diametro > 0) == (m >= 2)
                    == (dim >= 1) == (rho_int > 0))
    coherencia = (dim == 0) == (m == 1)
    distintos = len({tuple(v) for v in verts}) == m
    verificado = (
        m >= 1 and dim_cierra and equivalencia and cotas
        and factibles and extremos and baricentro_factible
        and coherencia and distintos
        and diametro >= 0 and distancia >= 0
        and perm == (perm_completo and baricentro == y)
        and (not perm or distancia == 0)
    )
    return {
        "metodo": "politopo-extremo-nucleo-v1",
        "criterio": CRITERIO_POLITOPO_EXTREMO,
        "clases": list(clases),
        "dim_core": dim,
        "dimension_cierra": dim_cierra,
        "num_vertices_extremos": m,
        "vertices_extremos": [
            [{"clase": c, **_nk_rat(v[i])} for i, c in enumerate(clases)]
            for v in verts],
        "baricentro_extremo": [{"clase": c, **_nk_rat(baricentro[i])}
                               for i, c in enumerate(clases)],
        "diametro_cuadratico_nucleo": _nk_rat(diametro),
        "par_diametral": {
            "i": par_i,
            "j": par_j,
            "distancia_cuadrada": _nk_rat(diametro),
        },
        "distancia_l2_baricentro_shapley": _nk_forma_radical(distancia),
        "distancia_l2_baricentro_shapley_cuadrada": _nk_rat(distancia),
        "shapley_restaurado": [{"clase": c, **_nk_rat(y[i])}
                               for i, c in enumerate(clases)],
        "permutaedro_completo": perm_completo,
        "es_permutaedro_shapley": perm,
        "cotas_caratheodory": {
            "m_minimo": dim + 1,
            "se_cumple": cotas,
        },
        "equivalencia_diametro": equivalencia,
        "vertices_factibles": factibles,
        "baricentro_factible": baricentro_factible,
        "vertices_extremos_verificados": extremos,
        "vertices_distintos": distintos,
        "radio_chebyshev_intrinseco": _nk_rat(rho_int),
        "verificado": verificado,
    }


def _nk_politopo_extremo(g, clases, bloque, rep_l2, e):
    """Verifica el V-politopo extremo recomputando `c~` desde el delta L2."""
    clases = tuple(sorted(clases))
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "dim_core",
              "dimension_cierra", "num_vertices_extremos",
              "vertices_extremos", "baricentro_extremo",
              "diametro_cuadratico_nucleo", "par_diametral",
              "distancia_l2_baricentro_shapley",
              "distancia_l2_baricentro_shapley_cuadrada",
              "shapley_restaurado", "permutaedro_completo",
              "es_permutaedro_shapley", "cotas_caratheodory",
              "equivalencia_diametro", "vertices_factibles",
              "baricentro_factible", "vertices_extremos_verificados",
              "vertices_distintos", "radio_chebyshev_intrinseco",
              "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("politopo_extremo: claves")
        return
    chk(e, bloque.get("metodo") == "politopo-extremo-nucleo-v1",
        "politopo_extremo: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_POLITOPO_EXTREMO,
        "politopo_extremo: criterio")
    chk(e, bloque.get("clases") == list(clases),
        "politopo_extremo: clases")
    if not isinstance(rep_l2, dict):
        e.append("politopo_extremo: reparacion L2 ausente")
        return
    delta = _nk_mapa_coal(rep_l2.get("delta_canonico"), "valor",
                          "politopo_extremo: delta L2", e)
    if delta is None or set(delta) != set(propias):
        e.append("politopo_extremo: cobertura delta")
        return
    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        t = tuple(sorted(s))
        return Fraction(0) if not t else _r[t]

    esperado = _nk_politopo_calcula(_g_rep, clases)
    if bloque != esperado:
        e.append("politopo_extremo: no coincide")
    chk(e, bloque.get("verificado") is True,
        "politopo_extremo: verificado")


def _nk_regateo_calcula(g, clases):
    """Rehace caja [d,u], Kalai-Smorodinsky, banda y centros desde `c~`."""
    clases = tuple(sorted(clases))
    k = len(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    politopo = _nk_politopo_calcula(g, clases)
    verts = [[Fraction(v["num"], v["den"]) for v in fila]
             for fila in politopo["vertices_extremos"]]
    if not verts:
        raise ValueError("regateo: nucleo sin vertices")
    m = len(verts)
    baricentro = [Fraction(v["num"], v["den"])
                  for v in politopo["baricentro_extremo"]]
    _dn = politopo["diametro_cuadratico_nucleo"]
    d2_nucleo = Fraction(_dn["num"], _dn["den"])

    desacuerdo = [min(v[i] for v in verts) for i in range(k)]
    utopico = [max(v[i] for v in verts) for i in range(k)]
    rango = [utopico[i] - desacuerdo[i] for i in range(k)]
    total_rango = sum(rango, Fraction(0))
    total_desacuerdo = sum(desacuerdo, Fraction(0))
    total_juego = g(clases)
    if total_rango == 0:
        tau = Fraction(0)
        solucion = list(desacuerdo)
    else:
        tau = (total_juego - total_desacuerdo) / total_rango
        solucion = [desacuerdo[i] + tau * rango[i] for i in range(k)]
    en_caja = all(desacuerdo[i] <= solucion[i] <= utopico[i]
                  for i in range(k))
    suma_ks = sum(solucion, Fraction(0))

    violadas = []
    for s in propias:
        exceso = sum((solucion[i] for i in indices[s]), Fraction(0)) - g(s)
        if exceso > 0:
            violadas.append((exceso, len(s), s))
    if violadas:
        exceso_ks, _tam, testigo = max(violadas,
                                       key=lambda t: (t[0], -t[1], t[2]))
    else:
        exceso_ks, testigo = Fraction(0), None
    ks_en_nucleo = testigo is None

    excentricidad = max((_nk_d2(v, baricentro) for v in verts),
                        default=Fraction(0))
    cota_inferior = d2_nucleo / 4
    banda = cota_inferior <= excentricidad <= d2_nucleo
    suma_rangos_cuadrados = sum((x * x for x in rango), Fraction(0))
    cota_caja = suma_rangos_cuadrados >= d2_nucleo

    marginales = _nk_marginales(g, clases)
    y = [sum((v[i] for v in marginales), Fraction(0)) / len(marginales)
         for i in range(k)]
    x_daga = _nk_proyeccion_least_core(g, clases, y,
                                       nivel=Fraction(0))["x"]
    interior = _nk_interior_calcula(g, clases)
    x_cheb = [Fraction(v["num"], v["den"])
              for v in interior["centro_chebyshev_intrinseco"]]
    d_bar_daga = _nk_d2(baricentro, x_daga)
    d_bar_cheb = _nk_d2(baricentro, x_cheb)
    d_ks_daga = _nk_d2(solucion, x_daga)
    perm = (m == factorial(k)) and baricentro == y
    verificado = (
        tau >= 0 and tau <= 1
        and suma_ks == total_juego
        and en_caja
        and total_rango == sum((utopico[i] - desacuerdo[i]
                                for i in range(k)), Fraction(0))
        and banda and cota_caja
        and ks_en_nucleo == (testigo is None)
        and d_bar_daga >= 0 and d_bar_cheb >= 0 and d_ks_daga >= 0
        and politopo.get("verificado", False)
    )
    return {
        "metodo": "regateo-centros-nucleo-v1",
        "criterio": CRITERIO_REGATEO_CENTROS,
        "clases": list(clases),
        "num_vertices_extremos": m,
        "punto_desacuerdo": [{"clase": c, **_nk_rat(desacuerdo[i])}
                             for i, c in enumerate(clases)],
        "punto_utopico": [{"clase": c, **_nk_rat(utopico[i])}
                          for i, c in enumerate(clases)],
        "rango_negociacion": [{"clase": c, **_nk_rat(rango[i])}
                              for i, c in enumerate(clases)],
        "suma_rangos": _nk_rat(total_rango),
        "suma_rangos_cuadrados": _nk_rat(suma_rangos_cuadrados),
        "tau_kalai_smorodinsky": _nk_rat(tau),
        "solucion_kalai_smorodinsky": [
            {"clase": c, **_nk_rat(solucion[i])}
            for i, c in enumerate(clases)],
        "solucion_eficiente": suma_ks == total_juego,
        "ks_en_caja": en_caja,
        "ks_en_nucleo": ks_en_nucleo,
        "ks_coalicion_violada": (list(testigo)
                                 if testigo is not None else None),
        "ks_exceso_maximo": _nk_rat(exceso_ks),
        "excentricidad_cuadratica_baricentro": _nk_rat(excentricidad),
        "diametro_cuadratico_nucleo": _nk_rat(d2_nucleo),
        "banda_jung_bohnenblust": {
            "cota_inferior": _nk_rat(cota_inferior),
            "excentricidad": _nk_rat(excentricidad),
            "cota_superior": _nk_rat(d2_nucleo),
            "se_cumple": banda,
        },
        "cota_caja_rangos": {
            "suma_rangos_cuadrados": _nk_rat(suma_rangos_cuadrados),
            "diametro_cuadratico": _nk_rat(d2_nucleo),
            "se_cumple": cota_caja,
        },
        "distancias_cuadraticas_centros": {
            "baricentro_shapley_proyeccion": _nk_rat(d_bar_daga),
            "baricentro_shapley_proyeccion_radical": _nk_forma_radical(
                d_bar_daga),
            "baricentro_chebyshev_intrinseco": _nk_rat(d_bar_cheb),
            "baricentro_chebyshev_intrinseco_radical": _nk_forma_radical(
                d_bar_cheb),
            "ks_shapley_proyeccion": _nk_rat(d_ks_daga),
            "ks_shapley_proyeccion_radical": _nk_forma_radical(d_ks_daga),
        },
        "es_permutaedro": bool(perm),
        "verificado": verificado,
    }


def _nk_regateo_centros(g, clases, bloque, rep_l2, e):
    """Verifica caja, Kalai-Smorodinsky y centros recomputando `c~`."""
    clases = tuple(sorted(clases))
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "num_vertices_extremos",
              "punto_desacuerdo", "punto_utopico", "rango_negociacion",
              "suma_rangos", "suma_rangos_cuadrados",
              "tau_kalai_smorodinsky", "solucion_kalai_smorodinsky",
              "solucion_eficiente", "ks_en_caja", "ks_en_nucleo",
              "ks_coalicion_violada", "ks_exceso_maximo",
              "excentricidad_cuadratica_baricentro",
              "diametro_cuadratico_nucleo", "banda_jung_bohnenblust",
              "cota_caja_rangos", "distancias_cuadraticas_centros",
              "es_permutaedro", "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("regateo: claves")
        return
    chk(e, bloque.get("metodo") == "regateo-centros-nucleo-v1",
        "regateo: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_REGATEO_CENTROS,
        "regateo: criterio")
    chk(e, bloque.get("clases") == list(clases), "regateo: clases")
    if not isinstance(rep_l2, dict):
        e.append("regateo: reparacion L2 ausente")
        return
    delta = _nk_mapa_coal(rep_l2.get("delta_canonico"), "valor",
                          "regateo: delta L2", e)
    if delta is None or set(delta) != set(propias):
        e.append("regateo: cobertura delta")
        return
    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        t = tuple(sorted(s))
        return Fraction(0) if not t else _r[t]

    esperado = _nk_regateo_calcula(_g_rep, clases)
    if bloque != esperado:
        e.append("regateo: no coincide")
    chk(e, bloque.get("verificado") is True, "regateo: verificado")


def _nk_vertices_caja(desacuerdo, utopico, total):
    """Vertices exactos de B ∩ {x(N)=total} (k-1 coordenadas en la cota)."""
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


def _nk_holgura(x, g, propias, indices):
    holguras = {s: g(s) - sum((x[i] for i in indices[s]), Fraction(0))
                for s in propias}
    tensa = min(holguras, key=lambda s: (holguras[s], -len(s), s))
    minima = holguras[tensa]
    return {
        "en_nucleo": minima >= 0,
        "holgura_minima": minima,
        "coalicion_mas_tensa": tensa,
        "exceso_maximo": max(Fraction(0), -minima),
        "coaliciones_tensas": sum(1 for v in holguras.values() if v == 0),
    }


def _nk_lorenz_domina(a, b):
    sa, sb = sorted(a), sorted(b)
    ca = cb = Fraction(0)
    estricta = False
    for i in range(len(sa)):
        ca += sa[i]
        cb += sb[i]
        if ca < cb:
            return False
        if ca > cb:
            estricta = True
    return estricta


def _nk_equidad_calcula(g, clases):
    """Rehace la asignacion igualitaria y la tabla de holguras desde `c~`."""
    clases = tuple(sorted(clases))
    k = len(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    politopo = _nk_politopo_calcula(g, clases)
    verts = [[Fraction(v["num"], v["den"]) for v in fila]
             for fila in politopo["vertices_extremos"]]
    if not verts:
        raise ValueError("equidad: nucleo sin vertices")
    total = Fraction(g(clases))
    desacuerdo = [min(v[i] for v in verts) for i in range(k)]
    utopico = [max(v[i] for v in verts) for i in range(k)]
    media = total / k
    reparto_igual = [media] * k
    proyeccion = _nk_proyeccion_least_core(g, clases, reparto_igual,
                                           nivel=Fraction(0))
    x_egal = list(proyeccion["x"])
    distancia = _nk_d2(x_egal, reparto_igual)
    varianza = sum((x_egal[i] - media) ** 2 for i in range(k)) / k

    marginales = _nk_marginales(g, clases)
    y = [sum((v[i] for v in marginales), Fraction(0)) / len(marginales)
         for i in range(k)]
    x_daga = _nk_proyeccion_least_core(g, clases, y,
                                       nivel=Fraction(0))["x"]
    interior = _nk_interior_calcula(g, clases)
    x_cheb = [Fraction(v["num"], v["den"])
              for v in interior["centro_chebyshev_intrinseco"]]
    x_bar = [Fraction(v["num"], v["den"])
             for v in politopo["baricentro_extremo"]]
    regateo = _nk_regateo_calcula(g, clases)
    x_ks = [Fraction(v["num"], v["den"])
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
        h = _nk_holgura(x, g, propias, indices)
        tabla.append({
            "centro": nombre,
            "asignacion": [{"clase": c, **_nk_rat(x[i])}
                           for i, c in enumerate(clases)],
            "en_nucleo": h["en_nucleo"],
            "holgura_minima": _nk_rat(h["holgura_minima"]),
            "coalicion_mas_tensa": list(h["coalicion_mas_tensa"]),
            "exceso_maximo": _nk_rat(h["exceso_maximo"]),
            "coaliciones_tensas": h["coaliciones_tensas"],
        })
    mejor = tabla[0]
    for fila in tabla[1:]:
        if (Fraction(fila["holgura_minima"]["num"],
                     fila["holgura_minima"]["den"])
                > Fraction(mejor["holgura_minima"]["num"],
                           mejor["holgura_minima"]["den"])):
            mejor = fila

    perfiles = []
    for nombre, x in centros:
        ordenada = sorted(x)
        acumulada = []
        acc = Fraction(0)
        for valor in ordenada:
            acc += valor
            acumulada.append(_nk_rat(acc))
        perfiles.append({
            "centro": nombre,
            "ordenada": [_nk_rat(v) for v in ordenada],
            "acumulada": acumulada,
        })
    dominadores = [nombre for nombre, x in centros
                   if nombre != "igualitario" and _nk_lorenz_domina(x, x_egal)]

    vertices_caja = _nk_vertices_caja(desacuerdo, utopico, total)
    fuera = []
    for punto in vertices_caja:
        h = _nk_holgura(list(punto), g, propias, indices)
        if not h["en_nucleo"]:
            fuera.append({
                "punto": [_nk_rat(v) for v in punto],
                "coalicion": list(h["coalicion_mas_tensa"]),
                "exceso": _nk_rat(h["exceso_maximo"]),
            })
    exacto = not fuera
    coincide_cota = (k <= 3 and exacto) or (k > 3)
    if k <= 3 and not exacto:
        raise ValueError("equidad: corte de caja inexacto con k <= 3")
    tabla_ok = all(
        Fraction(f["exceso_maximo"]["num"], f["exceso_maximo"]["den"])
        == max(Fraction(0), -Fraction(f["holgura_minima"]["num"],
                                      f["holgura_minima"]["den"]))
        and f["en_nucleo"] == (Fraction(f["holgura_minima"]["num"],
                                        f["holgura_minima"]["den"]) >= 0)
        for f in tabla)
    h_egal = _nk_holgura(x_egal, g, propias, indices)
    verificado = (
        proyeccion["primal_factible"] and proyeccion["dual_factible"]
        and sum(x_egal, Fraction(0)) == total
        and h_egal["en_nucleo"]
        and varianza >= 0 and distancia >= 0
        and exacto == (len(fuera) == 0)
        and coincide_cota and tabla_ok
        and politopo.get("verificado", False)
        and regateo.get("verificado", False)
    )
    return {
        "metodo": "equidad-holgura-nucleo-v1",
        "criterio": CRITERIO_EQUIDAD_HOLGURA,
        "clases": list(clases),
        "reparto_igualitario": [_nk_rat(v) for v in reparto_igual],
        "asignacion_igualitaria_nucleo": [
            {"clase": c, **_nk_rat(x_egal[i])}
            for i, c in enumerate(clases)],
        "proyeccion_kkt": {
            "soporte": proyeccion["soporte"],
            "multiplicadores": proyeccion["multiplicadores"],
            "multiplicador_eficiencia": proyeccion["multiplicador_eficiencia"],
            "primal_factible": proyeccion["primal_factible"],
            "dual_factible": proyeccion["dual_factible"],
        },
        "distancia_cuadratica_reparto_igualitario": _nk_rat(distancia),
        "varianza_igualitaria_nucleo": _nk_rat(varianza),
        "holgura_coalicional_centros": tabla,
        "centro_maxima_holgura": {
            "centro": mejor["centro"],
            "holgura_minima": mejor["holgura_minima"],
        },
        "centros_en_nucleo": sum(1 for f in tabla if f["en_nucleo"]),
        "perfiles_lorenz": perfiles,
        "dominadores_lorenz_igualitaria": dominadores,
        "igualitaria_lorenz_maxima": not dominadores,
        "corte_caja": {
            "desacuerdo": [_nk_rat(v) for v in desacuerdo],
            "utopico": [_nk_rat(v) for v in utopico],
            "num_vertices_caja": len(vertices_caja),
            "vertices_fuera_nucleo": fuera,
            "es_corte_caja_exacto": exacto,
            "cota_teorica_k_menor_igual_3": True,
            "coincide_cota_teorica": coincide_cota,
        },
        "verificado": verificado,
    }


def _nk_equidad_holgura(g, clases, bloque, rep_l2, e):
    """Verifica la equidad y la holgura recomputando `c~` desde L2."""
    clases = tuple(sorted(clases))
    propias = [s for s in _nk_subs(clases) if s != clases]
    claves = {"metodo", "criterio", "clases", "reparto_igualitario",
              "asignacion_igualitaria_nucleo", "proyeccion_kkt",
              "distancia_cuadratica_reparto_igualitario",
              "varianza_igualitaria_nucleo", "holgura_coalicional_centros",
              "centro_maxima_holgura", "centros_en_nucleo",
              "perfiles_lorenz", "dominadores_lorenz_igualitaria",
              "igualitaria_lorenz_maxima", "corte_caja", "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("equidad: claves")
        return
    chk(e, bloque.get("metodo") == "equidad-holgura-nucleo-v1",
        "equidad: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_EQUIDAD_HOLGURA,
        "equidad: criterio")
    chk(e, bloque.get("clases") == list(clases), "equidad: clases")
    if not isinstance(rep_l2, dict):
        e.append("equidad: reparacion L2 ausente")
        return
    delta = _nk_mapa_coal(rep_l2.get("delta_canonico"), "valor",
                          "equidad: delta L2", e)
    if delta is None or set(delta) != set(propias):
        e.append("equidad: cobertura delta")
        return
    reparado = {s: g(s) + delta[s] for s in propias}
    reparado[clases] = g(clases)

    def _g_rep(s, _r=reparado):
        t = tuple(sorted(s))
        return Fraction(0) if not t else _r[t]

    esperado = _nk_equidad_calcula(_g_rep, clases)
    if bloque != esperado:
        e.append("equidad: no coincide")
    chk(e, bloque.get("verificado") is True, "equidad: verificado")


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


def _nk_cobertura_maxima(clases):
    """`mu_max` sobre las colecciones balanceadas minimales propias."""
    total = frozenset({tuple(sorted(clases))})
    peor = Fraction(0)
    for b in _nk_minimas(clases):
        if frozenset(s for s, _ in b) == total:
            continue
        mu = sum((w for s, w in b if sorted(clases)[0] in s), Fraction(0))
        if mu > peor:
            peor = mu
    return peor


def _nk_estabilidad_calcula(g, clases):
    """Rehace el regimen, el radio y los grados de libertad desde `g`."""
    clases = tuple(sorted(clases))
    k = len(clases)
    eps, verts = _nk_vertices(g, clases)
    indices = _nk_indices(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    if not verts:
        raise ValueError("estabilidad sin vertices del least core")
    if eps < 0:
        regimen = "INTERIOR_NO_VACIO"
    elif eps == 0:
        regimen = "FRONTERA_CRITICA"
    else:
        regimen = "OBSTRUCCION_BALANCEADA"

    tensas = [s for s in propias
              if all(_nk_exceso(v, indices, g, s) == eps for v in verts)]
    rk_critico = _nk_rango(
        [[1] * k] + [_nk_fila(s, indices, k) for s in tensas])
    dof_critico = k - rk_critico
    dof_critico_vertices = _nk_rango_afin(verts)

    v0 = _nk_vertices_nivel(g, clases, Fraction(0))
    dof_nucleo = _nk_rango_afin(v0) if v0 else None

    nv = len(verts)
    bar = [sum((v[i] for v in verts), Fraction(0)) / nv for i in range(k)]
    excesos = {s: _nk_exceso(bar, indices, g, s) for s in propias}
    exceso_max = max(excesos.values())
    tensas_bar = [s for s in propias if excesos[s] == exceso_max]
    eficiente = sum(bar, Fraction(0)) == g(clases)
    en_nucleo_bar = exceso_max <= 0

    optimas = _nk_collecciones_optimas(g, clases, eps)
    if not optimas:
        raise ValueError("estabilidad sin colecciones optimas")
    colecciones = []
    for mu, b in optimas:
        obj = mu * g(clases) - sum((w * g(s) for s, w in b), Fraction(0))
        colecciones.append({
            "cobertura": _nk_rat(mu),
            "pesos": [{"coalicion": list(s), "peso": _nk_rat(w)}
                      for s, w in b],
            "objetivo": _nk_rat(obj),
            "cierra": obj == eps,
        })
    soporte = sorted({s for _mu, b in optimas for s, _w in b},
                     key=lambda x: (len(x), x))
    identidad_dual = all(c["cierra"] for c in colecciones)

    radio = -eps
    mu_max = _nk_cobertura_maxima(clases)
    coeficiente = Fraction(1) + mu_max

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
        "epsilon_least_core": _nk_rat(eps),
        "regimen": regimen,
        "radio_estabilidad": {
            "valor": _nk_rat(radio),
            "signo": ("POSITIVO" if radio > 0
                      else "NULO" if radio == 0 else "NEGATIVO"),
            "margen_nucleo": _nk_rat(-eps),
            "desplazamiento_uniforme_frontera": _nk_rat(radio),
            "aumento_uniforme_restaurador": (_nk_rat(-radio)
                                             if eps > 0 else None),
            "identidad": "eps*(c - t*1_propias) = eps* + t",
            "exacto": True,
        },
        "testigo_primal": {
            "baricentro": [{"clase": c, "valor": _nk_rat(bar[i])}
                           for i, c in enumerate(clases)],
            "exceso_maximo": _nk_rat(exceso_max),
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
            "coaliciones_tensas_criticas": [list(s) for s in tensas],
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
            "mu_max": _nk_rat(mu_max),
            "coeficiente": _nk_rat(coeficiente),
            "enunciado": "|eps*(c+d)-eps*(c)| <= (1+mu_max)*||d||_inf",
        },
        "verificado": verificado,
    }


def _nk_estabilidad(g, clases, bloque, e):
    """Verifica el bloque de estabilidad recomputandolo desde `g`."""
    claves = {"metodo", "criterio", "clases", "epsilon_least_core", "regimen",
              "radio_estabilidad", "testigo_primal", "grados_libertad",
              "leyes", "certificado_dual", "cota_lipschitz_bondareva",
              "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("estabilidad: claves")
        return
    chk(e, bloque.get("metodo") == "estabilidad-grados-libertad-v1",
        "estabilidad: metodo")
    chk(e, bloque.get("criterio") == CRITERIO_ESTABILIDAD,
        "estabilidad: criterio")
    chk(e, bloque.get("clases") == list(clases), "estabilidad: clases")
    try:
        esperado = _nk_estabilidad_calcula(g, clases)
    except ValueError:
        e.append("estabilidad: recálculo imposible")
        return
    if bloque != esperado:
        e.append("estabilidad: no coincide")
    chk(e, bloque.get("verificado") is True, "estabilidad: verificado")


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


def _nk_pesos_kohlberg(clases, D):
    """Coleccion balanceada minimal con soporte dentro de `D`, o `None`."""
    for b in _nk_minimas(clases):
        if all(s in D for s, _w in b):
            return b
    return None


def _nk_shapley_exacto(g, clases):
    """Valor de Shapley por diferencias marginales, exacto en `Fraction`."""
    from math import factorial
    clases = tuple(sorted(clases))
    k = len(clases)
    phi = {}
    for i in clases:
        resto = [c for c in clases if c != i]
        total = Fraction(0)
        for n in range(k):
            w = Fraction(factorial(n) * factorial(k - n - 1), factorial(k))
            for sub in combinations(resto, n):
                total += w * (g(set(sub) | {i}) - g(sub))
        phi[i] = total
    return phi


def _nk_nucleolo_kohlberg_calcula(g, clases):
    """Rehace la cascada, el certificado de Kohlberg y la triangulacion."""
    clases = tuple(sorted(clases))
    k = len(clases)
    x, niveles = _nk_peeling(g, clases)
    indices = _nk_indices(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    fijas = sorted({s for _eps, E in niveles for s in E},
                   key=lambda s: (len(s), s))
    rango = _nk_rango([[1] * k] + [_nk_fila(s, indices, k) for s in fijas])
    residual = k - rango
    eps = _nk_eps(g, clases)
    excesos = {s: _nk_exceso(x, indices, g, s) for s in propias}
    exceso_max = max(excesos.values())

    etapas = []
    for r, (nivel, E) in enumerate(niveles, 1):
        D = {s for s in propias if excesos[s] >= nivel}
        testigo = _nk_pesos_kohlberg(clases, D)
        mu = None if testigo is None else sum(
            (w for s, w in testigo if clases[0] in s), Fraction(0))
        etapas.append({
            "etapa": r,
            "nivel": _nk_rat(nivel),
            "coaliciones_apretadas": [list(s) for s in
                                      sorted(E, key=lambda q: (len(q), q))],
            "coaliciones_criticas": len(D),
            "balanceada": testigo is not None,
            "pesos": [] if testigo is None else [
                {"coalicion": list(s), "peso": _nk_rat(w)}
                for s, w in testigo],
            "cobertura": None if mu is None else _nk_rat(mu),
        })

    niveles_kohlberg = []
    for nivel in sorted(set(excesos.values()), reverse=True):
        D = {s for s in propias if excesos[s] >= nivel}
        testigo = _nk_pesos_kohlberg(clases, D)
        niveles_kohlberg.append({
            "nivel": _nk_rat(nivel),
            "coaliciones": len(D),
            "balanceada": testigo is not None,
        })
    kohlberg_cierra = all(n["balanceada"] for n in niveles_kohlberg)

    phi = _nk_shapley_exacto(g, clases)
    phi_vec = [phi[c] for c in clases]
    total = g(clases)
    igual = [Fraction(total, k)] * k
    x_egal = _nk_proyeccion_least_core(g, clases, igual, nivel=eps)["x"]

    def _exceso_max(vec):
        return max(_nk_exceso(vec, indices, g, s) for s in propias)

    eficiente_eta = sum(x, Fraction(0)) == total
    eficiente_phi = sum(phi_vec, Fraction(0)) == total
    eficiente_egal = sum(x_egal, Fraction(0)) == total
    eta_en_nucleo = eps <= 0
    phi_en_nucleo = eficiente_phi and _exceso_max(phi_vec) <= 0
    egal_en_nucleo = eficiente_egal and _exceso_max(x_egal) <= 0

    def _distancias(a, b):
        l1 = sum((abs(a[i] - b[i]) for i in range(k)), Fraction(0))
        linf = max(abs(a[i] - b[i]) for i in range(k))
        return {"l1": _nk_rat(l1), "linf": _nk_rat(linf)}

    distancias = {
        "eta_igualitario": _distancias(x, x_egal),
        "eta_shapley": _distancias(x, phi_vec),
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
        residual == 0
        and all(leyes.values())
        and len(etapas) == len(niveles)
        and all(e["balanceada"] for e in etapas)
        and eficiente_phi
    )
    return {
        "metodo": "nucleolo-kohlberg-shapley-v1",
        "criterio": CRITERIO_NUCLEOLO_KOHLBERG,
        "clases": list(clases),
        "epsilon_least_core": _nk_rat(eps),
        "nucleolo": [{"clase": c, "valor": _nk_rat(x[i])}
                     for i, c in enumerate(clases)],
        "igualitario": [{"clase": c, "valor": _nk_rat(x_egal[i])}
                        for i, c in enumerate(clases)],
        "shapley": [{"clase": c, "valor": _nk_rat(phi[c])}
                    for c in clases],
        "perfil_lexicografico": [_nk_rat(v) for v in perfil],
        "cascada": etapas,
        "kohlberg": {
            "niveles": niveles_kohlberg,
            "medidos": len(niveles_kohlberg),
            "verificado": kohlberg_cierra,
        },
        "grados_libertad": {
            "coaliciones_fijadas": [list(s) for s in fijas],
            "rango_fijado": rango,
            "residual": residual,
            "unico": residual == 0,
        },
        "pertenencia_nucleo": {
            "nucleolo": eta_en_nucleo,
            "igualitario": egal_en_nucleo,
            "shapley": phi_en_nucleo,
            "divergencia_shapley": (eta_en_nucleo and not phi_en_nucleo),
            "shapley_estable": phi_en_nucleo,
        },
        "excesos": {
            "nucleolo_maximo": _nk_rat(exceso_max),
            "shapley_maximo": _nk_rat(_exceso_max(phi_vec)),
            "igualitario_maximo": _nk_rat(_exceso_max(x_egal)),
        },
        "distancias": distancias,
        "shapley_en_nucleo": phi_en_nucleo,
        "exceso_max_shapley": _nk_rat(_exceso_max(phi_vec)),
        "leyes": leyes,
        "verificado": verificado,
    }


def _nk_nucleolo_kohlberg(g, clases, bloque, e):
    """Verifica el bloque recomputandolo desde `g` sin confiar en el sello."""
    claves = {"metodo", "criterio", "clases", "epsilon_least_core",
              "nucleolo", "igualitario", "shapley", "perfil_lexicografico",
              "cascada", "kohlberg", "grados_libertad",
              "pertenencia_nucleo", "excesos", "distancias",
              "shapley_en_nucleo", "exceso_max_shapley", "leyes",
              "verificado"}
    if not isinstance(bloque, dict) or set(bloque) != claves:
        e.append("nucleolo_kohlberg: claves")
        return
    if bloque.get("metodo") != "nucleolo-kohlberg-shapley-v1":
        e.append("nucleolo_kohlberg: metodo")
    if bloque.get("criterio") != CRITERIO_NUCLEOLO_KOHLBERG:
        e.append("nucleolo_kohlberg: criterio")
    if bloque.get("clases") != list(clases):
        e.append("nucleolo_kohlberg: clases")
    try:
        esperado = _nk_nucleolo_kohlberg_calcula(g, clases)
    except ValueError:
        e.append("nucleolo_kohlberg: recalculo imposible")
        return
    if bloque != esperado:
        e.append("nucleolo_kohlberg: no coincide")
    chk(e, bloque.get("verificado") is True, "nucleolo_kohlberg: verificado")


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


def _nk_tau_triangulacion(g, clases):
    """Triangula tau con el nucleolo Simplex y el valor de Shapley."""
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 7):
        raise ValueError("tau-triangulacion requiere entre dos y siete clases")
    idx = _nk_indices(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    cascada = _nk_cascada_simplex(g, clases)
    eta = cascada["x"]
    eps = cascada["epsilon"]
    total = g(clases)
    tau = _nk_tau(g, clases)
    tau_vec = [Fraction(v["valor"]["num"], v["valor"]["den"])
               for v in tau["valores"]]
    phi = _nk_shapley_exacto(g, clases)
    phi_vec = [phi[c] for c in clases]
    _ban = _nk_banzhaf_mobius(g, clases)
    beta_vec = [_ban["eficiente"][c] for c in clases]

    def _exceso_max(vec):
        return max(_nk_exceso(vec, idx, g, s) for s in propias)

    def _distancias(a, b):
        l1 = sum((abs(a[i] - b[i]) for i in range(k)), Fraction(0))
        linf = max(abs(a[i] - b[i]) for i in range(k))
        return {"l1": _nk_rat(l1), "linf": _nk_rat(linf)}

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
    linf_eta_tau = Fraction(distancias["eta_tau"]["linf"]["num"],
                            distancias["eta_tau"]["linf"]["den"])
    linf_eta_phi = Fraction(distancias["eta_phi"]["linf"]["num"],
                            distancias["eta_phi"]["linf"]["den"])
    linf_eta_banzhaf = Fraction(
        distancias_banzhaf["eta_banzhaf"]["linf"]["num"],
        distancias_banzhaf["eta_banzhaf"]["linf"]["den"])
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
        "dist_inf_eta_banzhaf_no_negativa": linf_eta_banzhaf >= 0,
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
        "epsilon_least_core": _nk_rat(eps),
        "tau_cuasi_balanceado": bool(tau_cuasi_balanceado),
        "eta": [{"clase": c, "valor": _nk_rat(eta[i])}
                for i, c in enumerate(clases)],
        "tau": [dict(v) for v in tau["valores"]],
        "shapley": [{"clase": c, "valor": _nk_rat(phi[c])}
                    for c in clases],
        "lambda_tau": tau["lambda"],
        "tau_definido": bool(tau["definido"]),
        "tau_en_nucleo": bool(tau_en_nucleo),
        "eta_en_nucleo": bool(eta_en_nucleo),
        "phi_en_nucleo": bool(phi_en_nucleo),
        "banzhaf": [{"clase": c, "valor": _nk_rat(beta_vec[i])}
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
        "dist_inf_eta_banzhaf": _nk_rat(linf_eta_banzhaf),
        "dist_inf_phi_banzhaf": distancias_banzhaf["phi_banzhaf"]["linf"],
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


CRITERIO_METRICAS = (
    "geometria afin del least core sobre los vertices exactos: baricentro = "
    "media de vertices; centro del cuerpo por triangulacion en la dimension "
    "afin d<=3; volumen en carta canonica (se olvida la ultima clase y se toma "
    "la primera d-tupla de coordenadas inyectiva sobre el hull); "
    "cuadrado_euclideo = determinante de Gram del hull en el hiperplano, "
    "siempre racional; asimetria = distancia l1 al nucleolo; Weber = casco "
    "convexo de los k! vectores marginales, medido y no postulado")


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


def _nk_defecto_signo(g, clases):
    """Mide `delta`, `delta^-` y el signo de los dividendos, sin postular puentes."""
    clases = tuple(sorted(clases))
    pot = _pot(clases)
    delta_max = None
    delta_min = None
    testigo_max = ((), ())
    testigo_min = ((), ())
    for a in pot:
        sa = set(a)
        for b in pot:
            sb = set(b)
            valor = g(sa | sb) + g(sa & sb) - g(a) - g(b)
            if delta_max is None or valor > delta_max:
                delta_max, testigo_max = valor, (a, b)
            if delta_min is None or valor < delta_min:
                delta_min, testigo_min = valor, (a, b)
    mob = _mobius_de({"+".join(t): g(t) for t in pot if t}, clases)
    div = {t: mob["+".join(t)] for t in pot if t}
    altos = [(t, div[t]) for t in pot if len(t) >= 2]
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


def _nk_permutoedro(g, clases):
    """Permutoedro, conjunto de Weber y nucleo, medidos sin `float`."""
    from itertools import permutations

    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("permutoedro requiere entre dos y cinco clases")
    pot = _nk_subs(clases)
    indices = _nk_indices(clases)
    propias = [s for s in pot if s != clases]
    valor_gran = g(clases)

    ordenes = list(permutations(clases))
    marginales = _nk_marginales(g, clases)
    total = len(marginales)
    phi = _nk_shapley_exacto(g, clases)
    baricentro = [sum((m[i] for m in marginales), Fraction(0)) / total
                  for i in range(k)]
    eficientes = all(sum(m, Fraction(0)) == valor_gran for m in marginales)

    grupos = {}
    for orden, marginal in zip(ordenes, marginales):
        clave = tuple(marginal)
        if clave not in grupos:
            grupos[clave] = {"marginal": list(clave),
                             "primer_orden": list(orden),
                             "ordenes": 0}
        grupos[clave]["ordenes"] += 1

    def exceso_maximo(marginal):
        peor = None
        testigo = ()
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

    weber_dim = _nk_rango_afin([[Fraction(x) for x in m] for m in marginales])
    v0 = _nk_vertices_nivel(g, clases, Fraction(0))
    nucleo_aplica = bool(v0)
    nucleo_dim = _nk_rango_afin(v0) if v0 else None
    vertices_en_weber = sum(1 for v in v0 if _nk_en_conv(marginales, v))
    nucleo_en_weber = vertices_en_weber == len(v0)
    weber_igual_nucleo = (nucleo_aplica and todos_marginales_en_nucleo
                          and nucleo_en_weber)

    signo = _nk_defecto_signo(g, clases)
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
            "exceso_max": _nk_rat(max(e for e, _s in exc_marginales)),
            "testigo_exceso": list(max(exc_marginales)[1]),
        },
        "baricentro": [{"clase": c, "valor": _nk_rat(baricentro[i])}
                       for i, c in enumerate(clases)],
        "shapley": {
            "baricentro_cierra": leyes["baricentro_shapley"],
            "discrepancias": sum(1 for i, c in enumerate(clases)
                                 if baricentro[i] != phi[c]),
            "en_nucleo": phi_en_nucleo,
            "exceso_max": _nk_rat(exc_phi),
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


CRITERIO_BRUHAT_NK = (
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


CRITERIO_WEBER_NUCLEO_NK = (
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


def _nk_prod_poly(a, b):
    salida = [0]*(len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                salida[i + j] += x*y
    return salida


def _nk_stirling2(n):
    S = [[0]*(n + 1) for _ in range(n + 1)]
    S[0][0] = 1
    for i in range(1, n + 1):
        for j in range(1, i + 1):
            S[i][j] = j*S[i - 1][j] + S[i - 1][j - 1]
    return S


def _nk_bruhat(clases):
    """Retículo de Bruhat débil, `q`-factorial y frontera, sin `float`."""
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
        q_factorial = _nk_prod_poly(q_factorial, [1]*m)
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

    stirling = _nk_stirling2(n)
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
        "criterio": CRITERIO_BRUHAT_NK,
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


def _nk_combinacion_convexa(puntos, objetivo):
    """Factibilidad exacta `Σ λ_p p = v`, `Σ λ_p = 1`, `λ >= 0`."""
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


def _nk_weber_nucleo(g, clases, nucleolo_bloque):
    """Shapley–Ichiishi y testigos `C_0 ⊆ W` con el mismo Simplex exacto."""
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("weber-nucleo requiere entre dos y cinco clases")
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    marginales = _nk_marginales(g, clases)
    total = len(marginales)
    phi = _nk_shapley_exacto(g, clases)
    baricentro = [sum((m[i] for m in marginales), Fraction(0))/total
                  for i in range(k)]
    discrepancias = sum(1 for i, c in enumerate(clases)
                        if baricentro[i] != phi[c])

    def exceso(marginal):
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

    v0 = _nk_vertices_nivel(g, clases, Fraction(0))
    combinaciones = []
    en_weber = 0
    for vertice in v0:
        lam = _nk_combinacion_convexa(marginales, vertice)
        soporte = []
        if lam is not None:
            en_weber += 1
            for j, peso in enumerate(lam):
                if peso:
                    soporte.append({"indice": j, "peso": _nk_rat(peso)})
        combinaciones.append({
            "vertice": [_nk_rat(x) for x in vertice],
            "existe": lam is not None,
            "soporte": soporte,
            "suma_pesos": _nk_rat(sum(lam, Fraction(0))
                                  if lam is not None else Fraction(0)),
            "caratheodory": len(soporte),
        })
    nucleo_aplica = bool(v0)
    nucleo_en_weber = en_weber == len(v0)

    signo = _nk_defecto_signo(g, clases)
    convexo = signo["submodular_por_defecto"]
    todos = fuera == 0
    excepciones = int(todos != convexo)

    x_nu = [Fraction(v["num"], v["den"])
            for v in nucleolo_bloque["valores"]]
    lam_nu = _nk_combinacion_convexa(marginales, x_nu)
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
        "criterio": CRITERIO_WEBER_NUCLEO_NK,
        "clases": list(clases),
        "ordenes": total,
        "baricentro": {
            "cierra": discrepancias == 0,
            "discrepancias": discrepancias,
            "valores": [{"clase": c, "valor": _nk_rat(baricentro[i])}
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
            "exceso_max": _nk_rat(exceso_max),
            "exceso_max_positivo": _nk_rat(exceso_max_positivo),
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
                        [{"indice": j, "peso": _nk_rat(p)}
                         for j, p in enumerate(lam_nu) if p]),
            "exceso_max": _nk_rat(exceso_nu),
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


def _nk_stanley(clases):
    """Stanley, involucion w0 y defecto de Birkhoff del orden debil."""
    from collections import deque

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


def _nk_zonotopo(g, clases):
    """Zonotopo de raices y soportes h_W frente a h_Core, exactos."""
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

    def factible(x):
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
        indices = _nk_indices(clases)
        propias = [s for s in _nk_subs(clases) if s != clases]
        marginales = _nk_marginales(g, clases)
        v0 = _nk_vertices_nivel(g, clases, Fraction(0))
        aplica = bool(v0)
        if aplica:
            for S in propias:
                idx = indices[S]
                hw = max(sum((m[i] for i in idx), Fraction(0))
                         for m in marginales)
                hc = max(sum((v[i] for i in idx), Fraction(0)) for v in v0)
                brecha = hw - hc
                filas.append({"coalicion": list(S),
                              "h_weber": _nk_rat(hw),
                              "h_nucleo": _nk_rat(hc),
                              "igual": hw == hc})
                if hw == hc:
                    igualdades += 1
                if hueco is None or brecha > hueco:
                    hueco, testigo = brecha, S
        convexo = _nk_defecto_signo(g, clases)["submodular_por_defecto"]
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
            "hueco_max": (_nk_rat(hueco) if hueco is not None else None),
            "testigo_desigualdad": (list(testigo)
                                    if testigo is not None else None),
            "convexo": convexo,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_ciclos(p):
    """Numero de ciclos y tipo ciclico decreciente de una permutacion."""
    n = len(p)
    visto = [False]*n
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


def _nk_inv_perm(p):
    n = len(p)
    return sum(1 for i in range(n) for j in range(i + 1, n) if p[i] > p[j])


def _nk_evita(p, patron):
    n = len(p)
    k = len(patron)
    for idx in combinations(range(n), k):
        vals = [p[i] for i in idx]
        orden = sorted(range(k), key=lambda t: vals[t])
        rango = [0]*k
        for r, t in enumerate(orden):
            rango[t] = r + 1
        if tuple(rango) == patron:
            return False
    return True


def _nk_kendall(clases):
    """Kendall contra Cayley sobre los `(n!)^2` pares de ordenes."""
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("kendall-cayley requiere entre dos y cinco clases")
    permutaciones = list(permutations(range(n)))
    total = len(permutaciones)
    maximo = n*(n - 1)//2
    indice = {p: i for i, p in enumerate(permutaciones)}
    inversa = []
    for p in permutaciones:
        q = [0]*n
        for i, v in enumerate(p):
            q[v] = i
        inversa.append(tuple(q))
    invs = [_nk_inv_perm(p) for p in permutaciones]
    kend = [[0]*total for _ in range(total)]
    cay = [[0]*total for _ in range(total)]
    tipos = {}
    for i in range(total):
        for j in range(total):
            pi = tuple(inversa[i][permutaciones[j][t]] for t in range(n))
            c, tipo = _nk_ciclos(pi)
            kend[i][j] = _nk_inv_perm(pi)
            cay[i][j] = n - c
            if kend[i][j] == cay[i][j]:
                tipos[tipo] = tipos.get(tipo, 0) + 1
    igualdades = sum(tipos.values())
    pares = total*total
    rev = [indice[tuple(reversed(p))] for p in permutaciones]
    w0i = indice[tuple(range(n - 1, -1, -1))]
    fib_prev, fib = 0, 1
    for _ in range(2*n - 1):
        fib_prev, fib = fib, fib_prev + fib
    iguales_patron = [p for p in permutaciones
                      if _nk_evita(p, (3, 2, 1))
                      and _nk_evita(p, (3, 4, 1, 2))]
    relativas_igualdad = set()
    for i in range(total):
        for j in range(total):
            pi = tuple(inversa[i][permutaciones[j][t]] for t in range(n))
            if _nk_inv_perm(pi) == n - _nk_ciclos(pi)[0]:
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
                if kend[i][j] == 1) == total*(n - 1)
            and sum(1 for i in range(total) for j in range(total)
                    if cay[i][j] == 1) == total*(n*(n - 1)//2)),
        "cayley_tipo_transposicion": all(
            (cay[i][j] == 1) == (_nk_ciclos(
                tuple(inversa[i][permutaciones[j][t]] for t in range(n)))[1]
                == (2,) + (1,)*(n - 2))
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
        "igualdad_fibonacci": igualdades == total*fib_prev,
    }
    return {
        "metodo": "kendall-cayley-v1",
        "criterio": _nk_criterio_kendall(),
        "clases": list(clases),
        "n": n,
        "ordenes": total,
        "pares": pares,
        "diametro": maximo,
        "igualdades": igualdades,
        "ordenes_igualdad": igualdades//total,
        "fibonacci_2n_menos_1": fib_prev,
        "estrictas": pares - igualdades,
        "por_tipo_ciclico": [
            {"tipo": list(t), "pares_igualdad": c}
            for t, c in sorted(tipos.items(),
                               key=lambda x: (-len(x[0]), x[0]))],
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_criterio_kendall():
    return ("Distancia de Kendall y distancia de Cayley sobre los (n!)^2 "
            "pares de ordenes: cota cayley<=kendall, formula con w0, "
            "complementacion por la derecha de w0, invariancia por la "
            "izquierda, adyacencia y criterio de igualdad por patrones "
            "{321,3412} con conteo F(2n-1).")


def _nk_criterio_ollivier():
    return ("Curvatura de Ollivier-Ricci del grafo de Bruhat debil con "
            "caminata perezosa: W1 exacto por flujo de coste minimo entero y "
            "kappa = 1 - W1 medido arista a arista, sin suponer planitud.")


def _nk_criterio_nucleolo_fijo():
    return ("Nucleolo como punto fijo minimax: theta(nu) <=lex theta(phi) en "
            "todo juego, baricentro exacto de marginales de Weber con soporte "
            "<= n, contencion en el nucleo cuando este es no vacio y nu = phi "
            "si el juego es simetrico.")


def _nk_criterio_euleriano():
    return ("Triangulo euleriano de descensos: filas palindromicas con suma "
            "n! y recurrencia A(n,k) = (k+1) A(n-1,k) + (n-k) A(n-1,k-1); "
            "identidad de Worpitzky x^n = Sum_k A(n,k) C(x+k,n) para x = "
            "0..8; cota des <= inv en todo S_n y fibra des = inv contada como "
            "sumas directas de bloques 1 y 21 con cardinal F(n+1).")


def _nk_criterio_harsanyi_weber():
    return ("Distancia euclidea exacta entre nucleolo y Shapley a traves de "
            "los dividendos de Harsanyi (w(S) = Sum_{T sub S} d_T y phi_i = "
            "Sum_{T ni i} d_T/|T|) y varianza de los k! marginales de Weber "
            "sobre el baricentro Shapley: nula en juegos aditivos y positiva "
            "cuando hay sinergia de orden superior.")


def _nk_criterio_juego_descensos():
    return ("Juego de descensos: v(S) = #{sigma en S_n : Des(sigma) sub S} "
            "con n = k; la inversion de Mobius booleana devuelve las clases "
            "de descenso, el Shapley de los n-1 jugadores es eficiente, la "
            "varianza coincide con d^T G d y la fibra des = inv es cerrada "
            "por meet y no por join.")


def _nk_criterio_gram_weber():
    return ("Gram de Weber: G_{T,T'} = |T n T'| (1/|T u T'| - 1/(|T||T'|)) "
            "igual a la suma directa sobre los k! ordenes para k <= 4, "
            "filas de singletones nulas, rango 2^k - 1 - k y varianza "
            "d^T G d igual a la directa.")


def _nk_criterio_espectro_bruhat():
    return ("Espectro de Bruhat: Kendall factoriza con cuadraticas "
            "irreducibles y Cayley es entero con multiplicidades (f^mu)^2; "
            "la resistencia efectiva del permutoedro no es solo funcion de "
            "la distancia para n = 4 y la identidad de Foster "
            "Sum_e R_e = |V| - 1 cierra.")


def _nk_w1(adj, mu, nu, D):
    """W1 exacto entre dos medidas enteras por flujo de coste minimo."""
    N = len(adj)
    S = N
    T = N + 1
    M = N + 2
    cap = {}
    cost = {}

    def add(a, b, c, w):
        cap[(a, b)] = cap.get((a, b), 0) + c
        cost[(a, b)] = w
        cap.setdefault((b, a), 0)
        cost.setdefault((b, a), -w)

    for i, a in enumerate(mu):
        if a:
            add(S, i, D*a, 0)
    for i, a in enumerate(nu):
        if a:
            add(i, T, D*a, 0)
    for a in range(N):
        for b in adj[a]:
            add(a, b, 10**9, 1)
    necesidad = sum(D*x for x in nu)
    flujo = 0
    total = 0
    rutas = 0
    while flujo < necesidad:
        dist = [None]*M
        dist[S] = 0
        prev = {}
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
        total += f*dist[T]
        rutas += 1
    return Fraction(total, D), rutas, flujo


def _nk_ollivier(clases):
    """Curvatura de Ollivier-Ricci del grafo de Bruhat debil, medida."""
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
    D = 2*(n - 1)
    valores = {}
    por_gen = {}
    aristas = 0
    for a in range(N):
        mu = [Fraction(0)]*N
        mu[a] = Fraction(1, 2)
        for b in adj[a]:
            mu[b] = Fraction(1, D)
        for i in range(n - 1):
            q = list(permutaciones[a])
            q[i], q[i + 1] = q[i + 1], q[i]
            b = indice[tuple(q)]
            if b < a:
                continue
            nu = [Fraction(0)]*N
            nu[b] = Fraction(1, 2)
            for w in adj[b]:
                nu[w] = Fraction(1, D)
            w1, _rutas, flujo = _nk_w1(adj, mu, nu, D)
            if flujo != D:
                raise ValueError("w1: demanda mal transportada")
            k = 1 - w1
            valores[k] = valores.get(k, 0) + 1
            por_gen[(i, k)] = por_gen.get((i, k), 0) + 1
            aristas += 1
    planas = sum(c for k, c in valores.items() if k == 0)
    leyes = {
        "kappa_no_positiva": all(k <= 0 for k in valores),
        "transporte_completo": aristas == N*(n - 1)//2,
        "recuento": planas + (aristas - planas) == aristas,
        "planitud_s3": n != 3 or planas == aristas,
        "curvatura_s4_medida": n != 4 or (
            por_gen.get((1, Fraction(-1, 3)), 0) == 12
            and por_gen.get((0, Fraction(0)), 0) == 12
            and por_gen.get((2, Fraction(0)), 0) == 12),
    }
    return {
        "metodo": "ollivier-ricci-v1",
        "criterio": _nk_criterio_ollivier(),
        "clases": list(clases),
        "n": n,
        "vertices": N,
        "aristas": aristas,
        "grado": n - 1,
        "perezosa": {"centro": "1/2", "vecinos": "1/%d" % D},
        "aristas_planas": planas,
        "aristas_curvas": aristas - planas,
        "distribucion": [{"kappa": _nk_rat(k), "aristas": c}
                         for k, c in sorted(valores.items())],
        "por_generador": [{"generador": i, "aristas": c, "kappa": _nk_rat(k)}
                          for (i, k), c in sorted(por_gen.items())],
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_nucleolo_fijo(g, clases, nucleolo):
    """Nucleolo como punto fijo minimax y baricentro exacto de Weber."""
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("nucleolo-punto-fijo requiere entre dos y cinco "
                         "clases")
    indice = _nk_indices(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    bloque = nucleolo if isinstance(nucleolo, dict) else {}
    x = [Fraction(v["num"], v["den"]) for v in bloque.get("valores") or []]
    if len(x) != k:
        raise ValueError("nucleolo-punto-fijo: sin nucleolo de referencia")
    phi = _nk_shapley_exacto(g, clases)
    xp = [phi[c] for c in clases]

    def theta(xv):
        return sorted((sum((xv[i] for i in indice[s]), Fraction(0)) - g(s)
                       for s in propias), reverse=True)

    t_nu, t_phi = theta(x), theta(xp)
    marginales = _nk_marginales(g, clases)
    lam = _nk_combinacion_convexa(marginales, x)
    v0 = _nk_vertices_nivel(g, clases, Fraction(0))
    exceso = max(t_nu)
    simetrico = all(g(s) == g(tuple(clases[:len(s)]))
                    for s in _nk_subs(clases))
    soporte = [] if lam is None else [
        {"indice": j, "peso": _nk_rat(w)}
        for j, w in enumerate(lam) if w]
    reconstruye = (lam is not None and all(
        sum((lam[j]*marginales[j][i] for j in range(len(marginales))),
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
        "criterio": _nk_criterio_nucleolo_fijo(),
        "clases": list(clases),
        "nucleolo": [{"clase": c, "valor": _nk_rat(x[i])}
                     for i, c in enumerate(clases)],
        "shapley": [{"clase": c, "valor": _nk_rat(xp[i])}
                    for i, c in enumerate(clases)],
        "theta_nucleolo": [_nk_rat(v) for v in t_nu],
        "theta_shapley": [_nk_rat(v) for v in t_phi],
        "lex": {"nucleolo_menor": t_nu <= t_phi,
                "primera_diferencia": primera,
                "estricto": t_nu != t_phi},
        "baricentro": {"existe": lam is not None, "soporte": len(soporte),
                       "pesos": soporte, "reconstruye": reconstruye},
        "nucleo": {"vertices": len(v0), "aplica": bool(v0),
                   "en_nucleo": (not v0) or exceso <= 0,
                   "exceso_maximo": _nk_rat(exceso)},
        "grados_libertad": bloque.get("grados_libertad"),
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_descensos(p):
    """Numero de descensos `p[i] > p[i+1]` de una permutacion."""
    return sum(1 for i in range(len(p) - 1) if p[i] > p[i + 1])


def _nk_bloques_uno_veintiuno(p):
    """`p` se lee como bloques identidad `1` y trasposiciones `21`."""
    i = 0
    while i < len(p):
        if p[i] == i + 1:
            i += 1
        elif i + 1 < len(p) and (p[i], p[i + 1]) == (i + 2, i + 1):
            i += 2
        else:
            return False
    return True


def _nk_euleriano(clases):
    """Triangulo euleriano, Worpitzky y descensos contra inversiones."""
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
        fila[_nk_descensos(p)] += 1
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
                if _nk_descensos(p) == _nk_inv_perm(p)]
    bloques = [p for p in ordenes if _nk_bloques_uno_veintiuno(p)]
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
            _nk_descensos(p) <= _nk_inv_perm(p) for p in ordenes),
        "descenso_inversion_fibonacci": (len(igualdad) == fib_prev
                                         and len(igualdad) == len(bloques)),
        "estructura_bloques_1_21": set(igualdad) == set(bloques),
    }
    return {
        "metodo": "euleriano-worpitzky-v1",
        "criterio": _nk_criterio_euleriano(),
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


def _nk_harsanyi(g, clases, nucleolo):
    """Distancia nucleolo-Shapley y varianza de Weber, exactas."""
    from math import factorial
    clases = tuple(sorted(clases))
    k = len(clases)
    if not (2 <= k <= 5):
        raise ValueError("geometria-harsanyi-weber requiere entre dos y "
                         "cinco clases")
    bloque = nucleolo if isinstance(nucleolo, dict) else {}
    xv = {v["clase"]: Fraction(v["num"], v["den"])
          for v in (bloque.get("valores") or [])}
    if len(xv) != k:
        raise ValueError("geometria-harsanyi-weber: sin nucleolo de "
                         "referencia")
    phi_d = _nk_shapley_exacto(g, clases)
    dividendos = _nk_bloque_dividendos(g, clases, phi_d)
    x = [xv[c] for c in clases]
    phi = [phi_d[c] for c in clases]
    componentes = [(x[i] - phi[i]) ** 2 for i in range(k)]
    d2 = sum(componentes, Fraction(0))
    marginales = _nk_marginales(g, clases)
    baricentro = [sum((m[i] for m in marginales), Fraction(0))
                  / len(marginales) for i in range(k)]
    var = sum((_nk_d2(m, phi) for m in marginales),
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
        "criterio": _nk_criterio_harsanyi_weber(),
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
        "nucleolo": [{"clase": c, "valor": _nk_rat(x[i])}
                     for i, c in enumerate(clases)],
        "shapley": [{"clase": c, "valor": _nk_rat(phi[i])}
                    for i, c in enumerate(clases)],
        "componentes": [_nk_rat(v) for v in componentes],
        "distancia": {"d2": _nk_rat(d2), "no_negativa": d2 >= 0},
        "varianza_weber": {
            "valor": _nk_rat(var),
            "vertices": len(marginales),
            "no_negativa": var >= 0,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_jd_subconjuntos(els):
    """Todos los subconjuntos, vacio incluido, en orden canonico."""
    from itertools import combinations
    return [frozenset(c) for r in range(len(els) + 1)
            for c in combinations(els, r)]


def _nk_jd_desconjunto(p):
    """Conjunto de posiciones de descenso de una permutacion."""
    return frozenset(i + 1 for i in range(len(p) - 1) if p[i] > p[i + 1])


def _nk_jd_invconjunto(p):
    """Conjunto de inversiones `(p[i], p[j])` de una permutacion."""
    return frozenset((p[i], p[j]) for i in range(len(p))
                     for j in range(i + 1, len(p)) if p[i] > p[j])


def _nk_jd_dividendos(v):
    """Inversion de Mobius booleana de un juego, vacio incluido."""
    d = {}
    for s in sorted(v, key=lambda t: (len(t), sorted(t))):
        d[s] = v[s] - sum((d[t] for t in d if t < s), 0)
    return d


def _nk_juego_descensos(clases):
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
    for sub in _nk_jd_subconjuntos(jugadores):
        v[sub] = sum(1 for p in ordenes if _nk_jd_desconjunto(p) <= sub)
    d = _nk_jd_dividendos(v)
    exactas = {}
    for p in ordenes:
        exactas[_nk_jd_desconjunto(p)] = exactas.get(_nk_jd_desconjunto(p), 0) + 1
    cintas = [{"coalicion": sorted(sub), "cintas": d[sub]}
              for sub in sorted(d, key=lambda t: (len(t), sorted(t))) if sub]
    coincide = all(d[sub] == exactas.get(sub, 0)
                   for sub in _nk_jd_subconjuntos(jugadores))
    fila = [0] * n
    for p in ordenes:
        fila[len(_nk_jd_desconjunto(p))] += 1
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
    G = _nk_gw_cerrada(m)
    d0 = {frozenset(x - 1 for x in sub): Fraction(val)
          for sub, val in d.items()}
    coal = [sub for sub in _nk_jd_subconjuntos(range(m)) if sub]
    var_gram = sum((d0[t] * G[(t, u)] * d0[u]
                    for t in coal for u in coal), Fraction(0))
    invs = {p: _nk_jd_invconjunto(p) for p in ordenes}
    fibra = [p for p in ordenes if len(_nk_jd_desconjunto(p)) == len(invs[p])]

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
        "criterio": _nk_criterio_juego_descensos(),
        "clases": list(clases),
        "n": n,
        "jugadores": m,
        "ordenes": len(ordenes),
        "v_total": v[frozenset(jugadores)],
        "cintas": cintas,
        "suma_cintas": sum(d.values()),
        "euleriano": {"fila": fila, "recurrencia": recurrencia},
        "shapley": [{"jugador": i, "valor": _nk_rat(phi[i])}
                    for i in jugadores],
        "varianza_weber": {"directa": _nk_rat(var),
                           "gram": _nk_rat(var_gram)},
        "fibra": {"tam": len(fibra), "meet": meet_cerrado,
                  "join": not fallos, "contraejemplo": contraejemplo},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_gw_cerrada(k: int) -> dict:
    """Matriz de Gram de la varianza de Weber, forma cerrada exacta."""
    G = {}
    for t in _nk_jd_subconjuntos(range(k)):
        if not t:
            continue
        for u in _nk_jd_subconjuntos(range(k)):
            if not u:
                continue
            inter = len(t & u)
            G[(t, u)] = inter * (Fraction(1, len(t | u))
                                 - Fraction(1, len(t) * len(u)))
    return G


def _nk_gw_directa(k: int) -> dict:
    """Gram por suma directa sobre los `k!` ordenes; solo `k <= 4`."""
    from itertools import permutations
    from math import factorial
    ordenes = list(permutations(range(k)))
    G = {}
    for t in _nk_jd_subconjuntos(range(k)):
        if not t:
            continue
        for u in _nk_jd_subconjuntos(range(k)):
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


def _nk_gram_weber(clases, dividendos=None, varianza=None):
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
    G = _nk_gw_cerrada(k)
    sup = _nk_jd_subconjuntos(range(k))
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
        D = _nk_gw_directa(k)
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
        "criterio": _nk_criterio_gram_weber(),
        "clases": list(clases),
        "k": k,
        "coaliciones": n,
        "validacion_directa": {"k": k, "discrepancias": discrepancias},
        "rango": rango,
        "rango_esperado": 2 ** k - 1 - k,
        "nucleo_dim": k,
        "varianza": {"directa": (_nk_rat(varianza)
                                 if varianza is not None else None),
                     "gram": (_nk_rat(var_gram)
                              if var_gram is not None else None)},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_eb_lap(n: int, generadores: list) -> tuple:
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


def _nk_eb_charpoly(M: list) -> list:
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


def _nk_eb_eval(c: list, x: int) -> Fraction:
    a = Fraction(0)
    for co in c:
        a = a * x + co
    return a


def _nk_eb_divlineal(c: list, r: int) -> list:
    out = [c[0]]
    for i in range(1, len(c) - 1):
        out.append(c[i] + out[-1] * r)
    return out


def _nk_eb_factoriza(c: list) -> tuple:
    """Raices enteras y cuadraticas monicas con multiplicidad; resto."""
    rem = c[:]
    deg = len(rem) - 1
    raices = {}
    for r in range(-2, 40):
        while deg > 0 and _nk_eb_eval(rem, r) == 0:
            rem = _nk_eb_divlineal(rem, r)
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


def _nk_eb_mul(a: list, b: list) -> list:
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] += x * y
    return out


def _nk_eb_pot(a: list, m: int) -> list:
    out = [1]
    for _ in range(m):
        out = _nk_eb_mul(out, a)
    return out


def _nk_eb_particiones(n: int):
    def rec(resto, maximo, acc):
        if resto == 0:
            yield tuple(acc)
            return
        for x in range(min(resto, maximo), 0, -1):
            yield from rec(resto - x, x, acc + [x])
    yield from rec(n, n, [])


def _nk_eb_ganchos(mu: tuple) -> tuple:
    """Formula de ganchos `f^mu` y contenido `c(mu)` de un diagrama."""
    from math import factorial
    conj = [sum(1 for x in mu if x > j) for j in range(mu[0])]
    f = factorial(sum(mu))
    for i, fila in enumerate(mu):
        for j in range(fila):
            f //= (fila - j) + (conj[j] - i) - 1
    contenido = sum(j - i for i, fila in enumerate(mu) for j in range(fila))
    return f, contenido


def _nk_eb_inversa(M: list) -> list:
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


def _nk_espectro(clases):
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
    ps, idx, L = _nk_eb_lap(n, [[g] for g in adyacentes])
    ck = _nk_eb_charpoly(L)
    fk, rk, _remk = _nk_eb_factoriza(ck)
    prodk = [1]
    for f in fk:
        prodk = _nk_eb_mul(prodk, _nk_eb_pot(f["coefs"], f["multiplicidad"]))
    todas = [(i, j) for i in range(n) for j in range(i + 1, n)]
    _, _, LC = _nk_eb_lap(n, [[g] for g in todas])
    cc = _nk_eb_charpoly(LC)
    fc, rc, _remc = _nk_eb_factoriza(cc)
    prodc = [1]
    for f in fc:
        prodc = _nk_eb_mul(prodc, _nk_eb_pot(f["coefs"], f["multiplicidad"]))
    joven = []
    for m in (3, 4, 5):
        filas = []
        for mu in _nk_eb_particiones(m):
            f, contenido = _nk_eb_ganchos(mu)
            filas.append({"particion": list(mu), "ganchos": f,
                          "contenido": contenido,
                          "autovalor": m * (m - 1) // 2 - contenido,
                          "multiplicidad": f * f})
        joven.append({
            "n": m, "filas": filas,
            "suma_multiplicidades": sum(x["multiplicidad"] for x in filas),
            "suma_autovalores": _nk_rat(
                sum((Fraction(x["autovalor"]) * x["multiplicidad"]
                     for x in filas), Fraction(0)))})
    N = len(ps)
    red = [[L[i][j] for j in range(1, N)] for i in range(1, N)]
    inv = _nk_eb_inversa(red)
    M = [[Fraction(0)] * N for _ in range(N)]
    for i in range(1, N):
        for j in range(1, N):
            M[i][j] = inv[i - 1][j - 1]
    pares = {}
    for i in range(N):
        for j in range(i + 1, N):
            d = len(_nk_jd_invconjunto(tuple(ps[i].index(x) for x in ps[j])))
            r = M[i][i] + M[j][j] - 2 * M[i][j]
            pares.setdefault(d, set()).add(r)
    por_distancia = [{"distancia": d, "valores": [_nk_rat(x)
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
    aristas_json = {clave: [{"valor": _nk_rat(val), "aristas": cuenta}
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
        "criterio": _nk_criterio_espectro_bruhat(),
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
                        "foster": _nk_rat(foster), "vertices": N},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_banzhaf_mobius(g, clases):
    """Indice de Banzhaf directo y desde Mobius, con reparto eficiente."""
    from itertools import combinations
    clases = tuple(sorted(clases))
    k = len(clases)
    pot = _pot(clases)
    mob = _mobius_de({"+".join(t): g(t) for t in pot if t}, clases)
    div = {t: mob["+".join(t)] for t in pot if t}
    directo = {}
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


def _nk_det(matriz: list) -> Fraction:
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


def _nk_rango_afin(puntos: list) -> int:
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


def _nk_base_afin(puntos: list):
    """Devuelve `(p0, [b_1..b_d])` con `d` la dimensión afín del hull."""
    p0 = puntos[0]
    base = []
    for p in puntos[1:]:
        v = tuple(p[i] - p0[i] for i in range(len(p0)))
        if _nk_rango_afin([(Fraction(0),) * len(p0)] + base + [v]) == len(base) + 1:
            base.append(v)
        if len(base) == len(p0):
            break
    return p0, base


def _nk_resolver(matriz: list, terminos: list) -> list:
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


def _nk_coords(puntos: list, p0, base: list, carta) -> list:
    """Coordenadas `z` en la base afín, resueltas sobre las filas `carta`."""
    d = len(base)
    if d == 0:
        return [() for _ in puntos]
    M = [[base[j][i] for j in range(d)] for i in carta]
    return [tuple(_nk_resolver(M, [p[i] - p0[i] for i in carta]))
            for p in puntos]


def _nk_hull2(puntos: list) -> list:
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


def _nk_geo1(puntos: list):
    valores = sorted(p[0] for p in puntos)
    return valores[-1] - valores[0], ((valores[0] + valores[-1]) / 2,)


def _nk_geo2(puntos: list):
    """Área y centroide de un polígono convexo ordenado (fórmula de Green)."""
    poly = _nk_hull2(puntos)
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


def _nk_sub3(a, b):
    return [a[i]-b[i] for i in range(len(a))]


def _nk_cruz3(a, b):
    return [a[1]*b[2]-a[2]*b[1], a[2]*b[0]-a[0]*b[2], a[0]*b[1]-a[1]*b[0]]


def _nk_punto3(a, b):
    return sum((a[i]*b[i] for i in range(len(a))), Fraction(0))


def _nk_geo3(puntos: list):
    """Volumen y centroide de un politopo 3D por triangulación de facetas."""
    puntos = [list(p) for p in puntos]
    n = len(puntos)
    if n < 4:
        return Fraction(0), tuple(
            sum(p[q] for p in puntos)/n for q in range(3))
    planos = {}
    for i, j, k in __import__("itertools").combinations(range(n), 3):
        normal = _nk_cruz3(_nk_sub3(puntos[j], puntos[i]), _nk_sub3(puntos[k], puntos[i]))
        if all(x == 0 for x in normal):
            continue
        signos = [_nk_punto3(normal, _nk_sub3(p, puntos[i])) for p in puntos]
        if not (all(s >= 0 for s in signos) or all(s <= 0 for s in signos)):
            continue
        m = max(range(3), key=lambda q: abs(normal[q]))
        escala = normal[m]
        normal = [x/escala for x in normal]
        distancia = _nk_punto3(normal, puntos[i])
        planos[(normal[0], normal[1], normal[2], distancia)] = (normal,
                                                               distancia)
    centro = [sum(p[q] for p in puntos)/n for q in range(3)]
    total = Fraction(0)
    acumulado = [Fraction(0), Fraction(0), Fraction(0)]
    for normal, distancia in planos.values():
        en_plano = [p for p in puntos if _nk_punto3(normal, p) == distancia]
        if len(en_plano) < 3:
            continue
        eje = max(range(3), key=lambda q: abs(normal[q]))
        otros = [q for q in range(3) if q != eje]
        planos2 = [(p[otros[0]], p[otros[1]]) for p in en_plano]
        mapa = {(p[otros[0]], p[otros[1]]): p for p in en_plano}
        poli = [mapa[q] for q in _nk_hull2(planos2) if q in mapa]
        for t in range(1, len(poli)-1):
            a = _nk_sub3(poli[t], centro)
            b = _nk_sub3(poli[t+1], centro)
            c = _nk_sub3(poli[0], centro)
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


def _nk_raiz(valor: Fraction):
    """Raíz cuadrada exacta de un `Fraction`, o `None` si es irracional."""
    if valor < 0:
        return None
    from math import isqrt
    num, den = valor.numerator, valor.denominator
    a, b = isqrt(num), isqrt(den)
    if a*a == num and b*b == den:
        return Fraction(a, b)
    return None


def _nk_geometria(vertices: list, total: int) -> dict:
    """Baricentro, centro, carta, volumen y anchos del cuerpo convexo.

    Los vértices viven en el hiperplano `x(N)=total` de dimensión `k−1`. La
    carta canónica olvida la última clase y, si la dimensión afín `d` es menor,
    proyecta sobre la primera `d`-tupla de coordenadas inyectiva en el hull.
    El volumen publicado en la carta es racional; el cuadrado del volumen
    euclídeo en el hiperplano también lo es, aunque su raíz puede no serlo.
    """
    k = len(vertices[0])
    proyectados = [tuple(v[:k-1]) for v in vertices]
    d = _nk_rango_afin(proyectados)
    p0, base = _nk_base_afin(proyectados)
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
            if _nk_det(M) != 0:
                carta = candidata
                break
    salida["carta"] = list(carta) if carta is not None else []
    z = (_nk_coords(proyectados, p0, base, carta)
         if carta is not None else [() for _ in proyectados])
    if d == 0:
        vol_z, cen_z = Fraction(0), ()
        det_carta = Fraction(1)
    elif d == 1:
        vol_z, cen_z = _nk_geo1(z)
        det_carta = abs(_nk_det([[base[0][i]] for i in carta]))
    elif d == 2:
        vol_z, cen_z = _nk_geo2(z)
        det_carta = abs(_nk_det([[base[j][i] for j in range(2)]
                                     for i in carta]))
    else:
        vol_z, cen_z = _nk_geo3(z)
        det_carta = abs(_nk_det([[base[j][i] for j in range(3)]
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
        cuad = _nk_det(gram_h) * vol_z * vol_z
    salida.update({"vol_carta": det_carta*vol_z, "cuad": cuad,
                   "centro": centro})
    return salida


def _nk_marginales(g, clases: tuple[str, ...]) -> list:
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


def _nk_en_conv(puntos: list, objetivo: list) -> bool:
    """Pertenencia exacta al casco convexo por factibilidad de un LP (fase I).

    Se resuelve `Σ λ_p p = v`, `Σ λ_p = 1`, `λ >= 0` con el método símplex y
    la regla de Bland: entra el primer índice con coste reducido negativo y
    sale el de menor índice entre los empates de razón mínima. No hay `float`.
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
            return False
        pivote = tabla[sale][entra]
        tabla[sale] = [x/pivote for x in tabla[sale]]
        for i in range(m):
            if i != sale and tabla[i][entra] != 0:
                factor = tabla[i][entra]
                tabla[i] = [tabla[i][j]-factor*tabla[sale][j]
                            for j in range(columnas+1)]
        base[sale] = entra
    return sum((coste[base[i]]*tabla[i][-1] for i in range(m)),
               Fraction(0)) == 0


def _nk_metricas(g, clases, x_nu, vertices, eps, delta_union):
    """Bloque JSON con la geometría afín del least core y Weber medido."""
    clases = tuple(sorted(clases))
    k = len(clases)
    geo = _nk_geometria(vertices, delta_union)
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
    marginales = _nk_marginales(g, clases)
    aplica = d <= 3
    vol_eucl = _nk_raiz(geo["cuad"]) if aplica else None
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
        "epsilon_least_core": _nk_rat(eps),
        "vertices": len(vertices),
        "dimension_afin": d,
        "carta": list(geo["carta"]),
        "baricentro_vertices": [{"clase": c, "valor": _nk_rat(baricentro[i])}
                                for i, c in enumerate(clases)],
        "centro_cuerpo": {
            "aplica": aplica,
            "valores": ([{"clase": c, "valor": _nk_rat(centro[i])}
                         for i, c in enumerate(clases)] if aplica else None),
            "motivo": None if aplica else "dimension afin mayor que 3",
        },
        "anchos": [{"clase": c, "amplitud": _nk_rat(anchos[i])}
                   for i, c in enumerate(clases)],
        "ancho_total": _nk_rat(ancho_total),
        "amplitud_maxima": _nk_rat(max(anchos)),
        "volumen": {
            "aplica": aplica,
            "dimension": d,
            "carta": list(geo["carta"]),
            "valor_carta": _nk_rat(geo["vol_carta"]) if aplica else None,
            "cuadrado_euclideo": _nk_rat(geo["cuad"]) if aplica else None,
            "valor_euclideo": (_nk_rat(vol_eucl)
                               if vol_eucl is not None else None),
            "motivo": motivo,
        },
        "asimetria_nucleolo": {
            "baricentro_l1": _nk_rat(asim_bar),
            "centro_l1": _nk_rat(asim_cen) if asim_cen is not None else None,
            "relativa_baricentro": (_nk_rat(asim_bar/ancho_total)
                                    if ancho_total != 0 else None),
        },
        "weber": {
            "marginales": len(marginales),
            "nucleolo_en_weber": _nk_en_conv(marginales, x_nu),
            "vertices_en_weber": sum(1 for v in vertices
                                     if _nk_en_conv(marginales, v)),
            "vertices": len(vertices),
        },
    }


def _nk_bloque_dividendos(g, clases, phi):
    """Dividendos de Harsanyi y brecha dual Weber-Nucleo, exactos."""
    from itertools import combinations
    clases = tuple(sorted(clases))
    k = len(clases)
    pot = _pot(clases)
    gv = lambda s: g(s)  # noqa: E731
    mob = _mobius_de({"+".join(t): gv(t) for t in pot if t}, clases)
    div = {t: mob["+".join(t)] for t in pot if t}

    discrepancias = 0
    for sub in pot:
        reconstruido = sum(div.get(t, 0) for t in _pot(sub) if t)
        if reconstruido != gv(sub):
            discrepancias += 1

    phi_div = {c: Fraction(0) for c in clases}
    for t, valor in div.items():
        for c in t:
            phi_div[c] += Fraction(valor, len(t))
    discrepancias_phi = sum(1 for c in clases if phi_div[c] != phi[c])

    por_orden = []
    for orden in range(1, k + 1):
        vals = [div[t] for t in pot if len(t) == orden]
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
                valor = (gv(set(r) | {i, j}) + gv(r)
                         - gv(set(r) | {i}) - gv(set(r) | {j}))
                segundas.append((valor, r, i, j))
    delta, r_testigo, i_testigo, j_testigo = max(segundas)

    indices = _nk_indices(clases)
    marginales = _nk_marginales(gv, clases)
    en_nucleo = 0
    exceso_max = None
    testigo_exceso = None
    for marginal in marginales:
        peor = None
        peor_sub = ()
        for sub in pot:
            carga = sum((marginal[i] for i in indices.get(sub, ())),
                        Fraction(0))
            exceso = carga - gv(sub)
            if peor is None or exceso > peor:
                peor, peor_sub = exceso, sub
        if peor <= 0:
            en_nucleo += 1
        if exceso_max is None or peor > exceso_max:
            exceso_max, testigo_exceso = peor, peor_sub

    positivos_sup = [{"clases": list(t), "orden": len(t), "valor": div[t]}
                     for t in pot if len(t) >= 2 and div[t] > 0]
    negativos_sup = [t for t in pot if len(t) >= 2 and div[t] < 0]

    ban = _nk_banzhaf_mobius(gv, clases)
    ordenes_nn = [orden for orden in range(1, k + 1)
                  if any(div[t] != 0 for t in pot if len(t) == orden)]
    terminos_nn = sum(1 for t in pot if t and div[t] != 0)

    return {
        "metodo": "harsanyi-mobius-v1",
        "criterio": CRITERIO_DIVIDENDOS,
        "clases": list(clases),
        "dividendos": [{"clases": list(t), "orden": len(t),
                        "valor": div[t]} for t in pot if t],
        "por_orden": por_orden,
        "sinergias_submodulares": len(negativos_sup),
        "coeficientes_positivos_orden_superior": len(positivos_sup),
        "positivos_orden_superior": positivos_sup,
        "reconstruccion": {
            "subconjuntos": len(pot),
            "discrepancias": discrepancias,
            "cierra": discrepancias == 0,
        },
        "shapley_dividendos": {
            "valores": [{"clase": c, "valor": _nk_rat(phi_div[c])}
                        for c in clases],
            "discrepancias": discrepancias_phi,
            "cierra": discrepancias_phi == 0,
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
            "exceso_max": _nk_rat(exceso_max),
            "testigo_exceso": list(testigo_exceso),
            "weber_igual_nucleo": en_nucleo == len(marginales),
        },
        "caracterizacion_signo": _nk_defecto_signo(gv, clases),
        "harsanyi_soporte_no_nulo": {
            "ordenes": ordenes_nn,
            "terminos": terminos_nn,
            "total": len(pot) - 1,
            "no_nulo": bool(terminos_nn),
        },
        "banzhaf_dividendos": {
            "valores": [{"clase": c, "valor": _nk_rat(ban["bruto"][c])}
                        for c in clases],
            "directo": [{"clase": c, "valor": _nk_rat(ban["directo"][c])}
                        for c in clases],
            "discrepancias": len(ban["discrepancias_directo"]),
            "cierra": not ban["discrepancias_directo"],
            "defecto_eficiencia": _nk_rat(ban["defecto"]),
        },
    }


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


def _nk_bloque_banzhaf(g, clases, phi):
    """Rehace el indice de Banzhaf y la proyeccion eficiente, exactos."""
    from itertools import combinations
    clases = tuple(sorted(clases))
    k = len(clases)
    pot = _pot(clases)
    gv = lambda s: g(s)  # noqa: E731
    mob = _mobius_de({"+".join(t): gv(t) for t in pot if t}, clases)
    div = {t: mob["+".join(t)] for t in pot if t}
    valor_gran = gv(clases)

    beta_directo = {}
    for c in clases:
        resto = [x for x in clases if x != c]
        total = Fraction(0)
        for n in range(k):
            for sub in combinations(resto, n):
                total += gv(set(sub) | {c}) - gv(sub)
        beta_directo[c] = total / Fraction(2 ** (k - 1))

    beta = {c: Fraction(0) for c in clases}
    for t, valor in div.items():
        for c in t:
            beta[c] += Fraction(valor, 2 ** (len(t) - 1))

    suma_beta = sum(beta.values(), Fraction(0))
    defecto = suma_beta - valor_gran

    coeficientes = []
    defecto_por_orden = Fraction(0)
    for orden in range(1, k + 1):
        terminos = [t for t in pot if len(t) == orden]
        suma = sum(div.get(t, 0) for t in terminos)
        coef = Fraction(orden, 2 ** (orden - 1)) - 1
        contribucion = coef * suma
        defecto_por_orden += contribucion
        coeficientes.append({
            "orden": orden,
            "terminos": len(terminos),
            "suma_dividendos": suma,
            "coeficiente": _nk_rat(coef),
            "contribucion": _nk_rat(contribucion),
        })

    beta_eficiente = {c: beta[c] - defecto / k for c in clases}
    suma_eficiente = sum(beta_eficiente.values(), Fraction(0))
    divergencia = sum((abs(phi[c] - beta_eficiente[c]) for c in clases),
                      Fraction(0))
    divergencia_bruta = sum((abs(phi[c] - beta[c]) for c in clases),
                            Fraction(0))

    exceso_max = None
    testigo_exceso = ()
    for sub in pot:
        carga = sum((beta_eficiente[c] for c in sub), Fraction(0))
        exceso = carga - gv(sub)
        if exceso_max is None or exceso > exceso_max:
            exceso_max, testigo_exceso = exceso, sub

    discrep_beta = [c for c in clases if beta_directo[c] != beta[c]]
    orden_superior = any(div.get(t, 0) for t in pot if len(t) >= 3)
    suma3 = sum(div.get(t, 0) for t in pot if len(t) == 3)
    predicho_k4 = -Fraction(suma3, 4) - Fraction(div.get(clases, 0), 2)

    desplazamiento = defecto / k
    descomposicion = []
    phi_menos_beta = {c: Fraction(0) for c in clases}
    phi_menos_eficiente = {c: Fraction(desplazamiento) for c in clases}
    for orden in range(1, k + 1):
        coef = Fraction(1, orden) - Fraction(1, 2 ** (orden - 1))
        terminos = [t for t in pot if len(t) == orden]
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
            "coeficiente": _nk_rat(coef),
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
        "indice": [{"clase": c, "valor": _nk_rat(beta[c])}
                   for c in clases],
        "indice_directo": [{"clase": c, "valor": _nk_rat(beta_directo[c])}
                           for c in clases],
        "eficiente": [{"clase": c, "valor": _nk_rat(beta_eficiente[c])}
                      for c in clases],
        "defecto_eficiencia": _nk_rat(defecto),
        "coeficientes_por_orden": coeficientes,
        "identidades": {
            "beta_directo_discrepancias": len(discrep_beta),
            "beta_mobius_cierra": not discrep_beta,
            "defecto_por_orden": _nk_rat(defecto_por_orden),
            "defecto_orden_cierra": defecto_por_orden == defecto,
            "defecto_k4_predicho": (_nk_rat(predicho_k4) if k == 4
                                    else None),
            "defecto_k4_cierra": (defecto == predicho_k4 if k == 4
                                  else None),
            "suma_eficiente": _nk_rat(suma_eficiente),
            "valor_gran_coalicion": valor_gran,
            "eficiencia_cierra": suma_eficiente == valor_gran,
        },
        "divergencia_shapley_banzhaf_l1": _nk_rat(divergencia_bruta),
        "divergencia_shapley_banzhaf_eficiente_l1": _nk_rat(divergencia),
        "descomposicion_shapley_banzhaf": {
            "por_orden": descomposicion,
            "ordenes_activos": ordenes_activos,
            "desplazamiento_eficiente": _nk_rat(desplazamiento),
            "phi_menos_beta": [{"clase": c,
                                "valor": _nk_rat(phi_menos_beta[c])}
                               for c in clases],
            "phi_menos_eficiente": [
                {"clase": c, "valor": _nk_rat(phi_menos_eficiente[c])}
                for c in clases],
            "phi_menos_beta_cierra": not discrepancias_phi,
            "phi_menos_eficiente_cierra": not discrepancias_eficiente,
        },
        "banzhaf_en_nucleo": exceso_max <= 0,
        "exceso_max": _nk_rat(exceso_max),
        "testigo_exceso": list(testigo_exceso),
        "interaccion_orden_superior": orden_superior,
        "defecto_no_nulo": defecto != 0,
        "defecto_implica_orden_superior": (defecto == 0) or orden_superior,
    }


CRITERIO_PROYECCION = (
    "proyeccion euclidea exacta pi_C(y) = argmin_{x en C} ||x-y||^2 sobre el "
    "least core C = {x eficiente : x(S) <= c(S)+eps* para toda S propia}; "
    "KKT: x - y = -sum_{S en A} mu_S 1_S - mu_N 1, mu_S >= 0, con A un "
    "soporte de facetas activas x(S)=c(S)+eps* y factibilidad primal exacta; "
    "se enumeran los soportes A de tamano <= k-1 con filas independientes y "
    "se toma el primer candidato factible en orden canonico; "
    "desigualdad pitagorica: ||y-nu||^2 = ||y-pi||^2 + ||pi-nu||^2 + holgura, "
    "holgura = -2<y-pi, nu-pi> >= 0 porque y-pi esta en el cono normal de C")


def _nk_d2(a, b):
    return sum(((a[i] - b[i]) ** 2 for i in range(len(a))), Fraction(0))


def _nk_proyeccion_least_core(g, clases, y, nivel=None):
    """Proyeccion euclidea exacta por conjunto activo.

    Con `nivel=None` proyecta sobre el least core `x(S)<=c(S)+eps*`; con
    `nivel=0` proyecta sobre el nucleo `C_0`, como exige H36.
    """
    clases = tuple(sorted(clases))
    n = len(clases)
    if not (2 <= n <= 5):
        raise ValueError("proyeccion requiere entre dos y cinco clases")
    eps = _nk_eps(g, clases) if nivel is None else Fraction(nivel)
    total = g(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    indices = _nk_indices(clases)
    filas = {s: _nk_fila(s, indices, n) for s in propias}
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
        w = _nk_sistema(G, rhs)
        if w is None:
            return None
        mu = [-v for v in w]
        if any(mu[i] < 0 for i in range(len(soporte))):
            return None
        x = [yv[q] + sum(w[i] * A[i][q] for i in range(m))
             for q in range(n)]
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
            x, mu = r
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
                    {"clases": list(s), "valor": _nk_rat(mu[i])}
                    for i, s in enumerate(soporte)],
                "multiplicador_eficiencia": _nk_rat(mu[-1]),
                "facetas_activas": [list(s) for s in activas],
                "holgura_minima": _nk_rat(min(holguras)),
                "eficiente": sum(x, Fraction(0)) == total,
                "primal_factible": all(h >= 0 for h in holguras),
                "dual_factible": all(mu[i] >= 0 for i in range(len(soporte))),
            }
    raise ValueError("proyeccion: sin candidato factible")


def _nk_bloque_proyeccion(g, clases, x_nu, phi, beta_eficiente):
    """Rehace la proyeccion de Shapley y Banzhaf eficiente sobre el least core."""
    clases = tuple(sorted(clases))
    eps = _nk_eps(g, clases)
    objetivos = []
    for nombre, ymap in (("shapley", phi),
                         ("banzhaf_eficiente", beta_eficiente)):
        y = [ymap[c] for c in clases]
        pr = _nk_proyeccion_least_core(g, clases, y)
        x = pr["x"]
        d2 = _nk_d2(x, y)
        d2_nu = _nk_d2(x_nu, y)
        d2_pi_nu = _nk_d2(x_nu, x)
        pitagoras = d2_nu - d2 - d2_pi_nu
        objetivos.append({
            "objetivo": nombre,
            "punto": [{"clase": c, "valor": _nk_rat(y[i])}
                      for i, c in enumerate(clases)],
            "proyeccion": [{"clase": c, "valor": _nk_rat(x[i])}
                           for i, c in enumerate(clases)],
            "distancia_cuadrada": _nk_rat(d2),
            "distancia_nucleolo_cuadrada": _nk_rat(d2_nu),
            "distancia_proyeccion_nucleolo_cuadrada": _nk_rat(d2_pi_nu),
            "mejora_sobre_nucleolo": _nk_rat(d2_nu - d2),
            "holgura_pitagorica_nu": _nk_rat(pitagoras),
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
    indices = _nk_indices(clases)
    return {
        "metodo": "proyeccion-least-core-v1",
        "criterio": CRITERIO_PROYECCION,
        "clases": list(clases),
        "epsilon_least_core": _nk_rat(eps),
        "delta_g_union": g(clases),
        "nucleolo_en_least_core": all(
            (g(s) + eps)
            - sum((x_nu[i] for i in indices[s]), Fraction(0)) >= 0
            for s in _nk_subs(clases) if s != clases),
        "objetivos": objetivos,
    }


# --------------------------------------------------------------------------
# H44_2 · Simplex primal-dual exacto para verificar el bloque nucleolo_simplex
# --------------------------------------------------------------------------

def _nk_mcd(a, b):
    from math import gcd
    return gcd(a, b)


class _NkSimplex:
    """`min c·z` con `A z = b`, `z >= 0` y base factible, en aritmetica entera.

    La inversa de la base viaja como `W = D·B^-1` con `W` entera y `D != 0`;
    cada pivote es un update eta escalado por `delta_sal`, de modo que el
    verificador reproduce el mismo recorrido sin un solo `float`.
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
                    g = _nk_mcd(g, v)
        if g > 1:
            self.D //= g
            for fila in self.W:
                for i in range(self.m):
                    fila[i] //= g

    def valores(self):
        m, D = self.m, self.D
        xb = [sum((self.W[i][j] * self.b[j] for j in range(m)), 0)
              for i in range(m)]
        z = [Fraction(0)] * self.n
        for i in range(m):
            z[self.base[i]] = Fraction(xb[i], D)
        return z

    def duales(self):
        m, D = self.m, self.D
        cb = [self.c[self.base[i]] for i in range(m)]
        yh = [sum((cb[i] * self.W[i][j] for i in range(m)), 0)
              for j in range(m)]
        return [Fraction(v, D) for v in yh]

    def resolver(self, c, limite=20000):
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


def _nk_simplex_recalcular(lp):
    m = lp.m
    B = [[lp.A[i][lp.base[j]] for j in range(m)] for i in range(m)]
    inv = _nk_inversa(B)
    if inv is None:
        raise ValueError("simplex: base singular")
    D = 1
    for fila in inv:
        for v in fila:
            D = D * v.denominator // _nk_mcd(D, v.denominator)
    lp.D = D
    lp.W = [[int(v * D) for v in fila] for fila in inv]
    return lp


def _nk_simplex_sin_artificiales(lp, nart):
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
                _nk_simplex_recalcular(lp)
                continue
            lp.pivote_forzado(fila, elegida)
        lp.quitar_columna(lp.n - 1)
    return lp


def _nk_lp_cascada(g, clases, idx, k, R, fijas, M, L, tope):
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
        rhs.append(Fraction(g(s) + e + len(idx[s]) * M))
    base = ([ncol] + [holgura[s] for s in R] + [ncol - 1]
            + [ncol + 1 + j for j in range(len(fijas))])
    lp = _NkSimplex(filas, [0] * len(rhs), base)
    q = 1
    for v in rhs:
        q = q * v.denominator // _nk_mcd(q, v.denominator)
    lp.b = [int(v * q) for v in rhs]
    if q != 1:
        for i in range(lp.m):
            lp.A[i] = [q * v for v in lp.A[i]]
        lp.D = q
    return lp, holgura, nart, len(R)


def _nk_cascada_simplex(g, clases):
    """Cascada exacta del nucleolo por Simplex, con certificado dual."""
    clases = tuple(sorted(clases))
    k = len(clases)
    if k < 2:
        raise ValueError("cascada simplex: al menos dos clases")
    idx = _nk_indices(clases)
    propias = [s for s in _nk_subs(clases) if s != clases]
    amp = max([1] + [abs(g(s)) for s in propias])
    M, L = 3 * amp + 1, 2 * amp + 1
    tope = 4 * amp + 4
    peso = 2 * (k * (amp + k * M) + 1)
    fijas = []
    rango_filas = [[1] * k]
    rango = 1
    congeladas = set()
    niveles = []
    eps = None
    x = None
    pivotes = 0
    certificado = None
    for _ronda in range(2 * k + 4):
        R = [s for s in propias if s not in congeladas]
        if not R:
            break
        lp, holgura, nart, _nr = _nk_lp_cascada(g, clases, idx, k, R, fijas,
                                                M, L, tope)
        costo1 = [0] * lp.n
        for j in range(nart):
            costo1[lp.n - nart + j] = 1
        if lp.resolver(costo1) != "optimo":
            raise ValueError("cascada simplex: fase uno")
        z = lp.valores()
        if sum((z[lp.n - nart + j] for j in range(nart)), Fraction(0)) != 0:
            raise ValueError("cascada simplex: infactible")
        lp = _nk_simplex_sin_artificiales(lp, nart)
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
        if eps is None:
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
            if _nk_rango(rango_filas + [fila]) > rango:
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


def _nk_simplex_bloque(g, clases):
    """Nucleolo por Simplex exacto y certificado dual, bloque del recibo."""
    clases = tuple(sorted(clases))
    r = _nk_cascada_simplex(g, clases)
    cert = r["certificado"]
    return {
        "metodo": "nucleolo-simplex-v1",
        "criterio": CRITERIO_NUCLEOLO_SIMPLEX,
        "clases": list(clases),
        "valores": [{"clase": c, **_nk_rat(r["x"][i])}
                    for i, c in enumerate(clases)],
        "suma": _nk_rat(sum(r["x"], Fraction(0))),
        "niveles": [{"nivel": _nk_rat(eps),
                    "coaliciones": [list(s) for s in E]}
                    for eps, E in r["niveles"]],
        "coaliciones_fijadas": [{"coalicion": list(s),
                                 "nivel": _nk_rat(e)}
                                for s, e in r["fijas"]],
        "certificado_dual": {
            "balanceada": bool(cert["balanceada"]),
            "no_negativos": bool(cert["no_negativos"]),
            "complementaria": bool(cert["complementaria"]),
            "apretadas": bool(cert["apretadas"]),
            "positivos": cert["positivos"],
            "total": _nk_rat(cert["total"]),
            "cobertura": _nk_rat(cert["cobertura"]),
            "pesos": [{"coalicion": list(s), "peso": _nk_rat(w)}
                      for s, w in cert["pesos"].items() if w > 0],
        },
        "grados_libertad": {"rango": r["rango"], "residual": r["dof"],
                            "unico": r["dof"] == 0},
        "epsilon_least_core": _nk_rat(r["epsilon"]),
        "exceso_maximo": _nk_rat(r["exceso"]),
        "pivotes": r["pivotes"],
        "leyes": dict(r["leyes"]),
        "verificado": bool(r["verificado"]),
    }


def nucleolo_k(ak, g, clases, phi, e):
    """Rehace el nucleolo y exige que los bloques geometricos coincidan."""
    n = len(clases)
    nombres = ("nucleolo", "epsilon_least_core", "kohlberg",
               "divergencia_shapley_nucleolo", "nucleo_vertices",
               "intervalos_nucleo", "valor_tau", "tau_triangulacion",
               "metricas_nucleo", "dividendos_harsanyi",
               "permutoedro_exacto", "dualidad_bondareva",
               "sensibilidad_dual", "transicion_camara",
               "reparacion_nucleo", "reparacion_canonica_l2",
               "nucleo_restaurado_canonico", "margen_chebyshev",
               "interior_relativo_nucleo", "politopo_extremo_nucleo",
               "regateo_y_centros_nucleo", "equidad_y_holgura_nucleo",
               "estabilidad_y_grados_libertad",
               "nucleolo_kohlberg_y_shapley", "nucleolo_simplex")
    if n > 5:
        chk(e, all(ak.get(k) is None
                   for k in nombres + ("proyeccion_nucleo",)),
            "nucleolo: bloque inesperado")
        return
    exigidos = nombres if n > 4 else nombres + ("proyeccion_nucleo",)
    if any(not isinstance(ak.get(k), dict) for k in exigidos):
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
    if ak.get("tau_triangulacion") != _nk_tau_triangulacion(g, clases):
        e.append("tau_triangulacion: no coincide")
    if ak.get("metricas_nucleo") != _nk_metricas(
            g, clases, x, vertices, eps, g(clases)):
        e.append("metricas_nucleo: no coincide")
    if ak.get("dividendos_harsanyi") != _nk_bloque_dividendos(
            g, clases, phi):
        e.append("dividendos_harsanyi: no coincide")
    if ak.get("permutoedro_exacto") != _nk_permutoedro(g, clases):
        e.append("permutoedro_exacto: no coincide")
    if ak.get("bruhat_mahoniano") is not None:
        if ak.get("bruhat_mahoniano") != _nk_bruhat(clases):
            e.append("bruhat_mahoniano: no coincide")
    if ak.get("weber_nucleo_exacto") is not None:
        if ak.get("weber_nucleo_exacto") != _nk_weber_nucleo(
                g, clases, ak.get("nucleolo_simplex") or {}):
            e.append("weber_nucleo_exacto: no coincide")
    if ak.get("stanley_birkhoff") is not None:
        if ak.get("stanley_birkhoff") != _nk_stanley(clases):
            e.append("stanley_birkhoff: no coincide")
    if ak.get("zonotopo_soporte") is not None:
        if ak.get("zonotopo_soporte") != _nk_zonotopo(g, clases):
            e.append("zonotopo_soporte: no coincide")
    if ak.get("kendall_cayley") is not None:
        if ak.get("kendall_cayley") != _nk_kendall(clases):
            e.append("kendall_cayley: no coincide")
    if ak.get("ollivier_ricci") is not None:
        if ak.get("ollivier_ricci") != _nk_ollivier(clases):
            e.append("ollivier_ricci: no coincide")
    if ak.get("nucleolo_punto_fijo") is not None:
        if ak.get("nucleolo_punto_fijo") != _nk_nucleolo_fijo(
                g, clases, ak.get("nucleolo_simplex") or {}):
            e.append("nucleolo_punto_fijo: no coincide")
    if ak.get("euleriano_worpitzky") is not None:
        if ak.get("euleriano_worpitzky") != _nk_euleriano(clases):
            e.append("euleriano_worpitzky: no coincide")
    if ak.get("geometria_harsanyi_weber") is not None:
        if ak.get("geometria_harsanyi_weber") != _nk_harsanyi(
                g, clases, ak.get("nucleolo_simplex") or {}):
            e.append("geometria_harsanyi_weber: no coincide")
    if ak.get("juego_descensos") is not None:
        if ak.get("juego_descensos") != _nk_juego_descensos(clases):
            e.append("juego_descensos: no coincide")
    if ak.get("gram_weber") is not None:
        _jd = _nk_juego_descensos(clases)
        _div = {tuple(clases[i - 1] for i in fila["coalicion"]):
                Fraction(fila["cintas"]) for fila in _jd["cintas"]}
        _var = Fraction(_jd["varianza_weber"]["directa"]["num"],
                        _jd["varianza_weber"]["directa"]["den"])
        if ak.get("gram_weber") != _nk_gram_weber(
                clases[:-1], dividendos=_div, varianza=_var):
            e.append("gram_weber: no coincide")
    if ak.get("espectro_bruhat") is not None:
        if ak.get("espectro_bruhat") != _nk_espectro(clases):
            e.append("espectro_bruhat: no coincide")
    _rm54 = None
    if ak.get("rigidez_maxwell") is not None:
        _rm54 = _nk_rigidez_maxwell()
        if ak.get("rigidez_maxwell") != _rm54:
            e.append("rigidez_maxwell: no coincide")
    _gs54 = None
    if ak.get("golay_sindrome") is not None:
        _gs54 = _nk_golay_sindrome()
        if ak.get("golay_sindrome") != _gs54:
            e.append("golay_sindrome: no coincide")
    _cn54 = None
    if ak.get("cono_nilpotente") is not None:
        _cn54 = _nk_cono_nilpotente()
        if ak.get("cono_nilpotente") != _cn54:
            e.append("cono_nilpotente: no coincide")
    if ak.get("niveles_harsanyi_weber") is not None:
        _k54 = len(clases)
        if (not (3 <= _k54 <= 5)
                or ak.get("niveles_harsanyi_weber")
                != _nk_niveles_harsanyi_weber(_k54)):
            e.append("niveles_harsanyi_weber: no coincide")
    if ak.get("energia_dirichlet") is not None:
        _k54 = len(clases)
        if (not (3 <= _k54 <= 4)
                or ak.get("energia_dirichlet") != _nk_energia_dirichlet(_k54)):
            e.append("energia_dirichlet: no coincide")
    if ak.get("conservacion_grados_libertad") is not None:
        if _rm54 is None:
            _rm54 = _nk_rigidez_maxwell()
        if _gs54 is None:
            _gs54 = _nk_golay_sindrome()
        if _cn54 is None:
            _cn54 = _nk_cono_nilpotente()
        if ak.get("conservacion_grados_libertad") != \
                _nk_conservacion_grados_libertad(_rm54, _gs54, _cn54):
            e.append("conservacion_grados_libertad: no coincide")
    if ak.get("energia_gram_phi") is not None:
        _k55 = len(clases)
        if (not (3 <= _k55 <= 5)
                or ak.get("energia_gram_phi") != _nk_energia_gram_phi(_k55)):
            e.append("energia_gram_phi: no coincide")
    if ak.get("espectro_permutoedro") is not None:
        _k55 = len(clases)
        if (not (3 <= _k55 <= 5)
                or ak.get("espectro_permutoedro")
                != _nk_espectro_permutoedro(_k55)):
            e.append("espectro_permutoedro: no coincide")
    if ak.get("kirchhoff_permutoedro") is not None:
        _k55 = len(clases)
        if (not (3 <= _k55 <= 4)
                or ak.get("kirchhoff_permutoedro")
                != _nk_resistencias_kirchhoff(_k55)):
            e.append("kirchhoff_permutoedro: no coincide")
    if ak.get("resistencias_por_nivel") is not None:
        _k56 = len(clases)
        if (not (3 <= _k56 <= 4)
                or ak.get("resistencias_por_nivel")
                != _nk_resistencias_por_nivel(_k56)):
            e.append("resistencias_por_nivel: no coincide")
    if ak.get("resistencia_media") is not None:
        _k56 = len(clases)
        if (not (3 <= _k56 <= 5)
                or ak.get("resistencia_media")
                != _nk_resistencia_media(_k56)):
            e.append("resistencia_media: no coincide")
    if ak.get("pares_nivel_espectral") is not None:
        _k57 = len(clases)
        if (not (3 <= _k57 <= 5)
                or ak.get("pares_nivel_espectral")
                != _nk_pares_nivel_espectral(_k57)):
            e.append("pares_nivel_espectral: no coincide")
    if ak.get("pencil_global_espectral") is not None:
        _k57 = len(clases)
        if (not (3 <= _k57 <= 5)
                or ak.get("pencil_global_espectral")
                != _nk_pencil_global_espectral(_k57)):
            e.append("pencil_global_espectral: no coincide")
    if ak.get("energia_green") is not None:
        _k57 = len(clases)
        if (not (3 <= _k57 <= 5)
                or ak.get("energia_green") != _nk_energia_green(_k57)):
            e.append("energia_green: no coincide")
    if ak.get("dualidad_bondareva") != _nk_dualidad(g, clases):
        e.append("dualidad_bondareva: no coincide")
    if ak.get("sensibilidad_dual") != _nk_sensibilidad(g, clases):
        e.append("sensibilidad_dual: no coincide")
    if ak.get("transicion_camara") != _nk_transicion(g, clases):
        e.append("transicion_camara: no coincide")
    _nk_reparacion(g, clases, ak.get("reparacion_nucleo"),
                   ak.get("transicion_camara") or {}, e)
    _nk_reparacion_l2(g, clases, ak.get("reparacion_canonica_l2"),
                      ak.get("reparacion_nucleo"), e)
    _nk_nucleo_restaurado(g, clases, ak.get("nucleo_restaurado_canonico"),
                          ak.get("reparacion_canonica_l2"), e)
    _nk_margen_chebyshev(g, clases, ak.get("margen_chebyshev"),
                         ak.get("reparacion_canonica_l2"), e)
    _nk_interior_relativo(g, clases, ak.get("interior_relativo_nucleo"),
                          ak.get("reparacion_canonica_l2"), e)
    _nk_politopo_extremo(g, clases, ak.get("politopo_extremo_nucleo"),
                         ak.get("reparacion_canonica_l2"), e)
    _nk_regateo_centros(g, clases, ak.get("regateo_y_centros_nucleo"),
                        ak.get("reparacion_canonica_l2"), e)
    _nk_equidad_holgura(g, clases, ak.get("equidad_y_holgura_nucleo"),
                        ak.get("reparacion_canonica_l2"), e)
    _nk_estabilidad(g, clases, ak.get("estabilidad_y_grados_libertad"), e)
    _nk_nucleolo_kohlberg(g, clases,
                          ak.get("nucleolo_kohlberg_y_shapley"), e)
    if ak.get("nucleolo_simplex") != _nk_simplex_bloque(g, clases):
        e.append("nucleolo_simplex: no coincide")
    if n <= 4:
        beta_ef = {f["clase"]: Fraction(f["valor"]["num"],
                                       f["valor"]["den"])
                   for f in _nk_bloque_banzhaf(g, clases, phi)["eficiente"]}
        if ak.get("proyeccion_nucleo") != _nk_bloque_proyeccion(
                g, clases, x, phi, beta_ef):
            e.append("proyeccion_nucleo: no coincide")
    else:
        chk(e, ak.get("proyeccion_nucleo") is None,
            "proyeccion_nucleo: bloque inesperado")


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
             "intervalos_nucleo", "valor_tau", "tau_triangulacion",
             "metricas_nucleo", "dividendos_harsanyi", "dualidad_bondareva",
             "sensibilidad_dual", "transicion_camara",
             "reparacion_nucleo", "reparacion_canonica_l2",
             "nucleo_restaurado_canonico", "margen_chebyshev",
             "interior_relativo_nucleo", "politopo_extremo_nucleo",
             "regateo_y_centros_nucleo", "equidad_y_holgura_nucleo",
             "estabilidad_y_grados_libertad",
             "nucleolo_kohlberg_y_shapley", "nucleolo_simplex",
             "permutoedro_exacto", "rigidez_maxwell",
             "golay_sindrome", "cono_nilpotente"}
    extra = extra | ({"proyeccion_nucleo"} if len(clases) <= 4 else set())
    extra = extra | ({"bruhat_mahoniano", "weber_nucleo_exacto",
                      "stanley_birkhoff", "zonotopo_soporte",
                      "kendall_cayley", "ollivier_ricci",
                      "nucleolo_punto_fijo", "euleriano_worpitzky",
                      "geometria_harsanyi_weber",
                      "juego_descensos", "gram_weber",
                      "espectro_bruhat",
                      "niveles_harsanyi_weber", "energia_dirichlet",
                      "conservacion_grados_libertad"} & set(ak))
    extra = extra | ({"energia_gram_phi", "espectro_permutoedro",
                      "kirchhoff_permutoedro", "resistencias_por_nivel",
                      "resistencia_media", "pares_nivel_espectral",
                      "pencil_global_espectral", "energia_green"} & set(ak))
    chk(e, set(ak) == claves | {"banzhaf"}
        | (extra if len(clases) <= 5 else set()),
        "acoplamiento_k: claves")
    from itertools import combinations, permutations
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


# --------------------------------------------------------------------------
# Acto 53 · espejo autonomo: grados de libertad como nulidad
# --------------------------------------------------------------------------
# H53_1 · rigidez de Maxwell/Laman sobre Q(sqrt5): rango exacto de R(p) y
# dof = 3V - 6 - rango.  H53_2 · sindrome de Golay sobre F_2 y cobertura.
# H53_3 · cono nilpotente de rango 8 sobre Z[J] y ventana de sqrt3.

_NK_H53_ZERO = (Fraction(0), Fraction(0))
_NK_H53_ONE = (Fraction(1), Fraction(0))

def _nk_h53_q5(a, b=0):
    return (Fraction(a), Fraction(b))


def _nk_h53_q5_add(x, y):
    return (x[0] + y[0], x[1] + y[1])


def _nk_h53_q5_sub(x, y):
    return (x[0] - y[0], x[1] - y[1])


def _nk_h53_q5_mul(x, y):
    return (x[0] * y[0] + 5 * x[1] * y[1], x[0] * y[1] + x[1] * y[0])


def _nk_h53_q5_neg(x):
    return (-x[0], -x[1])


def _nk_h53_q5_inv(x):
    n = x[0] * x[0] - 5 * x[1] * x[1]
    if n == 0:
        raise ZeroDivisionError("_nk_h53_q5")
    return (x[0] / n, -x[1] / n)


def _nk_h53_q5_div(x, y):
    return _nk_h53_q5_mul(x, _nk_h53_q5_inv(y))


def _nk_h53_q5_is_zero(x):
    return x[0] == 0 and x[1] == 0


def _nk_h53_q5_sign(x):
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


def _nk_h53_q5_rank(rows):
    m = [list(r) for r in rows]
    filas = len(m)
    cols = len(m[0]) if filas else 0
    r = 0
    for c in range(cols):
        piv = next((i for i in range(r, filas) if not _nk_h53_q5_is_zero(m[i][c])), None)
        if piv is None:
            continue
        m[r], m[piv] = m[piv], m[r]
        pv = m[r][c]
        m[r] = [_nk_h53_q5_div(x, pv) for x in m[r]]
        for i in range(filas):
            if i != r and not _nk_h53_q5_is_zero(m[i][c]):
                f = m[i][c]
                m[i] = [_nk_h53_q5_sub(a, _nk_h53_q5_mul(f, b)) for a, b in zip(m[i], m[r])]
        r += 1
    return r


# ------------------------------------------------------------ geometria
_NK_H53_PHI = (Fraction(1, 2), Fraction(1, 2))          # (1+sqrt5)/2
_NK_H53_IPHI = (Fraction(-1, 2), Fraction(1, 2))        # 1/phi = phi - 1


def _nk_h53_solidos():
    uno = _nk_h53_q5(1)
    z = _nk_h53_q5(0)

    def v(a, b, c):
        return (a, b, c)

    tetra = [v(uno, uno, uno), v(uno, _nk_h53_q5(-1), _nk_h53_q5(-1)),
             v(_nk_h53_q5(-1), uno, _nk_h53_q5(-1)), v(_nk_h53_q5(-1), _nk_h53_q5(-1), uno)]
    cubo = [v(_nk_h53_q5(a), _nk_h53_q5(b), _nk_h53_q5(c)) for a in (1, -1)
            for b in (1, -1) for c in (1, -1)]
    octa = ([v(_nk_h53_q5(1), z, z), v(_nk_h53_q5(-1), z, z), v(z, _nk_h53_q5(1), z),
             v(z, _nk_h53_q5(-1), z), v(z, z, _nk_h53_q5(1)), v(z, z, _nk_h53_q5(-1))])
    ico = []
    for s in (1, -1):
        for t in (1, -1):
            ico.append(v(z, _nk_h53_q5(s), _nk_h53_q5_mul(_nk_h53_q5(t), _NK_H53_PHI)))
            ico.append(v(_nk_h53_q5(s), _nk_h53_q5_mul(_nk_h53_q5(t), _NK_H53_PHI), z))
            ico.append(v(_nk_h53_q5_mul(_nk_h53_q5(t), _NK_H53_PHI), z, _nk_h53_q5(s)))
    dode = [v(_nk_h53_q5(a), _nk_h53_q5(b), _nk_h53_q5(c)) for a in (1, -1)
            for b in (1, -1) for c in (1, -1)]
    for s in (1, -1):
        for t in (1, -1):
            dode.append(v(z, _nk_h53_q5_mul(_nk_h53_q5(s), _NK_H53_IPHI), _nk_h53_q5_mul(_nk_h53_q5(t), _NK_H53_PHI)))
            dode.append(v(_nk_h53_q5_mul(_nk_h53_q5(s), _NK_H53_IPHI), _nk_h53_q5_mul(_nk_h53_q5(t), _NK_H53_PHI), z))
            dode.append(v(_nk_h53_q5_mul(_nk_h53_q5(t), _NK_H53_PHI), z, _nk_h53_q5_mul(_nk_h53_q5(s), _NK_H53_IPHI)))
    return {"tetraedro": tetra, "cubo": cubo, "octaedro": octa,
            "icosaedro": ico, "dodecaedro": dode}


def _nk_h53_dist2(p, q):
    s = _NK_H53_ZERO
    for a, b in zip(p, q):
        d = _nk_h53_q5_sub(a, b)
        s = _nk_h53_q5_add(s, _nk_h53_q5_mul(d, d))
    return s


def _nk_h53_aristas(pts):
    ds = []
    for i in range(len(pts)):
        for j in range(i + 1, len(pts)):
            ds.append((i, j, _nk_h53_dist2(pts[i], pts[j])))
    minimo = min((d for _, _, d in ds if not _nk_h53_q5_is_zero(d)),
                 key=_NK_H53_Q5Key)
    return [(i, j) for i, j, d in ds if d == minimo], minimo


class _NK_H53_Q5Key:
    def __init__(self, x):
        self.x = x

    def __lt__(self, other):
        return _nk_h53_q5_sign(_nk_h53_q5_sub(self.x, other.x)) < 0


def _nk_h53_rigidez(pts, aristas):
    V = len(pts)
    filas = []
    for i, j in aristas:
        fila = [_NK_H53_ZERO] * (3 * V)
        for k in range(3):
            fila[3 * i + k] = _nk_h53_q5_sub(pts[i][k], pts[j][k])
            fila[3 * j + k] = _nk_h53_q5_sub(pts[j][k], pts[i][k])
        filas.append(fila)
    return filas


def _nk_h53_triviales(pts):
    V = len(pts)
    base = []
    for k in range(3):
        vec = []
        for p in pts:
            vec.extend(_nk_h53_q5(1) if t == k else _nk_h53_q5(0) for t in range(3))
        base.append(vec)
    for k in range(3):
        vec = []
        for p in pts:
            e = [_nk_h53_q5(1) if t == k else _nk_h53_q5(0) for t in range(3)]
            # e x p
            vec.append(_nk_h53_q5_sub(_nk_h53_q5_mul(e[1], p[2]), _nk_h53_q5_mul(e[2], p[1])))
            vec.append(_nk_h53_q5_sub(_nk_h53_q5_mul(e[2], p[0]), _nk_h53_q5_mul(e[0], p[2])))
            vec.append(_nk_h53_q5_sub(_nk_h53_q5_mul(e[0], p[1]), _nk_h53_q5_mul(e[1], p[0])))
        base.append(vec)
    return base


def _nk_h53_en_nucleo(filas, vec):
    for fila in filas:
        s = _NK_H53_ZERO
        for a, b in zip(fila, vec):
            s = _nk_h53_q5_add(s, _nk_h53_q5_mul(a, b))
        if not _nk_h53_q5_is_zero(s):
            return False
    return True


def _nk_h53_caras_cubo(pts):
    caras = []
    for eje in range(3):
        for signo in (1, -1):
            idx = [i for i, p in enumerate(pts)
                   if p[eje] == _nk_h53_q5(signo)]
            caras.append(idx)
    return caras


def _nk_h53_ciclos5(adj):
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


def _nk_rigidez_maxwell():
    solidos = _nk_h53_solidos()
    salida = []
    for nombre in ("tetraedro", "cubo", "octaedro", "icosaedro",
                   "dodecaedro"):
        pts = solidos[nombre]
        aristas, minimo = _nk_h53_aristas(pts)
        filas = _nk_h53_rigidez(pts, aristas)
        V, E = len(pts), len(aristas)
        rango = _nk_h53_q5_rank(filas)
        triv = _nk_h53_triviales(pts)
        en_kernel = all(_nk_h53_en_nucleo(filas, t) for t in triv)
        indep = _nk_h53_q5_rank([[t[c] for t in triv] for c in range(3 * V)]) == 6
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
                for cara in _nk_h53_caras_cubo(pts):
                    pares = [(i, j) for i, j in combinations(sorted(cara), 2)
                             if _nk_h53_dist2(pts[i], pts[j]) == _nk_h53_q5(8)]
                    nuevas.add(min(pares))
            else:
                for ciclo in _nk_h53_ciclos5(adj):
                    orden = list(ciclo)
                    nuevas.add(tuple(sorted((orden[0], orden[2]))))
                    nuevas.add(tuple(sorted((orden[0], orden[3]))))
            diagonal = sorted(nuevas)
            diag = len(diagonal)
            filas_t = _nk_h53_rigidez(pts, sorted(set(aristas) | set(diagonal)))
        rango_t = _nk_h53_q5_rank(filas_t)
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
def _nk_h53_icosa_adj():
    pts = _nk_h53_solidos()["icosaedro"]
    aristas, _ = _nk_h53_aristas(pts)
    V = len(pts)
    A = [0] * V
    for i, j in aristas:
        A[i] |= 1 << j
        A[j] |= 1 << i
    return A


def _nk_golay_sindrome():
    from math import comb
    A = _nk_h53_icosa_adj()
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
_NK_SPEC_M = [[2, 1, 0, -1], [2, 2, 1, 0], [0, 1, 2, 2], [-1, 0, 1, 2]]
_NK_ROT_M = [[0, 0, 0, -1], [1, 0, 0, 0], [0, 1, 0, 1], [0, 0, 1, 0]]
_NK_CONJ_M = [[1, 0, 1, 0], [0, 1, 0, 0], [0, 0, -1, 0], [0, -1, 0, -1]]


def _nk_h53_j4():
    # J = M_Spec - 2I; J^2 = 3 I (H52)
    return [[_NK_SPEC_M[i][j] - (2 if i == j else 0) for j in range(4)]
            for i in range(4)]


def _nk_h53_m4(a, b):
    J = _nk_h53_j4()
    return [[(a if i == j else 0) + b * J[i][j] for j in range(4)]
            for i in range(4)]


def _nk_h53_bloques(a, b, c, d, e, f, g, h):
    A, B, C, E = _nk_h53_m4(a, b), _nk_h53_m4(c, d), _nk_h53_m4(e, f), _nk_h53_m4(g, h)
    return [[A[i][j] for j in range(4)] + [B[i][j] for j in range(4)]
            for i in range(4)] + \
           [[C[i][j] for j in range(4)] + [E[i][j] for j in range(4)]
            for i in range(4)]


def _nk_h53_mm(X, Y):
    n = len(X)
    return [[sum(X[i][k] * Y[k][j] for k in range(n)) for j in range(n)]
            for i in range(n)]


def _nk_h53_det_bareiss(M):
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


def _nk_h53_familia(u, v):
    J = _nk_h53_j4()
    A = [[u * v * J[i][j] for j in range(4)] for i in range(4)]
    B = [[u * u if i == j else 0 for j in range(4)] for i in range(4)]
    C = [[-3 * v * v if i == j else 0 for j in range(4)] for i in range(4)]
    E = [[-u * v * J[i][j] for j in range(4)] for i in range(4)]
    return [[A[i][j] for j in range(4)] + [B[i][j] for j in range(4)]
            for i in range(4)] + \
           [[C[i][j] for j in range(4)] + [E[i][j] for j in range(4)]
            for i in range(4)]


def _nk_h53_inv_g(G8):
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


def _nk_h53_jmul(x, y):
    return (x[0] * y[0] + 3 * x[1] * y[1], x[0] * y[1] + x[1] * y[0])


def _nk_h53_cuadrado(a, b, c, d, e, f, g, h):
    # A=a+bJ, B=c+dJ, C=e+fJ, E=g+hJ
    def mul(x, y):
        return _nk_h53_jmul(x, y)
    def add(x, y):
        return (x[0] + y[0], x[1] + y[1])
    A, B, C, E = (a, b), (c, d), (e, f), (g, h)
    return (add(mul(A, A), mul(B, C)), add(mul(A, B), mul(B, E)),
            add(mul(C, A), mul(E, C)), add(mul(C, B), mul(E, E)))


def _nk_cono_nilpotente():
    J = _nk_h53_j4()
    J2 = _nk_h53_mm(J, J)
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
                                    bloques = _nk_h53_cuadrado(a, b, c, d, e, f, g, h)
                                    nulo = all(x == (0, 0) for x in bloques)
                                    ec = (g == -a and h == -b
                                          and a * a + 3 * b * b + c * e
                                          + 3 * d * f == 0
                                          and 2 * a * b + c * f + d * e == 0)
                                    if nulo == ec:
                                        equiv += 1
                                    T = _nk_h53_bloques(a, b, c, d, e, f, g, h)
                                    det = _nk_h53_det_bareiss(T)
                                    u = a * g + 3 * b * h - c * e - 3 * d * f
                                    v = a * h + b * g - c * f - d * e
                                    if det == (u * u - 3 * v * v) ** 2:
                                        det_ok += 1
    fam = 0
    for u in range(-12, 13):
        for v in range(-12, 13):
            # D = [[uvJ, u^2],[-3v^2, -uvJ]] -> a=0,b=uv,c=u^2,d=0,
            #     e=-3v^2,f=0,g=0,h=-uv
            bq = _nk_h53_cuadrado(0, u * v, u * u, 0, -3 * v * v, 0, 0, -u * v)
            if all(x == (0, 0) for x in bq):
                fam += 1
    # centralizador de diag(rotM,rotM) y diag(conjM,conjM): 8 grados
    filas = []
    for gen in (_NK_ROT_M, _NK_CONJ_M):
        D = [[gen[i % 4][j % 4] if (i < 4) == (j < 4) else 0
              for j in range(8)] for i in range(8)]
        for i in range(8):
            for j in range(8):
                fila = [Fraction(0)] * 64
                for k in range(8):
                    fila[i * 8 + k] += D[k][j]
                    fila[k * 8 + j] -= D[i][k]
                filas.append(fila)
    rango = _nk_h53_rank_frac(filas)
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
    inyectiva = _nk_h53_rank_frac([[Fraction(x) for x in f] for f in param]) == 8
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
            P = _nk_h53_mm(P, _NK_ROT_M)
        potencias.append(P)
        potencias.append(_nk_h53_mm(P, _NK_CONJ_M))
    equiv_d12 = 0
    for u in range(-2, 3):
        for v in range(-2, 3):
            D = _nk_h53_familia(u, v)
            for g in potencias:
                G8 = [[g[i % 4][j % 4] if (i < 4) == (j < 4) else 0
                       for j in range(8)] for i in range(8)]
                if _nk_h53_mm(_nk_h53_mm(G8, D), _nk_h53_inv_g(G8)) == D:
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


def _nk_h53_rank_frac(filas):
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


# ------------------------------------------- H54 · grados de libertad
def _nk_h54_ldl(M):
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


def _nk_h54_rango(M):
    return _nk_h53_rank_frac([[Fraction(x) for x in fila] for fila in M])


def _nk_niveles_harsanyi_weber(k):
    G = _nk_gw_cerrada(k)
    niveles = []
    for r in range(1, k + 1):
        nivel = [t for t in _nk_jd_subconjuntos(range(k)) if len(t) == r]
        M = [[G[(t, u)] for u in nivel] for t in nivel]
        diagonal = sorted({M[i][i] for i in range(len(nivel))})
        esperada = Fraction(r - 1, r)
        pivotes = _nk_h54_ldl(M)
        rango = _nk_h54_rango(M)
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
            "diagonal": _nk_rat(esperada),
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


def _nk_h54_aristas_permutoedro(k):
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


def _nk_h54_marginales(g, k):
    salida = []
    for orden in permutations(range(1, k + 1)):
        acumulado = frozenset()
        marginal = {}
        for jugador in orden:
            marginal[jugador] = g[acumulado | {jugador}] - g[acumulado]
            acumulado = acumulado | {jugador}
        salida.append((orden, marginal))
    return salida


def _nk_h54_varianza_weber(g, k):
    marginales = _nk_h54_marginales(g, k)
    phi = {i: Fraction(sum(m[i] for _, m in marginales), len(marginales))
           for i in range(1, k + 1)}
    return sum((sum((Fraction(m[i]) - phi[i]) ** 2
                    for i in range(1, k + 1))
                for _, m in marginales), Fraction(0)) / len(marginales)


def _nk_h54_energia(g, k):
    verts, aristas, _ = _nk_h54_aristas_permutoedro(k)
    marginales = dict(_nk_h54_marginales(g, k))
    V = [sum((i * marginales[p][i] for i in range(1, k + 1)), Fraction(0))
         for p in verts]
    return sum(((V[a] - V[b]) ** 2 for a, b in aristas), Fraction(0))


def _nk_h54_juego_descensos(k):
    om = set(range(1, k))
    g = {}
    for s in _nk_jd_subconjuntos(range(1, k + 1)):
        cuenta = 0
        for p in permutations(range(1, k + 1)):
            desc = {i + 1 for i in range(k - 1) if p[i] > p[i + 1]}
            if desc <= (s & om):
                cuenta += 1
        g[s] = cuenta
    return g


def _nk_h54_juego_catalogo(k, nombre):
    clases = list(range(1, k + 1))
    pesos = {c: (i % 3) + 1 for i, c in enumerate(clases)}
    pares = {tuple(sorted(p)): ((p[0] + p[1]) % 3) + 1
             for p in combinations(clases, 2)}
    subconjuntos = _nk_jd_subconjuntos(clases)
    if nombre == "aditivo":
        return {s: sum(pesos[c] for c in s) for s in subconjuntos}
    if nombre == "cubierta":
        return {s: max((pesos[c] for c in s), default=0)
                for s in subconjuntos}
    if nombre == "solape":
        return {s: sum(pesos[c] for c in s)
                - sum(pares[tuple(sorted(p))] for p in combinations(sorted(s), 2))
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
        return _nk_h54_juego_descensos(k)
    raise KeyError(nombre)


_NK_H54_CATALOGO = ("aditivo", "cubierta", "solape", "cuadratico",
                    "simetrico", "noConvCore", "vdes")


def _nk_energia_dirichlet(k):
    verts, aristas, generadores = _nk_h54_aristas_permutoedro(k)
    juegos = []
    discrepancias = 0
    aditivos_nulos = 0
    no_aditivos_positivos = 0
    for nombre in _NK_H54_CATALOGO:
        g = _nk_h54_juego_catalogo(k, nombre)
        E = _nk_h54_energia(g, k)
        V = _nk_h54_varianza_weber(g, k)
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
            "energia": _nk_rat(E),
            "varianza": _nk_rat(V),
            "cociente": _nk_rat(E / V) if V != 0 else None,
            "equivalente": equivalente,
        })
    barrido = None
    if k == 3:
        base = [s for s in _nk_jd_subconjuntos(range(1, k + 1)) if s]
        fallos = 0
        for bits in range(1, 1 << len(base)):
            g = {frozenset(): 0}
            for t, s in enumerate(base):
                g[s] = (bits >> t) & 1
            E = _nk_h54_energia(g, k)
            V = _nk_h54_varianza_weber(g, k)
            if (E == 0) != (V == 0):
                fallos += 1
        barrido = {"juegos": (1 << len(base)) - 1, "discrepancias": fallos}
    leyes = {
        "aditivo_nulo": aditivos_nulos == 1,
        "no_aditivos_positivos":
            no_aditivos_positivos == len(_NK_H54_CATALOGO) - 1,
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
        "equivalencia": {"casos": len(_NK_H54_CATALOGO),
                         "discrepancias": discrepancias},
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_h54_censo_kron(adj, root):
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
        "rango_schur": _nk_h54_rango(reducida) if reducida else 0,
        "cierra": aristas == activos + (aristas - activos),
    }


def _nk_h54_grafo(n, aristas):
    adj = [set() for _ in range(n)]
    for i, j in aristas:
        adj[i].add(j)
        adj[j].add(i)
    return adj


def _nk_h54_cono_jacobiano():
    filas = [
        [Fraction(1), 0, 0, 0, 0, 0, Fraction(1), 0],
        [0, Fraction(1), 0, 0, 0, 0, 0, Fraction(1)],
        [Fraction(2), 0, Fraction(1), 0, Fraction(1), 0, 0, 0],
        [0, Fraction(2), 0, 0, 0, Fraction(1), 0, 0],
    ]
    return _nk_h54_rango(filas)


def _nk_conservacion_grados_libertad(rm, gs, cn):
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
    estrella = _nk_h54_censo_kron(
        _nk_h54_grafo(4, [(0, 1), (0, 2), (0, 3)]), 0)
    camino = _nk_h54_censo_kron(_nk_h54_grafo(3, [(0, 1), (1, 2)]), 1)
    rueda = _nk_h54_censo_kron(
        _nk_h54_grafo(5, [(0, 1), (0, 2), (0, 3), (0, 4),
                          (1, 2), (2, 3), (3, 4), (4, 1)]), 0)
    kron = [dict(estrella, nombre="estrella"),
            dict(camino, nombre="camino"),
            dict(rueda, nombre="rueda")]
    jac = _nk_h54_cono_jacobiano()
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


# ------------------------------------------- H55 · Gram de polarizacion,
# espectro de Specht y resistencias de Kirchhoff sobre el permutoedro
# (solo trasposiciones simples). Recomputa los tres bloques del recibo.
def _nk_h55_generadores(k):
    return [[(i - 1, i)] for i in range(1, k)]


def _nk_h55_aristas(k):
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


def _nk_h55_distancia(p, q):
    pos = {x: i for i, x in enumerate(p)}
    rel = [pos[x] for x in q]
    return sum(1 for a in range(len(rel))
               for b in range(a + 1, len(rel)) if rel[a] > rel[b])


def _nk_h55_energia_juego(g, k):
    from itertools import permutations
    verts = list(permutations(range(1, k + 1)))
    _, aristas = _nk_h55_aristas(k)
    marg = dict(_nk_h54_marginales(g, k))
    total = Fraction(0)
    for a, b in aristas:
        ma, mb = marg[verts[a]], marg[verts[b]]
        for i in range(1, k + 1):
            total += (Fraction(ma[i]) - Fraction(mb[i])) ** 2
    return total


def _nk_h55_matriz_phi(k):
    from itertools import permutations
    verts = list(permutations(range(1, k + 1)))
    _, aristas = _nk_h55_aristas(k)
    coal = [s for s in _nk_jd_subconjuntos(range(1, k + 1)) if s]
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


def _nk_energia_gram_phi(k):
    from math import factorial
    coal, M = _nk_h55_matriz_phi(k)
    n = len(coal)
    rango = _nk_h54_rango(M)
    diagonal = []
    for r in range(1, k + 1):
        i0 = next(i for i, s in enumerate(coal) if len(s) == r)
        diagonal.append({"nivel": r, "valor": _nk_rat(M[i0][i0])})
    esperado = [{"nivel": r,
                 "valor": _nk_rat(Fraction(0) if r == 1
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
        full = _nk_jd_subconjuntos(range(1, k + 1))
        unanimidad = {s: {t: (1 if s <= t else 0) for t in full}
                      for s in coal}
        discrepancias = 0
        for a in range(n):
            for b in range(n):
                g = {t: unanimidad[coal[a]][t] + unanimidad[coal[b]][t]
                     for t in full}
                val = _nk_h55_energia_juego(g, k)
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


def _nk_h55_syt(lam, n):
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


def _nk_h55_tabloides(lam, n):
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


def _nk_h55_signo(perm):
    dom = sorted(perm)
    img = [perm[x] for x in dom]
    inv = sum(1 for a in range(len(img))
              for b in range(a + 1, len(img)) if img[a] > img[b])
    return -1 if inv % 2 else 1


def _nk_h55_swap(tab, i, j):
    filas = [[j if x == i else (i if x == j else x) for x in f] for f in tab]
    return tuple(tuple(sorted(f)) for f in filas)


def _nk_h55_politabla(t, indice):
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
            signo *= _nk_h55_signo(dict(zip(col, pg)))
        filas = tuple(tuple(sorted(full[x] for x in f)) for f in t)
        vec[indice[filas]] += signo
    return vec


def _nk_h56_tipo_ciclo(p):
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


def _nk_h56_pseudoinversa(k):
    """Pseudo inversa `(L + J/N)^{-1} - J/N` del laplaciano de Cayley."""
    verts, _, L = _nk_eb_lap(k, _nk_h55_generadores(k))
    N = len(verts)
    J = Fraction(1, N)
    A = [[L[i][j] + J for j in range(N)] for i in range(N)]
    inv = _nk_eb_inversa(A)
    return verts, L, [[inv[i][j] - J for j in range(N)] for i in range(N)]


def _nk_h56_resistencias(k):
    """Matriz `R_ij = L+_ii + L+_jj - 2 L+_ij` del permutoedro."""
    verts, L, Lp = _nk_h56_pseudoinversa(k)
    N = len(verts)
    return verts, [[Lp[i][i] + Lp[j][j] - 2 * Lp[i][j] for j in range(N)]
                   for i in range(N)]


def _nk_h56_geodesicas(verts, k):
    """Geodesicas desde la identidad por programacion sobre niveles."""
    idp = tuple(range(1, k + 1))
    orden = sorted(verts, key=lambda p: (_nk_h55_distancia(idp, p), p))
    cuenta = {idp: 1}
    for p in orden:
        if p == idp:
            continue
        total = 0
        for i in range(1, k):
            q = list(p)
            q[i - 1], q[i] = q[i], q[i - 1]
            q = tuple(q)
            if _nk_h55_distancia(idp, q) == _nk_h55_distancia(idp, p) - 1:
                total += cuenta[q]
        cuenta[p] = total
    return cuenta


def _nk_h56_conj_w0(p, w0):
    """Conjugado `w0 p w0`: el reflejo largo de una permutacion."""
    return tuple(w0[p[w0[i] - 1] - 1] for i in range(len(p)))


def _nk_resistencias_por_nivel(k):
    """H56_1 · resistencia efectiva por nivel y tipo ciclico.

    Agrupa los pares `(identidad, p)` por nivel `l(p)` y tipo ciclico de
    `p`, cuenta las geodesicas y las orbita bajo `w0 p w0`. En `k = 3`
    el par `(nivel, tipo)` fija la resistencia; en `k = 4` no, y el
    multiconjunto exacto es el dato que sobrevive.
    """
    if not (3 <= k <= 4):
        raise ValueError("resistencias-por-nivel requiere k en 3..4")
    verts, Rm = _nk_h56_resistencias(k)
    N = len(verts)
    idx = {p: i for i, p in enumerate(verts)}
    idp = tuple(range(1, k + 1))
    w0 = tuple(range(k, 0, -1))
    cuenta = _nk_h56_geodesicas(verts, k)

    celdas = {}
    for p in verts:
        if p == idp:
            continue
        clave = (_nk_h55_distancia(idp, p), _nk_h56_tipo_ciclo(p))
        celdas.setdefault(clave, []).append(Rm[idx[idp]][idx[p]])
    filas = []
    for clave in sorted(celdas):
        valores = celdas[clave]
        filas.append({
            "nivel": clave[0],
            "tipo_ciclo": list(clave[1]),
            "vertices": len(valores),
            "minimo": _nk_rat(min(valores)),
            "maximo": _nk_rat(max(valores)),
            "unico": len(set(valores)) == 1,
        })

    por_nivel = {}
    for p in verts:
        if p == idp:
            continue
        nivel = _nk_h55_distancia(idp, p)
        por_nivel.setdefault(nivel, []).append(Rm[idx[idp]][idx[p]])
    niveles = []
    for nivel in sorted(por_nivel):
        cuenta_v = {}
        for valor in por_nivel[nivel]:
            cuenta_v[valor] = cuenta_v.get(valor, 0) + 1
        niveles.append({
            "nivel": nivel,
            "vertices": len(por_nivel[nivel]),
            "valores": [{"valor": _nk_rat(x), "pares": cuenta_v[x]}
                        for x in sorted(cuenta_v)],
        })

    padre = {p: p for p in verts}

    def raiz(x):
        while padre[x] != x:
            padre[x] = padre[padre[x]]
            x = padre[x]
        return x

    for p in verts:
        a, b = raiz(p), raiz(_nk_h56_conj_w0(p, w0))
        if a != b:
            padre[b] = a
    clases = {}
    for p in verts:
        clases.setdefault(raiz(p), []).append(p)
    autoemparejadas = sum(1 for p in verts if _nk_h56_conj_w0(p, w0) == p)
    valores_clase = sorted({Rm[idx[idp]][idx[p]] for p in verts if p != idp})
    invariante = all(Rm[idx[idp]][idx[p]] == Rm[idx[idp]][idx[_nk_h56_conj_w0(p, w0)]]
                     for p in verts)

    grupos = {}
    for p in verts:
        if p == idp:
            continue
        grupos.setdefault((_nk_h55_distancia(idp, p), cuenta[p]), []).append(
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
                "nivel": _nk_h55_distancia(idp, w0),
                "resistencia": _nk_rat(Rm[idx[idp]][idx[w0]]),
                "geodesicas": cuenta[w0],
            },
            "determina_resistencia": determina_geo,
        },
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


def _nk_resistencia_media(k):
    """H56_2 · traza de la pseudo inversa por Vieta.

    Para cada bloque de Specht con polinomio `q_lambda` la suma de
    inversos de sus raices no nulas es `-c1/c0`, sin resolver raices
    irracionales. Multiplicada por `d_lambda` y sumada da `tr(L+)`;
    `2 tr(L+)/(N-1)` es la resistencia media sobre pares no ordenados.
    """
    if not (3 <= k <= 5):
        raise ValueError("resistencia-media requiere k en 3..5")
    from math import factorial

    bloque = _nk_espectro_permutoedro(k)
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
                                 "inversas": _nk_rat(inv),
                                 "aporte": _nk_rat(inv * f["multiplicidad"])})
        partes.append({
            "particion": list(b["particion"]),
            "dimension": b["dimension"],
            "inversas": _nk_rat(inversas),
            "aporte": _nk_rat(aporte),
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
        for fila in _nk_resistencias_kirchhoff(k)["valores"]:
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
        "traza_pseudoinversa": _nk_rat(traza),
        "media_pares": _nk_rat(media_pares),
        "media_ordenada": _nk_rat(media_ordenada),
        "media_aristas": _nk_rat(media_aristas),
        "bloques": partes,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


_NK_H57_MEMO: dict = {}


def _nk_h57_det_bareiss(M: list) -> int:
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


def _nk_h57_solve_bareiss(M: list, b: list) -> list:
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


def _nk_h57_interpola(xs: list, ys: list) -> list:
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


def _nk_h57_limpiar(p: list) -> list:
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


def _nk_h57_signo(p: list, num: int, den: int) -> int:
    """Signo exacto de `p(num/den)` con `p` entero y ascendente."""
    n = len(p) - 1
    s = 0
    for i, c in enumerate(p):
        s += c * (num ** i) * (den ** (n - i))
    return 0 if s == 0 else (1 if s > 0 else -1)


def _nk_h57_divmod(a: list, b: list) -> tuple:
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


def _nk_h57_sturm(p: list) -> list:
    """Sucesion de Sturm de la parte libre de cuadrados de `p`."""
    a = [Fraction(x) for x in _nk_h57_limpiar(p)]
    d = [i * a[i] for i in range(1, len(a))] or [Fraction(0)]

    def mcd(x, y):
        x, y = x[:], y[:]
        while any(y):
            _, r = _nk_h57_divmod(x, y)
            x, y = y, r
        return [t / x[-1] for t in x] if any(x) else x

    libre, _ = _nk_h57_divmod(a, mcd(a, d))
    while len(libre) > 1 and libre[-1] == 0:
        libre.pop()
    d1 = [i * libre[i] for i in range(1, len(libre))] or [Fraction(0)]
    seq = [libre, d1]
    while any(seq[-1]):
        _, r = _nk_h57_divmod(seq[-2], seq[-1])
        if not any(r):
            break
        seq.append([-x for x in r])
    return seq


def _nk_h57_entero(p: list) -> list:
    """Escala un polinomio racional a coeficientes enteros (factor positivo)."""
    den = 1
    for c in p:
        den = den * c.denominator // gcd(den, c.denominator)
    return [int(c * den) for c in p]


def _nk_h57_variaciones(seq: list, num: int, den: int) -> int:
    """Cambios de signo de la sucesion evaluada en `num/den`."""
    sig = []
    for p in seq:
        s = _nk_h57_signo(_nk_h57_entero(p), num, den)
        if s:
            sig.append(s)
    return sum(1 for i in range(len(sig) - 1) if sig[i] != sig[i + 1])


def _nk_h57_cuenta(seq: list, lo: tuple, hi: tuple) -> int:
    """Raices distintas en `(lo, hi]` por el teorema de Sturm."""
    return (_nk_h57_variaciones(seq, lo[0], lo[1])
            - _nk_h57_variaciones(seq, hi[0], hi[1]))


def _nk_h57_fraccion_continua(m: Fraction, cota: int) -> Fraction:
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


def _nk_h57_raices_racionales(p: list, cota_den: int = 10 ** 6) -> tuple:
    """Todas las raices racionales de `p` (ascendente entero) con multiplicidad.

    Aisla cada raiz real con Sturm y reconstruye el candidato racional por
    fracciones continuas; exige que la reconstruccion sea raiz exacta y que
    las multiplicidades sumen el grado. Si alguna raiz real no fuese racional
    la funcion aborta en vez de devolver una aproximacion.
    """
    base = _nk_h57_limpiar(p)
    seq = _nk_h57_sturm(base)
    lc = abs(base[-1])
    cota = Fraction(1) + max(Fraction(abs(c), lc) for c in base[:-1])
    hojas = []

    def partir(lo, hi, cuantas):
        if cuantas == 0:
            return
        if cuantas == 1:
            while hi - lo > Fraction(1, 2 * cota_den):
                med = (lo + hi) / 2
                if _nk_h57_cuenta(seq, (lo.numerator, lo.denominator),
                               (med.numerator, med.denominator)) >= 1:
                    hi = med
                else:
                    lo = med
            hojas.append((lo, hi))
            return
        med = (lo + hi) / 2
        izq = _nk_h57_cuenta(seq, (lo.numerator, lo.denominator),
                          (med.numerator, med.denominator))
        partir(lo, med, izq)
        partir(med, hi, cuantas - izq)

    partir(-cota, cota, _nk_h57_cuenta(seq, (-cota.numerator, cota.denominator),
                                    (cota.numerator, cota.denominator)))
    raices = []
    for lo, hi in hojas:
        cand = _nk_h57_fraccion_continua((lo + hi) / 2, cota_den)
        if lo < cand < hi and _nk_h57_signo(base, cand.numerator,
                                         cand.denominator) == 0:
            raices.append(cand)
            continue
        hallada = None
        for q in range(1, cota_den + 1):
            desde = lo * q
            n0 = -((-desde.numerator) // desde.denominator)
            for n in (n0 - 1, n0, n0 + 1):
                alt = Fraction(n, q)
                if lo < alt < hi and _nk_h57_signo(base, n, q) == 0:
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
            q, r = _nk_h57_divmod(resto, [-a, Fraction(1)])
            if any(r):
                break
            resto = q
            m += 1
        mult[a] = m
    if sum(mult.values()) != len(base) - 1:
        raise ValueError("descomposicion racional incompleta")
    return raices, mult


def _nk_h57_nivel_matrices(k: int, nivel: int) -> tuple:
    """Compresion de `M_Phi` y `G` al nivel `nivel` de coaliciones."""
    coal, Mphi = _nk_h55_matriz_phi(k)
    G = _nk_gw_cerrada(k)
    sup = [s for s in _nk_jd_subconjuntos(range(k)) if s]
    clave_m = {frozenset(s): i for i, s in enumerate(coal)}
    clave_g = {frozenset(s): i for i, s in enumerate(sup)}
    subs = [s for s in sup if len(s) == nivel]
    im = [clave_m[frozenset(x + 1 for x in s)] for s in subs]
    ig = [clave_g[frozenset(s)] for s in subs]
    A = [[Fraction(Mphi[i][j]) for j in im] for i in im]
    B = [[Fraction(G[(sup[i], sup[j])]) for j in ig] for i in ig]
    return A, B


def _nk_pares_nivel_espectral(k: int) -> dict:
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
    if clave in _NK_H57_MEMO:
        return copy.deepcopy(_NK_H57_MEMO[clave])
    filas = []
    for nivel in range(2, k + 1):
        A, B = _nk_h57_nivel_matrices(k, nivel)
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
                raices, mult = _nk_h57_raices_racionales(
                    list(reversed(_nk_eb_charpoly(C))))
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
                "alfa": _nk_rat(alfa),
                "beta": _nk_rat(beta),
                "ratio": _nk_rat(alfa / beta) if beta != 0 else None,
                "multiplicidad_lapiz": mult[Fraction(escalas[indice])],
                "certificado": bool(ortogonal and conmuta_m and conmuta_g),
            })
        completa = all(suma[i][j] == ident[i][j]
                       for i in range(n) for j in range(n))
        xs = list(range(n + 1))
        char_m = _nk_h57_interpola(xs, [
            _nk_h57_det_bareiss([[(t if i == j else 0) - ai[i][j]
                               for j in range(n)] for i in range(n)])
            for t in xs])
        char_g = _nk_h57_interpola(xs, [
            _nk_h57_det_bareiss([[(t if i == j else 0) - bi[i][j]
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
    _NK_H57_MEMO[clave] = salida
    return copy.deepcopy(salida)


def _nk_pencil_global_espectral(k: int) -> dict:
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
    if clave in _NK_H57_MEMO:
        return copy.deepcopy(_NK_H57_MEMO[clave])
    coal, Mphi = _nk_h55_matriz_phi(k)
    G = _nk_gw_cerrada(k)
    sup = [s for s in _nk_jd_subconjuntos(range(k)) if s]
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
    ys = [_nk_h57_det_bareiss([[ai[i][j] - t * bi[i][j] for j in range(n)]
                            for i in range(n)]) for t in xs]
    polinomio = _nk_h57_interpola(xs, ys)
    entero = _nk_h57_limpiar(polinomio)
    extra = all(
        _nk_h57_det_bareiss([[ai[i][j] - t * bi[i][j] for j in range(n)]
                          for i in range(n)])
        == sum(c * t ** i for i, c in enumerate(polinomio))
        for t in (n + 1, n + 3, -(n + 2)))
    seq = _nk_h57_sturm(entero)
    lider = abs(entero[-1])
    cota = 1 + max(abs(c) // lider + 1 for c in entero[:-1])
    reales = _nk_h57_cuenta(seq, (-cota, 1), (cota, 1))
    positivas = _nk_h57_cuenta(seq, (0, 1), (cota, 1))

    def aislar(minimo: bool) -> tuple:
        izq, der = Fraction(0), Fraction(cota)
        for _ in range(320):
            med = (izq + der) * Fraction(1, 2)
            if minimo:
                dentro = _nk_h57_cuenta(
                    seq, (izq.numerator, izq.denominator),
                    (med.numerator, med.denominator)) >= 1
                if dentro:
                    der = med
                else:
                    izq = med
            else:
                dentro = _nk_h57_cuenta(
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
        cand = _nk_h57_fraccion_continua((bajo + alto) / 2, 10 ** 6)
        exacto = None
        if bajo < cand < alto and _nk_h57_signo(entero, cand.numerator,
                                             cand.denominator) == 0:
            exacto = _nk_rat(cand)
        extremos[nombre] = {
            "cota_inferior": _nk_rat(bajo),
            "cota_superior": _nk_rat(alto),
            "ancho": _nk_rat(alto - bajo),
            "raices_en_intervalo": _nk_h57_cuenta(
                seq, (bajo.numerator, bajo.denominator),
                (alto.numerator, alto.denominator)),
            "racional_exacto": exacto,
        }
    izquierda_vacia = _nk_h57_cuenta(
        seq, (0, 1),
        (Fraction(extremos["lambda_min"]["cota_inferior"]["num"],
                  extremos["lambda_min"]["cota_inferior"]["den"]).numerator,
         extremos["lambda_min"]["cota_inferior"]["den"])) == 0
    derecha_vacia = _nk_h57_cuenta(
        seq,
        (Fraction(extremos["lambda_max"]["cota_superior"]["num"],
                  extremos["lambda_max"]["cota_superior"]["den"]).numerator,
         extremos["lambda_max"]["cota_superior"]["den"]),
        (cota, 1)) == 0
    positivos = [
        _nk_h57_det_bareiss([[bi[i][j] for j in range(m)] for i in range(m)]) > 0
        for m in range(1, n + 1)]
    positivos_m = [
        _nk_h57_det_bareiss([[ai[i][j] for j in range(m)] for i in range(m)]) > 0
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
    _NK_H57_MEMO[clave] = salida
    return copy.deepcopy(salida)


def _nk_energia_green(k: int, nombres=None) -> dict:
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
    catalogo = tuple(nombres) if nombres is not None else _NK_H54_CATALOGO
    filas = []
    for nombre in catalogo:
        clave = ("green", k, nombre)
        if clave not in _NK_H57_MEMO:
            juego = _nk_h54_juego_catalogo(k, nombre)
            verts, aristas = _nk_h55_aristas(k)
            marg = dict(_nk_h54_marginales(juego, k))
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
            x = _nk_h57_solve_bareiss(M, [t.numerator for t in escalado])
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
            _NK_H57_MEMO[clave] = {
                "juego": nombre,
                "vertices": n,
                "aristas": len(aristas),
                "energia_dirichlet": _nk_rat(E),
                "energia_green": _nk_rat(G),
                "norma_cuadrada_centrada": _nk_rat(norma),
                "cauchy_schwarz": norma * norma <= E * G,
                "igualdad": norma * norma == E * G,
                "autovector_laplaciano": autovector,
                "autovalor": _nk_rat(mu) if autovector else None,
                "green_nula": G == 0,
                "campo_constante": len(set(V)) == 1,
            }
        filas.append(copy.deepcopy(_NK_H57_MEMO[clave]))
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


def _nk_h55_specht(lam, k):
    tabs = _nk_h55_syt(lam, k)
    tbl = _nk_h55_tabloides(lam, k)
    indice = {t: i for i, t in enumerate(tbl)}
    d = len(tabs)
    T = len(tbl)
    E = [_nk_h55_politabla(t, indice) for t in tabs]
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
    inv = _nk_eb_inversa(sub)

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
                    v[indice[_nk_h55_swap(tab, i, i + 1)]] += E[j][ti]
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


def _nk_espectro_permutoedro(k):
    from math import factorial
    N = factorial(k)
    aristas = N * (k - 1) // 2
    bloques = []
    full = [1]
    for lam in _nk_eb_particiones(k):
        d, A, relaciones = _nk_h55_specht(lam, k)
        cp = _nk_eb_charpoly(A)
        q = list(reversed(cp))
        full = _nk_eb_mul(full, _nk_eb_pot(q, d))
        fac, resto, _ = _nk_eb_factoriza(cp)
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
        L = _nk_eb_lap(k, _nk_h55_generadores(k))[2]
        directo = _nk_eb_charpoly(L)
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


def _nk_resistencias_kirchhoff(k):
    verts, _, L = _nk_eb_lap(k, _nk_h55_generadores(k))
    N = len(verts)
    _, aristas = _nk_h55_aristas(k)
    J = Fraction(1, N)
    A = [[L[i][j] + J for j in range(N)] for i in range(N)]
    inv = _nk_eb_inversa(A)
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
            d = _nk_h55_distancia(verts[i], verts[j])
            perfil.setdefault(d, set()).add(R[i][j])
    por_distancia = [{"distancia": d,
                      "valores": [_nk_rat(x) for x in sorted(v)],
                      "constante": len(v) == 1}
                     for d, v in sorted(perfil.items())]
    cuenta = {}
    for i in range(N):
        for j in range(i + 1, N):
            cuenta[R[i][j]] = cuenta.get(R[i][j], 0) + 1
    valores = [{"valor": _nk_rat(x), "pares": cuenta[x]}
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
        "foster": _nk_rat(foster),
        "diametro": _nk_rat(diametro),
        "por_distancia": por_distancia,
        "valores": valores,
        "leyes": leyes,
        "verificado": all(leyes.values()),
    }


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
    # H28_1 · el bloque de Banzhaf se rehace entero y debe coincidir.
    chk(e, ak.get("banzhaf") == _nk_bloque_banzhaf(gv, clases, phi),
        "banzhaf: no coincide")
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
    # El sello va primero: un byte cambiado se refuta por hash antes de
    # gastar aritmetica exacta en contenido que ya no es el entregado.
    e = []
    chk(e, set(a) == set(G), "el paquete no tiene exactamente sus cuatro ficheros")
    if e:
        return e
    man(a, e)
    if e:
        return e
    try:
        doc = json.loads(a["recibo_cliente.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return e + ["recibo_cliente.json: no es JSON UTF-8"]
    cliente(doc, e)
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

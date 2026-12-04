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
from math import gcd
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


def acop_k(c, e):
    """Verifica el bloque k-ario: tabla, Möbius exacto e identidad."""
    ak = c.get("acoplamiento_k")
    if ak is None:
        return
    s = c.get("superficie_frontera") or {}
    claves = {"clases", "criterio", "ficheros", "delta_g_subconjuntos",
              "delta_g_union", "pares", "mobius",
              "sinergia_orden_superior", "kappa_total", "identidad"}
    if not isinstance(ak, dict) or set(ak) != claves:
        e.append("acoplamiento_k: bloque mal formado")
        return
    clases = ak.get("clases")
    if (not isinstance(clases, list) or not (2 <= len(clases) <= 8)
            or not all(isinstance(x, str) and x for x in clases)
            or len(set(clases)) != len(clases)):
        e.append("acoplamiento_k: clases")
        return
    chk(e, clases == sorted(clases), "acoplamiento_k: orden de clases")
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

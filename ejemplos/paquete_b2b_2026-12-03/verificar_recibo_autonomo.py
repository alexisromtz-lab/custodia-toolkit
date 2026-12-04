#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Verificador autonomo de un paquete B2B de custodia (solo stdlib, sin red).
Uso: python3 verificar_recibo_autonomo.py [DIR] [--self-test]
Codigos: 0 APTO, 1 NO_APTO, 2 INDETERMINADO, 3 el paquete no cierra.
"""
import hashlib
import json
import sys
from math import gcd
from pathlib import Path

D = {0: "APTO", 1: "NO_APTO", 2: "INDETERMINADO"}
F = {0: "intacta", 1: "divergente", 2: "no_medida", 3: "frontera_rota"}
R = ("intacta", "reubicada", "no_medida", "intercambiada", "suplantada", "divergente", "frontera_rota")
G = ("DICTAMEN_B2B.md", "MANIFIESTO_SHA256.txt", "recibo_compuesto.json", "recibo_unificado.json", "verificar_recibo_autonomo.py")
L = "la cartera compone recibos ya medidos: no re-mide los sujetos ni prueba que su contenido sea correcto"
SUPERFICIE_ARISTAS = ("D1", "D2", "D3", "A", "K")
UMBRAL_M = 32
UMBRAL_L = 128

def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def sha(b): return hashlib.sha256(b).hexdigest()
def ley(c, n): return 1 if c else (2 if n else 0)
def chk(e, c, m):
    if not c: e.append(m)

def hash_de(d):
    return next((d[k].get("sha256") if isinstance(d[k], dict) else d[k]
                 for k in ("digest_dag", "digesto", "digest") if k in d), None)

def sella(d):
    k = next((k for k in ("digest_dag", "digesto", "digest") if k in d), None)
    v = hash_de(d)
    return bool(k) and isinstance(v, str) and len(v) == 64 and sha(canon(
        {a: b for a, b in d.items() if a not in (k, "limite")})) == v

def suj(s, e, n):
    ar = s.get("aristas") or {}
    chk(e, set(ar) == {"D", "A", "K"}, n + ": aristas != D,A,K")
    for k, a in ar.items():
        chk(e, a["rc"] == (ley(a["criticos"], a["no_medidos"]) if a["aplica"] else 0), n + "/" + k + ": rc")
        chk(e, a["aplica"] or not (a["criticos"] or a["no_medidos"]), n + "/" + k + ": no aplica con medicion")
    pen = int(bool(s["materia_vacia"])) + (0 if s["identidad"]["cierra"] else 1)
    chk(e, s["criticos"] == sum(a["criticos"] for a in ar.values() if a["aplica"]), n + ": criticos")
    chk(e, s["no_medidos"] == sum(a["no_medidos"] for a in ar.values() if a["aplica"]) + pen, n + ": no_medidos")
    chk(e, s["rc"] == ley(s["criticos"], s["no_medidos"]) and dictamen_ok(s), n + ": rc/dictamen")
    sup(s, e, n)


def frac(n, d):
    if d <= 0:
        return "0/1"
    g = gcd(n, d)
    return "%d/%d" % (n // g, d // g)


def escala(n):
    return "S" if n < UMBRAL_M else ("M" if n < UMBRAL_L else "L")


def sup(s, e, n):
    """Recomputa la aritmetica de `superficie_frontera` del sujeto."""
    x = s.get("superficie_frontera") or {}
    dec, sos = x.get("declarada"), x.get("sostenida")
    brecha = x.get("brecha_delta_g")
    if not all(isinstance(v, int) and not isinstance(v, bool)
               for v in (dec, sos, brecha)):
        e.append(n + ": superficie no entera")
        return
    chk(e, dec >= 0 and sos >= 0, n + ": superficie negativa")
    chk(e, sos <= dec, n + ": superficie sostenida > declarada")
    chk(e, brecha == dec - sos, n + ": superficie brecha")
    chk(e, x.get("cobertura_frac") == frac(sos, dec), n + ": superficie cobertura")
    chk(e, x.get("escala_superficie") == escala(dec), n + ": superficie escala")
    fr = (s.get("aristas") or {}).get("A") or {}
    fr = fr.get("frontera") or {}
    esperado = len(fr.get("axiomas") or []) if fr.get("estado") == "declarada" else 0
    chk(e, x.get("frontera_declarada") == esperado, n + ": superficie frontera")
    por = x.get("por_arista") or {}
    chk(e, set(por) == set(SUPERFICIE_ARISTAS), n + ": superficie aristas")
    if set(por) == set(SUPERFICIE_ARISTAS):
        suma_d = suma_s = 0
        for k, f in por.items():
            fd, fs = f.get("declarada"), f.get("sostenida")
            ok = (isinstance(fd, int) and not isinstance(fd, bool)
                  and isinstance(fs, int) and not isinstance(fs, bool)
                  and 0 <= fs <= fd)
            chk(e, ok, n + "/superficie/" + k)
            if ok:
                suma_d += fd
                suma_s += fs
        chk(e, suma_d == dec, n + ": superficie suma declarada")
        chk(e, suma_s == sos, n + ": superficie suma sostenida")


def dictamen_ok(s):
    """APTO_CON_FRONTERA exige rc 0 y una frontera declarada con 0 sorry."""
    rc, d = s.get("rc"), s.get("dictamen")
    if rc != 0:
        return d == D.get(rc)
    fr = ((s.get("aristas") or {}).get("A") or {}).get("frontera") or {}
    if d == "APTO":
        return fr.get("estado") in (None, "sin_frontera", "no_aplica")
    return (d == "APTO_CON_FRONTERA" and fr.get("estado") == "declarada"
            and fr.get("sorry") == 0 and bool(fr.get("axiomas")))


def uni(u, e):
    chk(e, u.get("esquema") == "recibo-unificado-custodia-v1", "unificado: esquema")
    ss = u.get("sujetos") or []
    for s in ss: suj(s, e, Path(s["raiz"]).name)
    co = {"APTO": 0, "APTO_CON_FRONTERA": 0, "NO_APTO": 0, "INDETERMINADO": 0}
    for s in ss: co[s["dictamen"]] += 1
    chk(e, u.get("conteo") == co, "unificado: conteo")
    rc = 1 if any(s["rc"] == 1 for s in ss) else (2 if any(s["rc"] in (2, 3) for s in ss) else 0)
    dictamen = "APTO_CON_FRONTERA" if rc == 0 and co["APTO_CON_FRONTERA"] else D.get(rc)
    chk(e, u.get("rc") == rc and u.get("dictamen") == dictamen, "unificado: veredicto")
    chk(e, sella(u), "unificado: digesto")

def com(p, u, e):
    if (p.get("esquema"), p.get("formato"), p.get("nodo")) != ("recibo-compuesto-cartera-v1", "recibo-dag/1", "cartera"):
        e.append("compuesto: cabecera"); return
    chk(e, p.get("limite") == L, "compuesto: limite")
    ram = p.get("ramas") or []
    et = [x.get("etiqueta") for x in ram]
    chk(e, et == sorted(set(et)), "compuesto: orden de ramas")
    for x in ram:
        rec = x.get("recibo") or {}
        chk(e, sella(rec), "compuesto: digesto rama %s" % x.get("etiqueta"))
        chk(e, x.get("frontera") == F.get(rec.get("rc")), "compuesto: frontera %s" % x.get("etiqueta"))
    pag = p.get("pagina") or []
    chk(e, [q.get("ruta") for q in pag] == et, "compuesto: pagina")
    chk(e, [q.get("digest") for q in pag] == [hash_de(x.get("recibo") or {}) for x in ram], "compuesto: pagina digestos")
    chk(e, p.get("no_soportadas") == sorted(x["etiqueta"] for x in ram if (x.get("recibo") or {}).get("rc") != 0), "compuesto: no_soportadas")
    cons = all(x.get("frontera") == "intacta" for x in ram)
    chk(e, p.get("conservado") == cons, "compuesto: conservado")
    fr, sal = F.get(u.get("rc")), p.get("salida") or {}
    chk(e, sal.get("frontera") == fr, "compuesto: salida")
    chk(e, hash_de(sal.get("recibo") or {}) == hash_de(u), "compuesto: salida != unificado")
    chk(e, p.get("sostiene") == (cons and fr == "intacta"), "compuesto: sostiene")
    peor = max([x.get("frontera") for x in ram] + [fr], key=R.index) if ram else fr
    chk(e, p.get("veredicto") == peor, "compuesto: veredicto")
    for k in ("conteo", "dictamen", "rc"): chk(e, p.get(k) == u.get(k), "compuesto: " + k)
    chk(e, sella(p), "compuesto: digesto")

def man(a, e):
    b = a.get("MANIFIESTO_SHA256.txt")
    if b is None: return
    try: t = b.decode("utf-8")
    except UnicodeDecodeError: e.append("manifiesto: no es UTF-8"); return
    v = {}
    for ln in t.splitlines():
        q = ln.split("  ")
        if len(q) != 2 or len(q[0]) != 64: e.append("manifiesto: linea mal formada"); return
        v[q[1]] = q[0]
    chk(e, set(v) == set(G) - {"MANIFIESTO_SHA256.txt"}, "manifiesto: ficheros")
    for n, d in v.items(): chk(e, n not in a or sha(a[n]) == d, "manifiesto: %s no coincide" % n)

def ver(a):
    e, u, p = [], None, None
    chk(e, set(G) <= set(a), "faltan ficheros del paquete")
    for n in ("recibo_unificado.json", "recibo_compuesto.json"):
        if n not in a: e.append("falta " + n); continue
        try: doc = json.loads(a[n].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError): e.append(n + ": no es JSON UTF-8"); continue
        if n.startswith("recibo_u"): u = doc
        else: p = doc
    if u is not None: uni(u, e)
    if u is not None and p is not None: com(p, u, e)
    man(a, e)
    return e

def auto(base):
    a = {n: (base / n).read_bytes() for n in G if (base / n).is_file()}
    fallos, total = len(ver(a)), 0
    for n, b in a.items():
        for i in range(len(b)):
            m = bytearray(b); m[i] ^= 0xFF; total += 1
            fallos += 0 if ver({**a, n: bytes(m)}) else 1
    print("SELF-TEST %s · mutaciones %d/%d" % ("OK" if not fallos else "FALLO", total - fallos, total))
    return 0 if not fallos else 1

def main(argv=None):
    args = list(argv if argv is not None else sys.argv[1:])
    test = "--self-test" in args
    args = [x for x in args if x != "--self-test"]
    base = Path(args[0] if args else ".").resolve()
    if test: return auto(base)
    a = {n: (base / n).read_bytes() for n in G if (base / n).is_file()}
    e = ver(a)
    for x in e: print("NO CIERRA · " + x)
    if e: print("VEREDICTO: el paquete no cierra (3)"); return 3
    u = json.loads(a["recibo_unificado.json"].decode("utf-8"))
    print("PAQUETE CIERRA · %d sujeto(s) · digesto %s" % (len(u["sujetos"]), u["digesto"]["sha256"][:16]))
    print("VEREDICTO: %s (%d)" % (u["dictamen"], u["rc"]))
    return u["rc"]

if __name__ == "__main__":
    sys.exit(main())

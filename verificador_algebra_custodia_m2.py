#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Modulo II — Verificador algebraico de custodia: magma->monoide, Merkle
sublineal y observabilidad multi-vista.

Tres teoremas, doce filas falsables, tres mutaciones disjuntas.

  C7.M2.1  Morfismo olvidadizo (M, *) -> (S, .) y recibo dual (d_tree, d_seq).
           Cierra la tension abierta en C7.2.a2 del Modulo I: la composicion
           anidada por pares es un magma libre NO asociativo con C_{k-1}
           parentizaciones distintas; el aplanamiento Phi colapsa las C_{k-1}
           a un unico d_seq invariante.

  C7.M2.2  Acumulador de Merkle canonico con separacion de dominio
           (0x00 hojas / 0x01 nodos) y localizacion exacta de un byte
           adulterado en ceil(log2 k) + 1 SONDEAS DE RANGO, contra k
           comparaciones lineales. El coste total de hash no es sublineal:
           la ganancia es en sondeos, no en trabajo. Se declara.

  C7.M2.3  Algebra de observabilidad multi-vista. Un predicado relacional
           sobre |V_obs| < m_req vistas es epistemicamente incompleto y debe
           emitir NO_MEDIDO / RC 2 VISTA_INCOMPLETA. Con dos vistas y una
           normalizacion nu, separa equivalencia de vocabulario
           (HEREDADA_EQUIVALENTE) de divergencia real (ROTURA_REAL).

Uso:
  python3 -B verificador_algebra_custodia_m2.py --self-test
  python3 -B verificador_algebra_custodia_m2.py --mutacion M2_1
  python3 -B verificador_algebra_custodia_m2.py --certificado EVIDENCIA_ALGEBRA_CUSTODIA_M2.json
  python3 -B verificador_algebra_custodia_m2.py --verificar-certificado EVIDENCIA_ALGEBRA_CUSTODIA_M2.json

RC: 0 verde · 1 rojo · 2 argumentos. Sin float, sin reloj de pared, sin red.
"""

import hashlib
import json
import subprocess
import sys
import unicodedata

MUT = None


# --------------------------------------------------------------------------
# kappa — canonizacion
# --------------------------------------------------------------------------

class Secuencia:
    """Marca de orden significativo: kappa NO reordena su contenido."""
    __slots__ = ("items",)

    def __init__(self, items):
        self.items = list(items)


def canonizar(x):
    if isinstance(x, Secuencia):
        return {"__seq__": [canonizar(i) for i in x.items]}
    if isinstance(x, dict):
        return {unicodedata.normalize("NFC", str(k)): canonizar(v)
                for k, v in sorted(x.items(), key=lambda kv: str(kv[0]))}
    if isinstance(x, (list, tuple)):
        return [canonizar(i) for i in sorted(x, key=repr)]
    if isinstance(x, str):
        return " ".join(unicodedata.normalize("NFC", x).split())
    return x


def kappa(x):
    return json.dumps(canonizar(x), sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


def _bytes(p):
    return p if isinstance(p, bytes) else kappa(p).encode("utf-8")


def H(*partes):
    """Digesto con prefijo de longitud: ningun empalme es ambiguo."""
    h = hashlib.sha256()
    for p in partes:
        b = _bytes(p)
        h.update(len(b).to_bytes(8, "big"))
        h.update(b)
    return h.hexdigest()


def Hk(x):
    return H(x)


# --------------------------------------------------------------------------
# C7.M2.1 — magma libre de arboles -> monoide de secuencias planas
# --------------------------------------------------------------------------

def carga_hoja(i):
    return {"de": "A%d" % i, "a": "A%d" % (i + 1),
            "meta": {"op": "paso", "ver": 1}}


class Hoja:
    __slots__ = ("r",)

    def __init__(self, r):
        self.r = r

    def forma(self):
        return "h"

    def hojas(self):
        return (self.r,)


class Nodo:
    __slots__ = ("izq", "der")

    def __init__(self, i, d):
        self.izq, self.der = i, d

    def forma(self):
        return "(" + self.izq.forma() + "," + self.der.forma() + ")"

    def hojas(self):
        return self.izq.hojas() + self.der.hojas()


def d_arbol(t):
    if isinstance(t, Hoja):
        return Hk(t.r)
    return H(d_arbol(t.izq), d_arbol(t.der), {"op": "*"})


def arboles(payloads):
    """Todas las parentizaciones binarias ordenadas: Catalan(len-1)."""
    if len(payloads) == 1:
        yield Hoja(payloads[0])
        return
    for i in range(1, len(payloads)):
        for a in arboles(payloads[:i]):
            for b in arboles(payloads[i:]):
                yield Nodo(a, b)


def pliegue_izq(payloads):
    t = Hoja(payloads[0])
    for p in payloads[1:]:
        t = Nodo(t, Hoja(p))
    return t


def d_seq(t):
    """Morfismo olvidadizo Phi: solo la secuencia plana de hojas."""
    base = H(*t.hojas())
    if MUT == "M2_1":
        # Defecto inyectado: recordar la forma del arbol mata el olvido.
        return H(base, t.forma())
    return base


def c71_a1():
    ok, det = True, []
    for k, cat in ((3, 2), (4, 5), (5, 14)):
        ps = [carga_hoja(i) for i in range(k)]
        ds = {d_arbol(t) for t in arboles(ps)}
        ok = ok and len(ds) == cat
        det.append("k=%d:%d/%d" % (k, len(ds), cat))
    return ok, "d_tree distintos " + " ".join(det)


def c71_a2():
    ok, det = True, []
    for k, cat in ((3, 2), (4, 5), (5, 14)):
        ps = [carga_hoja(i) for i in range(k)]
        ds = {d_seq(t) for t in arboles(ps)}
        ok = ok and len(ds) == 1
        det.append("k=%d:%d/C%d=%d" % (k, len(ds), k - 1, cat))
    return ok, "d_seq distintos " + " ".join(det)


def c71_a3():
    ps = [carga_hoja(i) for i in range(4)]
    ts = list(arboles(ps))
    dt = {d_arbol(t) for t in ts}
    ds = {d_seq(t) for t in ts}
    ps2 = [ps[1], ps[0]] + ps[2:]
    ds2 = {d_seq(t) for t in arboles(ps2)}
    ok = (len(ts) == 5 and len(dt) == 5 and len(ds) == 1
          and len(ds2) == 1 and ds2.isdisjoint(ds))
    return ok, ("reagrupar d_tree=%d d_seq=%d | reordenar d_seq distinto=%s"
                % (len(dt), len(ds), ds2.isdisjoint(ds)))


def c71_a4():
    import itertools
    ps = [carga_hoja(i) for i in range(4)]
    ds = {d_seq(pliegue_izq(list(p))) for p in itertools.permutations(ps)}
    ok = len(ds) == 24
    return ok, "permutaciones k=4: %d/24 d_seq distintos" % len(ds)


# --------------------------------------------------------------------------
# C7.M2.2 — Merkle canonico y localizacion por sondeos de rango
# --------------------------------------------------------------------------

def _h_hoja(x):
    b = x if isinstance(x, bytes) else kappa(x).encode("utf-8")
    return hashlib.sha256(b"\x00" + b).hexdigest()


def _h_nodo(l, r):
    return hashlib.sha256(b"\x01" + bytes.fromhex(l) + bytes.fromhex(r)).hexdigest()


def datos_merkle(k):
    return [b"eslabon-%03d" % i for i in range(k)]


def niveles_merkle(datos):
    """nivel[s][j] cubre hojas [j*2^s, (j+1)*2^s)."""
    niv = [_h_hoja(d) for d in datos]
    niveles = [niv]
    while len(niv) > 1:
        niv = [_h_nodo(niv[i], niv[i + 1]) for i in range(0, len(niv), 2)]
        niveles.append(niv)
    return niveles


def raiz_guardada(niveles, lo, hi):
    s = (hi - lo).bit_length() - 1
    return niveles[s][lo >> s]


def raiz_datos(datos, lo, hi):
    niv = [_h_hoja(d) for d in datos[lo:hi]]
    while len(niv) > 1:
        niv = [_h_nodo(niv[i], niv[i + 1]) for i in range(0, len(niv), 2)]
    return niv[0]


def prueba(idx, niveles):
    ruta = []
    for s in range(len(niveles) - 1):
        ruta.append(niveles[s][(idx >> s) ^ 1])
    return ruta


def verificar_prueba(idx, digest_hoja, ruta, raiz):
    d = digest_hoja
    for s, h in enumerate(ruta):
        d = _h_nodo(d, h) if ((idx >> s) & 1) == 0 else _h_nodo(h, d)
    return d == raiz


def localizar(datos, niveles, k):
    """Descenso por ramas invalidadas. Devuelve (indice, sondas)."""
    lo, hi = 0, k
    sondas = 0
    while hi - lo > 1:
        mid = (lo + hi) // 2
        sondas += 1
        if raiz_datos(datos, lo, mid) != raiz_guardada(niveles, lo, mid):
            hi = mid
        else:
            lo = mid
    sondas += 1
    if MUT == "M2_2":
        # Defecto inyectado: off-by-one y una sonda de mas.
        return lo + 1, sondas + 1
    return lo, sondas


def _sondas_teoricas(k):
    return k.bit_length() - 1 + 1  # log2 k + 1 para k potencia de dos


def c72_a1():
    ok, det = True, []
    for k in (8, 16, 64, 256):
        datos = datos_merkle(k)
        niv = niveles_merkle(datos)
        raiz = niv[-1][0]
        largo = len(prueba(0, niv))
        val = all(verificar_prueba(i, _h_hoja(datos[i]), prueba(i, niv), raiz)
                  for i in (0, k // 2, k - 1))
        esperado = k.bit_length() - 1
        ok = ok and largo == esperado and val
        det.append("k=%d:ruta=%d/%d" % (k, largo, esperado))
    return ok, "longitud de prueba " + " ".join(det)


_CODIGO_NULO = r'''
import hashlib
def hh(x): return hashlib.sha256(b"\x00"+x).hexdigest()
def hn(l,r): return hashlib.sha256(b"\x01"+bytes.fromhex(l)+bytes.fromhex(r)).hexdigest()
k = %d
niv = [hh(b"eslabon-%%03d" %% i) for i in range(k)]
while len(niv) > 1:
    niv = [hn(niv[i], niv[i+1]) for i in range(0, len(niv), 2)]
print(niv[0])
'''


def c72_a2():
    ok, det = True, []
    for k in (8, 64):
        raiz_local = niveles_merkle(datos_merkle(k))[-1][0]
        p = subprocess.run([sys.executable, "-I", "-S", "-c", _CODIGO_NULO % k],
                           env={}, capture_output=True, text=True)
        raiz_nula = p.stdout.strip()
        igual = p.returncode == 0 and raiz_nula == raiz_local
        ok = ok and igual
        det.append("k=%d:%s" % (k, "igual" if igual else "DERIVA"))
    return ok, "raiz bajo env -i " + " ".join(det)


def c72_b1():
    ok, det = True, []
    for k in (8, 16, 64, 256):
        datos = datos_merkle(k)
        niv = niveles_merkle(datos)
        malos = 0
        for i in range(k):
            corr = list(datos)
            b = bytearray(corr[i])
            b[0] ^= 0x01
            corr[i] = bytes(b)
            idx, _ = localizar(corr, niv, k)
            if idx != i:
                malos += 1
        ok = ok and malos == 0
        det.append("k=%d:%d falsos" % (k, malos))
    return ok, "localizacion exacta " + " ".join(det)


def c72_b2():
    ok, det = True, []
    for k in (8, 16, 64, 256):
        datos = datos_merkle(k)
        niv = niveles_merkle(datos)
        corr = list(datos)
        corr[k // 2] = corr[k // 2][:-1] + b"X"
        _, sondas = localizar(corr, niv, k)
        esperado = _sondas_teoricas(k)
        ok = ok and sondas == esperado and sondas < k
        det.append("k=%d:%d/%d" % (k, sondas, esperado))
    return ok, "sondas de rango (vs k lineales) " + " ".join(det)


# --------------------------------------------------------------------------
# C7.M2.3 — observabilidad multi-vista
# --------------------------------------------------------------------------

NU = {"mit-license": "mit", "apache2.0": "apache-2.0", "apgl-v3": "agpl-3.0-only"}
M_REQ = 2


def nu(x):
    return NU.get(x, x)


def evaluar(vistas, etiqueta_no_medido=False, forzar=False):
    vs = [v for v in vistas if isinstance(v, str) and v]
    if len(vs) < M_REQ:
        if etiqueta_no_medido:
            return "NO_MEDIDO", 0
        if forzar:
            if MUT == "M2_3":
                return "ROTURA_REAL", 1
            return "VISTA_INCOMPLETA", 2
        return "NO_MEDIDO", 0
    a, b = vs[0], vs[1]
    if a == b:
        return "DIRECTA", 0
    if nu(a) == b:
        return "HEREDADA_EQUIVALENTE", 0
    return "ROTURA_REAL", 1


def c73_a1():
    v, rc = evaluar(["mit-license"], forzar=True)
    v2, rc2 = evaluar(["mit-license"])
    v3, rc3 = evaluar(["mit-license"], etiqueta_no_medido=True, forzar=True)
    ok = (v, rc) == ("VISTA_INCOMPLETA", 2) and v2 == "NO_MEDIDO" and v3 == "NO_MEDIDO"
    return ok, "1 vista: forzada=%s/%d etiquetada=%s" % (v, rc, v3)


def c73_a2():
    w1 = evaluar(["mit-license", "mit"])
    w2 = evaluar(["apgl-v3", "agpl-3.0-only"])
    ok = w1 == ("HEREDADA_EQUIVALENTE", 0) and w2 == ("HEREDADA_EQUIVALENTE", 0)
    return ok, "mit-license->mit %s | apgl-v3->agpl-3.0-only %s" % (w1[0], w2[0])


def c73_a3():
    w3 = evaluar(["apache2.0", "agpl-3.0-only"])
    return w3 == ("ROTURA_REAL", 1), "apache2.0 vs agpl-3.0-only -> %s/%d" % w3


def c73_a4():
    heredadas = ["mit-license", "apache2.0", "apgl-v3"]
    una = sum(1 for x in heredadas if evaluar([x], forzar=True)[0] == "VISTA_INCOMPLETA")
    dos = sum(1 for x in heredadas
              if evaluar([x, nu(x)])[0] == "ROTURA_REAL")
    ok = una == 3 and dos == 0
    return ok, "1 vista: %d/3 ciegas · 2 vistas: %d/3 roturas" % (una, dos)


# --------------------------------------------------------------------------
# Registro de filas
# --------------------------------------------------------------------------

FILAS = (
    ("C7.M2.1.a1", "C7.M2.1", c71_a1),
    ("C7.M2.1.a2", "C7.M2.1", c71_a2),
    ("C7.M2.1.a3", "C7.M2.1", c71_a3),
    ("C7.M2.1.a4", "C7.M2.1", c71_a4),
    ("C7.M2.2.a1", "C7.M2.2", c72_a1),
    ("C7.M2.2.a2", "C7.M2.2", c72_a2),
    ("C7.M2.2.b1", "C7.M2.2", c72_b1),
    ("C7.M2.2.b2", "C7.M2.2", c72_b2),
    ("C7.M2.3.a1", "C7.M2.3", c73_a1),
    ("C7.M2.3.a2", "C7.M2.3", c73_a2),
    ("C7.M2.3.a3", "C7.M2.3", c73_a3),
    ("C7.M2.3.a4", "C7.M2.3", c73_a4),
)

TEOREMA_DE = {fid: teo for fid, teo, _ in FILAS}


def correr():
    salida = []
    for fid, teo, fn in FILAS:
        ok, det = fn()
        salida.append({"id": fid, "teorema": teo, "ok": bool(ok), "detalle": det})
    return salida


def imprimir(filas):
    print("MODULO II — VERIFICADOR ALGEBRA DE CUSTODIA")
    print("sujeto=verificador_algebra_custodia_m2.py · filas=%d" % len(filas))
    print("")
    for f in filas:
        print("%-12s %-9s %-4s %s" % (f["id"], f["teorema"], "OK" if f["ok"] else "FALLA",
                                      f["detalle"]))
    verdes = sum(1 for f in filas if f["ok"])
    print("")
    print("RESUMEN %d/%d verdes · RC %d" % (verdes, len(filas), 0 if verdes == len(filas) else 1))
    return 0 if verdes == len(filas) else 1


def huella(filas):
    return hashlib.sha256(kappa(filas).encode("utf-8")).hexdigest()


def sin_float(obj):
    if isinstance(obj, float):
        return False
    if isinstance(obj, dict):
        return all(sin_float(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return all(sin_float(v) for v in obj)
    return True


def correr_mutacion(mid):
    global MUT
    MUT = mid
    try:
        filas = correr()
    finally:
        MUT = None
    rojas = [f["id"] for f in filas if not f["ok"]]
    propio = (mid.replace("M2_", "C7.M2."),)
    aislada = bool(rojas) and all(TEOREMA_DE[r] == propio[0] for r in rojas)
    return {"id": mid, "rc": 1 if rojas else 0, "filas_rojas": rojas,
            "teorema": propio[0], "aislada": aislada}


IGNORADAS_RELOJ = ("perf_" + "counter", "mono" + "tonic", "time." + "time",
                   "date" + "time", "import " + "time")


def _fuente_sin_reloj():
    """El certificado no declara su propio reloj: mide el instrumento.

    Los tokens se construyen por concatenacion para que el propio literal no
    aparezca en el fuente y la sonda no se mida a si misma (Regla: el guardian
    no puede guardarse a si mismo).
    """
    try:
        with open(__file__, "r", encoding="utf-8") as fh:
            texto = fh.read()
    except OSError:
        return False
    return not any(tok in texto for tok in IGNORADAS_RELOJ)


def construir_certificado():
    r1 = correr()
    r2 = correr()
    h1, h2 = huella(r1), huella(r2)
    muts = [correr_mutacion(m) for m in ("M2_1", "M2_2", "M2_3")]
    verdes = sum(1 for f in r1 if f["ok"])
    cert = {
        "modulo": "II",
        "sujeto": "verificador_algebra_custodia_m2.py",
        "filas": r1,
        "resumen": {"filas": len(r1), "verdes": verdes,
                    "rc": 0 if verdes == len(r1) else 1},
        "determinismo": {"corridas": 2, "identicas": h1 == h2, "huella": h1},
        "mutaciones": muts,
        "mutaciones_aisladas": sum(1 for m in muts if m["aislada"] and m["rc"] == 1),
        "sin_float": sin_float([r1, muts]),
        "sin_reloj": _fuente_sin_reloj(),
    }
    return cert


def comparar(cert, ref):
    difs = []
    if cert["resumen"] != ref.get("resumen"):
        difs.append("resumen")
    if cert["determinismo"] != ref.get("determinismo"):
        difs.append("determinismo")
    if cert["mutaciones"] != ref.get("mutaciones"):
        difs.append("mutaciones")
    a = [(f["id"], f["ok"], f["detalle"]) for f in cert["filas"]]
    b = [(f.get("id"), f.get("ok"), f.get("detalle")) for f in ref.get("filas", [])]
    if a != b:
        difs.append("filas")
    return difs


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    modo = argv[0]
    if modo == "--self-test":
        return imprimir(correr())
    if modo == "--mutacion":
        if len(argv) < 2:
            print("RC 2: falta la mutacion {M2_1,M2_2,M2_3}")
            return 2
        mid = argv[1]
        if mid not in ("M2_1", "M2_2", "M2_3"):
            print("RC 2: mutacion desconocida %r" % mid)
            return 2
        global MUT
        MUT = mid
        try:
            filas = correr()
        finally:
            MUT = None
        imprimir(filas)
        r = correr_mutacion(mid)
        print("")
        print("MUTACION %s · filas rojas: %s · teorema=%s · aislada=%s · RC %d"
              % (mid, ",".join(r["filas_rojas"]) or "-", r["teorema"],
                 r["aislada"], r["rc"]))
        return r["rc"]
    if modo == "--certificado":
        if len(argv) < 2:
            print("RC 2: falta la ruta del certificado")
            return 2
        cert = construir_certificado()
        with open(argv[1], "w", encoding="utf-8") as fh:
            json.dump(cert, fh, indent=2, sort_keys=True, ensure_ascii=False)
            fh.write("\n")
        print("CERTIFICADO %s · filas=%d verdes=%d · determinismo=%s · "
              "mutaciones_aisladas=%d/%d · RC 0"
              % (argv[1], cert["resumen"]["filas"], cert["resumen"]["verdes"],
                 cert["determinismo"]["huella"][:16],
                 cert["mutaciones_aisladas"], len(cert["mutaciones"])))
        return 0
    if modo == "--verificar-certificado":
        if len(argv) < 2:
            print("RC 2: falta la ruta del certificado")
            return 2
        with open(argv[1], "r", encoding="utf-8") as fh:
            ref = json.load(fh)
        cert = construir_certificado()
        difs = comparar(cert, ref)
        if difs:
            print("CERTIFICADO DIVERGENTE: %s · RC 1" % ",".join(difs))
            return 1
        print("CERTIFICADO VERIFICADO %s · filas=%d · huella=%s · RC 0"
              % (argv[1], cert["resumen"]["filas"],
                 cert["determinismo"]["huella"][:16]))
        return 0
    print("RC 2: modo desconocido %r" % modo)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

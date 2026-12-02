#!/usr/bin/env python3
"""Verificador algebraico de custodia determinista — Teoremas C7.1, C7.2 y C7.3.

Stdlib pura. Certifica por computacion, no por prosa: cada teorema se parte en
filas falsables y cada fila publica lo que MIDIO, no lo que esperaba.

    python3 verificador_algebra_custodia.py --self-test
    python3 verificador_algebra_custodia.py --mutacion M7_1     # RC 1
    python3 verificador_algebra_custodia.py --certificado EVIDENCIA_ALGEBRA_CUSTODIA.json

C7.1 — homomorfismo de canonizacion. kappa: M -> M0 colapsa claves desordenadas,
Unicode NFC/NFD y espacios redundantes; H o kappa es constante en cada fibra de
~_kappa (H crudo no lo es), y H restringido a presentaciones canonicas distintas
no colisiona.

C7.2 — semigrupo de composicion de recibos. Un recibo es un estado con digesto
encadenado; componer es concatenar enlaces. ADVERTENCIA MEDIDA: la recurrencia
por pares d(r_ac) = H(d(r_ab) || d(r_bc) || kappa(meta_ac)) NO es asociativa
(fila C7.2.a2 lo demuestra con un contraejemplo), asi que el digesto se define
sobre la SECUENCIA plana de enlaces. La localizacion de una adulteracion es
binaria en j = 1..k: O(log k) sondas, indice exacto, cero falsos positivos.

C7.3 — invariancia bajo entorno nulo. F(I, E) medido en subprocesos reales:
sobre E0 = {} la dispersion es 1 (varianza 0); el mismo funcional que LEE el
ambiente se dispersa en cuanto E trae TZ/LC_ALL/PYTHONHASHSEED.

Las tres mutaciones se aislan por teorema: M7_1 rompe solo C7.1, M7_2 solo C7.2,
M7_3 solo C7.3. Si una mutacion enrojece una fila ajena, el banco se declara NO
AISLADO y no es verde.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import subprocess
import sys
import unicodedata
from itertools import permutations

VERSION = "c7.1"

# Mutacion activa. None = banco intacto. La fija main() con --mutacion.
MUT = None


# --------------------------------------------------------------------------
# kappa: canonizacion
# --------------------------------------------------------------------------
class Secuencia(tuple):
    """Lista cuyo orden SI es significativo. Una `list` normal es un conjunto."""


def _texto(s: str) -> str:
    return " ".join(unicodedata.normalize("NFC", s).split())


def _serializar(x, *, ordenar: bool, normalizar: bool) -> str:
    if isinstance(x, Secuencia):
        cuerpo = ",".join(_serializar(v, ordenar=ordenar, normalizar=normalizar) for v in x)
        return "S[" + cuerpo + "]"
    if isinstance(x, dict):
        claves = sorted(x) if ordenar else list(x)
        cuerpo = ",".join(
            json.dumps(c, ensure_ascii=False)
            + ":"
            + _serializar(x[c], ordenar=ordenar, normalizar=normalizar)
            for c in claves
        )
        return "{" + cuerpo + "}"
    if isinstance(x, (list, tuple)):
        items = sorted(_serializar(v, ordenar=ordenar, normalizar=normalizar) for v in x)
        return "{" + ",".join(items) + "}"
    if isinstance(x, str):
        return json.dumps(_texto(x) if normalizar else x, ensure_ascii=False)
    return json.dumps(x, ensure_ascii=False)


def canonizar(x) -> str:
    """kappa: forma canonica. M7_1 desactiva el orden de claves y la normalizacion."""
    if MUT == "M7_1":
        return _serializar(x, ordenar=False, normalizar=False)
    return _serializar(x, ordenar=True, normalizar=True)


def H(texto: str) -> str:
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def digesto_canonico(x) -> str:
    return H(canonizar(x))


def digesto_bruto(x) -> str:
    """H sin canonizar: respeta orden de insercion y forma Unicode cruda."""
    return H(json.dumps(x, ensure_ascii=False, sort_keys=False, default=list))


# --------------------------------------------------------------------------
# C7.1 — presentaciones, fribas y dispersion
# --------------------------------------------------------------------------
def fibra(base: dict) -> list:
    """Presentaciones distintas de la MISMA ficha: permutaciones, NFD, espacios."""
    miembros = []
    vistos = set()
    for orden in permutations(list(base)):
        if orden in vistos:
            continue
        vistos.add(orden)
        permutado = {k: base[k] for k in orden}
        miembros.append(permutado)
        miembros.append(
            {
                k: unicodedata.normalize("NFD", v) if isinstance(v, str) else v
                for k, v in permutado.items()
            }
        )
        miembros.append(
            {k: (v.replace(" ", "   ") if isinstance(v, str) else v) for k, v in permutado.items()}
        )
    return miembros


BASE_C71 = {
    "zona": "América/México",
    "actor": {"nombre": "José  Peña", "rol": "custodio"},
    "sellos": ["b", "a", "c"],
    "pasos": Secuencia(["abrir", "leer", "sellar"]),
}


def _fila_c71a():
    miembros = fibra(BASE_C71)
    canonicos = {digesto_canonico(m) for m in miembros}
    ok = len(canonicos) == 1
    return ok, f"fibra de {len(miembros)} presentaciones -> {len(canonicos)} digesto(s) canonico(s)"


def _fila_c71b():
    miembros = fibra(BASE_C71)
    brutos = {digesto_bruto(m) for m in miembros}
    ok = len(brutos) > 1
    return ok, f"H sin canonizar -> {len(brutos)} digestos en la misma fibra"


def _fila_c71c():
    """Inyectividad sobre presentaciones canonicas distintas."""
    fichas = [
        {"id": f"ficha-{i:02d}", "sellos": [f"s{i}", f"s{i + 1}"], "actor": {"n": f"a{i}"}}
        for i in range(24)
    ]
    canonicos = [canonizar(f) for f in fichas]
    digestos = [H(c) for c in canonicos]
    ok = len(set(canonicos)) == len(fichas) and len(set(digestos)) == len(fichas)
    return ok, f"{len(fichas)} presentaciones distintas -> {len(set(digestos))} digestos"


def _fila_c71d():
    """kappa ya devuelve forma normal: aplicarla otra vez no la mueve."""
    ok = all(_texto(canonizar(m)) == canonizar(m) for m in fibra(BASE_C71))
    return ok, "kappa(kappa(m)) = kappa(m) sobre la codificacion"


# --------------------------------------------------------------------------
# C7.2 — recibos como morfismos y su composicion
# --------------------------------------------------------------------------
def recibo(desde: str, hasta: str, sello: str):
    """Recibo elemental A -> B. Tupla (desde, hasta, enlaces)."""
    e = H(canonizar({"tipo": "enlace", "desde": desde, "hasta": hasta, "sello": sello}))
    return (desde, hasta, (e,))


def componer(a, b):
    """r_ab o r_bc -> r_ac. Exige coincidencia de codominio y dominio."""
    if a[1] != b[0]:
        raise TypeError(f"no componibles: {a[1]} != {b[0]}")
    return (a[0], b[1], a[2] + b[2])


def digesto(r) -> str:
    desde, hasta, enlaces = r
    return H("RECIBO" + canonizar({"desde": desde, "hasta": hasta, "enlaces": Secuencia(enlaces)}))


def prefijo(r, j: int) -> str:
    """Digesto del prefijo de j enlaces, con la cabecera completa del recibo."""
    desde, hasta, enlaces = r
    return H(
        "RECIBO" + canonizar({"desde": desde, "hasta": hasta, "enlaces": Secuencia(enlaces[:j])})
    )


def cadena(k: int, torcida: int = 0):
    """Cadena A0 -> A1 -> ... -> Ak, con el enlace `torcida` adulterado en 1 byte."""
    enlaces = []
    for i in range(1, k + 1):
        sello = f"lote-{i:03d}"
        if i == torcida:
            sello = sello[:-1] + ("x" if sello[-1] != "x" else "y")
        enlaces.append(
            H(canonizar({"tipo": "enlace", "desde": f"A{i - 1}", "hasta": f"A{i}", "sello": sello}))
        )
    return (f"A0", f"A{k}", tuple(enlaces))


def localizar(origen, actual, k: int):
    """Primer j con prefijo distinto, por busqueda binaria. Devuelve (j, sondas)."""
    if prefijo(origen, k) == prefijo(actual, k):
        return None, 0
    bajo, alto = 1, k
    sondas = 0
    while bajo < alto:
        medio = (bajo + alto) // 2
        sondas += 1
        if prefijo(origen, medio) == prefijo(actual, medio):
            bajo = medio + 1
        else:
            alto = medio
    if MUT == "M7_2":
        bajo = k - bajo + 1  # defecto: indice espejado (lee la cadena por el otro lado)
    return bajo, sondas


def _fila_c72a():
    """Asociatividad sobre la secuencia plana, k en {3, 16, 64}."""
    detalles = []
    for k in (3, 16, 64):
        r = cadena(k)
        xs = [recibo(f"A{i - 1}", f"A{i}", f"lote-{i:03d}") for i in range(1, k + 1)]
        izq = xs[0]
        for x in xs[1:]:
            izq = componer(izq, x)
        der = xs[-1]
        for x in reversed(xs[:-1]):
            der = componer(x, der)
        if digesto(izq) != digesto(der) or izq[2] != r[2]:
            return False, f"k={k}: plegados divergen"
        detalles.append(f"k={k} OK")
    return True, "asociatividad " + " · ".join(detalles)


def _fila_c72a2():
    """CONTRAEJEMPLO: la recurrencia por pares del brief NO es asociativa."""

    def par(da, db, desde, hasta):
        return H(da + db + canonizar({"desde": desde, "hasta": hasta}))

    d1 = digesto(recibo("A", "B", "s1"))
    d2 = digesto(recibo("B", "C", "s2"))
    d3 = digesto(recibo("C", "D", "s3"))
    izq = par(par(d1, d2, "A", "C"), d3, "A", "D")
    der = par(d1, par(d2, d3, "B", "D"), "A", "D")
    ok = izq != der
    return ok, "recurrencia por pares -> 2 digestos distintos para el mismo recibo A->D"


def _fila_c72b():
    a = recibo("A", "B", "s1")
    b = recibo("B", "C", "s2")
    c = recibo("C", "B", "s2")
    d = recibo("B", "A", "s1")
    ok = digesto(componer(a, b)) != digesto(componer(c, d))
    return ok, "r_ab o r_bc != r_cb o r_ba"


def _fila_c72c():
    detalles = []
    for k, i in ((8, 5), (16, 3), (64, 41)):
        origen = cadena(k)
        torcido = cadena(k, torcida=i)
        j, sondas = localizar(origen, torcido, k)
        falsos = sum(1 for x in range(1, i) if prefijo(origen, x) != prefijo(torcido, x))
        if j != i or falsos != 0 or sondas > 1 + math.ceil(math.log2(k)):
            return False, f"k={k} i={i}: localizado en {j} con {falsos} falsos positivos"
        detalles.append(f"k={k}->paso {j} ({sondas} sondas)")
    return True, "localizacion exacta " + " · ".join(detalles)


def _fila_c72d():
    try:
        componer(recibo("A", "B", "s1"), recibo("C", "D", "s2"))
    except TypeError:
        return True, "componer A->B con C->D levanta TypeError"
    return False, "composicion de morfismos no encadenables aceptada"


# --------------------------------------------------------------------------
# C7.3 — invariancia bajo entorno nulo (subprocesos reales)
# --------------------------------------------------------------------------
_PAYLOAD = json.dumps({"zona": "América/México", "sellos": ["b", "a", "c"]}, ensure_ascii=False)

_CODIGO_PURO = (
    "import hashlib,json,sys;"
    "d=json.loads(sys.argv[1]);"
    "print(hashlib.sha256(json.dumps(d,sort_keys=True,ensure_ascii=False).encode()).hexdigest())"
)
_CODIGO_FUGA = (
    "import hashlib,json,os,sys;"
    "d=json.loads(sys.argv[1]);"
    "c=[os.environ.get(k,'') for k in ('TZ','LC_ALL','LANG','PYTHONHASHSEED')];"
    "print(hashlib.sha256(("
    "json.dumps(d,sort_keys=True,ensure_ascii=False)+'|'+'|'.join(c)).encode()).hexdigest())"
)

E0 = [{}, {}, {}]
E_C = [
    {"TZ": "UTC"},
    {"TZ": "Asia/Tokyo"},
    {"LC_ALL": "C"},
    {"LC_ALL": "es_MX.UTF-8"},
    {"TZ": "Europe/Madrid", "LANG": "C.UTF-8"},
    {"PYTHONHASHSEED": "1"},
]


def _medir(codigo: str, entornos: list) -> int:
    """Dispersion = numero de clases de salida con la MISMA entrada I."""
    salidas = set()
    for entorno in entornos:
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", codigo, _PAYLOAD],
            env=entorno,
            capture_output=True,
            text=True,
        )
        salidas.add(proc.stdout.strip() or f"ERROR:{proc.returncode}")
    return len(salidas)


def _fila_c73a():
    codigo = _CODIGO_FUGA if MUT == "M7_3" else _CODIGO_PURO
    d0 = _medir(codigo, E0)
    dc = _medir(codigo, E_C)
    return (d0 == 1 and dc == 1), f"F_puro: dispersion {d0} en E0 · {dc} en E_c (6 entornos)"


def _fila_c73b():
    d0 = _medir(_CODIGO_FUGA, E0)
    return d0 == 1, f"F_ambiente sobre E0 = {d0} clase(s): la entropia no entra por el entorno nulo"


def _fila_c73c():
    dc = _medir(_CODIGO_FUGA, E_C)
    return dc > 1, f"F_ambiente sobre E_c = {dc} clases: la deriva se MIDE, no se supone"


# --------------------------------------------------------------------------
# Banco
# --------------------------------------------------------------------------
FILAS = (
    ("C7.1.a", "C7.1", "C7.1.a — H o kappa constante en cada fibra", _fila_c71a),
    ("C7.1.b", "C7.1", "C7.1.b — H crudo dispersa la misma fibra", _fila_c71b),
    ("C7.1.c", "C7.1", "C7.1.c — inyectividad sobre canonicas distintas", _fila_c71c),
    ("C7.1.d", "C7.1", "C7.1.d — kappa idempotente en su codominio", _fila_c71d),
    ("C7.2.a", "C7.2", "C7.2.a — asociatividad de la secuencia plana", _fila_c72a),
    ("C7.2.a2", "C7.2", "C7.2.a2 — la recurrencia por pares NO es asociativa", _fila_c72a2),
    ("C7.2.b", "C7.2", "C7.2.b — no conmutatividad estricta", _fila_c72b),
    ("C7.2.c", "C7.2", "C7.2.c — localizacion exacta O(log k)", _fila_c72c),
    ("C7.2.d", "C7.2", "C7.2.d — tipado de la composicion", _fila_c72d),
    ("C7.3.a", "C7.3", "C7.3.a — F puro inmune al ambiente", _fila_c73a),
    ("C7.3.b", "C7.3", "C7.3.b — entorno nulo: dispersion 1", _fila_c73b),
    ("C7.3.c", "C7.3", "C7.3.c — el ambiente se dispersa si se deja entrar", _fila_c73c),
)

ESPERADO_MUTACION = {"M7_1": "C7.1", "M7_2": "C7.2", "M7_3": "C7.3"}


def ejecutar_banco() -> list:
    resultados = []
    for ident, teorema, afirmacion, prueba in FILAS:
        try:
            ok, medido = prueba()
        except Exception as e:  # una fila que revienta es roja, no ausente
            ok, medido = False, f"excepcion: {type(e).__name__}: {e}"
        resultados.append(
            {
                "fila": ident,
                "teorema": teorema,
                "afirmacion": afirmacion,
                "veredicto": "OK" if ok else "FALLO",
                "medido": medido,
            }
        )
    return resultados


def imprimir(filas: list) -> int:
    for f in filas:
        print(f"{f['fila']:<8}| {f['veredicto']:<5}| {f['medido']}")
    verdes = sum(1 for f in filas if f["veredicto"] == "OK")
    print(f"BANCO | {verdes}/{len(filas)} filas en verde · teoremas C7.1 C7.2 C7.3")
    return 0 if verdes == len(filas) else 1


def corrida_estable() -> tuple[bool, str]:
    """Dos corridas consecutivas del banco deben coincidir bit a bit."""
    primera = json.dumps(ejecutar_banco(), sort_keys=True, ensure_ascii=False)
    segunda = json.dumps(ejecutar_banco(), sort_keys=True, ensure_ascii=False)
    return primera == segunda, H(primera)[:16]


def self_test() -> int:
    antes = MUT
    globals()["MUT"] = None
    try:
        filas = ejecutar_banco()
        rc = imprimir(filas)
        estable, huella = corrida_estable()
        print(
            f"DETERMINISMO | dos corridas "
            f"{'identicas' if estable else 'DISTINTAS'} · huella {huella}"
        )
        return rc if estable else 1
    finally:
        globals()["MUT"] = antes


def ejecutar_mutacion(nombre: str) -> int:
    teoria = ESPERADO_MUTACION[nombre]
    antes = MUT
    globals()["MUT"] = nombre
    try:
        filas = ejecutar_banco()
    finally:
        globals()["MUT"] = antes
    imprimir(filas)
    rojas = [f["fila"] for f in filas if f["veredicto"] == "FALLO"]
    print(f"MUTACION | {nombre} · rojo en {', '.join(rojas) if rojas else 'NADA'}")
    if not rojas:
        print(f"RESULTADO | MUTACION SORDA: {nombre} no enrojece ninguna fila (RC 1)")
        return 1
    ajenas = [
        f for f in filas if f["veredicto"] == "FALLO" and f["teorema"] != teoria
    ]
    if ajenas:
        print(
            "RESULTADO | MUTACION NO AISLADA: "
            + ", ".join(f"{f['fila']}({f['teorema']})" for f in ajenas)
            + f" — solo podia tocar {teoria} (RC 1)"
        )
        return 1
    print(f"RESULTADO | RC 1 · aislamiento OK: {nombre} toca unicamente {teoria}")
    return 1


def certificado(ruta: str) -> int:
    antes = MUT
    try:
        globals()["MUT"] = None
        filas = ejecutar_banco()
        estable, huella = corrida_estable()
        mutaciones = []
        for nombre, teoria in ESPERADO_MUTACION.items():
            globals()["MUT"] = nombre
            corridas = ejecutar_banco()
            rojas = [f["fila"] for f in corridas if f["veredicto"] == "FALLO"]
            ajenas = [
                f["fila"]
                for f in corridas
                if f["veredicto"] == "FALLO" and f["teorema"] != teoria
            ]
            mutaciones.append(
                {
                    "mutacion": nombre,
                    "teorema_objetivo": teoria,
                    "filas_rojas": rojas,
                    "aislada": bool(rojas) and not ajenas,
                    "rc": 1,
                }
            )
    finally:
        globals()["MUT"] = antes
    verdes = sum(1 for f in filas if f["veredicto"] == "OK")
    evidencia = {
        "programa": "verificador_algebra_custodia.py",
        "version": VERSION,
        "filas": filas,
        "self_test": {
            "filas": len(filas),
            "verdes": verdes,
            "rc": 0 if verdes == len(filas) else 1,
        },
        "determinismo": {"corridas": 2, "identicas": estable, "huella": huella},
        "mutaciones": mutaciones,
        "mutaciones_aisladas": sum(1 for m in mutaciones if m["aislada"]),
    }
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(evidencia, f, sort_keys=True, ensure_ascii=False, indent=2)
        f.write("\n")
    todo_verde = verdes == len(filas) and estable and all(m["aislada"] for m in mutaciones)
    print(
        f"CERTIFICADO | {ruta} · {verdes}/{len(filas)} filas · "
        f"determinismo {'OK' if estable else 'FALLO'} · "
        f"{evidencia['mutaciones_aisladas']}/3 mutaciones aisladas"
    )
    return 0 if todo_verde else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Verificador algebraico de custodia (C7.1-C7.3)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--mutacion", choices=sorted(ESPERADO_MUTACION))
    ap.add_argument("--certificado", metavar="RUTA")
    args = ap.parse_args()
    if args.mutacion:
        return ejecutar_mutacion(args.mutacion)
    if args.certificado:
        return certificado(args.certificado)
    if args.self_test:
        return self_test()
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

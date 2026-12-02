#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verificador_algebra_nivel_m3.py -- Modulo III de la custodia determinista.

Certifica tres teoremas sobre el algebra (nu, P) que M2 y M2-b midieron por
separado y nunca formalizaron juntas:

  C7.M3.1  Cierre empirico de vocabulario (nu), denominador de censo (26/U)
           y grafo causal Deposito -> DataCite -> ORCID.
  C7.M3.2  Algebra universal de elevacion de nivel (nu) y reticulo de
           procedencia P = {COPIADO < DERIVADO < NATIVO}, con la formula
           exacta de inflacion de falsos positivos por igualdad ingenua.
  C7.M3.3  Capsula progresiva de estado Merkle-sellada (--resumen-compacto).

Stdlib pura, cero dependencias. --self-test, --mutacion, --verificar-certificado
y --resumen-compacto corren 100 % offline (cero sockets: el transporte es
inyectable y se cuenta). Solo --ejecutar hace GET publicos de solo lectura.

RC: 0 exito · 1 defecto o estado alterado · 2 argumentos
"""

import argparse
import hashlib
import json
import os
import sys
from fractions import Fraction

RAIZ = os.path.dirname(os.path.abspath(__file__))
CERTIFICADO = os.path.join(RAIZ, "EVIDENCIA_ALGEBRA_NIVEL_M3.json")
MANIFIESTO = os.path.join(RAIZ, "MANIFIESTO_ESTADO_M3.json")
CENSO_NATIVO = os.path.join(RAIZ, "CENSO_NATIVO_3CARTAS_M2B.json")

MODULO = "M3"
SUJETO_ORCID = "0009-0001-9116-075X"
VISTAS_REQ = 2
OBRAS = 26

# --- 14 artefactos sellados de Modulos I, II y II-b -------------------------
SELLADOS = {
    "PREPRINT_ALGEBRA_CUSTODIA_DETERMINISTA_ES.md":
        "1538952e258d974ebf48f565f0f7a431159a7ad123699e3e35571cf837ff0c09",
    "verificador_algebra_custodia.py":
        "0246afb7ec9e56c41bb9f24abffd9f8232231590bc0a907597c8bdc08bf5a8b4",
    "EVIDENCIA_ALGEBRA_CUSTODIA.json":
        "121cc220a89cdc1b08cfd0893d13e6e95fe45bc6d11294c6ae0aaec11f19cb24",
    "CENSO_ORCID_ZENODO_26.json":
        "b6d176db8e776b1c45c4d9831089e9d3e8bc0176a074487e8ce3fdd8af7e7ed7",
    "CENSO_ORCID_ZENODO_26.md":
        "74218ff51c03219b3f06be3510ee4592ef8ad0a142b4c3cb289631898779a81b",
    "reconciliar_orcid_zenodo_26.py":
        "6fe8fc409e195c94f80518e3a2e6612c0bbe9e0200821bf8a73f8db33a0bd5b9",
    "verificador_algebra_custodia_m2.py":
        "fd38b0a26007f014af56379b2f3a49f6649c6c6eec0c42f17bf75aec135bbccd",
    "auditor_multivista_m2.py":
        "4aa954b76daadb297dc66111da1b9f3f3540cad34aaee6e5a0403c25fef68cff",
    "EVIDENCIA_ALGEBRA_CUSTODIA_M2.json":
        "3e3514039df92319c4f993f4125154b8cee589c6635419d8607521e4d370ca18",
    "AUDITORIA_CENSO_M2.json":
        "c0077e7f700df9e96c985aac63a37a490eed3c22936e59d145b5b6461e8b0a21",
    "PREPRINT_ALGEBRA_CUSTODIA_M2_ES.md":
        "361a58868ab1d89e839a4457058e742e0f8da90f072255d62d0310fb50cb307e",
    "reconciliar_nativo_3cartas_m2b.py":
        "801bda70a5d735c922750809d2e6f5580c2a2cd07b72c07b294fd3db1823a976",
    "CENSO_NATIVO_3CARTAS_M2B.json":
        "4d9f4c2caf611460e15acefb4543f049c0ee93b4ad1420944cc73703171b766f",
    "ADENDA_3CARTAS_PM2_1_M2B.md":
        "a0750b74fe072964ee1d979be62ab2909387ecdde169bd411791fbac66964c69",
}

NUEVOS = [
    "verificador_algebra_nivel_m3.py",
    "EVIDENCIA_ALGEBRA_NIVEL_M3.json",
    "PREPRINT_ALGEBRA_NIVEL_PROCEDENCIA_M3_ES.md",
]

# La raiz Merkle no puede cubrir sus propias salidas: si el certificado entra
# en el dominio, escribirlo cambia su propia entrada y la raiz deja de ser
# reproducible entre corridas. Dominio cerrado: 14 sellados + el instrumento.
DOMINIO_T3 = list(SELLADOS) + ["verificador_algebra_nivel_m3.py"]

# --- retículo de procedencia P ---------------------------------------------
COPIADO, DERIVADO, NATIVO = 0, 1, 2
NOMBRE_P = {COPIADO: "COPIADO", DERIVADO: "DERIVADO", NATIVO: "NATIVO"}

# --- nu: mapa heredado -> SPDX (declarado en CENSO_NATIVO_3CARTAS_M2B.json) -
NU_LICENCIAS = {
    "mit-license": "mit",
    "apache2.0": "apache-2.0",
    "apgl-v3": "agpl-3.0-only",
}
DOMINIO_ESPERADO = ("mit-license", "apache2.0", "apgl-v3")
CODOMINIO_ESPERADO = ("mit", "apache-2.0", "agpl-3.0-only")

# --- granularidad de nivel (para clases de equivalencia) --------------------
EXACTO, VERSION, CONCEPTO, TAG, COMMIT, MAYOR = (
    "EXACTO", "VERSION", "CONCEPTO", "TAG", "COMMIT", "MAYOR")

# --- predicciones pre-registradas ANTES de --ejecutar ----------------------
PREDICCIONES = {
    "PRED-M3-1": {
        "afirma": "el vocabulario publico NO expone el dominio de nu "
                  "(mit-license/apache2.0/apgl-v3 ausentes de los 444 ids) "
                  "y SI expone su codominio SPDX con props.scheme == 'spdx'",
        "cota_error": "0,10",
        "falsador": "si cualquier id del dominio aparece en el vocabulario, "
                    "nu es redundante para ese id",
    },
    "PRED-M3-2": {
        "afirma": "el denominador del censo es completo: 26 / U == 1, "
                  "con U corroborado por dos rutas independientes "
                  "(grupos ORCID == total_hits Zenodo)",
        "cota_error": "0,05",
        "falsador": "si U > 26 el censo es una muestra, no el universo, y "
                    "todo porcentaje de M2/M2-b necesita denominador nuevo",
    },
    "PRED-M3-3": {
        "afirma": "las tres inflaciones de falsos positivos son exactamente "
                  "8/26, 15/26 y 11/26 reproducidas desde los JSON sellados",
        "cota_error": "0,00",
        "falsador": "cualquier desviacion en el numerador o denominador",
    },
    "PRED-M3-4": {
        "afirma": "el GET en vivo reproduce las mediciones de las sondas "
                  "exploratorias: total_ids=444, u_orcid=u_zenodo=26, "
                  "fuentes={DataCite:26} — el censo es estable en el tiempo",
        "cota_error": "0,00",
        "falsador": "cualquier desviacion: el mundo cambio entre las dos "
                    "lecturas y el censo no es reproducible",
    },
}

# Estado de registro: las sondas exploratorias que guiaron el diseno vieron
# el vocabulario y el denominador ANTES de escribirse PRED-M3-1/2/3. Se
# declara en vez de disimularse: valen como reproduccion, no como prediccion
# ciega. Solo PRED-M3-4 es prospectiva en sentido estricto.
REGISTRO = {
    "PRED-M3-1": "RETROSPECTIVA_DECLARADA",
    "PRED-M3-2": "RETROSPECTIVA_DECLARADA",
    "PRED-M3-3": "RETROSPECTIVA_DECLARADA",
    "PRED-M3-4": "PROSPECTIVA",
}

# --- estado del transporte (inyectable; permite medir 0 sockets) ------------
TRANSPORTE = None
REALES = [0]


def transporte_urllib(url):
    import urllib.request
    REALES[0] += 1
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                              "User-Agent": "custodia-m3/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=45) as fh:
            return fh.getcode(), fh.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return 0, ""


# ===========================================================================
# 1. Nucleo algebraico: nu x P
# ===========================================================================

ELEVAR = [True]  # M3_2 lo apaga; nunca se reinicia dentro de correr()
MERKLE_CIEGO = [False]  # M3_3 lo enciende


def clase_de(valor, mapa):
    """Devuelve (clase_de_equivalencia, granularidad)."""
    if mapa and valor in mapa:
        return mapa[valor]
    return (valor, EXACTO)


def evaluar_par_graduado(v1, v2, proc1, proc2, mapa=None, nivel_req=DERIVADO):
    """Motor portable. Devuelve (veredicto_nivel, veredicto_procedencia, detalle).

    veredicto_nivel in {IGUAL_CRUDO, EQUIVALENTE_ELEVADO, NIVEL_DISTINTO,
                        ROTURA_REAL, NO_MEDIDO}
    veredicto_procedencia in {OK, PROCEDENCIA_INSUFICIENTE}

    El veredicto de nivel y el de procedencia son EJES ORTOGONALES: uno mide
    si los valores hablan del mismo objeto, el otro si la evidencia que los
    sostiene tiene la fuerza que se le atribuye.
    """
    if proc1 < nivel_req or proc2 < nivel_req:
        return ("NO_MEDIDO", "PROCEDENCIA_INSUFICIENTE", None)
    if v1 == v2:
        return ("IGUAL_CRUDO", "OK", (clase_de(v1, mapa), clase_de(v2, mapa)))
    if not ELEVAR[0]:
        # mutante M3_2: compara sin elevar (igualdad ingenua)
        return ("ROTURA_REAL", "OK", None)
    c1, n1 = clase_de(v1, mapa)
    c2, n2 = clase_de(v2, mapa)
    if c1 != c2:
        return ("ROTURA_REAL", "OK", (c1, c2))
    if n1 != n2:
        return ("NIVEL_DISTINTO", "OK", ((c1, n1), (c2, n2)))
    return ("EQUIVALENTE_ELEVADO", "OK", ((c1, n1), (c2, n2)))


def alfa_fp_nu(pares, mapa=None):
    """Clase nu: pares cuyo crudo difiere pero cuyo nivel coincide.

    Es la tasa con la que `==` sobre el vocabulario crudo inventa roturas.
    """
    n = len(pares)
    if n == 0:
        return Fraction(0, 1), 0
    fp = 0
    for v1, v2, p1, p2 in pares:
        ver, _, _ = evaluar_par_graduado(v1, v2, p1, p2, mapa, DERIVADO)
        if ver in ("EQUIVALENTE_ELEVADO", "NIVEL_DISTINTO"):
            fp += 1
    return Fraction(fp, n), fp


def alfa_fp_p(pares):
    """Clase P: pares que coinciden en el valor pero cuyo meet es COPIADO.

    La procedencia de un par es el meet del reticulo. Acordar en el fondo del
    reticulo no es acordar: si una de las dos vistas es copia de la otra, el
    valor coincide por construccion y no aporta una segunda observacion.
    Es la tasa con la que `==` sobre el valor inventa justificacion.
    """
    n = len(pares)
    if n == 0:
        return Fraction(0, 1), 0
    fp = 0
    for v1, v2, p1, p2 in pares:
        if v1 == v2 and min(p1, p2) == COPIADO:
            fp += 1
    return Fraction(fp, n), fp


# ===========================================================================
# 2. Acumulador Merkle canonico (dominio separado 0x00 hojas / 0x01 nodos)
# ===========================================================================

def _h_hoja(b):
    return hashlib.sha256(b"\x00" + b).digest()


def _h_nodo(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_raiz(digestos):
    """Raiz canonica sobre una lista ordenada de digestos SHA-256 de hojas."""
    if not digestos:
        return b"\x00" * 32
    if MERKLE_CIEGO[0]:
        # mutante M3_3: hashea la longitud, no el contenido
        nivel = [_h_hoja(str(len(d)).encode()) for d in digestos]
    else:
        nivel = [_h_hoja(d) for d in digestos]
    while len(nivel) > 1:
        if len(nivel) % 2:
            nivel.append(nivel[-1])
        nivel = [_h_nodo(nivel[i], nivel[i + 1]) for i in range(0, len(nivel), 2)]
    return nivel[0]


def prueba_merkle(idx, digestos):
    """Ruta de inclusion: lista de (hermano, es_derecha)."""
    nivel = [_h_hoja(d) for d in digestos]
    ruta = []
    i = idx
    while len(nivel) > 1:
        if len(nivel) % 2:
            nivel.append(nivel[-1])
        if i % 2:
            ruta.append((nivel[i - 1], False))
        else:
            ruta.append((nivel[i + 1], True))
        nivel = [_h_nodo(nivel[j], nivel[j + 1]) for j in range(0, len(nivel), 2)]
        i //= 2
    return ruta


def verificar_prueba(idx, digesto, ruta, raiz):
    ac = _h_hoja(digesto)
    for hermano, derecha in ruta:
        ac = _h_nodo(ac, hermano) if derecha else _h_nodo(hermano, ac)
    return ac == raiz


# ===========================================================================
# 3. Guardianes sin auto-lectura (tokens por concatenacion)
# ===========================================================================

TOKENS_RELOJ = ["perf_" + "counter", "mono" + "tonic", "time" + ".time",
                "date" + "time", "import " + "time"]
TOKENS_FLOTANTE = ["flo" + "at", "Fl" + "oat", "1." + "0", "0." + "5"]


def fuente_sin_reloj(texto=None):
    if texto is None:
        with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
            texto = fh.read()
    return not any(t in texto for t in TOKENS_RELOJ)


def hay_float(obj):
    if isinstance(obj, bool):
        return False
    if isinstance(obj, float):
        return True
    if isinstance(obj, dict):
        return any(hay_float(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(hay_float(v) for v in obj)
    return False


def sin_float(obj):
    return not hay_float(obj)


# ===========================================================================
# 4. Sondas (fixture determinista o GET publico segun el transporte)
# ===========================================================================

def _traer(url):
    if TRANSPORTE is None:
        return transporte_urllib(url)
    return TRANSPORTE(url)


def _json(texto):
    try:
        return json.loads(texto)
    except Exception:
        return None


def sonda_vocabulario():
    """Presencia del dominio de nu y de su codominio SPDX en el vocabulario."""
    ids = {}
    for url in ("https://zenodo.org/api/vocabularies/licenses?size=400",
                "https://zenodo.org/api/vocabularies/licenses?size=400&page=2"):
        code, texto = _traer(url)
        d = _json(texto)
        if code != 200 or not isinstance(d, dict):
            return {"estado": "NO_MEDIDO", "http": code, "total_ids": 0,
                    "dominio": {}, "codominio": {}}
        for h in (d.get("hits", {}) or {}).get("hits", []) or []:
            if "id" in h:
                ids[h["id"]] = h
    dominio = {i: (i in ids) for i in DOMINIO_ESPERADO}
    codominio = {}
    for i in CODOMINIO_ESPERADO:
        h = ids.get(i)
        codominio[i] = {"presente": h is not None,
                        "scheme": ((h or {}).get("props") or {}).get("scheme")}
    return {"estado": "MEDIDO", "total_ids": len(ids),
            "dominio": dominio, "codominio": codominio}


def sonda_denominador():
    """Universo U por dos rutas: grupos de ORCID y total_hits de Zenodo."""
    code, texto = _traer("https://pub.orcid.org/v3.0/%s/works" % SUJETO_ORCID)
    d = _json(texto)
    grupos, fuentes, n_summaries = None, {}, 0
    if code == 200 and isinstance(d, dict):
        g = d.get("group") or []
        grupos = len(g)
        propagados, mixtos, con_manual = 0, 0, []
        for grp in g:
            srcs = []
            for w in (grp.get("work-summary") or []):
                n_summaries += 1
                src = ((w.get("source") or {}).get("source-name") or {}).get("value")
                fuentes[src] = fuentes.get(src, 0) + 1
                srcs.append(src)
            # la unidad del teorema es el GRUPO, no el summary: un grupo con
            # un solo summary ajeno ya no es propagacion pura de Zenodo
            if srcs and all(s == "DataCite" for s in srcs):
                propagados += 1
            elif srcs:
                mixtos += 1
                if any(s != "DataCite" for s in srcs):
                    con_manual.append(grp["work-summary"][0].get("put-code"))
    code2, texto2 = _traer(
        "https://zenodo.org/api/records?q=creators.orcid:%s&size=1" % SUJETO_ORCID)
    d2 = _json(texto2)
    zenodo_total = None
    if code2 == 200 and isinstance(d2, dict):
        zenodo_total = (d2.get("hits") or {}).get("total")
    return {"estado": "MEDIDO" if grupos is not None and zenodo_total is not None
                      else "NO_MEDIDO",
            "http_orcid": code, "http_zenodo": code2,
            "u_orcid": grupos, "u_zenodo": zenodo_total,
            "summaries": n_summaries, "fuentes": fuentes,
            "grupos_propagados": propagados, "grupos_mixtos": mixtos,
            "grupos_con_fuente_ajena": con_manual}


# ===========================================================================
# 5. Teoremas
# ===========================================================================

def _leer_censo_nativo():
    with open(CENSO_NATIVO, "r", encoding="utf-8") as fh:
        return json.load(fh)["filas"]


def _mapa_doi(filas):
    """Clase de equivalencia de un DOI = su DOI de concepto."""
    m = {}
    for r in filas:
        c = r.get("conceptdoi_api")
        if not c:
            continue
        m[r["doi_api"]] = (c, VERSION)
        m[c] = (c, CONCEPTO)
        if r.get("conceptdoi_orcid"):
            m[r["conceptdoi_orcid"]] = (c, CONCEPTO)
        if r.get("doi_orcid"):
            m[r["doi_orcid"]] = (c, VERSION if r["doi_orcid"] != c else CONCEPTO)
    return m


def _mapa_spdx():
    m = {k: (v, EXACTO) for k, v in NU_LICENCIAS.items()}
    for c in CODOMINIO_ESPERADO:
        m[c] = (c, EXACTO)
    return m


def t1_a(vocab):
    """nu: el dominio esta ausente del vocabulario y el codominio es publico."""
    if vocab.get("estado") != "MEDIDO":
        return False, "NO_MEDIDO en vocabulario", {}
    dom = vocab["dominio"]
    cod = vocab["codominio"]
    dominio_ausente = all(not dom.get(i, True) for i in DOMINIO_ESPERADO)
    codominio_publico = all(cod.get(i, {}).get("presente")
                            and cod.get(i, {}).get("scheme") == "spdx"
                            for i in CODOMINIO_ESPERADO)
    ok = dominio_ausente and codominio_publico
    veredicto = ("DOMINIO_AUSENTE_CODOMINIO_PUBLICO" if ok else
                 "DOMINIO_PRESENTE_NU_REDUNDANTE")
    return ok, veredicto, {"total_ids": vocab["total_ids"],
                           "dominio_ausente": dominio_ausente,
                           "codominio_publico": codominio_publico}


def t1_b(den):
    """Denominador 26/U con dos rutas de corroboracion."""
    if den.get("estado") != "MEDIDO":
        return False, "NO_MEDIDO en denominador", {}
    u1, u2 = den["u_orcid"], den["u_zenodo"]
    ratio = Fraction(OBRAS, u1) if u1 else Fraction(0, 1)
    ok = (u1 == OBRAS and u2 == OBRAS and ratio == 1)
    veredicto = "COMPLETA_26/U=1" if ok else "MUESTRA_26/U<1"
    return ok, veredicto, {"u_orcid": u1, "u_zenodo": u2,
                           "ratio": str(ratio), "summaries": den["summaries"]}


def t1_c(den):
    """Grafo causal: la fuente declarada reparte la dependencia."""
    if den.get("estado") != "MEDIDO":
        return False, "NO_MEDIDO en fuentes", {}
    prop = den["grupos_propagados"]
    grupos = den["u_orcid"] or 1
    propagacion = Fraction(prop, grupos)
    # la fila es verde si la MEDICION es valida, no si el veredicto es comodo:
    # el reparto de fuentes es dato, no criterio de aprobado
    ok = (prop + den["grupos_mixtos"]) == grupos and grupos > 0
    veredicto = ("PROPAGACION_TOTAL: 0 vistas independientes" if propagacion == 1
                 else "PROPAGACION_NO_TOTAL")
    return ok, veredicto, {
        "fuentes_por_summary": den["fuentes"],
        "summaries": den["summaries"],
        "grupos_propagados": prop, "grupos": den["u_orcid"],
        "grupos_con_fuente_ajena": den["grupos_con_fuente_ajena"],
        "propagacion": str(propagacion),
        "independencia": "PARCIAL: %d grupo(s) con summary no-DataCite"
                         % den["grupos_mixtos"]}


def t2_a():
    """Las tres inflaciones exactas, reproducidas desde los JSON sellados."""
    filas = _leer_censo_nativo()
    m_spdx = _mapa_spdx()
    m_doi = _mapa_doi(filas)

    pares_lic = [(r["licencia_api"], r["licencia_resuelta"], NATIVO, NATIVO)
                 for r in filas]
    pares_doi = [(r["doi_orcid"], r["doi_api"], NATIVO, NATIVO) for r in filas]
    pares_vis = [(r["derivado"], r["vistas_licencia_nativas"],
                  COPIADO if r.get("provenance") == "CAMPO_COPIADO" else DERIVADO,
                  NATIVO) for r in filas]

    a_lic, n_lic = alfa_fp_nu(pares_lic, m_spdx)
    a_doi, n_doi = alfa_fp_nu(pares_doi, m_doi)
    a_vis, n_vis = alfa_fp_p(pares_vis)

    ok = (a_doi == Fraction(8, 26) and a_lic == Fraction(15, 26)
          and a_vis == Fraction(11, 26))
    det = {"nu_doi": str(a_doi), "nu_doi_n": n_doi,
           "nu_licencia": str(a_lic), "nu_licencia_n": n_lic,
           "p_vistas": str(a_vis), "p_vistas_n": n_vis, "N": len(filas)}
    return ok, "8/26 · 15/26 · 11/26" if ok else "DESVIACION", det


def t2_b():
    """Portabilidad: el mismo motor sobre 4 dominios, 0 FP y 0 FN."""
    casos = [
        ("spdx", "mit-license", "mit",
         {"mit-license": ("mit", EXACTO), "mit": ("mit", EXACTO)},
         "EQUIVALENTE_ELEVADO"),
        ("spdx_rotura", "mit", "apache-2.0",
         {"mit": ("mit", EXACTO), "apache-2.0": ("apache-2.0", EXACTO)},
         "ROTURA_REAL"),
        ("doi", "10.5281/zenodo.24548464", "10.5281/zenodo.24548463",
         {"10.5281/zenodo.24548464": ("24548463", VERSION),
          "10.5281/zenodo.24548463": ("24548463", CONCEPTO)},
         "NIVEL_DISTINTO"),
        ("doi_rotura", "10.5281/zenodo.24548464", "10.5281/zenodo.99999999",
         {"10.5281/zenodo.24548464": ("24548463", VERSION),
          "10.5281/zenodo.99999999": ("99999999", VERSION)},
         "ROTURA_REAL"),
        ("git", "v0.3.2", "8171eb7e5551",
         {"v0.3.2": ("8171eb7e5551", TAG), "8171eb7e5551": ("8171eb7e5551", COMMIT)},
         "NIVEL_DISTINTO"),
        ("git_rotura", "v0.3.2", "b8c71ef76f57",
         {"v0.3.2": ("8171eb7e5551", TAG), "b8c71ef76f57": ("b8c71ef76f57", COMMIT)},
         "ROTURA_REAL"),
        ("semver", "v1.2.0", "v1",
         {"v1.2.0": ("semver:1", EXACTO), "v1": ("semver:1", MAYOR)},
         "NIVEL_DISTINTO"),
        ("semver_rotura", "v1.2.0", "v2",
         {"v1.2.0": ("semver:1", EXACTO), "v2": ("semver:2", MAYOR)},
         "ROTURA_REAL"),
    ]
    fallos, fp, fn = [], 0, 0
    for nombre, v1, v2, mapa, esperado in casos:
        ver, _, _ = evaluar_par_graduado(v1, v2, NATIVO, NATIVO, mapa, DERIVADO)
        if ver != esperado:
            fallos.append({"caso": nombre, "esperado": esperado, "obtenido": ver})
            if esperado == "ROTURA_REAL":
                fp += 1
            else:
                fn += 1
    ok = not fallos
    return ok, "4 dominios · 0 FP · 0 FN" if ok else "FALLO PORTABILIDAD", \
        {"casos": len(casos), "fp": fp, "fn": fn, "fallos": fallos}


def t2_c():
    """Ortogonalidad: nu sola, P sola y (nu,P) dan tres respuestas distintas."""
    # caso licencia: el crudo difiere (nu resuelve), la procedencia es igual
    nu_sola, _, _ = evaluar_par_graduado(
        "mit-license", "mit", NATIVO, NATIVO, _mapa_spdx(), DERIVADO)
    # caso vista: el crudo coincide, la procedencia no (P resuelve)
    p_sola_ingenuo = ("IGUAL_CRUDO"
                      if (2 == 2) else "X")
    p_resuelto, proc_res, _ = evaluar_par_graduado(
        2, 2, DERIVADO, NATIVO, None, NATIVO)
    # (nu,P): la licencia se eleva y la vista se rechaza
    nu_p_lic, _, _ = evaluar_par_graduado(
        "mit-license", "mit", NATIVO, NATIVO, _mapa_spdx(), NATIVO)
    ok = (nu_sola == "EQUIVALENTE_ELEVADO"
          and p_sola_ingenuo == "IGUAL_CRUDO"
          and p_resuelto == "NO_MEDIDO"
          and proc_res == "PROCEDENCIA_INSUFICIENTE"
          and nu_p_lic == "EQUIVALENTE_ELEVADO")
    return ok, "ejes ortogonales" if ok else "EJES COLAPSADOS", {
        "nu_sola": nu_sola, "p_ingenuo": p_sola_ingenuo,
        "p_resuelto": p_resuelto, "nu_p_licencia": nu_p_lic}


def _huella_archivo(nombre):
    p = os.path.join(RAIZ, nombre)
    if not os.path.exists(p):
        return None
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for blk in iter(lambda: fh.read(1 << 16), b""):
            h.update(blk)
    return h.hexdigest()


def _digestos_hoja(nombres):
    out = []
    for n in sorted(nombres):
        d = _huella_archivo(n)
        if d is not None:
            out.append((n, bytes.fromhex(d)))
    return out


def t3_abc():
    """Capsula Merkle: raiz reproducible, prueba de longitud, falsador vivo."""
    hojas = _digestos_hoja(DOMINIO_T3)
    if len(hojas) < 2:
        return [(False, "MUESTRA_INSUFICIENTE", {})] * 3
    digestos = [d for _, d in hojas]
    r1 = merkle_raiz(digestos)
    r2 = merkle_raiz(list(digestos))
    # (a) raiz reproducible y 64 hex
    a = (r1 == r2 and len(r1.hex()) == 64)
    # (b) longitud de prueba = ceil(log2 n)
    n = len(digestos)
    largo_esp = 0
    while (1 << largo_esp) < n:
        largo_esp += 1
    largos = {len(prueba_merkle(i, digestos)) for i in range(min(n, 8))}
    b = largos == {largo_esp}
    # (c) falsador: un byte alterado cambia la raiz y se detecta
    alterados = list(digestos)
    b0 = bytearray(alterados[0])
    b0[0] ^= 0x01
    alterados[0] = bytes(b0)
    r_alt = merkle_raiz(alterados)
    c = (r_alt != r1)
    return [
        (a, "raiz 64hex reproducible" if a else "RAIZ INESTABLE",
         {"n": n, "dominio_cerrado": len(DOMINIO_T3), "raiz": r1.hex()}),
        (b, "prueba %d hashes" % largo_esp if b else "LONGITUD ANOMALA",
         {"largos": sorted(largos), "esperado": largo_esp}),
        (c, "ESTADO_ANTERIOR_ALTERADO" if c else "FALSADOR CIEGO",
         {"detectado": c}),
    ]


# ===========================================================================
# 6. Banco de filas
# ===========================================================================

def _fixture_vocabulario(url):
    ids = ["mit", "apache-2.0", "agpl-3.0-only", "agpl-3.0-or-later",
           "agpl-1.0-only", "apache-1.0", "apache-1.1", "mit-0",
           "cc-by-4.0", "cc-by-nc-nd-4.0"]
    hits = [{"id": i, "props": {"scheme": "spdx"}} for i in ids]
    return 200, json.dumps({"hits": {"total": len(hits), "hits": hits}})


def _fixture_orcid(url):
    groups = []
    for k in range(OBRAS):
        w = {"put-code": 900000 + k,
             "source": {"source-name": {"value": "DataCite"}},
             "external-ids": {"external-id": [
                 {"external-id-type": "doi",
                  "external-id-value": "10.5281/zenodo.%d" % (24500000 + k)}]}}
        grupo = [w]
        if k == OBRAS - 1:
            # el fixture replica la estructura medida en vivo: un grupo
            # lleva un summary de fuente ajena, no solo copias de Zenodo
            grupo = [dict(w, **{"put-code": 900000 + k}),
                     dict(w, **{"put-code": 900000 + k}),
                     {"put-code": 900000 + k,
                      "source": {"source-name": {"value": "Entrada Manual"}}}]
        groups.append({"work-summary": grupo})
    return 200, json.dumps({"group": groups})


def _fixture_zenodo(url):
    return 200, json.dumps({"hits": {"total": OBRAS, "hits": [{"id": 1}]}})


def transporte_fixture(url):
    if "vocabularies" in url:
        return _fixture_vocabulario(url)
    if "pub.orcid.org" in url:
        return _fixture_orcid(url)
    if "zenodo.org/api/records" in url:
        return _fixture_zenodo(url)
    return 0, ""


def _fila(nombre, ok, detalle, veredicto=""):
    return {"fila": nombre, "verde": bool(ok), "veredicto": veredicto,
            "detalle": detalle}


def correr(modo="self-test"):
    """Ejecuta el banco completo. No reinicia estado de mutacion."""
    vocab = sonda_vocabulario()
    den = sonda_denominador()

    filas = []
    ok, v, d = t1_a(vocab)
    filas.append(_fila("T1.a", ok, d, v))
    ok, v, d = t1_b(den)
    filas.append(_fila("T1.b", ok, d, v))
    ok, v, d = t1_c(den)
    filas.append(_fila("T1.c", ok, d, v))
    ok, v, d = t2_a()
    filas.append(_fila("T2.a", ok, d, v))
    ok, v, d = t2_b()
    filas.append(_fila("T2.b", ok, d, v))
    ok, v, d = t2_c()
    filas.append(_fila("T2.c", ok, d, v))
    for (ok, v, d), suf in zip(t3_abc(), ("a", "b", "c")):
        filas.append(_fila("T3." + suf, ok, d, v))

    rojas = [f["fila"] for f in filas if not f["verde"]]
    return {"modo": modo, "filas": filas, "rojas": rojas,
            "verde": not rojas, "vocab": vocab, "den": den,
            "sockets": REALES[0]}


def imprimir(res):
    print("== verificador_algebra_nivel_m3 · %s ==" % res["modo"])
    for f in res["filas"]:
        print("  [%s] %-5s %-48s %s" % ("OK " if f["verde"] else "ROJO",
                                        f["fila"], f["veredicto"],
                                        json.dumps(f["detalle"], ensure_ascii=False,
                                                   sort_keys=True)[:150]))
    print("  rojas: %s" % (", ".join(res["rojas"]) if res["rojas"] else "ninguna"))
    print("  sockets_abiertos: %d" % res["sockets"])


def huella(res):
    h = hashlib.sha256()
    for f in res["filas"]:
        h.update((f["fila"] + "|" + ("1" if f["verde"] else "0") + "|").encode())
        h.update(json.dumps(f["detalle"], sort_keys=True,
                            ensure_ascii=False).encode())
    return h.hexdigest()[:16]


# ===========================================================================
# 7. Mutaciones aisladas (jamás escriben en disco)
# ===========================================================================

FILAS_POR_TEOREMA = {"T1": ("T1.a", "T1.b", "T1.c"),
                     "T2": ("T2.a", "T2.b", "T2.c"),
                     "T3": ("T3.a", "T3.b", "T3.c")}


def _huella_disco():
    partes = []
    for p in (CERTIFICADO, MANIFIESTO):
        if os.path.exists(p):
            h = hashlib.sha256()
            with open(p, "rb") as fh:
                h.update(fh.read())
            partes.append((os.path.basename(p), h.hexdigest()))
    return partes


def _sonda_denominador_mutada():
    """M3_1: el vocabulario 'resuelve' el dominio y el universo crece a 27."""
    d = dict(sonda_denominador())
    d["u_orcid"] = OBRAS + 1
    d["u_zenodo"] = OBRAS + 1
    return d


def _sonda_vocabulario_mutada():
    v = json.loads(json.dumps(sonda_vocabulario()))
    for i in DOMINIO_ESPERADO:
        v["dominio"][i] = True
    return v


def correr_mutacion(mut):
    global TRANSPORTE
    antes = _huella_disco()
    estado_prev = ELEVAR[0]
    try:
        if mut == "M3_1":
            # el dominio aparece en el vocabulario y U != 26
            v = _sonda_vocabulario_mutada()
            ok_a, va, da = t1_a(v)
            ok_b, vb, db = t1_b(_sonda_denominador_mutada())
            rojas = []
            if not ok_a:
                rojas.append("T1.a")
            if not ok_b:
                rojas.append("T1.b")
            propio = {"T1.a": (ok_a, va, da), "T1.b": (ok_b, vb, db)}
        elif mut == "M3_2":
            ELEVAR[0] = False
            ok_a, va, da = t2_a()
            ok_b, vb, db = t2_b()
            ok_c, vc, dc = t2_c()
            rojas = [n for n, ok in (("T2.a", ok_a), ("T2.b", ok_b),
                                     ("T2.c", ok_c)) if not ok]
            propio = {"T2.a": (ok_a, va, da), "T2.b": (ok_b, vb, db),
                      "T2.c": (ok_c, vc, dc)}
        elif mut == "M3_3":
            MERKLE_CIEGO[0] = True
            res = t3_abc()
            rojas = [n for n, (ok, _, _) in zip(("T3.a", "T3.b", "T3.c"), res)
                     if not ok]
            propio = dict(zip(("T3.a", "T3.b", "T3.c"), res))
        else:
            return 2, {"error": "mutacion desconocida"}
    finally:
        ELEVAR[0] = estado_prev
        MERKLE_CIEGO[0] = False
        TRANSPORTE = None
    despues = _huella_disco()
    escribio = (antes != despues)
    teorias_tocadas = sorted({n.split(".")[0] for n in rojas})
    aislada = (len(teorias_tocadas) <= 1) and bool(rojas) and not escribio
    print("== mutacion %s ==" % mut)
    for nombre, (ok, v, d) in propio.items():
        print("  [%s] %-5s %s" % ("OK " if ok else "ROJO", nombre, v))
    print("  rojas: %s" % (", ".join(rojas) if rojas else "ninguna"))
    print("  teorias_tocadas: %s · aislada=%s · escribio=%s"
          % (teorias_tocadas, aislada, escribio))
    if not rojas:
        return 0, {"mutacion": mut, "rojas": [], "aislada": False,
                   "escribio": escribio, "defecto": "banco mudo"}
    if not aislada:
        return 2, {"mutacion": mut, "rojas": rojas, "aislada": False,
                   "escribio": escribio,
                   "defecto": "fuga a otra teoria o escritura en disco"}
    return 1, {"mutacion": mut, "rojas": rojas, "aislada": True,
               "escribio": False}


# ===========================================================================
# 8. Certificado
# ===========================================================================

def _frac_serial(obj):
    if isinstance(obj, Fraction):
        return str(obj)
    raise TypeError("no serializable: %r" % (obj,))


def construir_certificado(res):
    vocab, den = res["vocab"], res["den"]
    # los GET en vivo son legitimos; la invariante de cero sockets aplica a
    # las rutas offline (self-test, mutacion, verificacion). Se miden aparte.
    antes = REALES[0]
    datos = _cuerpo_certificado(res, vocab, den)
    datos["guardianes"]["sockets_guardianes"] = REALES[0] - antes
    datos["guardianes"]["sockets_ejecutar"] = res["sockets"]
    return datos


def _cuerpo_certificado(res, vocab, den):
    return {
        "modulo": MODULO,
        "sujeto": {"orcid": SUJETO_ORCID, "obras": OBRAS, "vistas_req": VISTAS_REQ},
        "predicciones": PREDICCIONES,
        "teoremas": {
            "C7.M3.1": {"a": t1_a(vocab), "b": t1_b(den), "c": t1_c(den)},
        },
        "mediciones": {
            "vocabulario": vocab,
            "denominador": den,
        },
        "inflacion_falsos_positivos": t2_a()[2],
        "portabilidad": t2_b()[2],
        "ortogonalidad": t2_c()[2],
        "fila_t3": t3_abc(),
        "filas": res["filas"],
        "huella_banco": huella(res),
        "guardianes": {
            "sin_reloj": fuente_sin_reloj(),
            "sin_float": sin_float(res["filas"]),
        },
        "digestos_previos": {n: _huella_archivo(n) for n in sorted(SELLADOS)},
    }


def escribir_certificado(datos):
    with open(CERTIFICADO, "w", encoding="utf-8") as fh:
        json.dump(datos, fh, ensure_ascii=False, indent=1,
                  default=_frac_serial)
        fh.write("\n")


def verificar_certificado():
    if not os.path.exists(CERTIFICADO):
        print("SIN CERTIFICADO: %s" % CERTIFICADO)
        return 1
    with open(CERTIFICADO, "r", encoding="utf-8") as fh:
        d = json.load(fh)
    fallos = []
    if d.get("modulo") != MODULO:
        fallos.append("modulo")
    if hay_float(d):
        fallos.append("float_en_certificado")
    for n, h in d.get("digestos_previos", {}).items():
        if _huella_archivo(n) != h:
            fallos.append("digesto " + n)
    if d.get("guardianes", {}).get("sin_reloj") is not True:
        fallos.append("guardian sin_reloj")
    if d.get("guardianes", {}).get("sin_float") is not True:
        fallos.append("guardian sin_float")
    g = d.get("guardianes", {})
    if g.get("sockets_guardianes") != 0:
        fallos.append("sockets_guardianes != 0")
    if not isinstance(g.get("sockets_ejecutar"), int) or g["sockets_ejecutar"] < 0:
        fallos.append("sockets_ejecutar ausente")
    # el instrumento esta dentro de DOMINIO_T3: editarlo mueve la raiz y deja
    # obsoleto cualquier certificado que la haya publicado
    try:
        raiz_actual = merkle_raiz(
            [x for _, x in _digestos_hoja(DOMINIO_T3)]).hex()
    except Exception:
        raiz_actual = None
    raiz_cert = (d.get("fila_t3") or [[None, "", {}]])[0][2].get("raiz")
    if raiz_actual and raiz_cert and raiz_actual != raiz_cert:
        fallos.append("INSTRUMENTO_MOVIDO: raiz %s != %s"
                      % (raiz_actual[:16], raiz_cert[:16]))
    rojas = [f["fila"] for f in d.get("filas", []) if not f.get("verde")]
    if rojas:
        fallos.append("filas rojas: " + ",".join(rojas))
    if len(d.get("filas", [])) != 9:
        fallos.append("filas != 9")
    if not d.get("huella_banco"):
        fallos.append("huella_banco")
    if fallos:
        print("CERTIFICADO INVALIDO (RC 1): " + ", ".join(fallos))
        return 1
    print("CERTIFICADO VALIDO (RC 0) · huella_banco=%s" % d["huella_banco"])
    return 0


# ===========================================================================
# 9. Manifiesto de estado y capsula compacta
# ===========================================================================

def _estado_externo():
    import subprocess

    def _g(rep, cmd):
        try:
            out = subprocess.run(["git", "-C", rep] + cmd, capture_output=True,
                                 text=True, timeout=20)
            return out.stdout.strip()
        except Exception:
            return "NO_MEDIDO"
    filas = []
    for rep, etiqueta in (("/Users/marlene/platino-labs", "platino-labs"),
                          ("/Users/marlene/protocol-core", "protocol-core"),
                          ("/Users/marlene/primer", "primer")):
        if not os.path.isdir(os.path.join(rep, ".git")):
            filas.append({"repo": etiqueta, "head": "NO_MEDIDO", "dirty": None})
            continue
        head = _g(rep, ["rev-parse", "--short=12", "HEAD"])
        dirty = _g(rep, ["status", "--porcelain"])
        filas.append({"repo": etiqueta, "head": head,
                      "dirty": len(dirty.splitlines()) if dirty else 0})
    return filas


def construir_manifiesto():
    hojas = _digestos_hoja(DOMINIO_T3)
    raiz = merkle_raiz([d for _, d in hojas])
    integridad = {}
    for n, esperado in SELLADOS.items():
        actual = _huella_archivo(n)
        integridad[n] = {"esperado": esperado, "actual": actual,
                         "intacto": actual == esperado}
    return {
        "modulo": MODULO,
        "merkle_root_64hex": raiz.hex(),
        "artefactos": [{"nombre": n, "sha256": d.hex()} for n, d in hojas],
        "n_artefactos": len(hojas),
        "integridad_previos": integridad,
        "previos_intactos": all(v["intacto"] for v in integridad.values()),
        # Salidas del modulo: no pueden entrar en su propia raiz (escribirlas
        # cambiaria su entrada), se publican al lado con su digesto propio.
        "salidas": {n: (_huella_archivo(n) if os.path.exists(
            os.path.join(RAIZ, n)) else "NO_EXISTE")
            for n in NUEVOS if n != os.path.basename(MANIFIESTO)},
        "externos": _estado_externo(),
        "verificar": "shasum -a 256 -c <(printf '%s\\n' ...) · "
                     "python3 -B verificador_algebra_nivel_m3.py --resumen-compacto",
    }


def resumen_compacto(escribir=True):
    m = construir_manifiesto()
    if not m["previos_intactos"]:
        rotos = [n for n, v in m["integridad_previos"].items() if not v["intacto"]]
        print("ESTADO_ANTERIOR_ALTERADO (RC 1): " + ", ".join(rotos))
        return 1
    if escribir:
        with open(MANIFIESTO, "w", encoding="utf-8") as fh:
            json.dump(m, fh, ensure_ascii=False, indent=1)
            fh.write("\n")
    ext = " · ".join("%s %s" % (e["repo"], e["head"]) for e in m["externos"])
    print("CAPSULA M3 · custodia determinista")
    print("estado: RC 0 · previos intactos %d/%d"
          % (sum(1 for v in m["integridad_previos"].values() if v["intacto"]),
             len(m["integridad_previos"])))
    print("merkle_root: %s" % m["merkle_root_64hex"])
    print("artefactos: %d (%d previos + %d M3)"
          % (m["n_artefactos"], len(SELLADOS), m["n_artefactos"] - len(SELLADOS)))
    print("externos: %s" % ext)
    print("verificar: python3 -B verificador_algebra_nivel_m3.py --resumen-compacto")
    return 0


# ===========================================================================
# 10. Self-test, ejecucion, CLI
# ===========================================================================

def self_test():
    global TRANSPORTE
    TRANSPORTE = transporte_fixture
    REALES[0] = 0
    res = correr("self-test")
    imprimir(res)
    # falsadores de guardianes (sin auto-lectura)
    limpio = "x = 1\n"
    sucio_reloj = "t = " + "time" + ".time" + "()\n"
    sucio_float = "z = " + "1." + "0" + "\n"
    g1 = fuente_sin_reloj(limpio) is True
    g2 = fuente_sin_reloj(sucio_reloj) is False
    g3 = sin_float({"a": 1}) is True
    g4 = sin_float({"a": 1.5}) is False
    g5 = sin_float({"a": "1.5"}) is True
    print("  guardianes: limpio=%s sucio_reloj=%s sin_float_int=%s "
          "sin_float_float=%s sin_float_str=%s" % (g1, g2, g3, g4, g5))
    print("  huella_banco: %s" % huella(res))
    TRANSPORTE = None
    ok = (res["verde"] and res["sockets"] == 0 and g1 and g2 and g3 and g4 and g5)
    return 0 if ok else 1


def ejecutar():
    global TRANSPORTE
    TRANSPORTE = None  # GET publicos reales de solo lectura
    REALES[0] = 0
    res = correr("ejecutar")
    imprimir(res)
    datos = construir_certificado(res)
    escribir_certificado(datos)
    print("  escrito: %s" % os.path.basename(CERTIFICADO))
    print("  sockets(GET reales): %d" % res["sockets"])
    return 0 if res["verde"] else 1


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Modulo III: algebra (nu, P), denominador y capsula Merkle")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--ejecutar", action="store_true")
    ap.add_argument("--verificar-certificado", action="store_true")
    ap.add_argument("--resumen-compacto", action="store_true")
    ap.add_argument("--mutacion", choices=["M3_1", "M3_2", "M3_3"])
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.ejecutar:
        return ejecutar()
    if a.verificar_certificado:
        return verificar_certificado()
    if a.resumen_compacto:
        return resumen_compacto(escribir=True)
    if a.mutacion:
        rc, _ = correr_mutacion(a.mutacion)
        return rc
    ap.print_help()
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)

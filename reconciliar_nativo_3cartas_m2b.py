#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Modulo II-b — Sonda nativa de tres cartas y adjudicador de P-M2-1.

Cierra dos candidatos que el §10.4 del preprint del Modulo II dejo abiertos:

  Candidato 1 (P = 0,85) — `vistas_consultadas` NATIVO.
      El campo del Modulo II se DERIVA de la presencia de dos claves en el
      snapshot; este modulo lo CAPTURA en el instante del GET contando
      respuestas 200 reales. El falsador compara ambos en las 26 filas.

  Candidato 2 (P = 0,75) + prediccion P-M2-1 — tercera carta `pi_ORCID`.
      Anade `GET pub.orcid.org/v3.0/<orcid>/work/<put-code>` al atlas: la
      carta no habla de licencias, habla de IDENTIDAD (doi `self`,
      conceptdoi `version-of`). Adjudica P-M2-1 con numeros medidos.

Regla de parada (§10.4): el Modulo III (P = 0,35 < 0,40) NO se abre aqui.

Tres veredictos de licencia, no dos, porque el vocabulario a secas miente:
  DIRECTA_SPDX          el id del API resuelve en /vocabularies/licenses/<id>
  HEREDADA_EQUIVALENTE  el id no resuelve (404) pero nu(id) == lo que la
                        pagina publica en `rights`; es pre-SPDX, no una rotura
  ROTURA_REAL           ambas cartas respondieron y discrep

`nu` va sellado por fecha (`FECHA_CORTE`): un mapa de alias sin fecha es un
mapa que cambia de significado sin avisar.

Compuerta de red (A0.11): solo GET publicos de lectura. `--self-test` y
`--mutacion` corren con transporte inyectado — CERO sockets, y lo acreditan
contando llamadas al transporte real, que deben quedar en 0.

Uso:
  python3 -B reconciliar_nativo_3cartas_m2b.py --self-test
  python3 -B reconciliar_nativo_3cartas_m2b.py --mutacion M2B_1
  python3 -B reconciliar_nativo_3cartas_m2b.py --ejecutar
  python3 -B reconciliar_nativo_3cartas_m2b.py --verificar-certificado CENSO_NATIVO_3CARTAS_M2B.json

RC: 0 conforme · 1 mutacion aislada o certificado invalido · 2 argumentos.
"""

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request

ORCID = "0009-0001-9116-075X"
API_ORCID = "https://pub.orcid.org"
API_ZENODO = "https://zenodo.org/api"
WEB_ZENODO = "https://zenodo.org"
TIMEOUT = 25
CABECERAS = {"Accept": "application/json", "User-Agent": "custodia-determinista-m2b/1.0"}

FECHA_CORTE = "2026-12-01"
NU = {"mit-license": "mit", "apache2.0": "apache-2.0", "apgl-v3": "agpl-3.0-only"}
M_REQ = 2

SNAPSHOT = "CENSO_ORCID_ZENODO_26.json"
DERIVADO = "AUDITORIA_CENSO_M2.json"
CERTIFICADO = "CENSO_NATIVO_3CARTAS_M2B.json"

TOTAL_OBRAS = 26
ESPERADO_HEREDADAS = 15
ESPERADO_DIRECTAS = 11

MUT = ""

# Predicciones PRE-REGISTRADAS antes de la corrida viva.
PREDICCIONES = [
    {
        "id": "PRED-M2B-1",
        "candidato": 1,
        "claim": "vistas_licencia_nativas == derivado en 26/26 (divergencia_conteos == 0)",
        "cota_error": "0,25",
        "mecanismo": (
            "la pagina publica el bloque rights para todo registro, no solo para los ids "
            "heredados del pre-SPDX"
        ),
    },
    {
        "id": "PRED-M2B-2",
        "candidato": 2,
        "claim": "heredada_equivalente == 15 · rotura_real == 0 · crecimiento == 11",
        "cota_error": "0,20",
        "mecanismo": (
            "el Modulo I ya resolvio los 15 alias contra esta misma regex de pagina, y la carta "
            "ORCID la alimenta DataCite desde el propio deposito de Zenodo"
        ),
    },
]


class ErrorRed(Exception):
    pass


# --- transporte -----------------------------------------------------------
# Indireccion unica: el banco inyecta aqui un diccionario de fixtures y el
# contador `REALES` prueba que no se abrio ningun socket.

REALES = [0]
TRANSPORTE = None  # callable(url, headers) -> (status:int, cuerpo:str)


def transporte_real(url, headers):
    REALES[0] += 1
    if not (url.startswith("https://") or url.startswith("http://127.0.0.1")):
        raise ErrorRed("esquema no permitido en %s" % url)
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.getcode(), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except urllib.error.URLError as e:
        raise ErrorRed("red: %s en %s" % (e.reason, url)) from e


def peticion(url, headers=None):
    cab = CABECERAS if headers is None else headers
    try:
        return TRANSPORTE(url, cab)
    except ErrorRed as e:
        return 0, "ERROR_RED:%s" % e


# --- las tres cartas ------------------------------------------------------


def carta_api(record_id):
    url = "%s/records/%s" % (API_ZENODO, record_id)
    st, txt = peticion(url)
    base = {"carta": "pi_api", "url": url, "http": st, "ok": False}
    if st != 200:
        return dict(base, error="HTTP %d" % st)
    try:
        d = json.loads(txt)
    except ValueError:
        return dict(base, error="cuerpo no JSON")
    md = d.get("metadata") or {}
    creadores = md.get("creators") or []
    lic = (md.get("license") or {}).get("id") or ""
    return {
        "carta": "pi_api",
        "url": url,
        "http": st,
        "ok": True,
        "titulo": (md.get("title") or "").strip(),
        "licencia_id": lic,
        "version": md.get("version") or "",
        "orcid_en_creators": any(
            (c or {}).get("orcid") == ORCID for c in creadores if isinstance(c, dict)
        ),
        "doi": d.get("doi") or "",
        "conceptdoi": d.get("conceptdoi") or "",
        "record_id": d.get("id"),
    }


RE_RIGHTS = re.compile(r'"rights":\s*\[\{[^]]*?"id":\s*"([^"]+)"', re.S)


def carta_pagina(record_id):
    url = "%s/records/%s" % (WEB_ZENODO, record_id)
    st, txt = peticion(url, {"User-Agent": CABECERAS["User-Agent"], "Accept": "text/html"})
    base = {"carta": "pi_pagina", "url": url, "http": st, "ok": False}
    if st != 200:
        return dict(base, error="HTTP %d" % st)
    m = RE_RIGHTS.search(txt or "")
    return dict(base, ok=True, licencia_pagina=(m.group(1) if m else ""))


def carta_orcid(put_code):
    url = "%s/v3.0/%s/work/%s" % (API_ORCID, ORCID, put_code)
    st, txt = peticion(url)
    base = {"carta": "pi_orcid", "url": url, "http": st, "ok": False}
    if st != 200:
        return dict(base, error="HTTP %d" % st)
    try:
        d = json.loads(txt)
    except ValueError:
        return dict(base, error="cuerpo no JSON")
    ext = (d.get("external-ids") or {}).get("external-id") or []
    doi = ""
    concepto = ""
    for e in ext:
        if (e or {}).get("external-id-type") != "doi":
            continue
        rel = e.get("external-id-relationship")
        if rel == "self" and not doi:
            doi = e.get("external-id-value") or ""
        elif rel == "version-of" and not concepto:
            concepto = e.get("external-id-value") or ""
    titulo = ((d.get("title") or {}).get("title") or {}).get("value") or ""
    return {
        "carta": "pi_orcid",
        "url": url,
        "http": st,
        "ok": True,
        "titulo": titulo.strip(),
        "tipo": d.get("type") or "",
        "doi": doi,
        "conceptdoi": concepto,
        "fuente": ((d.get("source") or {}).get("source-name") or {}).get("value") or "",
        "put_code": d.get("put-code"),
    }


def normalizar_doi(x):
    s = (x or "").strip().lower()
    for p in ("https://doi.org/", "http://doi.org/", "http://dx.doi.org/", "doi:"):
        if s.startswith(p):
            s = s[len(p) :]
    return s


# --- clasificacion --------------------------------------------------------


def clasificar_licencia(api, pag, vocabulario):
    if not api.get("ok") or not api.get("licencia_id"):
        return "NO_MEDIDO", ""
    if not pag.get("ok") or not pag.get("licencia_pagina"):
        # Una sola carta con licencia no autoriza veredicto (C7.M2.3).
        return "NO_MEDIDO", ""
    a = api["licencia_id"]
    p = pag["licencia_pagina"]
    if MUT == "M2B_2":
        # Falsador: sin el morfismo nu, el id heredado se compara crudo contra
        # el SPDX de la pagina y toda equivalencia de vocabulario se vuelve
        # una rotura inventada.
        return ("DIRECTA_SPDX" if a == p else "ROTURA_REAL"), p
    if vocabulario(a):
        return ("DIRECTA_SPDX" if a == p else "ROTURA_REAL"), p
    return ("HEREDADA_EQUIVALENTE" if NU.get(a, a) == p else "ROTURA_REAL"), p


def clasificar_identidad(api, orc):
    """Tres veredictos de identidad, por la misma razon que hay tres de licencia.

    Medido el 1-dic-2026: 8 de 26 obras tienen en ORCID un `self` que NO es el
    DOI de la version que Zenodo declara, y sin embargo coincide con el
    `conceptdoi` de esa misma version. Llamarlas «rotas» habria mandado a
    corregir 8 registros que apuntan al mismo objeto: es un desacuerdo de
    NIVEL de DOI (concepto vs version), no de identidad.
    """
    if MUT == "M2B_3":
        # Falsador: se ignora la tercera carta; la identidad queda en NO_MEDIDO.
        return "NO_MEDIDO"
    if not orc.get("ok"):
        return "NO_MEDIDO"
    o_doi = normalizar_doi(orc.get("doi"))
    if not o_doi:
        return "NO_MEDIDO"
    a_doi = normalizar_doi(api.get("doi"))
    a_con = normalizar_doi(api.get("conceptdoi"))
    if not a_doi:
        return "NO_MEDIDO"
    if o_doi == a_doi:
        return "IDENTIDAD_CORROBORADA"
    if a_con and o_doi == a_con:
        return "IDENTIDAD_NIVEL_CONCEPTO"
    return "IDENTIDAD_DISCREPANTE"


def contar_vistas_nativas(api, pag, derivado):
    """Cuenta RESPUESTAS 200 con licencia, no claves del diccionario.

    Este es exactamente el punto del candidato 1: el derivado del Modulo II se
    calculo mirando si `zenodo.licencia_id` y `licencia.resuelto_a` eran
    cadenas no vacias en el snapshot; aqui se mira si la carta respondio AHORA.
    """
    if MUT == "M2B_1":
        # Falsador: se devuelve el valor del snapshot en vez de medirlo.
        return int(derivado)
    return (1 if (api.get("ok") and api.get("licencia_id")) else 0) + (
        1 if (pag.get("ok") and pag.get("licencia_pagina")) else 0
    )


def medir(registros):
    """Corre las tres cartas sobre cada registro. Puro respecto al transporte."""
    cache = {}

    def vocabulario(lic_id):
        if lic_id in cache:
            return cache[lic_id]
        st, _ = peticion("%s/vocabularies/licenses/%s" % (API_ZENODO, lic_id))
        cache[lic_id] = st == 200
        return cache[lic_id]

    filas = []
    for reg in registros:
        api = carta_api(reg["record_id"])
        pag = carta_pagina(reg["record_id"])
        orc = carta_orcid(reg["put_code"])
        lic_ver, lic_resuelta = clasificar_licencia(api, pag, vocabulario)
        identidad = clasificar_identidad(api, orc)
        derivado = int(reg.get("derivado", 0))
        vistas_nativas = contar_vistas_nativas(api, pag, derivado)
        derivado_ver = reg.get("derivado_veredicto", "")
        filas.append(
            {
                "put_code": reg["put_code"],
                "record_id": reg["record_id"],
                "titulo_api": api.get("titulo", ""),
                "titulo_orcid": orc.get("titulo", ""),
                "tipo_orcid": orc.get("tipo", ""),
                "fuente_orcid": orc.get("fuente", ""),
                "doi_api": api.get("doi", ""),
                "conceptdoi_api": api.get("conceptdoi", ""),
                "doi_orcid": orc.get("doi", ""),
                "conceptdoi_orcid": orc.get("conceptdoi", ""),
                "orcid_en_creators": bool(api.get("orcid_en_creators")),
                "licencia_api": api.get("licencia_id", ""),
                "licencia_pagina": pag.get("licencia_pagina", ""),
                "licencia_veredicto": lic_ver,
                "licencia_resuelta": lic_resuelta,
                "identidad": identidad,
                "vistas_licencia_nativas": vistas_nativas,
                "vistas_cartas_nativas": sum(1 for c in (api, pag, orc) if c.get("ok")),
                "derivado": derivado,
                "derivado_veredicto": derivado_ver,
                "provenance": "CAMPO_COPIADO" if derivado_ver == "VIGENTE" else "DOS_ARTEFACTOS",
                "http": {"api": api.get("http"), "pagina": pag.get("http"), "orcid": orc.get("http")},
            }
        )
    return filas


# --- adjudicacion ---------------------------------------------------------


def adjudicar_c1(filas):
    div = [f for f in filas if f["vistas_licencia_nativas"] != f["derivado"]]
    copiado = [f for f in filas if f["provenance"] == "CAMPO_COPIADO"]
    return {
        "filas": len(filas),
        "divergencia_conteos": len(div),
        "divergencia_put_codes": [f["put_code"] for f in div],
        "campo_copiado": len(copiado),
        "campo_copiado_put_codes": [f["put_code"] for f in copiado],
        "veredicto": "APORTA" if (div or copiado) else "REDUNDANTE",
        "lectura": (
            "el valor nativo aporta informacion que el derivado no tiene: o el conteo difiere, "
            "o la segunda vista del derivado era una copia de la primera"
            if (div or copiado)
            else "el valor nativo coincide con el derivado en 26/26 y no anade informacion"
        ),
    }


def adjudicar_pm21(filas):
    heredadas = [f for f in filas if f["licencia_veredicto"] == "HEREDADA_EQUIVALENTE"]
    roturas = [f for f in filas if f["licencia_veredicto"] == "ROTURA_REAL"]
    directas = [f for f in filas if f["licencia_veredicto"] == "DIRECTA_SPDX"]
    crecidas = [f for f in directas if f["identidad"] == "IDENTIDAD_CORROBORADA"]
    crecidas_nivel = [f for f in directas if f["identidad"] in ("IDENTIDAD_CORROBORADA", "IDENTIDAD_NIVEL_CONCEPTO")]
    discrepantes = [f for f in filas if f["identidad"] == "IDENTIDAD_DISCREPANTE"]
    nivel_concepto = [f for f in filas if f["identidad"] == "IDENTIDAD_NIVEL_CONCEPTO"]
    corroboradas = [f for f in filas if f["identidad"] == "IDENTIDAD_CORROBORADA"]
    concepto_coincide = [
        f
        for f in filas
        if f["conceptdoi_orcid"] and normalizar_doi(f["conceptdoi_orcid"]) == normalizar_doi(f["conceptdoi_api"])
    ]
    no_medidas = [f for f in filas if f["licencia_veredicto"] == "NO_MEDIDO"]
    ok = (
        len(heredadas) >= ESPERADO_HEREDADAS
        and len(roturas) == 0
        and len(crecidas) <= ESPERADO_DIRECTAS
    )
    return {
        "obras": len(filas),
        "heredada_equivalente": len(heredadas),
        "rotura_real": len(roturas),
        "rotura_real_put_codes": [f["put_code"] for f in roturas],
        "directa_spdx": len(directas),
        "crecimiento": len(crecidas),
        "crecimiento_con_nivel": len(crecidas_nivel),
        "identidad_corroborada": len(corroboradas),
        "identidad_nivel_concepto": len(nivel_concepto),
        "conceptdoi_orcid_coincide": len(concepto_coincide),
        "identidad_discrepante": len(discrepantes),
        "identidad_discrepante_put_codes": [f["put_code"] for f in discrepantes],
        "no_medido": len(no_medidas),
        "regla": "heredada_equivalente >= 15 · rotura_real == 0 · crecimiento <= 11",
        "veredicto": "CONFIRMADA" if ok else "REFUTADA",
    }


def evaluar_predicciones(c1, pm21):
    out = []
    for p in PREDICCIONES:
        if p["candidato"] == 1:
            cumple = c1["divergencia_conteos"] == 0
            medido = "divergencia_conteos=%d" % c1["divergencia_conteos"]
        else:
            cumple = (
                pm21["heredada_equivalente"] == ESPERADO_HEREDADAS
                and pm21["rotura_real"] == 0
                and pm21["crecimiento"] == ESPERADO_DIRECTAS
            )
            medido = "heredada_equivalente=%d · rotura_real=%d · crecimiento=%d" % (
                pm21["heredada_equivalente"],
                pm21["rotura_real"],
                pm21["crecimiento"],
            )
        out.append(
            {
                "id": p["id"],
                "claim": p["claim"],
                "cota_error": p["cota_error"],
                "medido": medido,
                "estado": "CONFIRMADA" if cumple else "REFUTADA",
            }
        )
    return out


# --- guardianes sin auto-lectura -----------------------------------------
# Los tokens prohibidos se construyen por concatenacion: si se escribieran
# literales, el guardian que escanea este mismo archivo se encontraria a si
# mismo y aprobaria siempre.

TOKENS_RELOJ = ["perf_" + "counter", "mono" + "tonic", "time" + ".time", "date" + "time", "import " + "time"]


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


# --- fixtures y banco -----------------------------------------------------
# Universo sintetico con la MISMA forma que el real: 11 directas + 15
# heredadas sobre 26 obras. Si el banco usara 3 filas, las mutaciones no
# podrian distinguir 15 de 0.


def mundo(pagina_404=(), orcid_discrepante=(), orcid_nivel_concepto=()):
    """dict url -> (status, cuerpo). Determinista, en memoria, cero sockets."""
    m = {}
    for i in range(TOTAL_OBRAS):
        pc = 900000000 + i
        rid = 80000000 + i
        if i < ESPERADO_DIRECTAS:
            lic = "cc-by-4.0" if i % 5 else "cc-by-nc-nd-4.0"
            pag = lic
        elif i < 22:
            lic, pag = "mit-license", "mit"
        elif i < 25:
            lic, pag = "apache2.0", "apache-2.0"
        else:
            lic, pag = "apgl-v3", "agpl-3.0-only"
        api = {
            "id": rid,
            "doi": "10.5281/zenodo.%d" % rid,
            "conceptdoi": "10.5281/zenodo.%d" % (rid - 1),
            "metadata": {
                "title": "obra %02d" % i,
                "version": "1.0",
                "license": {"id": lic},
                "creators": [{"name": "Roman, Alexis", "orcid": ORCID}],
            },
        }
        m["%s/records/%d" % (API_ZENODO, rid)] = (200, json.dumps(api, sort_keys=True))
        if i in pagina_404:
            m["%s/records/%d" % (WEB_ZENODO, rid)] = (404, "")
        else:
            html = '<script type="application/ld+json">{"rights": [{"id": "%s", "title": "x"}]}</script>' % pag
            m["%s/records/%d" % (WEB_ZENODO, rid)] = (200, html)
        doi_o = "10.5281/zenodo.%d" % rid
        if i in orcid_nivel_concepto:
            doi_o = "10.5281/zenodo.%d" % (rid - 1)
        if i in orcid_discrepante:
            doi_o = "10.5281/zenodo.7%07d" % rid
        obra = {
            "put-code": pc,
            "type": "software" if i % 2 else "other",
            "title": {"title": {"value": "obra %02d" % i}},
            "source": {"source-name": {"value": "DataCite"}},
            "external-ids": {
                "external-id": [
                    {"external-id-type": "doi", "external-id-value": doi_o, "external-id-relationship": "self"},
                    {
                        "external-id-type": "doi",
                        "external-id-value": "10.5281/zenodo.%d" % (rid - 1),
                        "external-id-relationship": "version-of",
                    },
                ]
            },
        }
        m["%s/v3.0/%s/work/%d" % (API_ORCID, ORCID, pc)] = (200, json.dumps(obra, sort_keys=True))
        if i < ESPERADO_DIRECTAS:
            m["%s/vocabularies/licenses/%s" % (API_ZENODO, lic)] = (200, "{}")
    m["%s/vocabularies/licenses/%s" % (API_ZENODO, "mit-license")] = (404, "")
    m["%s/vocabularies/licenses/%s" % (API_ZENODO, "apache2.0")] = (404, "")
    m["%s/vocabularies/licenses/%s" % (API_ZENODO, "apgl-v3")] = (404, "")
    return m


def transporte_fixture(m):
    def f(url, headers):
        return m.get(url, (404, ""))

    return f


def registros_fixture():
    """El snapshot no sintetico: 26 registros con la forma del real."""
    regs = []
    for i in range(TOTAL_OBRAS):
        directa = i < ESPERADO_DIRECTAS
        regs.append(
            {
                "put_code": 900000000 + i,
                "record_id": 80000000 + i,
                "derivado": 2,
                "derivado_veredicto": "VIGENTE" if directa else "HEREDADO",
            }
        )
    return regs


def con_fixture(m, registros):
    global TRANSPORTE
    previo = TRANSPORTE
    TRANSPORTE = transporte_fixture(m)
    try:
        return medir(registros)
    finally:
        TRANSPORTE = previo


# --- filas del banco ------------------------------------------------------


def _c1_a():
    filas = con_fixture(mundo(pagina_404=(20,)), registros_fixture())
    c1 = adjudicar_c1(filas)
    fila = [f for f in filas if f["put_code"] == 900000020][0]
    ok = (
        c1["divergencia_conteos"] == 1
        and fila["vistas_licencia_nativas"] == 1
        and fila["vistas_cartas_nativas"] == 2
        and fila["licencia_veredicto"] == "NO_MEDIDO"
    )
    return ok, "divergencia=%d · fila20 nativas=%d cartas=%d %s" % (
        c1["divergencia_conteos"],
        fila["vistas_licencia_nativas"],
        fila["vistas_cartas_nativas"],
        fila["licencia_veredicto"],
    )


def _c1_b():
    filas = con_fixture(mundo(pagina_404=(20,)), registros_fixture())
    c1 = adjudicar_c1(filas)
    ok = c1["divergencia_put_codes"] == [900000020]
    return ok, "put_codes_divergentes=%s" % (c1["divergencia_put_codes"],)


def _c1_c():
    filas = con_fixture(mundo(), registros_fixture())
    c1 = adjudicar_c1(filas)
    ok = c1["campo_copiado"] == ESPERADO_DIRECTAS and c1["divergencia_conteos"] == 0
    return ok, "campo_copiado=%d · divergencia=%d" % (c1["campo_copiado"], c1["divergencia_conteos"])


def _c1_d():
    limpio = fuente_sin_reloj("x = 1\n")
    sucio_reloj = fuente_sin_reloj("import " + "time\n")
    sucio_float = sin_float({"a": [1, 2.5]})
    ok = limpio is True and sucio_reloj is False and sin_float({"a": [1, 2]}) is True and sucio_float is False
    return ok, "reloj=%s/%s · float=%s/%s" % (
        limpio,
        sucio_reloj,
        sin_float({"a": [1, 2]}),
        sucio_float,
    )


def _c2_a():
    filas = con_fixture(mundo(), registros_fixture())
    pm = adjudicar_pm21(filas)
    ok = pm["heredada_equivalente"] == ESPERADO_HEREDADAS
    return ok, "heredadas=%d" % pm["heredada_equivalente"]


def _c2_b():
    filas = con_fixture(mundo(), registros_fixture())
    pm = adjudicar_pm21(filas)
    ok = pm["rotura_real"] == 0 and pm["directa_spdx"] == ESPERADO_DIRECTAS
    return ok, "roturas=%d · directas=%d" % (pm["rotura_real"], pm["directa_spdx"])


def _c2_c():
    filas = con_fixture(mundo(), registros_fixture())
    pm = adjudicar_pm21(filas)
    corroboradas = sum(1 for f in filas if f["identidad"] == "IDENTIDAD_CORROBORADA")
    ok = pm["crecimiento"] == ESPERADO_DIRECTAS and corroboradas == TOTAL_OBRAS
    return ok, "crecimiento=%d · corroboradas=%d/%d" % (pm["crecimiento"], corroboradas, TOTAL_OBRAS)


def _c2_d():
    filas = con_fixture(mundo(orcid_discrepante=(3,)), registros_fixture())
    pm = adjudicar_pm21(filas)
    fila = [f for f in filas if f["put_code"] == 900000003][0]
    ok = pm["identidad_discrepante"] == 1 and fila["identidad"] == "IDENTIDAD_DISCREPANTE"
    return ok, "discrepantes=%d · fila3=%s" % (pm["identidad_discrepante"], fila["identidad"])


def _c2_e():
    filas = con_fixture(mundo(orcid_nivel_concepto=(0, 1, 2)), registros_fixture())
    pm = adjudicar_pm21(filas)
    fila0 = [f for f in filas if f["put_code"] == 900000000][0]
    ok = (
        pm["identidad_nivel_concepto"] == 3
        and pm["identidad_discrepante"] == 0
        and fila0["identidad"] == "IDENTIDAD_NIVEL_CONCEPTO"
    )
    return ok, "nivel=%d discrep=%d fila0=%s" % (
        pm["identidad_nivel_concepto"],
        pm["identidad_discrepante"],
        fila0["identidad"],
    )


FILAS = [
    ("C1.a", 1, "divergencia_detectada", _c1_a),
    ("C1.b", 1, "sin_falso_positivo", _c1_b),
    ("C1.c", 1, "campo_copiado_detectado", _c1_c),
    ("C1.d", 1, "guardianes_auto_falsables", _c1_d),
    ("C2.a", 2, "heredadas_equivalentes", _c2_a),
    ("C2.b", 2, "sin_rotura_real", _c2_b),
    ("C2.c", 2, "crecimiento_orcid", _c2_c),
    ("C2.d", 2, "identidad_discrepante_detectada", _c2_d),
    ("C2.e", 2, "identidad_nivel_concepto", _c2_e),
]


def correr():
    res = []
    for fid, cand, nombre, fn in FILAS:
        try:
            ok, detalle = fn()
        except Exception as e:  # el banco no debe caerse: una excepcion es rojo
            ok, detalle = False, "EXCEPCION:%s" % type(e).__name__
        res.append({"fila": fid, "candidato": cand, "nombre": nombre, "ok": bool(ok), "detalle": detalle})
    return res


def imprimir(res):
    for r in res:
        print("%-5s cand=%d %-32s %s  %s" % (r["fila"], r["candidato"], r["nombre"], "VERDE" if r["ok"] else "ROJO", r["detalle"]))


def huella(obj):
    txt = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(txt.encode("utf-8")).hexdigest()


def _huella_disco(ruta):
    try:
        with open(ruta, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except FileNotFoundError:
        return None


def correr_mutacion(nombre):
    global MUT
    if nombre not in ("M2B_1", "M2B_2", "M2B_3"):
        print("mutacion desconocida: %s" % nombre)
        return 2
    # El defecto a detectar es que la mutacion ESCRIBA, no que el certificado
    # exista: tras una corrida viva el archivo ya esta ahi. Se compara huella.
    antes = _huella_disco(CERTIFICADO)
    MUT = nombre
    try:
        res = correr()
    finally:
        MUT = ""
    rojas = [r for r in res if not r["ok"]]
    cand_mutado = 1 if nombre == "M2B_1" else 2
    aislada = bool(rojas) and all(r["candidato"] == cand_mutado for r in rojas)
    print("MUTACION %s (candidato %d) — filas rojas: %s" % (nombre, cand_mutado, [r["fila"] for r in rojas]))
    imprimir(res)
    print("aislada=%s" % aislada)
    if _huella_disco(CERTIFICADO) != antes:
        print("DEFECTO: la mutacion escribio %s" % CERTIFICADO)
        return 2
    # Contrato de mutacion (identico al Modulo II): RC 1 = la mutacion encendio
    # SUS filas y solo las suyas. RC 0 = no encendio nada (banco mudo).
    # RC 2 = la rojez se fugo a otro candidato (aislamiento roto).
    if not rojas:
        print("aislada=False (el banco no distingue la mutacion)")
        return 0
    return 1 if aislada else 2


# --- certificado ---------------------------------------------------------


def construir_certificado(filas):
    c1 = adjudicar_c1(filas)
    pm = adjudicar_pm21(filas)
    pred = evaluar_predicciones(c1, pm)
    cert = {
        "modulo": "II-b",
        "sujeto": {"orcid": ORCID, "obras": len(filas), "cartas": ["pi_api", "pi_pagina", "pi_orcid"]},
        "fecha_corte_alias": FECHA_CORTE,
        "alias": dict(NU),
        "vistas_requeridas": M_REQ,
        "filas": filas,
        "resumen": {
            "obras": len(filas),
            "con_orcid_en_creators": sum(1 for f in filas if f["orcid_en_creators"]),
            "vistas_minimas_nativas": min((f["vistas_licencia_nativas"] for f in filas), default=0),
            "cartas_minimas_nativas": min((f["vistas_cartas_nativas"] for f in filas), default=0),
            "heredada_equivalente": pm["heredada_equivalente"],
            "directa_spdx": pm["directa_spdx"],
            "rotura_real": pm["rotura_real"],
            "crecimiento": pm["crecimiento"],
            "crecimiento_con_nivel": pm["crecimiento_con_nivel"],
            "identidad_corroborada": pm["identidad_corroborada"],
            "identidad_nivel_concepto": pm["identidad_nivel_concepto"],
            "identidad_discrepante": pm["identidad_discrepante"],
            "no_medido": pm["no_medido"],
        },
        "candidato_1": c1,
        "pm2_1": pm,
        "predicciones": pred,
        "guardianes": {"sin_float": sin_float(filas), "sin_reloj": fuente_sin_reloj()},
        "huella_filas": huella(filas),
    }
    return cert


def escribir(cert):
    with open(CERTIFICADO, "w", encoding="utf-8") as fh:
        json.dump(cert, fh, indent=2, sort_keys=True, ensure_ascii=False)
        fh.write("\n")
    return CERTIFICADO


def verificar_certificado(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cert = json.load(fh)
    except (OSError, ValueError) as e:
        print("CERTIFICADO ILEGIBLE: %s" % e)
        return 1
    fallos = []
    if cert.get("modulo") != "II-b":
        fallos.append("modulo != II-b")
    filas = cert.get("filas") or []
    if len(filas) != TOTAL_OBRAS:
        fallos.append("filas=%d != %d" % (len(filas), TOTAL_OBRAS))
    if cert.get("huella_filas") != huella(filas):
        fallos.append("huella_filas no reproduce")
    if hay_float(cert):
        fallos.append("hay float en el certificado")
    for f in filas:
        if not isinstance(f.get("vistas_licencia_nativas"), int):
            fallos.append("fila %s sin conteo nativo int" % f.get("put_code"))
            break
        if f["vistas_licencia_nativas"] < M_REQ and f.get("licencia_veredicto") != "NO_MEDIDO":
            fallos.append("fila %s decide con < %d vistas" % (f["put_code"], M_REQ))
            break
    g = cert.get("guardianes") or {}
    if g.get("sin_reloj") is not True or fuente_sin_reloj() is not True:
        fallos.append("guardian sin_reloj no conforme")
    if g.get("sin_float") is not True:
        fallos.append("guardian sin_float no conforme")
    pm = cert.get("pm2_1") or {}
    if pm.get("veredicto") not in ("CONFIRMADA", "REFUTADA"):
        fallos.append("pm2_1 sin veredicto")
    c1 = cert.get("candidato_1") or {}
    if c1.get("veredicto") not in ("APORTA", "REDUNDANTE"):
        fallos.append("candidato_1 sin veredicto")
    if fallos:
        for f in fallos:
            print("FALLO: %s" % f)
        return 1
    print(
        "CERTIFICADO CONFORME: %d filas · huella_filas=%s · c1=%s · pm2_1=%s"
        % (len(filas), cert["huella_filas"][:16], c1["veredicto"], pm["veredicto"])
    )
    return 0


# --- self-test -----------------------------------------------------------


def self_test():
    antes = REALES[0]
    res = correr()
    imprimir(res)
    verdes = sum(1 for r in res if r["ok"])
    print("FILAS=%d VERDES=%d ROJAS=%d" % (len(res), verdes, len(res) - verdes))
    print("huella_banco=%s" % huella(res)[:16])
    print("sockets_abiertos=%d" % (REALES[0] - antes))
    ok = verdes == len(res) and REALES[0] == antes
    print("SELF-TEST %s" % ("RC 0" if ok else "RC 1"))
    return 0 if ok else 1


# --- corrida viva --------------------------------------------------------


def registros_desde_snapshot():
    with open(SNAPSHOT, "r", encoding="utf-8") as fh:
        censo = json.load(fh)
    with open(DERIVADO, "r", encoding="utf-8") as fh:
        audit = json.load(fh)
    vistas = {r["put_code"]: int(r.get("vistas_consultadas", 0)) for r in audit.get("filas") or []}
    regs = []
    for r in censo["censo"]["filas"]:
        z = r.get("zenodo") or {}
        regs.append(
            {
                "put_code": r["put_code"],
                "record_id": z.get("record_id"),
                "derivado": vistas.get(r["put_code"], 0),
                "derivado_veredicto": (r.get("licencia") or {}).get("veredicto", ""),
            }
        )
    return regs


def ejecutar():
    global TRANSPORTE
    regs = registros_desde_snapshot()
    TRANSPORTE = transporte_real
    filas = medir(regs)
    cert = construir_certificado(filas)
    ruta = escribir(cert)
    c1 = cert["candidato_1"]
    pm = cert["pm2_1"]
    print("OBRAS=%d" % len(filas))
    for f in filas:
        print(
            "  %-10s rid=%-9s nativas=%d cartas=%d %-20s %-22s derivado=%d %s"
            % (
                f["put_code"],
                f["record_id"],
                f["vistas_licencia_nativas"],
                f["vistas_cartas_nativas"],
                f["licencia_veredicto"],
                f["identidad"],
                f["derivado"],
                f["licencia_resuelta"],
            )
        )
    print("--- CANDIDATO 1 (P=0,85) ---")
    print("divergencia_conteos=%d campo_copiado=%d -> %s" % (c1["divergencia_conteos"], c1["campo_copiado"], c1["veredicto"]))
    print("--- CANDIDATO 2 (P=0,75) / P-M2-1 ---")
    print(
        "heredada=%d directa=%d rotura=%d crec=%d(+%d nivel) corrob=%d nivel=%d discrep=%d no_medido=%d -> %s"
        % (
            pm["heredada_equivalente"],
            pm["directa_spdx"],
            pm["rotura_real"],
            pm["crecimiento"],
            pm["crecimiento_con_nivel"] - pm["crecimiento"],
            pm["identidad_corroborada"],
            pm["identidad_nivel_concepto"],
            pm["identidad_discrepante"],
            pm["no_medido"],
            pm["veredicto"],
        )
    )
    print("--- PREDICCIONES ---")
    for p in cert["predicciones"]:
        print("%s %s [cota=%s] %s" % (p["id"], p["estado"], p["cota_error"], p["medido"]))
    print("certificado=%s huella_filas=%s" % (ruta, cert["huella_filas"][:16]))
    return 0 if not hay_float(cert) and cert["guardianes"]["sin_reloj"] else 1


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.strip().splitlines()[0])
        print("uso: --self-test | --mutacion {M2B_1,M2B_2,M2B_3} | --ejecutar | --verificar-certificado FILE")
        return 0 if argv else 2
    cmd = argv[0]
    if cmd == "--self-test":
        return self_test()
    if cmd == "--mutacion":
        if len(argv) < 2:
            print("falta el nombre de la mutacion")
            return 2
        return correr_mutacion(argv[1])
    if cmd == "--ejecutar":
        return ejecutar()
    if cmd == "--verificar-certificado":
        return verificar_certificado(argv[1] if len(argv) > 1 else CERTIFICADO)
    print("argumento desconocido: %s" % cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

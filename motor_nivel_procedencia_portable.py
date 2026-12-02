#!/usr/bin/env python3
"""Motor portable del algebra de dos ejes (nu, P), sin dependencias externas.

El motor no lleva el conocimiento dentro: lee
`ATLAS_NIVEL_PROCEDENCIA_PORTABLE.json` y opera sobre lo que alli se declara.
Un dominio nuevo entra editando el JSON, no este archivo.

Eje nu  : eleva valores crudos a su clase de equivalencia (mapa del atlas).
Eje P   : reticulo COPIADO < DERIVADO < NATIVO; un par por debajo del nivel
          requerido no se mide, no se declara roto.

Comandos:
  --self-test              banco determinista, 12 casos en 6 dominios, 0 FP / 0 FN
  --recomputar-raiz        recalcula la raiz Merkle de las 15 hojas contra el atlas
  --re-medir-dominio DOM   diff de clases de equivalencia contra la fuente declarada
                           (offline; con --en-vivo, un GET publico si hay endpoint)
  --verificar-230720911    un GET publico al grupo mixto del censo ORCID
  --mutacion M1|M2|M3      mata el motor a proposito; sale 1 sin escribir en disco

RC: 0 exito · 1 defecto, deriva o estado alterado · 2 NO_MEDIDO o argumentos.

La re-medicion compara la elevacion declarada en el atlas con la asercion de la
fuente y publica agregadas / eliminadas / reclasificadas. No escribe nada.
"""

import argparse
import hashlib
import json
import os
import sys
import urllib.request

RAIZ = os.path.dirname(os.path.abspath(__file__))
ATLAS_RUTA = os.path.join(RAIZ, "ATLAS_NIVEL_PROCEDENCIA_PORTABLE.json")

COPIADO, DERIVADO, NATIVO = 0, 1, 2
PESO_P = {"COPIADO": COPIADO, "DERIVADO": DERIVADO, "NATIVO": NATIVO}

IGUAL_CRUDO = "IGUAL_CRUDO"
EQUIVALENTE_ELEVADO = "EQUIVALENTE_ELEVADO"
NIVEL_DISTINTO = "NIVEL_DISTINTO"
ROTURA_REAL = "ROTURA_REAL"
NO_MEDIDO = "NO_MEDIDO"
OK = "OK"
PROCEDENCIA_INSUFICIENTE = "PROCEDENCIA_INSUFICIENTE"

DIFF_VACIO = "DIFF_VACIO"
DERIVA_ATLAS = "DERIVA_ATLAS"

SUJETO_ORCID = "0009-0001-9116-075X"
URL_OBRA_ANCLA = "https://pub.orcid.org/v3.0/%s/work/230720911" % SUJETO_ORCID
URL_GRUPOS = "https://pub.orcid.org/v3.0/%s/works" % SUJETO_ORCID

ELEVAR = [True]  # el mutante M1 la apaga en memoria


# ---------------------------------------------------------------------------
# 1. Carga y reticulo
# ---------------------------------------------------------------------------

def cargar_atlas(ruta=ATLAS_RUTA):
    with open(ruta, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _peso(proc):
    if isinstance(proc, bool):
        raise ValueError("procedencia booleana no declarada")
    if isinstance(proc, int):
        return proc
    return PESO_P[proc]


def meet(p1, p2):
    return min(_peso(p1), _peso(p2))


def clase_de(valor, mapa):
    if mapa and valor in mapa:
        return tuple(mapa[valor])
    return (valor, "EXACTO")


def evaluar_par_graduado(v1, v2, proc1, proc2, dominio, atlas, nivel_req="DERIVADO"):
    """Devuelve (veredicto_nivel, veredicto_procedencia, detalle)."""
    decl = (atlas.get("dominios") or {}).get(dominio)
    if decl is None:
        return (NO_MEDIDO, PROCEDENCIA_INSUFICIENTE, {"motivo": "DOMINIO_NO_DECLARADO", "dominio": dominio})
    req = _peso(nivel_req)
    if _peso(proc1) < req or _peso(proc2) < req:
        return (NO_MEDIDO, PROCEDENCIA_INSUFICIENTE, {"meet": meet(proc1, proc2), "requerido": req})
    mapa = decl.get("mapa") or {}
    if v1 == v2:
        # mismo crudo: el eje nu no tiene nada que elevar
        return (IGUAL_CRUDO, OK, (clase_de(v1, mapa), clase_de(v2, mapa)))
    if not ELEVAR[0]:
        return (ROTURA_REAL, OK, None)
    c1 = clase_de(v1, mapa)
    c2 = clase_de(v2, mapa)
    if c1[0] != c2[0]:
        return (ROTURA_REAL, OK, (c1, c2))
    if c1[1] != c2[1]:
        return (NIVEL_DISTINTO, OK, (c1, c2))
    return (EQUIVALENTE_ELEVADO, OK, (c1, c2))


# ---------------------------------------------------------------------------
# 2. Raiz Merkle canonica (dominio separado)
# ---------------------------------------------------------------------------

def _h_hoja(digesto):
    return hashlib.sha256(b"\x00" + digesto).digest()


def _h_nodo(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_raiz(digestos):
    if not digestos:
        return b"\x00" * 32
    nivel = [_h_hoja(d) for d in digestos]
    while len(nivel) > 1:
        if len(nivel) % 2:
            nivel.append(nivel[-1])
        nivel = [_h_nodo(nivel[i], nivel[i + 1]) for i in range(0, len(nivel), 2)]
    return nivel[0]


def huella_archivo(nombre, raiz=RAIZ):
    ruta = os.path.join(raiz, nombre)
    h = hashlib.sha256()
    with open(ruta, "rb") as fh:
        for bloque in iter(lambda: fh.read(1 << 16), b""):
            h.update(bloque)
    return h.hexdigest()


def recomputar_raiz(atlas, raiz=RAIZ, esperada=None):
    """Lee solo el atlas y los archivos del disco; no escribe nada."""
    hojas = atlas.get("hojas") or []
    nombres = [h["nombre"] for h in hojas]
    if nombres != sorted(nombres):
        return {"ok": False, "motivo": "HOJAS_FUERA_DE_ORDEN", "raiz": None, "hojas": len(hojas)}
    if len(hojas) != (atlas.get("sujeto") or {}).get("n_hojas"):
        return {"ok": False, "motivo": "N_HOJAS_DISCREPA", "raiz": None, "hojas": len(hojas)}
    alteradas = []
    digestos = []
    for hoja in hojas:
        try:
            actual = huella_archivo(hoja["nombre"], raiz)
        except OSError:
            alteradas.append({"nombre": hoja["nombre"], "actual": "NO_EXISTE"})
            continue
        digestos.append(bytes.fromhex(actual))
        if actual != hoja["sha256"]:
            alteradas.append({"nombre": hoja["nombre"], "esperado": hoja["sha256"], "actual": actual})
    if alteradas:
        return {"ok": False, "motivo": "HOJA_ALTERADA", "raiz": None, "hojas": len(hojas),
                "alteradas": alteradas}
    calculada = merkle_raiz(digestos).hex()
    declarada = (atlas.get("sujeto") or {}).get("raiz_merkle_esperada")
    if esperada:
        declarada = esperada
    return {"ok": calculada == declarada, "motivo": "RAIZ_COINCIDE" if calculada == declarada
            else "RAIZ_DISCREPA", "raiz": calculada, "declarada": declarada,
            "hojas": len(hojas), "alteradas": []}


# ---------------------------------------------------------------------------
# 3. Sonda 230720911: un solo GET publico
# ---------------------------------------------------------------------------

def transportar(url):
    peticion = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(peticion, timeout=30) as r:
        return r.status, r.read().decode("utf-8")


def _ids(summary):
    salida = []
    for e in ((summary.get("external-ids") or {}).get("external-id") or []):
        salida.append((e.get("external-id-type"), (e.get("external-id-value") or "").lower(),
                       e.get("external-id-relationship")))
    return salida


def _fuente(summary):
    return ((summary.get("source") or {}).get("source-name") or {}).get("value") or ""


def dictaminar_grupo(datos, ancla=230720911):
    """Compara el summary manual contra los DataCite del grupo del ancla."""
    grupo = None
    for g in (datos.get("group") or []):
        codigos = [w.get("put-code") for w in (g.get("work-summary") or [])]
        if ancla in codigos:
            grupo = g
            break
    if grupo is None:
        return {"veredicto": "NO_MEDIDO", "motivo": "ANCLA_AUSENTE"}
    datacite, manual = [], []
    for w in (grupo.get("work-summary") or []):
        fila = {"put_code": w.get("put-code"), "fuente": _fuente(w), "ids": _ids(w)}
        (datacite if _fuente(w) == "DataCite" else manual).append(fila)
    if not datacite or not manual:
        return {"veredicto": "NO_MEDIDO", "motivo": "GRUPO_SIN_COMPARACION", "datacite": datacite, "manual": manual}
    self_dc, ref_dc = set(), set()
    for fila in datacite:
        for tipo, valor, relacion in fila["ids"]:
            (self_dc if relacion == "self" else ref_dc).add(valor)
    veredicto = "INDEPENDENCIA_IDENTIFICADOR"
    detalle = []
    for fila in manual:
        for tipo, valor, relacion in fila["ids"]:
            if relacion != "self":
                continue
            if valor in self_dc:
                veredicto = "SOLAPAMIENTO_IDENTIFICADOR"
                detalle.append({"manual_self": valor, "coincide_con": "self_datacite"})
            elif valor in ref_dc:
                veredicto = "SOLAPAMIENTO_IDENTIFICADOR"
                detalle.append({"manual_self": valor, "coincide_con": "version_of_datacite"})
            else:
                detalle.append({"manual_self": valor, "coincide_con": "ninguno"})
    return {"veredicto": veredicto, "datacite": datacite, "manual": manual, "detalle": detalle}


def verificar_230720911(transporte=transportar):
    try:
        codigo, texto = transporte(URL_GRUPOS)
    except Exception as exc:
        return {"veredicto": "NO_MEDIDO", "motivo": "TRANSPORTE", "error": type(exc).__name__}
    if codigo != 200:
        return {"veredicto": "NO_MEDIDO", "motivo": "HTTP", "http": codigo}
    try:
        datos = json.loads(texto)
    except ValueError:
        return {"veredicto": "NO_MEDIDO", "motivo": "JSON_INVALIDO"}
    return dictaminar_grupo(datos)


def _fixture_grupos(url):
    """Estructura medida el 1-Dic-2026, sin salida a la red."""
    distinto = {"put-code": 1, "source": {"source-name": {"value": "DataCite"}},
                "external-ids": {"external-id": [
                    {"external-id-type": "doi", "external-id-relationship": "self",
                     "external-id-value": "10.5281/zenodo.24500001"}]}}
    grupo_ok = {"work-summary": [
        {"put-code": 230720911, "source": {"source-name": {"value": "DataCite"}},
         "external-ids": {"external-id": [
             {"external-id-type": "doi", "external-id-relationship": "self",
              "external-id-value": "10.5281/zenodo.23506724"},
             {"external-id-type": "doi", "external-id-relationship": "version-of",
              "external-id-value": "10.5281/zenodo.23459449"}]}},
        {"put-code": 230720913, "source": {"source-name": {"value": "DataCite"}},
         "external-ids": {"external-id": [
             {"external-id-type": "doi", "external-id-relationship": "self",
              "external-id-value": "10.5281/zenodo.23459449"},
             {"external-id-type": "doi", "external-id-relationship": "version-of",
              "external-id-value": "10.5281/zenodo.23459450"}]}},
        {"put-code": 230403925,
         "source": {"source-name": {"value": "Jos\u00e9 Alexis Rom\u00e1n Mart\u00ednez"}},
         "external-ids": {"external-id": [
             {"external-id-type": "doi", "external-id-relationship": "self",
              "external-id-value": "10.5281/ZENODO.23459450"}]}}]}
    return 200, json.dumps({"group": [{"work-summary": [distinto]}, grupo_ok]})


# ---------------------------------------------------------------------------
# 4. Guardianes anti-autolectura
# ---------------------------------------------------------------------------

TOKENS_RELOJ = ["perf_" + "counter", "mono" + "tonic", "time" + ".time",
                "date" + "time", "import " + "time"]
NOMBRE_FLOTANTE = "fl" + "oat"


def fuente_sin_reloj(texto=None):
    if texto is None:
        with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
            texto = fh.read()
    return not any(t in texto for t in TOKENS_RELOJ)


def _hay_flotante(obj):
    nombre = type(obj).__name__
    if nombre == "bool":
        return False
    if nombre == NOMBRE_FLOTANTE:
        return True
    if isinstance(obj, dict):
        return any(_hay_flotante(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_hay_flotante(v) for v in obj)
    return False


def fuente_sin_literal_flotante(texto=None):
    """AST o nada: un literal flotante se ve en el arbol, no en el texto.

    La sonda textual confundia un DOI como `10.5281/...` con una constante.
    """
    import ast
    if texto is None:
        with open(os.path.abspath(__file__), "r", encoding="utf-8") as fh:
            texto = fh.read()
    for nodo in ast.walk(ast.parse(texto)):
        if isinstance(nodo, ast.Constant) and type(nodo.value).__name__ == NOMBRE_FLOTANTE:
            return False
    return True


def sin_flotantes(datos, texto=None):
    return (not _hay_flotante(datos)) and fuente_sin_literal_flotante(texto)


# ---------------------------------------------------------------------------
# 5. Re-medicion de un dominio declarativo
# ---------------------------------------------------------------------------

def _pares_declarados(decl_rm):
    """Pares (crudo, clase) que declara la fuente, sin mirar el mapa del atlas."""
    pares = [(item["crudo"], item["clase"]) for item in (decl_rm.get("instantanea") or [])]
    for grupo in (decl_rm.get("instantanea_grupos") or []):
        pares.extend((crudo, grupo["concepto"]) for crudo in (grupo.get("grupo") or []))
    return pares


def _sufijo(doi):
    cola = doi.rsplit(".", 1)[-1]
    return int(cola) if cola.isdigit() else None


def pares_en_vivo_orcid(datos, ancla):
    """Deriva (crudo, concepto) del grupo del ancla con la regla del menor sufijo."""
    grupo = None
    for g in (datos.get("group") or []):
        if ancla in [w.get("put-code") for w in (g.get("work-summary") or [])]:
            grupo = g
            break
    if grupo is None:
        return None, "ANCLA_AUSENTE"
    selfs = set()
    for w in (grupo.get("work-summary") or []):
        for tipo, valor, relacion in _ids(w):
            if tipo == "doi" and relacion == "self":
                selfs.add(valor)
    if not selfs:
        return None, "GRUPO_SIN_DOI"
    numeros = {doi: _sufijo(doi) for doi in selfs}
    if any(n is None for n in numeros.values()):
        return None, "SUFIJO_NO_NUMERICO"
    concepto = min(sorted(selfs), key=lambda doi: numeros[doi])
    return [(doi, concepto) for doi in sorted(selfs)], OK


def diff_dominio(atlas, dominio, pares, poblacion_completa=None):
    """Diff de clases de equivalencia entre la fuente y el mapa declarado."""
    decl = (atlas.get("dominios") or {}).get(dominio) or {}
    decl_rm = decl.get("re_medicion") or {}
    if poblacion_completa is None:
        poblacion_completa = bool(decl_rm.get("poblacion_completa"))
    mapa_atlas = decl.get("mapa") or {}
    medida, contradicciones = {}, []
    for crudo, clase in pares:
        if crudo in medida and medida[crudo] != clase:
            contradicciones.append({"crudo": crudo, "clases": [medida[crudo], clase]})
            continue
        medida[crudo] = clase
    agregadas = [c for c in sorted(medida) if c not in mapa_atlas]
    reclasificadas = [{"crudo": c, "atlas": mapa_atlas[c][0], "fuente": medida[c]}
                      for c in sorted(medida) if c in mapa_atlas and mapa_atlas[c][0] != medida[c]]
    eliminadas = [c for c in sorted(mapa_atlas) if c not in medida] if poblacion_completa else []
    deriva = bool(agregadas or eliminadas or reclasificadas or contradicciones)
    canonico = json.dumps(medida, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return {"dominio": dominio, "estado": DERIVA_ATLAS if deriva else DIFF_VACIO,
            "poblacion": len(medida), "poblacion_completa": poblacion_completa,
            "agregadas": agregadas, "eliminadas": eliminadas,
            "reclasificadas": reclasificadas, "contradicciones": contradicciones,
            "mapa_sha256": hashlib.sha256(canonico).hexdigest()}


def remedir(atlas, dominio, transporte=transportar, en_vivo=False):
    decl = (atlas.get("dominios") or {}).get(dominio)
    if decl is None:
        return {"dominio": dominio, "estado": NO_MEDIDO, "motivo": "DOMINIO_NO_DECLARADO"}
    decl_rm = decl.get("re_medicion")
    if not decl_rm:
        return {"dominio": dominio, "estado": NO_MEDIDO,
                "motivo": "DOMINIO_SIN_FUENTE_DECLARADA"}
    if not en_vivo:
        resultado = diff_dominio(atlas, dominio, _pares_declarados(decl_rm))
        resultado["modo"] = "instantanea"
        return resultado
    endpoint = decl_rm.get("endpoint")
    if not endpoint:
        return {"dominio": dominio, "estado": NO_MEDIDO, "motivo": "SIN_FUENTE_VIVA",
                "modo": "en_vivo"}
    try:
        codigo, texto = transporte(endpoint)
    except Exception as exc:
        return {"dominio": dominio, "estado": NO_MEDIDO, "motivo": "TRANSPORTE",
                "error": type(exc).__name__, "modo": "en_vivo"}
    if codigo != 200:
        return {"dominio": dominio, "estado": NO_MEDIDO, "motivo": "HTTP", "http": codigo,
                "modo": "en_vivo"}
    try:
        datos = json.loads(texto)
    except ValueError:
        return {"dominio": dominio, "estado": NO_MEDIDO, "motivo": "JSON_INVALIDO",
                "modo": "en_vivo"}
    pares, motivo = pares_en_vivo_orcid(datos, decl_rm.get("ancla"))
    if pares is None:
        return {"dominio": dominio, "estado": NO_MEDIDO, "motivo": motivo, "modo": "en_vivo"}
    resultado = diff_dominio(atlas, dominio, pares)
    resultado["modo"] = "en_vivo"
    resultado["concepto"] = pares[0][1] if pares else None
    return resultado


def imprimir_remedicion(r):
    if "poblacion" in r:
        print("dominio: %s · modo: %s · poblacion: %s (completa=%s)"
              % (r["dominio"], r.get("modo", "?"), r["poblacion"], r["poblacion_completa"]))
    else:
        print("dominio: %s · modo: %s" % (r["dominio"], r.get("modo", "instantanea")))
    if r.get("motivo"):
        print("motivo: %s" % r["motivo"])
    if "agregadas" in r:
        print("agregadas: %d · eliminadas: %d · reclasificadas: %d · contradicciones: %d"
              % (len(r["agregadas"]), len(r["eliminadas"]), len(r["reclasificadas"]),
                 len(r["contradicciones"])))
        for campo in ("agregadas", "eliminadas", "reclasificadas", "contradicciones"):
            for fila in r[campo]:
                print("  %s: %s" % (campo, fila if isinstance(fila, dict) else fila))
        if r.get("concepto"):
            print("concepto: %s" % r["concepto"])
        print("mapa_sha256: %s" % r["mapa_sha256"])
    print("%s · RC %d" % (r["estado"], 0 if r["estado"] == DIFF_VACIO else
                          (1 if r["estado"] == DERIVA_ATLAS else 2)))


# ---------------------------------------------------------------------------
# 6. Banco de 12 casos en 6 dominios
# ---------------------------------------------------------------------------

CASOS = [
    ("spdx", "mit-license", "mit", EQUIVALENTE_ELEVADO),
    ("spdx", "mit", "apache-2.0", ROTURA_REAL),
    ("doi", "10.5281/zenodo.23506724", "10.5281/zenodo.23459449", NIVEL_DISTINTO),
    ("doi", "10.5281/zenodo.23506724", "10.5281/zenodo.99999999", ROTURA_REAL),
    ("git", "v0.3.2", "8171eb7e5551", NIVEL_DISTINTO),
    ("git", "v0.3.2", "b8c71ef76f57", ROTURA_REAL),
    ("semver", "v1.2.0", "v1", NIVEL_DISTINTO),
    ("semver", "v1.2.0", "v2", ROTURA_REAL),
    ("uri_licencias", "https://spdx.org/licenses/MIT.html",
     "http://opensource.org/licenses/MIT", EQUIVALENTE_ELEVADO),
    ("uri_licencias", "https://spdx.org/licenses/MIT.html",
     "https://spdx.org/licenses/Apache-2.0.html", ROTURA_REAL),
    ("estados_zenodo", "open-access", "Open Access", EQUIVALENTE_ELEVADO),
    ("estados_zenodo", "draft", "open", ROTURA_REAL),
]


def correr_banco(atlas):
    filas, fp, fn = [], 0, 0
    for dominio, v1, v2, esperado in CASOS:
        ver, proc, _ = evaluar_par_graduado(v1, v2, NATIVO, NATIVO, dominio, atlas)
        ok = ver == esperado
        if not ok:
            if esperado == ROTURA_REAL:
                fn += 1
            else:
                fp += 1
        filas.append({"dominio": dominio, "esperado": esperado, "obtenido": ver,
                      "procedencia": proc, "verde": ok})
    return filas, fp, fn


def self_test(atlas=None, transporte=_fixture_grupos):
    atlas = atlas or cargar_atlas()
    filas, fp, fn = correr_banco(atlas)
    # ortogonalidad: mismo valor con procedencia COPIADO no se mide
    ort, ort_proc, _ = evaluar_par_graduado(2, 2, COPIADO, NATIVO, "spdx", atlas)
    recompute = recomputar_raiz(atlas)
    sonda = dictaminar_grupo(json.loads(transporte(URL_GRUPOS)[1]))
    remedicion = []
    for dominio in ("spdx", "doi", "estados_zenodo"):
        primera = remedir(atlas, dominio, transporte=transporte)
        segunda = remedir(atlas, dominio, transporte=transporte)
        remedicion.append({"dominio": dominio, "estado": primera["estado"],
                           "poblacion": primera.get("poblacion"),
                           "mapa_sha256": primera.get("mapa_sha256"),
                           "estable": primera.get("mapa_sha256") == segunda.get("mapa_sha256")})
    guardas = {
        "sin_reloj": fuente_sin_reloj(),
        "sin_flotantes_fuente": sin_flotantes(atlas),
    }
    ok = (fp == 0 and fn == 0 and all(f["verde"] for f in filas)
          and ort == NO_MEDIDO and ort_proc == PROCEDENCIA_INSUFICIENTE
          and recompute["ok"] and sonda["veredicto"] == "SOLAPAMIENTO_IDENTIFICADOR"
          and all(f["estado"] == DIFF_VACIO and f["estable"] for f in remedicion)
          and all(guardas.values()))
    cuerpo = {"casos": filas, "fp": fp, "fn": fn, "ortogonalidad": [ort, ort_proc],
              "merkle": recompute["raiz"], "sonda": sonda["veredicto"],
              "remedicion": remedicion, "guardas": guardas}
    digesto = hashlib.sha256(json.dumps(cuerpo, sort_keys=True, ensure_ascii=False)
                             .encode("utf-8")).hexdigest()
    return {"ok": ok, "cuerpo": cuerpo, "digesto": digesto}


def imprimir_self_test(res):
    c = res["cuerpo"]
    for f in c["casos"]:
        print("%-14s %-9s %s%s" % (f["dominio"], "VERDE" if f["verde"] else "ROJO",
                                   f["obtenido"], "" if f["verde"] else " (esperado %s)" % f["esperado"]))
    print("casos: %d · dominios: %d · fp: %d · fn: %d"
          % (len(c["casos"]), len({f["dominio"] for f in c["casos"]}), c["fp"], c["fn"]))
    print("ortogonalidad: %s / %s" % tuple(c["ortogonalidad"]))
    print("merkle: %s" % c["merkle"])
    print("sonda_230720911: %s" % c["sonda"])
    for f in c["remedicion"]:
        print("re-medicion %-14s %s · poblacion %s · estable=%s · mapa %s"
              % (f["dominio"], f["estado"], f["poblacion"], f["estable"],
                 (f["mapa_sha256"] or "")[:16]))
    print("guardas: sin_reloj=%s sin_flotantes=%s"
          % (c["guardas"]["sin_reloj"], c["guardas"]["sin_flotantes_fuente"]))
    print("digesto_banco: %s" % res["digesto"])
    print("RESULTADO: %s" % ("RC 0" if res["ok"] else "RC 1"))


# ---------------------------------------------------------------------------
# 7. Mutacion: el motor debe morir en filas disjuntas
# ---------------------------------------------------------------------------

def _remedicion_ok(atlas):
    return all(remedir(atlas, d)["estado"] == DIFF_VACIO
               for d in ("spdx", "doi", "estados_zenodo"))


def _deriva_simulada(atlas):
    """Un valor del atlas re-clasificado y otro ajeno al mapa, en la misma fuente."""
    pares = _pares_declarados(atlas["dominios"]["doi"]["re_medicion"])
    crudo, clase = pares[0]
    pares = [(crudo, clase + ".DERIVA"), ("10.5281/zenodo.90000001", clase)]
    return diff_dominio(atlas, "doi", pares)


def mutacion(modo, atlas=None):
    atlas = atlas or cargar_atlas()
    filas, fp, fn = [], 0, 0
    if modo == "M3":
        r = _deriva_simulada(atlas)
        muerto = (r["estado"] == DERIVA_ATLAS and len(r["reclasificadas"]) == 1
                  and len(r["agregadas"]) == 1)
        banco, fp_m, fn_m = correr_banco(atlas)
        aislada = (fp_m == 0 and fn_m == 0 and recomputar_raiz(atlas)["ok"])
        motivo = ("M3 deriva inyectada: %s · %d reclasificada(s) · %d agregada(s)"
                  % (r["estado"], len(r["reclasificadas"]), len(r["agregadas"])))
    elif modo == "M1":
        ELEVAR[0] = False
        try:
            filas, fp, fn = correr_banco(atlas)
        finally:
            ELEVAR[0] = True
        muerto = (fp + fn) > 0
        aislada = recomputar_raiz(atlas)["ok"] and _remedicion_ok(atlas)
        motivo = "M1 sin elevacion: %d FP · %d FN" % (fp, fn)
    else:
        # M2: raiz Merkle sobre la longitud de la hoja, no su contenido
        hojas = atlas["hojas"]
        falsos = [bytes.fromhex(h["sha256"]) for h in hojas]
        longitud = [hashlib.sha256(str(len(d)).encode()).digest() for d in falsos]
        raiz_falsa = merkle_raiz(longitud).hex()
        muerto = raiz_falsa != recomputar_raiz(atlas)["raiz"]
        _, fp_m, fn_m = correr_banco(atlas)
        aislada = fp_m == 0 and fn_m == 0 and _remedicion_ok(atlas)
        motivo = "M2 raiz por longitud: %s" % raiz_falsa[:16]
    print(motivo)
    print("MUTACION_%s: %s · aislada=%s · %s"
          % (modo, "DETECTADA" if muerto else "NO_DETECTADA", aislada,
             "RC 1" if muerto else "RC 0"))
    return 1 if muerto else 0


# ---------------------------------------------------------------------------
# 8. CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description="Motor portable (nu, P) sobre atlas declarativo")
    ap.add_argument("--atlas", default=ATLAS_RUTA)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--recomputar-raiz", action="store_true")
    ap.add_argument("--esperada", default=None)
    ap.add_argument("--verificar-230720911", action="store_true")
    ap.add_argument("--re-medir-dominio", metavar="DOMINIO")
    ap.add_argument("--en-vivo", action="store_true")
    ap.add_argument("--mutacion", choices=["M1", "M2", "M3"])
    args = ap.parse_args(argv)
    if not (args.self_test or args.recomputar_raiz or args.verificar_230720911
            or args.re_medir_dominio or args.mutacion):
        ap.print_help()
        return 2
    atlas = cargar_atlas(args.atlas)
    if args.self_test:
        res = self_test(atlas)
        imprimir_self_test(res)
        return 0 if res["ok"] else 1
    if args.recomputar_raiz:
        r = recomputar_raiz(atlas, esperada=args.esperada)
        print("merkle_root: %s" % (r["raiz"] or "NO_MEDIDO"))
        print("hojas: %d · %s" % (r["hojas"], r["motivo"]))
        if r["alteradas"]:
            for a in r["alteradas"]:
                print("hoja alterada: %s" % a["nombre"])
        return 0 if r["ok"] else 1
    if args.re_medir_dominio:
        r = remedir(atlas, args.re_medir_dominio, en_vivo=args.en_vivo)
        imprimir_remedicion(r)
        if r["estado"] == DIFF_VACIO:
            return 0
        return 1 if r["estado"] == DERIVA_ATLAS else 2
    if args.verificar_230720911:
        r = verificar_230720911()
        print("veredicto: %s" % r["veredicto"])
        if r.get("motivo"):
            print("motivo: %s" % r["motivo"])
        for f in r.get("datacite", []):
            print("datacite put_code %s: %s" % (f["put_code"], f["ids"]))
        for f in r.get("manual", []):
            print("manual put_code %s (%s): %s" % (f["put_code"], f["fuente"], f["ids"]))
        for d in r.get("detalle", []):
            print("manual_self %s coincide_con %s" % (d["manual_self"], d["coincide_con"]))
        return 0 if r["veredicto"] != "NO_MEDIDO" else 1
    return mutacion(args.mutacion, atlas)


if __name__ == "__main__":
    sys.exit(main())

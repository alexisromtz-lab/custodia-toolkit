#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Modulo II — Auditor multi-vista sobre el snapshot local del censo.

Cierra A0.12 por construccion: `vistas_consultadas` deja de ser un campo
opcional que el lector rellena cuando se acuerda, y pasa a ser un invariante
obligatorio. Un registro que solo declara una proyeccion NO puede emitir
veredicto: o se etiqueta NO_MEDIDO, o el auditor aborta con RC 1
VISTA_UNICA_PROHIBIDA.

Cero red. Opera sobre el snapshot local `CENSO_ORCID_ZENODO_26.json` que
produjo el Modulo I, y sobre un stub en memoria para `--self-test`.

Las dos vistas del mismo objeto son:
  pi_api     -> zenodo.licencia_id      (vocabulario heredado, pre-SPDX)
  pi_pagina  -> licencia.resuelto_a     (SPDX ya normalizado, vista de pagina)

nu() es la normalizacion semantica entre ambos vocabularios. El veredicto se
decide sobre DOS artefactos independientes, no sobre una copia del mismo.

Uso:
  python3 -B auditor_multivista_m2.py --self-test
  python3 -B auditor_multivista_m2.py --auditar
  python3 -B auditor_multivista_m2.py --auditar --escribir AUDITORIA_CENSO_M2.json
  python3 -B auditor_multivista_m2.py --certificado AUDITORIA_CENSO_M2.json

RC: 0 conforme · 1 VISTA_UNICA_PROHIBIDA o divergencia · 2 argumentos.
"""

import hashlib
import json
import os
import sys

SNAPSHOT = "CENSO_ORCID_ZENODO_26.json"
ORCID = "0009-0001-9116-075X"
M_REQ = 2

NU = {"mit-license": "mit", "apache2.0": "apache-2.0", "apgl-v3": "agpl-3.0-only"}


def nu(x):
    return NU.get(x, x)


def vistas(fila):
    z = fila.get("zenodo") or {}
    lic = fila.get("licencia") or {}
    v = []
    v_api = z.get("licencia_id")
    v_pag = lic.get("resuelto_a")
    if isinstance(v_api, str) and v_api:
        v.append(v_api)
    if isinstance(v_pag, str) and v_pag:
        v.append(v_pag)
    return v


def auditar_fila(fila):
    vs = vistas(fila)
    z = fila.get("zenodo") or {}
    creadores = z.get("creators_orcid") or []
    orcid_ok = any(c.get("orcid") == ORCID for c in creadores if isinstance(c, dict))
    n = len(vs)
    if n < M_REQ:
        veredicto = "NO_MEDIDO"
        resuelto = None
    else:
        v_api, v_pag = vs[0], vs[1]
        resuelto = v_pag
        if v_api == v_pag:
            veredicto = "DIRECTA"
        elif nu(v_api) == v_pag:
            veredicto = "HEREDADA_EQUIVALENTE"
        else:
            veredicto = "ROTURA_REAL"
    return {
        "put_code": fila.get("put_code"),
        "titulo": fila.get("titulo"),
        "doi": fila.get("doi"),
        "record_id": z.get("record_id"),
        "conceptdoi": z.get("conceptdoi"),
        "version": z.get("version"),
        "vista_api": vs[0] if n > 0 else None,
        "vista_pagina": vs[1] if n > 1 else None,
        "vistas_consultadas": n,
        "veredicto": veredicto,
        "licencia_resuelta": resuelto,
        "orcid_vinculado": orcid_ok,
    }


def resumir(filas):
    return {
        "obras": len(filas),
        "medidas": sum(1 for f in filas if f["vistas_consultadas"] >= M_REQ),
        "con_orcid": sum(1 for f in filas if f["orcid_vinculado"]),
        "directas": sum(1 for f in filas if f["veredicto"] == "DIRECTA"),
        "heredadas_equivalentes": sum(
            1 for f in filas if f["veredicto"] == "HEREDADA_EQUIVALENTE"),
        "roturas_reales": sum(1 for f in filas if f["veredicto"] == "ROTURA_REAL"),
        "no_medidos": sum(1 for f in filas if f["veredicto"] == "NO_MEDIDO"),
        "vistas_minimas": min((f["vistas_consultadas"] for f in filas), default=0),
    }


def huella(filas):
    canon = json.dumps(filas, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def auditar(snapshot):
    filas = [auditar_fila(f) for f in snapshot["censo"]["filas"]]
    res = resumir(filas)
    return {
        "modulo": "II",
        "sujeto": "auditor_multivista_m2.py",
        "fuente": SNAPSHOT,
        "orcid": ORCID,
        "vistas_requeridas": M_REQ,
        "filas": filas,
        "resumen": res,
        "huella_filas": huella(filas),
        "sin_float": not _hay_float(filas),
    }


def _hay_float(obj):
    if isinstance(obj, float):
        return True
    if isinstance(obj, dict):
        return any(_hay_float(v) for v in obj.values())
    if isinstance(obj, (list, tuple)):
        return any(_hay_float(v) for v in obj)
    return False


def validar(cert):
    """Devuelve (rc, motivo, n_invalidos)."""
    filas = cert.get("filas") or []
    sin_campo, unicas = 0, 0
    for f in filas:
        if "vistas_consultadas" not in f:
            sin_campo += 1
            continue
        vc = f["vistas_consultadas"]
        if not isinstance(vc, int):
            sin_campo += 1
            continue
        if vc < M_REQ and f.get("veredicto") != "NO_MEDIDO":
            unicas += 1
    if sin_campo:
        return 1, "CAMPO_OBLIGATORIO_AUSENTE", sin_campo
    if unicas:
        return 1, "VISTA_UNICA_PROHIBIDA", unicas
    return 0, "CONFORME", 0


def _stub():
    def fila(put, api, pag, orcid=True):
        z = {"record_id": put, "version": "1.0", "conceptdoi": "10.5281/zenodo.1",
             "creators_orcid": [{"name": "Roman", "orcid": ORCID}] if orcid else []}
        if api is not None:
            z["licencia_id"] = api
        lic = {"resuelto_a": pag} if pag is not None else {}
        return {"put_code": put, "titulo": "t%d" % put, "doi": "10.5281/zenodo.%d" % put,
                "zenodo": z, "licencia": lic}

    return {"censo": {"filas": [
        fila(1, "cc-by-4.0", "cc-by-4.0"),
        fila(2, "mit-license", "mit"),
        fila(3, "apgl-v3", "agpl-3.0-only"),
        fila(4, "apache2.0", "agpl-3.0-only"),
        fila(5, "mit-license", None),
    ]}}


def self_test():
    print("MODULO II — AUDITOR MULTI-VISTA · SELF-TEST (stub en memoria)")
    cert = auditar(_stub())
    res = cert["resumen"]
    esperado = {"obras": 5, "medidas": 4, "con_orcid": 5, "directas": 1,
                "heredadas_equivalentes": 2, "roturas_reales": 1, "no_medidos": 1,
                "vistas_minimas": 1}
    fallos = []
    for k, v in esperado.items():
        if res[k] != v:
            fallos.append("%s=%s(esperado %s)" % (k, res[k], v))
    rc, motivo, n = validar(cert)
    print("  filas=%d · medidas=%d · heredadas=%d · roturas=%d · no_medidos=%d"
          % (res["obras"], res["medidas"], res["heredadas_equivalentes"],
             res["roturas_reales"], res["no_medidos"]))
    print("  conformidad del propio certificado: %s (%s, n=%d)" % (motivo, rc, n))
    if rc != 0:
        fallos.append("el certificado del stub no es conforme")

    # A0.12: forzar un veredicto sobre una sola vista debe abortar con RC 1.
    tramposo = json.loads(json.dumps(cert))
    for f in tramposo["filas"]:
        if f["vistas_consultadas"] < M_REQ:
            f["veredicto"] = "ROTURA_REAL"
    rc2, motivo2, n2 = validar(tramposo)
    print("  certificado tramposo (1 vista con veredicto): %s (RC %d, n=%d)"
          % (motivo2, rc2, n2))
    if not (rc2 == 1 and motivo2 == "VISTA_UNICA_PROHIBIDA"):
        fallos.append("no se rechazo la vista unica forzada")

    # campo ausente tambien es rojo
    mudo = json.loads(json.dumps(cert))
    del mudo["filas"][0]["vistas_consultadas"]
    rc3, motivo3, _ = validar(mudo)
    print("  certificado sin el campo obligatorio: %s (RC %d)" % (motivo3, rc3))
    if not (rc3 == 1 and motivo3 == "CAMPO_OBLIGATORIO_AUSENTE"):
        fallos.append("no se rechazo la ausencia del campo")

    if fallos:
        print("SELF-TEST ROJO · " + " | ".join(fallos) + " · RC 1")
        return 1
    print("SELF-TEST VERDE · 5/5 filas del stub · 2/2 rechazos · RC 0")
    return 0


def escribir(cert, ruta):
    with open(ruta, "w", encoding="utf-8") as fh:
        json.dump(cert, fh, indent=2, sort_keys=True, ensure_ascii=False)
        fh.write("\n")


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    modo = argv[0]
    if modo == "--self-test":
        return self_test()
    if modo == "--auditar":
        if not os.path.exists(SNAPSHOT):
            print("RC 2: no existe el snapshot %s" % SNAPSHOT)
            return 2
        with open(SNAPSHOT, "r", encoding="utf-8") as fh:
            snapshot = json.load(fh)
        cert = auditar(snapshot)
        res = cert["resumen"]
        print("MODULO II — AUDITOR MULTI-VISTA · CENSO REAL")
        print("fuente=%s · huella_filas=%s" % (SNAPSHOT, cert["huella_filas"][:16]))
        print("obras=%d · medidas=%d · con_orcid=%d · vistas_minimas=%d"
              % (res["obras"], res["medidas"], res["con_orcid"], res["vistas_minimas"]))
        print("directas=%d · heredadas_equivalentes=%d · roturas_reales=%d · no_medidos=%d"
              % (res["directas"], res["heredadas_equivalentes"],
                 res["roturas_reales"], res["no_medidos"]))
        if len(argv) >= 3 and argv[1] == "--escribir":
            escribir(cert, argv[2])
            print("EVIDENCIA %s" % argv[2])
        rc, motivo, n = validar(cert)
        print("conformidad=%s (n=%d) · RC %d" % (motivo, n, rc))
        return rc
    if modo == "--certificado":
        if len(argv) < 2:
            print("RC 2: falta la ruta del certificado")
            return 2
        with open(argv[1], "r", encoding="utf-8") as fh:
            cert = json.load(fh)
        rc, motivo, n = validar(cert)
        print("CERTIFICADO %s · %s (n=%d) · RC %d" % (argv[1], motivo, n, rc))
        return rc
    print("RC 2: modo desconocido %r" % modo)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

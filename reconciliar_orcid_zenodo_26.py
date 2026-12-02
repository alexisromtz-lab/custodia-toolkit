#!/usr/bin/env python3
"""Lector ciego: reconcilia las obras publicas de ORCID contra los registros de Zenodo.

Resuelve el PUNTO CIEGO de A0.12: hasta hoy nadie leia el registro publicado, solo
el repositorio. Este lector solo hace GET publicos y no toca credencial alguna.

    python3 reconciliar_orcid_zenodo_26.py --ejecutar           # mide y escribe evidencia
    python3 reconciliar_orcid_zenodo_26.py --self-test          # stub local, cero red
    python3 reconciliar_orcid_zenodo_26.py                     # dry-run: que pediria

Que mide, por obra: `put-code`, titulo, DOI, `conceptdoi`, si el iD aparece de
verdad en `creators[].orcid` del registro Zenodo, si `metadata.license.id` existe
en el vocabulario de Zenodo, y si la genealogia concepto <-> version cuadra.

Nada se inventa: un registro que no responde, que no es Zenodo o que no trae DOI
se publica `NO_MEDIDO` con la causa, nunca como cero.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.request

ORCID = "0009-0001-9116-075X"
API_ORCID = "https://pub.orcid.org"
API_ZENODO = "https://zenodo.org/api"
WEB_ZENODO = "https://zenodo.org"
TIMEOUT = 20
CABECERAS = {"Accept": "application/json", "User-Agent": "custodia-determinista/1.0"}

# Permite que --self-test sustituya el transporte sin tocar la red.
BASE = {"orcid": API_ORCID, "zenodo": API_ZENODO, "pagina": WEB_ZENODO}
REGISTRO_PETICIONES: list = []


class ErrorRed(Exception):
    pass


def _get(url: str) -> dict:
    REGISTRO_PETICIONES.append(url)
    if not url.startswith("http://127.0.0.1") and not url.startswith("https://"):
        raise ErrorRed(f"esquema no permitido en {url}")
    req = urllib.request.Request(url, headers=CABECERAS, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise ErrorRed(f"HTTP {e.code} en {url}") from e
    except urllib.error.URLError as e:
        raise ErrorRed(f"red: {e.reason} en {url}") from e
    except json.JSONDecodeError as e:
        raise ErrorRed(f"respuesta no JSON en {url}") from e


def _get_texto(url: str) -> str:
    REGISTRO_PETICIONES.append(url)
    req = urllib.request.Request(url, headers={"User-Agent": CABECERAS["User-Agent"]}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raise ErrorRed(f"HTTP {e.code} en {url}") from e
    except urllib.error.URLError as e:
        raise ErrorRed(f"red: {e.reason} en {url}") from e


def obras_orcid() -> list:
    datos = _get(f"{BASE['orcid']}/v3.0/{ORCID}/works")
    obras = []
    for grupo in datos.get("group", []):
        resumen = grupo.get("work-summary") or []
        if not resumen:
            continue
        w = resumen[0]
        doi = ""
        for ext in (w.get("external-ids") or {}).get("external-id", []):
            if (ext.get("external-id-type") or "").lower() == "doi":
                doi = (ext.get("external-id-value") or "").strip()
                break
        obras.append(
            {
                "put_code": w.get("put-code"),
                "titulo": ((w.get("title") or {}).get("title") or {}).get("value", ""),
                "tipo": w.get("type"),
                "anio": ((w.get("publication-date") or {}).get("year") or {}).get("value"),
                "doi": doi,
            }
        )
    return obras


def registro_zenodo(doi: str) -> dict:
    """El sufijo numerico del DOI Zenodo es el id del registro."""
    if not doi.lower().startswith("10.5281/zenodo."):
        return {"estado": "NO_MEDIDO", "causa": f"DOI no Zenodo: {doi or '(vacio)'}"}
    ident = doi.rsplit(".", 1)[-1]
    try:
        reg = _get(f"{BASE['zenodo']}/records/{ident}")
    except ErrorRed as e:
        return {"estado": "NO_MEDIDO", "causa": str(e)}
    meta = reg.get("metadata") or {}
    lic = (meta.get("license") or {}).get("id") or ""
    return {
        "estado": "MEDIDO",
        "record_id": reg.get("id"),
        "conceptdoi": reg.get("conceptdoi") or "",
        "conceptrecid": reg.get("conceptrecid") or "",
        "version": reg.get("metadata", {}).get("version") or "",
        "publicado": reg.get("created", "")[:10],
        "licencia_id": lic,
        "orcid_en_creators": ORCID
        in [ (c.get("orcid") or "") for c in (meta.get("creators") or []) ],
        "creators_orcid": [
            {"name": c.get("name", ""), "orcid": c.get("orcid") or ""}
            for c in (meta.get("creators") or [])
        ],
    }


def licencia_existe(lic_id: str) -> dict:
    """Tres veredictos, porque el vocabulario a secas mentia.

    Medido el 1-dic-2026: 15 de 26 registros declaran ids que `GET
    /api/vocabularies/licenses/<id>` responde 404 —`mit-license`, `apache2.0`,
    `apgl-v3`—, y sin embargo la pagina publica los resuelve a `mit`,
    `apache-2.0` y `agpl-3.0-only`. Son ids HEREDADOS de la era pre-SPDX, no
    roturas: llamarlas «rotas» habria mandado al dueño a corregir 15 metadatos
    ya correctos. El id canonico solo es un defecto cuando ni el vocabulario ni
    la pagina lo resuelven.
    """
    if not lic_id:
        return {"veredicto": "NO_MEDIDO", "causa": "registro sin license.id"}
    try:
        _get(f"{BASE['zenodo']}/vocabularies/licenses/{lic_id}")
        return {"veredicto": "VIGENTE", "resuelto_a": lic_id}
    except ErrorRed:
        pass
    return {"veredicto": "HEREDADO", "resuelto_a": "", "causa": "404 en el vocabulario"}


MUT = ""


def resolver_en_pagina(record_id) -> str:
    """El id SPDX que la propia pagina del registro publica en `rights`."""
    if MUT == "VISTA_UNICA":
        return ""  # falsador: leer solo el vocabulario
    try:
        html = _get_texto(f"{BASE['pagina']}/records/{record_id}")
    except ErrorRed as e:
        return f"NO_MEDIDO:{e}"
    m = re.search(r'"rights":\s*\[\{[^]]*?"id":\s*"([^"]+)"', html, re.S)
    return m.group(1) if m else ""


def reconciliar() -> dict:
    obras = obras_orcid()
    filas = []
    for o in obras:
        reg = (
            registro_zenodo(o["doi"])
            if o["doi"]
            else {"estado": "NO_MEDIDO", "causa": "la obra no declara DOI"}
        )
        lic = {"veredicto": "NO_MEDIDO", "causa": "sin registro"}
        if reg.get("estado") == "MEDIDO":
            lic = licencia_existe(reg["licencia_id"])
            if lic["veredicto"] == "HEREDADO":
                spdx = resolver_en_pagina(reg["record_id"])
                if spdx.startswith("NO_MEDIDO:"):
                    lic = {"veredicto": "NO_MEDIDO", "causa": spdx[len("NO_MEDIDO:") :]}
                elif not spdx:
                    lic = {"veredicto": "ROTA", "causa": "ni vocabulario ni pagina resuelven"}
                elif licencia_existe(spdx)["veredicto"] == "VIGENTE":
                    lic = {"veredicto": "HEREDADO", "resuelto_a": spdx}
                else:
                    lic = {"veredicto": "ROTA", "causa": f"la pagina resuelve a {spdx}, ausente"}
        filas.append({**o, "zenodo": reg, "licencia": lic})
    return {"orcid": ORCID, "obras": len(filas), "filas": filas}



def resumir(censo: dict) -> dict:
    filas = censo["filas"]
    medidos = [f for f in filas if f["zenodo"]["estado"] == "MEDIDO"]
    con_orcid = [f for f in medidos if f["zenodo"]["orcid_en_creators"]]
    rotas = [f for f in medidos if f["licencia"]["veredicto"] == "ROTA"]
    sin_medir = [f for f in filas if f["zenodo"]["estado"] != "MEDIDO"]
    heredadas = [f for f in medidos if f["licencia"]["veredicto"] == "HEREDADO"]
    conceptos = {}
    for f in medidos:
        conceptos.setdefault(f["zenodo"]["conceptdoi"], []).append(f["doi"])
    return {
        "obras_orcid": len(filas),
        "registros_zenodo_medidos": len(medidos),
        "con_orcid_en_creators": len(con_orcid),
        "sin_orcid_en_creators": len(medidos) - len(con_orcid),
        "licencias_rotas": [
            {"doi": f["doi"], "licencia_id": f["zenodo"]["licencia_id"], "causa": f["licencia"].get("causa", "")}
            for f in rotas
        ],
        "licencias_heredadas": [
            {
                "doi": f["doi"],
                "licencia_id": f["zenodo"]["licencia_id"],
                "resuelto_a": f["licencia"].get("resuelto_a", ""),
            }
            for f in heredadas
        ],
        "no_medidos": [{"put_code": f["put_code"], "doi": f["doi"], "causa": f["zenodo"]["causa"]} for f in sin_medir],
        "conceptos": {k: sorted(v) for k, v in conceptos.items()},
        "conceptos_con_varias_versiones": sum(1 for v in conceptos.values() if len(v) > 1),
    }


# --------------------------------------------------------------------------
# Self-test contra stub local
# --------------------------------------------------------------------------
def _stub(servidor):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Manejador(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):  # noqa: N802
            quiere_json = "json" in (self.headers.get("Accept") or "")
            cuerpo = servidor(path=self.path, quiere_json=quiere_json)
            if isinstance(cuerpo, str):
                dato = cuerpo.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(dato)))
                self.end_headers()
                self.wfile.write(dato)
                return
            if cuerpo is None:
                self.send_response(404)
                self.end_headers()
                return
            dato = json.dumps(cuerpo).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(dato)))
            self.end_headers()
            self.wfile.write(dato)

    srv = HTTPServer(("127.0.0.1", 0), Manejador)
    hilo = threading.Thread(target=srv.serve_forever, daemon=True)
    hilo.start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


def self_test() -> int:
    fallos = []

    def exige(cond, msg):
        if not cond:
            fallos.append(msg)

    def datos(path, quiere_json=True):
        if path.endswith("/works"):
            return {
                "group": [
                    {
                        "work-summary": [
                            {
                                "put-code": 1,
                                "type": "software",
                                "publication-date": {"year": {"value": "2026"}},
                                "title": {"title": {"value": "Obra con ORCID"}},
                                "external-ids": {
                                    "external-id": [
                                        {"external-id-type": "doi", "external-id-value": "10.5281/zenodo.111"}
                                    ]
                                },
                            }
                        ]
                    },
                    {
                        "work-summary": [
                            {
                                "put-code": 2,
                                "type": "software",
                                "publication-date": {"year": {"value": "2026"}},
                                "title": {"title": {"value": "Obra con licencia rota"}},
                                "external-ids": {
                                    "external-id": [
                                        {"external-id-type": "doi", "external-id-value": "10.5281/zenodo.222"}
                                    ]
                                },
                            }
                        ]
                    },
                    {
                        "work-summary": [
                            {
                                "put-code": 3,
                                "type": "other",
                                "publication-date": {"year": {"value": "2019"}},
                                "title": {"title": {"value": "Obra ajena"}},
                                "external-ids": {
                                    "external-id": [
                                        {"external-id-type": "doi", "external-id-value": "10.1000/ajena"}
                                    ]
                                },
                            }
                        ]
                    },
                ]
            }
        if path.endswith("/records/111"):
            return {
                "id": 111,
                "conceptdoi": "10.5281/zenodo.110",
                "conceptrecid": "110",
                "created": "2026-11-01T00:00:00Z",
                "metadata": {
                    "version": "0.3.2",
                    "license": {"id": "agpl-3.0-only"},
                    "creators": [{"name": "José", "orcid": ORCID}],
                },
            }
        if path.endswith("/records/222") and not quiere_json:
            # la pagina publica resuelve el id heredado a su SPDX
            return (
                '<script>{"metadata": {"rights": [{"description": {"en": ""}, '
                '"id": "agpl-3.0-only", "props": {"scheme": "spdx"}}]}}</script>'
            )
        if path.endswith("/records/222"):
            return {
                "id": 222,
                "conceptdoi": "10.5281/zenodo.220",
                "conceptrecid": "220",
                "created": "2026-10-01T00:00:00Z",
                "metadata": {
                    "version": "0.1.1",
                    "license": {"id": "apgl-v3"},
                    "creators": [{"name": "José"}],
                },
            }
        if path.endswith("/vocabularies/licenses/agpl-3.0-only"):
            return {"id": "agpl-3.0-only"}
        if "/vocabularies/licenses/apgl-v3" in path or "/vocabularies/licenses/mit-license" in path:
            return None  # 404: id heredado, fuera del vocabulario vigente
        return None

    srv, base = _stub(datos)
    antes = dict(BASE)
    BASE.update(orcid=base, zenodo=base, pagina=base)
    REGISTRO_PETICIONES.clear()
    try:
        censo = reconciliar()
        r = resumir(censo)
        exige(r["obras_orcid"] == 3, f"obras_orcid={r['obras_orcid']} != 3")
        exige(r["registros_zenodo_medidos"] == 2, f"medidos={r['registros_zenodo_medidos']} != 2")
        exige(r["con_orcid_en_creators"] == 1, f"con_orcid={r['con_orcid_en_creators']} != 1")
        exige(r["sin_orcid_en_creators"] == 1, f"sin_orcid={r['sin_orcid_en_creators']} != 1")
        exige(len(r["licencias_rotas"]) == 0, f"rotas={r['licencias_rotas']} (ninguna lo era)")
        exige(len(r["licencias_heredadas"]) == 1, f"heredadas={r['licencias_heredadas']}")
        heredada = r["licencias_heredadas"][0] if r["licencias_heredadas"] else {}
        exige(
            heredada.get("licencia_id") == "apgl-v3",
            f"el id heredado detectado no es apgl-v3: {heredada.get('licencia_id')!r}",
        )
        exige(
            heredada.get("resuelto_a") == "agpl-3.0-only",
            f"alias no resuelto: {heredada.get('resuelto_a')!r}",
        )
        exige(len(r["no_medidos"]) == 1, f"no_medidos={r['no_medidos']}")
        exige("no Zenodo" in r["no_medidos"][0]["causa"], "la causa del no medido no es 'no Zenodo'")
        exige(
            all(
                "/records/" in u or "/vocabularies/" in u or u.endswith("/works")
                for u in REGISTRO_PETICIONES
            ),
            f"peticion inesperada: {REGISTRO_PETICIONES}",
        )
        exige(
            all(u.startswith("http://127.0.0.1") for u in REGISTRO_PETICIONES),
            "el banco intento salir a la red",
        )
    finally:
        BASE.clear()
        BASE.update(antes)
        srv.shutdown()

    if fallos:
        for f in fallos:
            print(f"FALLO | {f}")
        print(f"SELF-TEST | {len(fallos)} fallos")
        return 1
    print(f"SELF-TEST | reconciliador OK · {len(REGISTRO_PETICIONES)} peticiones al stub · cero red")
    return 0


def escribir(censo: dict, resumen: dict) -> int:
    with open("CENSO_ORCID_ZENODO_26.json", "w", encoding="utf-8") as f:
        json.dump({"resumen": resumen, "censo": censo}, f, sort_keys=True, ensure_ascii=False, indent=2)
        f.write("\n")
    lineas = [
        "# Censo ORCID ↔ Zenodo",
        "",
        f"ORCID `{censo['orcid']}` · {resumen['obras_orcid']} obras publicas.",
        "",
        "| medida | valor |",
        "|---|---|",
        f"| obras en ORCID | {resumen['obras_orcid']} |",
        f"| registros Zenodo medidos | {resumen['registros_zenodo_medidos']} |",
        f"| con iD en `creators[].orcid` | {resumen['con_orcid_en_creators']} |",
        f"| sin iD en `creators[].orcid` | {resumen['sin_orcid_en_creators']} |",
        f"| licencias con id vigente | {resumen['registros_zenodo_medidos'] - len(resumen['licencias_heredadas']) - len(resumen['licencias_rotas'])} |",
        f"| licencias con id heredado (resuelven) | {len(resumen['licencias_heredadas'])} |",
        f"| licencias rotas | {len(resumen['licencias_rotas'])} |",
        f"| no medidos | {len(resumen['no_medidos'])} |",
        f"| conceptos con varias versiones | {resumen['conceptos_con_varias_versiones']} |",
        "",
    ]
    if resumen["licencias_heredadas"]:
        alias = {}
        for r in resumen["licencias_heredadas"]:
            alias.setdefault((r["licencia_id"], r["resuelto_a"]), 0)
            alias[(r["licencia_id"], r["resuelto_a"])] += 1
        lineas += [
            "## Ids heredados (fuera del vocabulario, resueltos por la pagina)",
            "",
            "| `metadata.license.id` | resuelve a | registros |",
            "|---|---|---|",
        ]
        for (viejo, nuevo), n in sorted(alias.items()):
            lineas.append(f"| `{viejo}` | `{nuevo}` | {n} |")
        lineas += [
            "",
            "No son roturas: son ids de la era pre-SPDX. `GET /api/vocabularies/licenses/<id>`",
            "les da 404 porque el vocabulario vigente ya no los lista, pero la pagina del",
            "registro los resuelve. Un re-deposito NO debe reenviarlos: manda el id de la",
            "columna derecha.",
            "",
        ]
    lineas += [
        "## Las 26 obras, una por fila",
        "",
        "| DOI | version | publicado | ORCID en creators | license.id | SPDX | veredicto |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in censo["filas"]:
        z, lic = f["zenodo"], f["licencia"]
        if z.get("estado") != "MEDIDO":
            lineas.append(f"| `{f['doi'] or '(sin DOI)'}` | — | — | — | — | — | NO_MEDIDO |")
            continue
        spdx = lic.get("resuelto_a", "")
        lineas.append(
            f"| `{f['doi']}` | {z['version']} | {z['publicado']} | "
            f"{'si' if z['orcid_en_creators'] else '**NO**'} | `{z['licencia_id']}` | "
            f"`{spdx}` | {lic['veredicto']} |"
        )
    lineas.append("")
    if resumen["licencias_rotas"]:
        lineas += ["## Licencias fuera del vocabulario", ""]
        for r in resumen["licencias_rotas"]:
            lineas.append(f"- `{r['doi']}` → `{r['licencia_id']}` (no resuelve en /api/vocabularies)")
        lineas.append("")
    if resumen["no_medidos"]:
        lineas += ["## No medidos", ""]
        for r in resumen["no_medidos"]:
            lineas.append(f"- put-code `{r['put_code']}` · `{r['doi']}` → {r['causa']}")
        lineas.append("")
    with open("CENSO_ORCID_ZENODO_26.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lineas))
    print(
        f"CENSO | {resumen['obras_orcid']} obras · {resumen['registros_zenodo_medidos']} medidos · "
        f"{resumen['con_orcid_en_creators']} con ORCID · "
        f"{len(resumen['licencias_heredadas'])} ids heredados · "
        f"{len(resumen['licencias_rotas'])} rotas · "
        f"{len(resumen['no_medidos'])} no medidos"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Reconcilia ORCID contra Zenodo (solo GET)")
    ap.add_argument("--ejecutar", action="store_true", help="toca la red (sin esto solo cuenta)")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--json", action="store_true", help="imprime el censo y no escribe archivos")
    ap.add_argument(
        "--mutacion",
        default="",
        choices=["", "VISTA_UNICA"],
        help="inyecta un defecto aislado y exige RC 1 (falsador de la doble vista)",
    )
    args = ap.parse_args()
    global MUT
    MUT = args.mutacion
    if args.self_test:
        return self_test()
    if not args.ejecutar:
        print(f"DRY-RUN | pediria {BASE['orcid']}/v3.0/{ORCID}/works, un registro por DOI y la pagina del registro si el id es heredado")
        print("RESULTADO | falta --ejecutar para tocar la red (nada se ha pedido)")
        return 0
    REGISTRO_PETICIONES.clear()
    censo = reconciliar()
    resumen = resumir(censo)
    if args.json:
        print(json.dumps({"resumen": resumen}, sort_keys=True, ensure_ascii=False, indent=2))
        return 0
    return escribir(censo, resumen)


if __name__ == "__main__":
    sys.exit(main())

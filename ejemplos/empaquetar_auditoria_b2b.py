#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Empaqueta una cartera de sujetos en un paquete B2B verificable.

Produce, en el directorio de salida:

  recibo_unificado.json      agregado canonico de los sujetos medidos
  recibo_compuesto.json      composicion `recibo-dag/1` de la cartera
  verificar_recibo_autonomo.py  verificador sin dependencias ni red
  DICTAMEN_B2B.md            dictamen ejecutivo legible
  MANIFIESTO_SHA256.txt      integridad de los cuatro ficheros anteriores

El orden de los sujetos es canonico (por etiqueta), no el de entrada. El
paquete es determinista byte a byte para el mismo conjunto de sujetos, el
mismo arbol de cada uno y la misma fecha de emision.

Solo biblioteca estandar. Los sujetos se leen en modo estricto de lectura.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import plantilla_verificar_recibo_b2b as verificador
import recibo_unificado_custodia as unificado

ESQUEMA = "recibo-compuesto-cartera-v1"
FORMATO = "recibo-dag/1"
NODO = "cartera"
FICHEROS = ("DICTAMEN_B2B.md", "MANIFIESTO_SHA256.txt",
            "recibo_compuesto.json", "recibo_unificado.json",
            "verificar_recibo_autonomo.py")
ENTREGADOS = tuple(f for f in FICHEROS if f != "MANIFIESTO_SHA256.txt")
ARISTAS = ("D", "A", "K")


def _sha(datos: bytes) -> str:
    return hashlib.sha256(datos).hexdigest()


def _canon(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _linea(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False) + "\n"


def _etiquetas(mediciones: list[dict]) -> list[str]:
    """Etiqueta estable por sujeto; desambigua basenames repetidos."""
    base = [Path(m["raiz"]).name for m in mediciones]
    etiquetas = []
    for m, nombre in zip(mediciones, base):
        if base.count(nombre) > 1:
            etiquetas.append(f"{nombre}@{(m['commit'] or '-')[:12]}")
        else:
            etiquetas.append(nombre)
    vistos: dict[str, int] = {}
    finales = []
    for etiqueta in etiquetas:
        if etiqueta in vistos:
            vistos[etiqueta] += 1
            finales.append(f"{etiqueta}~{vistos[etiqueta]}")
        else:
            vistos[etiqueta] = 0
            finales.append(etiqueta)
    return finales


def _peor(fronteras: list[str]) -> str:
    return max(fronteras, key=verificador.R.index) if fronteras else "intacta"


def componer(r: dict, mediciones: list[dict], etiquetas: list[str]) -> dict:
    """Compone la cartera en el formato `recibo-dag/1` de protocol-core."""
    ramas = []
    for m, etiqueta in zip(mediciones, etiquetas):
        rec = unificado.recibo(unificado.agregar([m]))
        ramas.append({"etiqueta": etiqueta,
                      "frontera": verificador.F[m["rc"]],
                      "recibo": rec})
    salida = {"frontera": verificador.F[r["rc"]],
              "recibo": unificado.recibo(r)}
    conservado = all(x["frontera"] == "intacta" for x in ramas)
    fronteras = [x["frontera"] for x in ramas] + [salida["frontera"]]
    compuesto = {
        "esquema": ESQUEMA,
        "formato": FORMATO,
        "nodo": NODO,
        "ramas": ramas,
        "pagina": [{"ruta": x["etiqueta"],
                    "digest": x["recibo"]["digesto"]["sha256"],
                    "motivo": x["recibo"]["dictamen"]} for x in ramas],
        "salida": salida,
        "no_soportadas": [x["etiqueta"] for x in ramas
                          if x["frontera"] != "intacta"],
        "tramos_no_soportados": [
            f"{x['etiqueta']} | frontera:{x['frontera']}"
            f" + dictamen:{x['recibo']['dictamen']}"
            for x in ramas if x["frontera"] != "intacta"],
        "conservado": conservado,
        "sostiene": conservado and salida["frontera"] == "intacta",
        "veredicto": _peor(fronteras),
        "conteo": r["conteo"],
        "dictamen": r["dictamen"],
        "rc": r["rc"],
        "metadatos": {f"cartera->{x['etiqueta']}": NODO for x in ramas},
        "limite": verificador.L,
    }
    cuerpo = {k: v for k, v in compuesto.items()
              if k not in ("digest_dag", "limite")}
    compuesto["digest_dag"] = _sha(_canon(cuerpo))
    return compuesto


def _fila(m: dict, etiqueta: str) -> str:
    aristas = " · ".join(
        f"{a}={m['aristas'][a]['rc']}" if m["aristas"][a]["aplica"] else f"{a}=—"
        for a in ARISTAS)
    return (f"| `{etiqueta}` | `{(m['commit'] or '-')[:12]}` | {m['sucias']} | "
            f"{aristas} | **{m['dictamen']}** |")


def dictamen_md(r: dict, rec: dict, comp: dict, etiquetas: list[str],
                fecha: str, alcance: str | None) -> str:
    lineas = [
        "# Dictamen B2B · Cartera de Custodia",
        "",
        f"**Fecha de emisión:** {fecha}",
        "",
        f"**Veredicto de la cartera: `{r['dictamen']}`** (rc {r['rc']}). "
        f"{r['conteo']['APTO']} APTO · {r['conteo']['NO_APTO']} NO_APTO · "
        f"{r['conteo']['INDETERMINADO']} INDETERMINADO.",
        "",
        "Cada sujeto se mide con tres instrumentos independientes: `D` mide",
        "deriva declarativa (scripts, entorno, anclas), `A` mide atestación Lean",
        "y `K` mide conservación algebraica. Una arista que el sujeto no declara",
        "se marca `—` y queda fuera de alcance: no se suspende a quien no",
        "presentó ese examen. `NO_APTO` exige una divergencia medida;",
        "`INDETERMINADO` es la negativa a aprobar sin medir.",
        "",
    ]
    if alcance:
        lineas += ["**Alcance declarado.** " + alcance, ""]
    lineas += [
        "## Cartera",
        "",
        "| sujeto | commit | sucias | aristas (rc) | dictamen |",
        "| --- | --- | ---: | --- | --- |",
    ]
    lineas += [_fila(m, e) for m, e in zip(r["sujetos"], etiquetas)]
    lineas.append("")
    for m, etiqueta in zip(r["sujetos"], etiquetas):
        lineas += [f"## `{etiqueta}`", ""]
        lineas.append(f"- raíz: `{m['raiz']}`")
        lineas.append(f"- commit `{m['commit']}` · árbol `{m['arbol']}`")
        lineas.append(f"- sucias `{m['sucias']}` · h16 `{m['h16']}` · "
                      f"materia `{m['materia']}`" +
                      (" · **nada que medir**" if m["materia_vacia"] else ""))
        if m["sujeto_sucio"]:
            lineas.append("- **el sujeto tiene cambios sin commitear**: la "
                          "medición es del árbol de trabajo, no del commit")
        ident = m["identidad"]
        lineas.append(f"- identidad: {'cierra' if ident['cierra'] else 'NO cierra'}"
                      f" ({len(ident['discrepancias'])} discrepancia(s))")
        for a in ARISTAS:
            ar = m["aristas"][a]
            if not ar["aplica"]:
                lineas.append(f"- **{a}** {ar['nombre']}: fuera de alcance — "
                              f"{ar['motivo_no_aplica']}")
            else:
                lineas.append(f"- **{a}** {ar['nombre']}: rc {ar['rc']} · "
                              f"críticos {ar['criticos']} · no medidos "
                              f"{ar['no_medidos']} · digesto "
                              f"`{ar['digesto'][:16]}`")
        lineas.append(f"- **dictamen: `{m['dictamen']}`** (rc {m['rc']})")
        lineas.append("")
        if m.get("hallazgos"):
            lineas.append("**Hallazgos**")
            lineas.append("")
            lineas += [f"- {h}" for h in m["hallazgos"]]
            lineas.append("")
        else:
            lineas += ["Sin hallazgos críticos en las aristas medidas.", ""]
    lineas += [
        "## Composición de la cartera",
        "",
        f"- esquema `{comp['esquema']}` · formato `{comp['formato']}` · "
        f"nodo `{comp['nodo']}`",
        f"- conservado: `{str(comp['conservado']).lower()}` · "
        f"sostiene: `{str(comp['sostiene']).lower()}` · "
        f"veredicto: `{comp['veredicto']}`",
        f"- ramas: {len(comp['ramas'])} · no soportadas: "
        f"{len(comp['no_soportadas'])}",
        f"- digesto del recibo unificado: `{rec['digesto']['sha256']}`",
        f"- digesto del recibo compuesto: `{comp['digest_dag']}`",
        "",
        "## Verificación independiente",
        "",
        "El paquete se verifica sin instalar nada y sin red:",
        "",
        "```sh",
        "python3 verificar_recibo_autonomo.py .",
        "python3 verificar_recibo_autonomo.py . --self-test",
        "```",
        "",
        "El verificador recalcula todos los digestos, las leyes de agregación,",
        "la conservación de la composición y el manifiesto. El segundo comando",
        "muta cada byte de cada fichero entregado y exige que toda mutación sea",
        "detectada. Códigos: `0` APTO, `1` NO_APTO, `2` INDETERMINADO, `3` el",
        "paquete no cierra.",
        "",
        "## Límites",
        "",
        "El paquete compone recibos ya medidos: no vuelve a medir los sujetos ni",
        "prueba que su contenido sea correcto. Certifica que lo declarado y lo",
        "medido no se contradicen en las aristas cubiertas y nombra las que",
        "quedaron fuera. Los sujetos externos se leyeron en modo estricto de",
        "solo lectura.",
        "",
    ]
    return "\n".join(lineas)


def _manifiesto(contenidos: dict[str, bytes]) -> bytes:
    lineas = [f"{_sha(contenidos[n])}  {n}" for n in sorted(ENTREGADOS)]
    return ("\n".join(lineas) + "\n").encode("utf-8")


def empaquetar(sujetos: list[Path], odbs: list[Path], salida: Path,
               fecha: str, alcance: str | None = None) -> dict:
    if not sujetos:
        raise ValueError("se requiere al menos un sujeto")
    mediciones = [unificado.medir(ruta, odbs) for ruta in sujetos]
    etiquetas = _etiquetas(mediciones)
    orden = sorted(zip(etiquetas, mediciones), key=lambda x: x[0])
    etiquetas = [e for e, _ in orden]
    mediciones = [m for _, m in orden]
    r = unificado.agregar(mediciones)
    rec = unificado.recibo(r)
    comp = componer(r, mediciones, etiquetas)

    plantilla = Path(__file__).with_name("plantilla_verificar_recibo_b2b.py")
    verificador_txt = plantilla.read_text(encoding="utf-8")
    if not verificador_txt.endswith("\n"):
        verificador_txt += "\n"
    md = dictamen_md(r, rec, comp, etiquetas, fecha, alcance)
    contenidos = {
        "DICTAMEN_B2B.md": md.encode("utf-8"),
        "recibo_compuesto.json": _linea(comp).encode("utf-8"),
        "recibo_unificado.json": _linea(rec).encode("utf-8"),
        "verificar_recibo_autonomo.py": verificador_txt.encode("utf-8"),
    }
    contenidos["MANIFIESTO_SHA256.txt"] = _manifiesto(contenidos)

    salida.mkdir(parents=True, exist_ok=True)
    for nombre in FICHEROS:
        (salida / nombre).write_bytes(contenidos[nombre])
    return {"r": r, "rec": rec, "comp": comp, "etiquetas": etiquetas,
            "contenidos": contenidos}


def _git_init(base: Path) -> None:
    for args in (["init", "-q"], ["config", "user.email", "t@t"],
                 ["config", "user.name", "t"]):
        subprocess.run(["git", "-C", str(base), *args], capture_output=True)
    subprocess.run(["git", "-C", str(base), "add", "-A"], capture_output=True)
    subprocess.run(["git", "-C", str(base), "commit", "-qm", "fixture"],
                   capture_output=True)


def _preparar(base: Path, tipo: str) -> None:
    if tipo == "apto":
        unificado._fixture(base)
    elif tipo == "no_apto":
        unificado._fixture(base, "deriva")
    else:
        unificado._vacio(base)
    _git_init(base)


def _verificar(paquete: Path) -> subprocess.CompletedProcess:
    script = paquete / "verificar_recibo_autonomo.py"
    return subprocess.run([sys.executable, "-B", str(script), str(paquete)],
                          capture_output=True, text=True)


def _self_test() -> int:
    casos: list[tuple[str, bool, str]] = []
    raiz = Path(tempfile.mkdtemp(prefix="b2b-pack-"))
    try:
        sujetos = {}
        for tipo in ("apto", "no_apto", "indeterminado"):
            base = raiz / ("sujeto-" + tipo)
            base.mkdir()
            _preparar(base, tipo)
            sujetos[tipo] = base

        salida = raiz / "paquete"
        res = empaquetar([sujetos["apto"], sujetos["no_apto"],
                          sujetos["indeterminado"]], [], salida, "2026-12-03")
        res_tres = res
        casos.append(("tres_sujetos_rc", res["r"]["rc"] == 1,
                      f"rc={res['r']['rc']} dictamen={res['r']['dictamen']}"))
        casos.append(("composicion", res["comp"]["rc"] == 1
                      and res["comp"]["veredicto"] == "divergente"
                      and not res["comp"]["sostiene"],
                      f"veredicto={res['comp']['veredicto']}"))

        corrida = _verificar(salida)
        casos.append(("verificador_normal", corrida.returncode == 1,
                      f"rc={corrida.returncode}"))
        corrida = subprocess.run(
            [sys.executable, "-B", str(salida / "verificar_recibo_autonomo.py"),
             str(salida), "--self-test"], capture_output=True, text=True)
        casos.append(("verificador_mutaciones", corrida.returncode == 0,
                      corrida.stdout.strip().splitlines()[-1]
                      if corrida.stdout.strip() else corrida.stderr.strip()))

        # Orden canonico: la misma cartera en orden inverso da el mismo paquete.
        salida2 = raiz / "paquete-inverso"
        empaquetar([sujetos["indeterminado"], sujetos["no_apto"],
                    sujetos["apto"]], [], salida2, "2026-12-03")
        iguales = all((salida / n).read_bytes() == (salida2 / n).read_bytes()
                      for n in FICHEROS)
        casos.append(("orden_independiente", iguales,
                      "byte a byte" if iguales else "difiere"))

        # Propagacion: NO_APTO domina; sin NO_APTO, INDETERMINADO; si no, APTO.
        for nombre, tipos, esperado in (
                ("solo_apto", ["apto"], 0),
                ("apto_mas_indeterminado", ["apto", "indeterminado"], 2),
                ("apto_mas_no_apto", ["apto", "no_apto"], 1)):
            destino = raiz / ("paquete-" + nombre)
            res = empaquetar([sujetos[t] for t in tipos], [], destino, "2026-12-03")
            casos.append(("propaga_" + nombre, res["r"]["rc"] == esperado,
                          f"rc={res['r']['rc']} esperado={esperado}"))

        # A/K ausentes son no_aplica explicito, no un falso NO_APTO.
        m = next(s for s in res_tres["r"]["sujetos"]
                 if Path(s["raiz"]).name == "sujeto-indeterminado")
        casos.append(("no_aplica_explicito",
                      m["aristas"]["A"]["aplica"] is False
                      and bool(m["aristas"]["A"]["motivo_no_aplica"])
                      and m["aristas"]["K"]["aplica"] is False,
                      "A/K fuera de alcance"))

        # Una mutacion de un byte en un recibo debe romper el paquete.
        roto = raiz / "paquete-roto"
        shutil.copytree(salida, roto)
        datos = bytearray((roto / "recibo_unificado.json").read_bytes())
        datos[len(datos) // 2] ^= 0xFF
        (roto / "recibo_unificado.json").write_bytes(datos)
        casos.append(("detecta_mutacion", _verificar(roto).returncode == 3,
                      "rc=3" if _verificar(roto).returncode == 3 else "no detecta"))
    finally:
        shutil.rmtree(raiz, ignore_errors=True)

    for nombre, ok, detalle in casos:
        print(f"  {'OK ' if ok else 'FALLO'} {nombre:<26} {detalle}")
    total = sum(1 for _, ok, _ in casos if ok)
    print(f"SELF-TEST {'OK' if total == len(casos) else 'FALLO'} · "
          f"empaquetar_b2b · {total}/{len(casos)} casos")
    return 0 if total == len(casos) else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--sujeto", action="append", default=[], metavar="RUTA",
                   help="repositorio sujeto (repetible, solo lectura)")
    p.add_argument("--odb", action="append", default=[], metavar="RUTA",
                   help="ODB externo visible para D3 (repetible)")
    p.add_argument("--salida", metavar="DIR", default=None,
                   help="directorio del paquete")
    p.add_argument("--fecha", default="2026-12-03",
                   help="fecha de emision del dictamen (por defecto 2026-12-03)")
    p.add_argument("--alcance", default=None,
                   help="nota de alcance para el dictamen")
    p.add_argument("--self-test", action="store_true", help="canarios sinteticos")
    args = p.parse_args(argv)

    if args.self_test:
        return _self_test()
    if not args.sujeto or not args.salida:
        p.error("--sujeto y --salida son obligatorios salvo con --self-test")

    sujetos = []
    for crudo in args.sujeto:
        ruta = Path(crudo).expanduser().resolve()
        if not ruta.is_dir():
            print(f"SUJETO ILEGIBLE: {ruta} no es un directorio", file=sys.stderr)
            return 3
        sujetos.append(ruta)
    odbs = [Path(o).expanduser().resolve() for o in args.odb]
    try:
        res = empaquetar(sujetos, odbs, Path(args.salida).expanduser(),
                         args.fecha, args.alcance)
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    r = res["r"]
    print(f"PAQUETE {Path(args.salida).resolve()}")
    print(f"  sujetos={len(r['sujetos'])} APTO={r['conteo']['APTO']} "
          f"NO_APTO={r['conteo']['NO_APTO']} "
          f"INDETERMINADO={r['conteo']['INDETERMINADO']}")
    print(f"  veredicto={r['dictamen']} rc={r['rc']} "
          f"digesto={res['rec']['digesto']['sha256'][:16]}")
    return r["rc"]


if __name__ == "__main__":
    sys.exit(main())

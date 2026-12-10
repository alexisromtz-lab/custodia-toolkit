#!/usr/bin/env python3
"""Verificador autonomo del dictamen por caso de la compuerta R1CS BN254.

Dos modos, ambos sin red, sin reloj y sin coma flotante:

    python3 -B verificar_dictamen.py --self-test
    python3 -B verificar_dictamen.py dictamen.json [otro.json ...]

``--self-test`` comprueba los cinco dictamenes medidos que viven en
``dictamenes/``: sello SHA-256 fijado, serializacion canonica byte a byte,
conjunto exacto de claves, invariantes del dictamen y tabla de regresion.
Devuelve RC 0 solo si todo cuadra; cualquier desvio devuelve RC 1.

El modo con rutas verifica la forma del dictamen y, si esta en el corpus
fijado, tambien su sello. No reejecuta el motor: probar que el veredicto es
cierto exige correr el motor sobre el ``.r1cs`` original. Aqui se prueba que
el recibo que se envia es exactamente el que se midio.

Serializacion canonica, identica a ``src/auditoria_fp/recibo.py`` del motor
(``27eb3ab``)::

    json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\\n"
    codificado en UTF-8

El SHA-256 del fichero se calcula sobre esos bytes. El motor sella ademas el
cuerpo sin la clave ``sha256``; el dictamen por caso de esta compuerta no
lleva esa clave y se sella por bytes de fichero.
"""

import hashlib
import json
import os
import sys

RAIZ = os.path.dirname(os.path.abspath(__file__))
DIR_DICTAMENES = os.path.join(RAIZ, "dictamenes")

#: Campo escalar BN254.
P_BN254 = 21888242871839275222246405745257275088548364400416034343698204186575808495617

#: Esquema propuesto para v1. Los cinco dictamenes medidos aun no lo
#: declaran; se documenta en ESQUEMA_RECIBO_V1.md y no se reescribe el
#: artefacto medido.
ESQUEMA_PROPUESTO = "compuerta-r1cs-bn254/dictamen-v1"

#: Mapa de dictamen a codigo de salida del motor.
RC = {
    "vulnerable_forjable": 2,
    "seguro_unico": 0,
    "no_decidido": 3,
}

#: Las 29 claves del dictamen por caso, ni una mas ni una menos.
CLAVES = frozenset((
    "ambiguedad_de_salida",
    "asignaciones_publicas",
    "clasificacion",
    "dimension_krull",
    "estado",
    "estructura_snf",
    "forjado_reparsea",
    "forjado_satisface_r1cs",
    "jacobiano_rango",
    "m_out_univariado",
    "metodo",
    "motivo",
    "multiplicidad",
    "n_constraints",
    "n_wires",
    "nombre_salida",
    "num_testigos_forjados",
    "num_valores_salida",
    "p",
    "r1cs_sha256",
    "restantes",
    "seguro",
    "testigo_forjado",
    "testigo_original_valido",
    "valores_salida",
    "var_salida",
    "variables_publicas",
    "via",
    "wtns_forjado_sha256",
))

#: Sellos medidos de los cinco casos. Un byte distinto los rompe.
SELLOS = {
    "cadena_afin600_bn254.json":
        "8841934952ccab92df0a32d72bb043f95e76cd51d7813b8ba9c84d31c4e35178",
    "less_than3_blindado_bn254.json":
        "b3ca55b110726ea5882e35357707f4a2321b42c64680f25dc7bece86bf27791f",
    "less_than3_vulnerable_bn254.json":
        "f2549ee13ab0af60872e8dfde6b8b81d6474a148661c3babf57c0e15cc86ecf9",
    "num2bits3_blindado_bn254.json":
        "2d82a1ba157886469ffea06a952e88424914e92bab3ed0093ca79ffc599a6b5f",
    "num2bits3_vulnerable_bn254.json":
        "bf9e2555e3fd75ffdcb8afce4198f20e60ad082ee959262d9ef827b6b0de2986",
}

#: Tabla de regresion: lo medido, no lo esperado a ojo.
ESPERADO = {
    "cadena_afin600_bn254.json": {
        "clasificacion": "vulnerable_forjable", "via": "afin",
        "dimension_krull": 1, "jacobiano_rango": 599,
        "dof": None, "n_wires": 601, "n_constraints": 599,
        "nombre_salida": "main.out", "var_salida": 1,
    },
    "less_than3_blindado_bn254.json": {
        "clasificacion": "seguro_unico", "via": "algebraico",
        "dimension_krull": 0, "jacobiano_rango": 5,
        "dof": 0, "n_wires": 8, "n_constraints": 6,
        "nombre_salida": "main.out", "var_salida": 1,
    },
    "less_than3_vulnerable_bn254.json": {
        "clasificacion": "vulnerable_forjable", "via": "afin",
        "dimension_krull": 3, "jacobiano_rango": 2,
        "dof": 3, "n_wires": 8, "n_constraints": 2,
        "nombre_salida": "main.out", "var_salida": 1,
    },
    "num2bits3_blindado_bn254.json": {
        "clasificacion": "seguro_unico", "via": "algebraico",
        "dimension_krull": 0, "jacobiano_rango": 3,
        "dof": 0, "n_wires": 5, "n_constraints": 4,
        "nombre_salida": "main.bits[0]", "var_salida": 2,
    },
    "num2bits3_vulnerable_bn254.json": {
        "clasificacion": "vulnerable_forjable", "via": "afin",
        "dimension_krull": 2, "jacobiano_rango": 1,
        "dof": 2, "n_wires": 5, "n_constraints": 1,
        "nombre_salida": "main.bits[0]", "var_salida": 2,
    },
}

#: Prefijos de ruta absoluta que no deben aparecer en un artefacto B2B.
#: Se construyen por concatenacion para que este fichero no contenga el
#: literal que persigue la propia guarda.
FUGAS = tuple("/" + resto for resto in (
    "Users/", "home/", "private/", "var/", "tmp/")) + ("C:" + "\\",)


def json_canonico(obj):
    """Misma receta que el motor: indent 2, claves ordenadas, UTF-8."""
    return json.dumps(obj, indent=2, sort_keys=True,
                      ensure_ascii=False) + "\n"


def sha256_bytes(datos):
    return hashlib.sha256(datos).hexdigest()


def _es_entero(valor):
    return isinstance(valor, int) and not isinstance(valor, bool)


def _recorrer(obj, ruta="dictamen"):
    """Genera ``(ruta, valor)`` para cada hoja del arbol."""
    yield ruta, obj
    if isinstance(obj, dict):
        for clave in sorted(obj):
            for par in _recorrer(obj[clave], "%s.%s" % (ruta, clave)):
                yield par
    elif isinstance(obj, list):
        for indice, valor in enumerate(obj):
            for par in _recorrer(valor, "%s[%d]" % (ruta, indice)):
                yield par


def problemas_dictamen(obj, crudo=None):
    """Invariantes del dictamen. Devuelve la lista de fallos."""
    fallos = []

    def fallo(texto):
        fallos.append(texto)

    if crudo is not None:
        reconstruido = json_canonico(obj).encode("utf-8")
        if reconstruido != crudo:
            fallo("no es JSON canonico byte a byte")

    if set(obj) != CLAVES:
        fallo("claves fuera del esquema: %s"
              % sorted(set(obj) ^ CLAVES))

    # Sin coma flotante en ningun punto del arbol.
    for ruta, valor in _recorrer(obj):
        if isinstance(valor, float):
            fallo("%s: hay coma flotante" % ruta)
        if isinstance(valor, str):
            for prefijo in FUGAS:
                if prefijo in valor:
                    fallo("%s: ruta absoluta (%s)" % (ruta, prefijo))

    clasificacion = obj.get("clasificacion")
    if clasificacion not in RC:
        fallo("clasificacion desconocida: %r" % (clasificacion,))
        return fallos

    if obj.get("p") != P_BN254:
        fallo("p no es el campo escalar BN254")
    if obj.get("estado") not in ("decidido", "no_decidido"):
        fallo("estado invalido: %r" % (obj.get("estado"),))
    if not isinstance(obj.get("metodo"), str) or not obj["metodo"]:
        fallo("metodo vacio")

    n_wires = obj.get("n_wires")
    if not _es_entero(n_wires) or n_wires < 1:
        fallo("n_wires invalido")
        return fallos
    n_constraints = obj.get("n_constraints")
    if not _es_entero(n_constraints) or n_constraints < 1:
        fallo("n_constraints invalido")

    publicas = obj.get("variables_publicas")
    restantes = obj.get("restantes")
    if not isinstance(publicas, list) or not all(
            _es_entero(v) and 0 <= v < n_wires for v in publicas):
        fallo("variables_publicas invalidas")
    if not isinstance(restantes, list) or not all(
            _es_entero(v) and 0 <= v < n_wires for v in restantes):
        fallo("restantes invalidas")
    if isinstance(publicas, list) and isinstance(restantes, list):
        if len(restantes) + len(publicas) + 1 != n_wires:
            fallo("particion incompleta: 1 + %d publicas + %d restantes != %d"
                  % (len(publicas), len(restantes), n_wires))
        if len(set(publicas) | set(restantes)) != len(publicas) + len(restantes):
            fallo("publicas y restantes se solapan")

    var_salida = obj.get("var_salida")
    if not _es_entero(var_salida) or not 0 <= var_salida < n_wires:
        fallo("var_salida fuera de rango")

    asignaciones = obj.get("asignaciones_publicas")
    if not isinstance(asignaciones, list) or not asignaciones:
        fallo("asignaciones_publicas vacia")
    else:
        cables = set()
        for entrada in asignaciones:
            if not isinstance(entrada, list) or len(entrada) != 2 \
                    or not all(_es_entero(v) for v in entrada):
                fallo("asignacion publica mal formada")
                break
            cable, valor = entrada
            if not 0 <= cable < n_wires:
                fallo("asignacion con cable fuera de rango")
            if not 0 <= valor < P_BN254:
                fallo("asignacion con valor fuera de F_p")
            cables.add(cable)
        else:
            esperados = {0} | set(publicas or [])
            if cables != esperados:
                fallo("asignaciones_publicas no cubre {0} + publicas")

    if not isinstance(obj.get("seguro"), bool):
        fallo("seguro no es booleano")
    elif obj["seguro"] != (clasificacion == "seguro_unico"):
        fallo("seguro no coincide con la clasificacion")

    if not _es_entero(obj.get("multiplicidad")) or obj["multiplicidad"] < 1:
        fallo("multiplicidad invalida")

    for campo in ("r1cs_sha256", "wtns_forjado_sha256"):
        valor = obj.get(campo)
        if valor is not None and (
                not isinstance(valor, str) or len(valor) != 64
                or any(c not in "0123456789abcdef" for c in valor)):
            fallo("%s no es un SHA-256 en hex" % campo)

    snf = obj.get("estructura_snf")
    if snf is not None:
        if not isinstance(snf, dict):
            fallo("estructura_snf no es objeto ni null")
        else:
            filas = snf.get("filas")
            columnas = snf.get("columnas")
            rango = snf.get("rango_entero")
            dof = snf.get("dof_continuos")
            if not all(_es_entero(v) for v in (filas, columnas, rango, dof)):
                fallo("estructura_snf con enteros invalidos")
            else:
                if not 0 <= rango <= min(filas, columnas):
                    fallo("rango_entero fuera de la matriz")
                if columnas - rango != dof:
                    fallo("columnas - rango_entero != dof_continuos")
                if filas * columnas > 250000:
                    fallo("perfil denso por encima del limite, deberia omitirse")
            if not isinstance(snf.get("saturado"), bool):
                fallo("saturado no es booleano")
            factores = snf.get("factores_invariantes")
            if not isinstance(factores, list) or not all(
                    _es_entero(f) and f >= 1 for f in factores):
                fallo("factores_invariantes invalidos")
            elif _es_entero(snf.get("rango_entero")) and \
                    len(factores) != snf["rango_entero"]:
                fallo("factores_invariantes no llena el rango")
            if not isinstance(snf.get("torsion"), list):
                fallo("torsion no es lista")
            if not _es_entero(snf.get("indice_latticola")) or \
                    snf["indice_latticola"] < 1:
                fallo("indice_latticola invalido")
    elif clasificacion != "vulnerable_forjable":
        fallo("sin estructura_snf fuera de la clase forjable")

    jacobiano = obj.get("jacobiano_rango")
    if not _es_entero(jacobiano) or jacobiano < 0:
        fallo("jacobiano_rango invalido")

    via = obj.get("via")
    if via not in ("afin", "algebraico"):
        fallo("via desconocida: %r" % (via,))
    m_out = obj.get("m_out_univariado")
    if not isinstance(m_out, list) or not all(
            _es_entero(v) and 0 <= v < P_BN254 for v in m_out):
        fallo("m_out_univariado invalido")
    elif via == "afin" and m_out:
        fallo("via afin con eliminacion univariada")

    if not _es_entero(obj.get("dimension_krull")) or obj["dimension_krull"] < 0:
        fallo("dimension_krull invalida")

    n_valores = obj.get("num_valores_salida")
    if not _es_entero(n_valores) or not 1 <= n_valores <= P_BN254:
        fallo("num_valores_salida fuera de rango")

    if clasificacion == "vulnerable_forjable":
        if obj.get("ambiguedad_de_salida") is not True:
            fallo("forjable sin ambiguedad_de_salida")
        if obj.get("forjado_reparsea") is not True:
            fallo("forjable cuyo testigo no reparsea")
        if obj.get("forjado_satisface_r1cs") is not True:
            fallo("forjable cuyo testigo no satisface el sistema")
        if obj.get("testigo_original_valido") is not True:
            fallo("forjable sin testigo original valido")
        if obj.get("num_valores_salida") != P_BN254:
            fallo("forjable con fiber finita")
        if obj.get("valores_salida") is not None:
            fallo("forjable con valores_salida no nulos")
        if not _es_entero(obj.get("num_testigos_forjados")) \
                or obj["num_testigos_forjados"] < 1:
            fallo("forjable sin testigos construidos")
        testigo = obj.get("testigo_forjado")
        if not isinstance(testigo, list) or len(testigo) != n_wires:
            fallo("testigo_forjado no cubre los cables")
        elif not all(_es_entero(v) and 0 <= v < P_BN254 for v in testigo):
            fallo("testigo_forjado fuera de F_p")
        if obj.get("motivo") is not None:
            fallo("forjable con motivo de abstencion")
    elif clasificacion == "seguro_unico":
        if obj.get("ambiguedad_de_salida") is not False:
            fallo("seguro con ambiguedad_de_salida")
        if obj.get("num_valores_salida") != 1:
            fallo("seguro con mas de un valor de salida")
        valores = obj.get("valores_salida")
        if not isinstance(valores, list) or len(valores) != 1:
            fallo("seguro sin un unico valor de salida declarado")
        elif not _es_entero(valores[0]) or not 0 <= valores[0] < P_BN254:
            fallo("valor de salida fuera de F_p")
        elif m_out and valores[0] not in m_out:
            fallo("valor de salida fuera de la eliminacion univariada")
        if obj.get("num_testigos_forjados") != 0:
            fallo("seguro con testigos forjados")
        if obj.get("testigo_forjado") is not None:
            fallo("seguro con testigo forjado adjunto")
        if obj.get("motivo") is not None:
            fallo("seguro con motivo de abstencion")
    else:
        motivo = obj.get("motivo")
        if not isinstance(motivo, str) or not motivo:
            fallo("no_decidido sin motivo")

    return fallos


def testigo_unico(obj):
    """Valor unico de la senal cuando ``num_valores_salida == 1``."""
    valores = obj.get("valores_salida")
    if isinstance(valores, list) and len(valores) == 1:
        return valores[0]
    return None


def comparar_esperado(nombre, obj):
    fallos = []
    esperado = ESPERADO.get(nombre)
    if esperado is None:
        return fallos
    for campo, valor in esperado.items():
        if campo == "dof":
            snf = obj.get("estructura_snf")
            obtenido = None if snf is None else snf.get("dof_continuos")
        else:
            obtenido = obj.get(campo)
        if obtenido != valor:
            fallos.append("%s: %s medido %r != tabla %r"
                          % (nombre, campo, obtenido, valor))
    return fallos


def leer(nombre):
    ruta = os.path.join(DIR_DICTAMENES, nombre)
    with open(ruta, "rb") as archivo:
        crudo = archivo.read()
    return crudo, json.loads(crudo.decode("utf-8"))


def self_test():
    total = 0
    canonico = 0
    sellos = 0
    fugas = 0
    rc_ok = 0
    verificados = 0
    fallos = []

    for nombre in sorted(SELLOS):
        total += 1
        try:
            crudo, obj = leer(nombre)
        except (OSError, ValueError) as error:
            fallos.append("%s: no se puede leer (%s)" % (nombre, error))
            continue
        digitos = sha256_bytes(crudo)
        locales = problemas_dictamen(obj, crudo)
        if digitos == SELLOS[nombre]:
            sellos += 1
        else:
            locales.append("sello %s != %s" % (digitos, SELLOS[nombre]))
        if json_canonico(obj).encode("utf-8") == crudo:
            canonico += 1
        locales.extend(comparar_esperado(nombre, obj))
        if not any("ruta absoluta" in f for f in locales):
            fugas += 1
        esperado = ESPERADO.get(nombre, {}).get("clasificacion")
        if obj.get("clasificacion") == esperado:
            rc_ok += 1
        for texto in locales:
            fallos.append("%s: %s" % (nombre, texto))
        if not locales:
            verificados += 1
            print("OK  %-34s %s  %-20s RC %d  %-10s dim %d  dof %s"
                  % (nombre, digitos[:16], obj["clasificacion"],
                     RC[obj["clasificacion"]], obj["via"],
                     obj["dimension_krull"], dof_texto(obj)))

    if fallos:
        for texto in fallos:
            print("FALLO %s" % texto)
        print("SELF-TEST FALLO · dictamenes %d/%d · canonico %d/%d · "
              "sellos %d/%d · %d fallos"
              % (verificados, total, canonico, total, sellos, total,
                 len(fallos)))
        return 1

    print("SELF-TEST OK · dictamenes %d/%d · claves %d · canonico %d/%d · "
          "sellos %d/%d · fugas %d · rc %d/%d · v1 pendiente: clave esquema (%s)"
          % (verificados, total, len(CLAVES), canonico, total, sellos, total,
             total - fugas, rc_ok, total, ESQUEMA_PROPUESTO))
    return 0


def dof_texto(obj):
    snf = obj.get("estructura_snf")
    return "sin perfil" if snf is None else str(snf.get("dof_continuos"))


def verificar_rutas(rutas):
    rc = 0
    for ruta in rutas:
        try:
            with open(ruta, "rb") as archivo:
                crudo = archivo.read()
            obj = json.loads(crudo.decode("utf-8"))
        except (OSError, ValueError) as error:
            print("FALLO %s: no se puede leer (%s)" % (ruta, error))
            rc = 1
            continue
        nombre = os.path.basename(ruta)
        fallos = problemas_dictamen(obj, crudo)
        sellado = SELLOS.get(nombre)
        digitos = sha256_bytes(crudo)
        if sellado is None:
            estado_sello = "sin sello fijado"
        elif sellado == digitos:
            estado_sello = "sello del corpus"
        else:
            estado_sello = "SELLO DISTINTO del corpus"
            fallos.append("sello %s != %s" % (digitos, sellado))
        if fallos:
            rc = 1
            for texto in fallos:
                print("FALLO %s: %s" % (nombre, texto))
        else:
            print("FORMA OK  %s  sha256 %s  %s  %s"
                  % (nombre, digitos, obj.get("clasificacion"), estado_sello))
            if sellado is None:
                print("          forma valida; el veredicto no esta sellado: "
                      "reejecuta el motor sobre el .r1cs del commit citado")
    return rc


def main(argv):
    if len(argv) == 2 and argv[1] == "--self-test":
        return self_test()
    if len(argv) >= 2:
        return verificar_rutas(argv[1:])
    print("uso: python3 -B verificar_dictamen.py --self-test")
    print("     python3 -B verificar_dictamen.py DICTAMEN.json [...]")
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))

# Auditoría de atestación Lean 4 · `formalizacion-monotile` · solo lectura · Acto 13

Sujeto: `/Users/marlene/formalizacion-monotile`, HEAD `1986fcac13b2`, árbol
`cd82b56e6b339f6b`, `0` sucias con `-uall`, `h16=e3b0c44298fc1c14`.
Instrumento: `ejemplos/auditar_atestacion_lean.py` (`23 566` B,
`h16=e8cd4a8bd396dcac`). Modo: **solo lectura**. Ni `lake build`, ni `lake env
lean`, ni escritura en `.lake/`. Todas las invocaciones con
`PYTHONDONTWRITEBYTECODE=1 python3 -B`.

## Sello de perímetro (`ΔA = 0`)

| momento | HEAD | sucias | `h16` |
|---|---|---|---|
| antes | `1986fcac13b2` | 0 | `e3b0c44298fc1c14` |
| después | `1986fcac13b2` | 0 | `e3b0c44298fc1c14` |

El sujeto **se movió durante la sesión**: se observó `6e737c2d6804` con `12`
sucias, después `78e88f02420a` limpio y al cerrar `1986fcac13b2` limpio. Este
dictamen fija la foto de `1986fcac13b2`; no declara un estado estable de un
árbol que otro frente sigue escribiendo. No se tocó ni un byte del sujeto.

## Qué mide y qué no

El auditor no es un comprobador de teoremas: no vuelve a pedir `#print axioms`
a Lean ni recompila nada. Mide la **coherencia de la atestación**:

- **A · sellos.** Recalcula `bytes`, `lineas` y `sha256` de cada módulo `.lean`
  del índice y de cada artefacto de la evidencia, y los compara con lo
  declarado.
- **B · axiomas.** Parsea las `23` líneas de `#print axioms` registradas por
  teorema y compara cada conjunto con la frontera
  `[propext, Classical.choice, Quot.sound]`. Además limpia comentarios y
  strings del fuente Lean (respetando comentarios anidados) y exige `0 sorry`,
  `0 sorryAx` y `0` declaraciones `axiom`.
- **C · Merkle.** Recalcula una raíz SHA-256 determinista sobre los módulos
  certificados con la misma receta que `recibo-merkle-v2` del sujeto: hoja =
  `sha256(json_canónico({ruta, sha256, teoremas_y_axiomas}))`, nodo =
  `sha256(bytes_izq || bytes_der)`, impar se promueve.

Lo que **no** mide: que Lean acepte las pruebas, que los axiomas impresos
alguna vez correspondieran a esas fuentes, ni que el `.olean` esté fresco. Un
tercero que quiera el kernel debe ejecutar `lake build`; este recibo sirve para
decidir **si vale la pena** y para detectar que el sello envejeció.

## A · sellos

| índice | artefactos | conformes | deriva | ausentes |
|---|---|---|---|---|
| `INDICE_PROGRESIVO.json` (módulos) | 12 | **12** | 0 | 0 |
| `EVIDENCIA_ESTADO.json` (artefactos) | 31 | 30 | **1** | 0 |

Los `12` módulos coinciden byte a byte con el índice:

| módulo | bytes | líneas | `sha256_16` |
|---|---:|---:|---|
| `FormalizacionMonotile.lean` | 502 | 11 | `c14bf1148b1b199e` |
| `FormalizacionMonotile/Geometria/SeparacionZ2.lean` | 19 006 | 452 | `da21f3c0d73ddb02` |
| `FormalizacionMonotile/Hat/P0.lean` | 39 572 | 1 462 | `6f57850c60c56605` |
| `FormalizacionMonotile/Hat/P1_Kernel.lean` | 93 093 | 4 510 | `dea3ce596ebe1307` |
| `FormalizacionMonotile/Hat/P1_Poda_BBox.lean` | 5 832 | 129 | `5ba2a52f1dac9b1f` |
| `FormalizacionMonotile/Hat/P1_Podado.lean` | 377 929 | 13 303 | `4abfadd81375cb1b` |
| `FormalizacionMonotile/Hat/P1_Reescala.lean` | 7 329 | 152 | `be74bbe23f2a1cad` |
| `FormalizacionMonotile/Hat/P2_Asintotico_K.lean` | 5 806 | 146 | `c0064ec427b10049` |
| `FormalizacionMonotile/Hat/P2_Potencias.lean` | 7 426 | 184 | `a1cb4bd1ceb850df` |
| `FormalizacionMonotile/Hat/P2_Sustitucion.lean` | 8 550 | 210 | `cae85cf3d9f09ace` |
| `FormalizacionMonotile/Hat/P3_Interfaz.lean` | 6 736 | 137 | `fe6f02d7b72a7472` |
| `FormalizacionMonotile/Spectre/ContactoZ12.lean` | 7 885 | 195 | `ce232726013cc782` |

**La única deriva de sello está en el propio sellador.** `EVIDENCIA_ESTADO.json`
declara `scripts/indice_progresivo.py` con `13 715` B, `392` líneas y
`sha256=422059480740304ded6abb4ddcf66e66eb1971e10d2d4978cd9fcaf81456eb2e`;
el fichero commiteado mide `14 643` B, `410` líneas y
`sha256=8c98350efeca956b933d2aadc006a058af8b3ae1347140efa282eed5f699d39f`.
No es una sucia transitoria: el árbol está limpio, así que la evidencia quedó
sin re-sellar tras cambiar el script que la emite. Es el patrón del Acto 12 en
su forma más pura: el gate declara un objeto que ya no es el objeto vivo.

**Cobertura, no crítica.** `FormalizacionMonotile.lean` (la raíz, `502` B,
`c14bf1148b1b199e`) está en el índice pero **no** en `EVIDENCIA_ESTADO.json`:
el sellador recorre `FormalizacionMonotile/` y no la raíz suelta. El índice sí
lo pina; la evidencia no. Se registra como observación.

## B · axiomas

| medida | valor |
|---|---:|
| líneas de `#print axioms` | 23 |
| teoremas registrados | 23 |
| limpios dentro de la frontera | **22** |
| axiomas fuera de `[propext, Classical.choice, Quot.sound]` | **1** |
| `sorry` en código (sin comentarios ni strings) | **0** |
| `sorryAx` | **0** |
| declaraciones `axiom` en fuente | **0** |
| teoremas registrados no hallados en su módulo | **0** |

El único teorema fuera de la frontera es
`HatP0.patch_disjoint → HatP0.patch_disjoint._native.native_decide.ax_1_1`
(`FormalizacionMonotile/Hat/P0.lean:1451`, `theorem ... := by native_decide`).
No es una sorpresa ni una prueba falsa: el propio sujeto lo declara y lo deja
fuera del bundle. `P3_Interfaz.lean:16-18` dice que P0 arrastra
`native_decide.ax_1_1` «por diseño» y que queda **fuera** de `Certificado`; la
interfaz certificada (`HatP3.certificado`, `HatP3.poda_arista`) está limpia.

Las `9` apariciones textuales de `sorry` en el árbol son todas prosa de
comentarios («sin `sorry`»); el escáner las elimina y no las cuenta. La prueba
negativa está en el canario del `--self-test`.

## C · Merkle

| medida | valor |
|---|---|
| hojas | 12 |
| raíz Merkle | `e381ca69e6bce74a325dfb7f52f3eedc27a7b7b60eeb9b058a51109ae17de9ea` |
| digesto del recibo | `ce9ded660c5366351896515f8f5ac773cef2fa6ef2a6ce281503a8d1a21c698c` |

La receta es la del sujeto, replicada en Python sin ejecutarlo. Dos corridas
seguidas sobre `1986fcac13b2` produjeron el mismo recibo byte a byte (`cmp`
sin diferencias). Si el sujeto vuelve a moverse, la raíz debe moverse: es una
huella, no un estado.

## Veredicto

`criticos=2` — una deriva de sello (`scripts/indice_progresivo.py`) y un
axioma fuera de la frontera (`HatP0.patch_disjoint`, `native_decide`). `RC 1`.

No es «las pruebas están mal»: es «la atestación no cubre lo que dice cubrir y
un teorema registrado cruza la frontera de confianza». El núcleo certificado
(`HatP3.certificado`) queda limpio; el hueco es de sellado y de frontera, y se
puede cerrar re-sellando la evidencia y manteniendo P0 explícitamente fuera del
conjunto certificado, o aceptando `native_decide` como axioma permitido con
nombre propio.

## Reproducir

```bash
cd /Users/marlene/custodia-toolkit
PYTHONDONTWRITEBYTECODE=1 python3 -B ejemplos/auditar_atestacion_lean.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B ejemplos/auditar_atestacion_lean.py \
  --raiz /Users/marlene/formalizacion-monotile
PYTHONDONTWRITEBYTECODE=1 python3 -B ejemplos/auditar_atestacion_lean.py \
  --raiz /Users/marlene/formalizacion-monotile --recibo
```

`--self-test` cubre cuatro casos: árbol limpio con un comentario que dice
`sorry` y no cuenta (`RC 0`), axioma `sorryAx` (`RC 1`), deriva de hash
(`RC 1`) e índice ausente (`RC 2`).

# Auditoría de los 10 frentes · solo lectura · Acto 2

Sujeto: los 10 frentes registrados en `~/investigacion-indice-global/HANDOFF_ANTIGRAVITY.md`.
Modo: **solo lectura** en los 10 y en `/Users/marlene/platino-labs`. El driver de barrido se
ejecutó desde un directorio temporal fuera del repositorio y no se conserva: cero ficheros
huérfanos. Todas las invocaciones con `PYTHONDONTWRITEBYTECODE=1 python3 -B`, y las CLIs se
lanzaron **desde la raíz del frente auditado** (cwd = sujeto).

## Sello de perímetro (`ΔA = 0`)

`h16` con la receta canónica del handoff (huella de los ficheros sucios), medido antes y después
del barrido:

| frente | HEAD | sucias | `h16` antes = después |
|---|---|---|---|
| `investigacion-hipergrafos-ci` | `d9a7d20b8c42` | 0 | `e3b0c44298fc1c14` |
| `investigacion-reticulos-exactos` | `7b1288d95b17` | 0 | `e3b0c44298fc1c14` |
| `investigacion-espectral-fibracion` | `5e038ff92c6e` | 0 | `e3b0c44298fc1c14` |
| `investigacion-algebra-ast` | `f25b8159c3b2` | 0 | `e3b0c44298fc1c14` |
| `investigacion-empaquetamiento-discreto` | `c2a0e6dda428` | 0 | `e3b0c44298fc1c14` |
| `invariantes-topologicos-grafos` | `e7e5c60a8872` | 0 | `e3b0c44298fc1c14` |
| `investigacion-custodia-determinista` | `09929b4475b6` | 0 | `e3b0c44298fc1c14` |
| `investigacion-funtores-frontera` | `3a2a351eebb0` | 0 | `e3b0c44298fc1c14` |
| `investigacion-automatas-superficie` | `cc96faa5c0c4` | 0 | `e3b0c44298fc1c14` |
| `formalizacion-monotile` | `beb9e3a7808c` | 0 | `e3b0c44298fc1c14` |

`e3b0c44298fc1c14` es `sha256(b"")[:16]`: la huella del **conjunto vacío de sucias**, no un
identificador del árbol. Con 0 sucias ese valor es el correcto para los diez. Ningún HEAD ni
conteo se movió: no se escribió nada.

`platino-labs`: `b8c71ef7`, `25` sucias, `h16 = 0ee325420600be08` — **coincide con la cifra
publicada** al aplicar la receta del handoff (`git status --porcelain -uall` + sha256 de cada
sucio). Corrige la salvedad del Acto 1: el método anterior huellaba el árbol rastreado, no las
sucias; el valor canónico se reproduce.

## Aplicabilidad medida (no supuesta)

| CLI | Sujetos en los 10 frentes | Veredicto |
|---|---|---|
| `citas` | 47 `PREPRINT*.md` | **aplica** en 9 frentes; `formalizacion-monotile` tiene 0 preprints |
| `fantasma` | 148 punteros extraídos de los preprints | **aplica** en 9 frentes |
| `procedencia` | motor + atlas de P7 | **aplica** (`--recomputar-raiz`) |
| `censos` | 1 censo real (algebra-ast) | **aplica** a 1 sujeto de 3 candidatos |
| `deficit` | 0 specs `tipo grafo\|manifiesto` | **NO_APLICABLE**: ningún frente publica ese tipo |
| `relacional`, `capacidad`, `oraculo` | catálogos e instancias sintéticas | **NO_APLICABLE**: son calculadores, no auditores de repositorio |

Que un instrumento no aplique no es verde ni rojo: es ausencia de sujeto.

## Censo de citas: 47 preprints, 392 tokens

| clase | n | lectura |
|---|---|---|
| `HEX64_ARCHIVO` | 222 | hash resuelto a un fichero del árbol |
| `HEX64_CUERPO` | 16 | hash de cuerpo de certificado |
| `HEX64_RAIZ` | 7 | raíz Merkle declarada y presente |
| `ID_DE_FILA` | 30 | id de fila citable |
| `ABREVIATURA_NO_MARCADA` | 30 | hex corto sin marcar como truncado |
| `TRUNCADO_MARCADO` | 26 | hex corto marcado con elipsis |
| `HEX64_EFIMERO` | 18 | salida de corrida, no citable |
| `HEX64_SIN_RESOLVER` | 15 | sin índice que lo resuelva |
| `NUMERICO_NO_CITA` | 13 | número, no cita |
| `HEX40_COMMIT` | 9 | commit |
| `HEX64_FANTASMA` | 3 | hash sin objeto en el árbol |
| `HEX64_HISTORICO` | 2 | declarado como anterior |
| `HEX64_RAIZ_AUSENTE` | 1 | raíz declarada, no indexada |

`divergentes = 0`: **ninguna cita contradice a su objeto** en los 10 frentes.

### Corrección de un primer pase inválido

El primer barrido se lanzó **sin `--raiz`**, con índice vacío, y produjo `181` fantasmas y
`30/47` preprints rojos. Ese número era artefacto de mi invocación, no del corpus: con
`--raiz .` los mismos preprints bajan a `4` objetos sin resolver y `5/47` rojos. Se publica el
error porque el instrumento no distingue «no hay objeto» de «no me diste el índice» en su `RC`,
y esa es precisamente la clase de verde falso que este repositorio prohíbe.

## Hallazgos que sobreviven

### H1 · Tres datasets y una fuente declarados por digesto, ausentes del repo (algebra-ast)

`PREPRINT_ALGEBRA_PARTICIONES_AST_ES.md` publica una tabla con `sha256` truncado de
`preregistro_100.json`, `muestra_100_supresiones.json` y `familias_511.json`, y cita
`FAMILIAS_PLANTILLA_511.md` §5. Los cuatro están ausentes de los 10 frentes, de
`custodia-toolkit` y de `platino-labs` (`git ls-files`). La tabla es verificable en papel, no
en disco: quien quiera recomputar la muestra de 100 no puede.

### H2 · Dos hashes de dataset fuera del repo, y el corpus lo sabe (empaquetamiento, automatas)

`899f989aa3dd71…` y `cf0d63e16184f1…` son `sha256` de `dataset_270_anonimo.csv` y
`_medicion/tabla_270.csv`. No viajan en el frente. `PREPRINT_CLASIFICACION_UNIVERSAL_M6.md:128`
lo documenta literalmente y da la ruta alternativa (`caza-discreta-y-bounties/`,
271 líneas). El auditor marca `HEX64_FANTASMA`; el preprint dice lo mismo. **No hay
contradicción: hay un dataset deliberadamente fuera de distribución.**

### H3 · Una raíz Merkle presente en la evidencia y ausente del índice del auditor (funtores)

`86b504e7e304f5…` es la raíz de 14 hojas de `F8.M4.3`. Está en
`EVIDENCIA_CIERRE_RELACIONAL_M4.json`, pero el índice de `citas` carga raíces desde manifiestos,
no desde evidencias, y la clasifica `HEX64_RAIZ_AUSENTE`. Frontera del instrumento, no defecto
del frente: la raíz existe y el auditor no la busca ahí.

### H4 · 30 ids de fila sin preimagen resoluble (automatas)

`PREPRINT_PENDIENTES_M7.md` y `PREPRINT_TOPOLOGIA_COCIENTE_ARBOLES.md` citan 15 filas cada uno
(`T1-F1`…) con preimagen `SIN_PREIMAGEN`. El id es citable solo si `sha256(preimagen)[:16]`
coincide; sin la preimagen en el índice, **NO_MEDIDO**, no falso.

### H5 · Punteros fantasma: 14 de 148, y solo 4 son deuda

| clase | n | punteros |
|---|---|---|
| dataset o fuente declarada y ausente | 4 | `preregistro_100.json`, `muestra_100_supresiones.json`, `familias_511.json`, `FAMILIAS_PLANTILLA_511.md` |
| déficit auto-declarado por el propio preprint | 1 | `02_NOTA_MATEMATICA_ZENODO.md` (M5 dice «ausente») |
| mención de herramienta de terceros | 2 | `versioneer.py`, `_version.py` |
| referencia a otro espacio de trabajo | 6 | los cinco `b2b*`/`marimo*`/`LINKEDIN*` de funtores, más `.zenodo.json` |
| script ajeno no registrado en el censo | 1 | `verificar_cierre_turno.py` (rastreado en `platino-labs`) |

El censo de ODB ajenos que se pasó a `--ajeno` cubrió los 10 frentes y este toolkit, no
`platino-labs`; de ahí que un script de `platino-labs` cayera en `SIN_OBJETO`.

## M3: el hueco del Acto 1 queda cerrado con hechos

En P7 (`09929b4475b6`, congelado) existen los tres artefactos que la distribución no trae:

| artefacto | bytes | `h16` |
|---|---|---|
| `EVIDENCIA_ALGEBRA_NIVEL_M3.json` | 7274 | `bf224fba7a84096b` |
| `PREPRINT_ALGEBRA_NIVEL_PROCEDENCIA_M3_ES.md` | 22569 | `6288bb33cb178984` |
| `MANIFIESTO_ESTADO_M3.json` | 6131 | `93783e3d444d5737` |

Medido en el frente, en solo lectura:

- `motor_nivel_procedencia_portable.py --recomputar-raiz` → **`RC 0`**,
  `merkle_root b4620fd68bff7e86…`, `hojas 15 · RAIZ_COINCIDE`.
- `verificador_algebra_nivel_m3.py --verificar-certificado` → **`RC 0`**,
  `CERTIFICADO VALIDO · huella_banco=3107b05314750421`.

Es decir: **M3 es verificable en tercera persona dentro de P7**. La distribución no lo es porque
no recibió el certificado ni el preprint, no porque no existan. El Acto 1 midió un hueco de
*recepción*; este acto mide que la fuente está sana y congelada. La re-emisión con raíz nueva
sigue siendo un acto aparte, ahora con el material localizado y verificado.

## Veredicto

10/10 frentes con `ΔA = 0` (`h16` y HEAD idénticos antes/después). `392` tokens de cita con
`0` divergencias. `222` hashes resueltos a archivo. La deuda real se reduce a **cuatro
artefactos de evidencia de algebra-ast** que el preprint declara y no viajan, más `30` ids de
fila que no se pueden resolver sin su preimagen. Todo lo demás que parecía fantasma era
sub-especificación mía o referencia externa, y se dice cuál es cuál.

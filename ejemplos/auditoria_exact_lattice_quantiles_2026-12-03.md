# Auditoría externa de `exact-lattice-quantiles` · solo lectura · Acto 9

Sujeto: `/Users/marlene/exact-lattice-quantiles`, HEAD `b2ce6985e7a2`, versión `0.29.0`,
árbol limpio. Modo: **solo lectura**; todas las invocaciones con
`PYTHONDONTWRITEBYTECODE=1 python3 -B`. La acta que el sujeto cita se materializó en el
directorio temporal desde el ODB de `~/platino-labs` (no se copió nada dentro del sujeto) y
se borró al cerrar.

Objetivo: segunda calibración de la frontera externa, esta vez sobre un repo con **su propio
verificador de frontera**. No basta con que `custodia-audit` diga «verde»: hay que ver si el
sujeto ya tenía un gate y si ese gate mira lo que dice mirar.

## Sello de perímetro (`ΔA = 0`)

| momento | HEAD | sucias | `h16` |
|---|---|---|---|
| inicio | `b2ce6985e7a2` | 0 | `e3b0c44298fc1c14` |
| cierre | `b2ce6985e7a2` | 0 | `e3b0c44298fc1c14` |

`h16 = e3b0c44298fc1c14` es el digesto de la huella vacía: con `0` sucias al inicio y al cierre,
el conjunto de rutas sucias es vacío en ambos momentos y el valor es el mismo por construcción.
`~/platino-labs` se leyó (raíz y worktree) y no se tocó: `b8c71ef76f57`, `25` sucias,
`h16=0ee325420600be08`.

## El instrumento, primero

Los 8 subcomandos y el despachador, medidos antes de dictaminar:

| herramienta | `--self-test` |
|---|---|
| `custodia-procedencia` | `RC 0` |
| `custodia-citas` | `RC 0` · `casos=11 fallos=0` |
| `custodia-deficit` | `RC 0` · `canarios 5/5` |
| `custodia-capacidad` | `RC 0` · `ok:true` |
| `custodia-oraculo` | `RC 0` |
| `custodia-fantasma` | `RC 0` · `rc_2_con_perdidos` |
| `custodia-censos` | `RC 0` · `split_roto_se_detecta` |
| `custodia-relacional` | `RC 0` |
| `custodia-audit --self-test` | `RC 0` · `subcomandos 8/8` |

## El gate del sujeto, medido en sus dos aristas

`exact-lattice-quantiles verify-acta` ya existe en el sujeto y tiene dos modos. Se corrieron
los dos, sin instalar nada (`PYTHONPATH=src`):

### Arista 1 · manifiesto contra la librería

```
90 checks over 30 anchors: 90 reproduce, 0 divergent        RC 0
```

Coincide **exactamente** con lo que el `README.md` (línea 2061) declara. Los `30` anclajes se
reparten en `21 ceiling`, `6 ladder`, `2 design`, `1 frontier`.

### Arista 2 · manifiesto contra la acta que cita

La acta no está en el sujeto. Se extrajo el blob `a6975e65920af7f5c66dc238e5938aeba10c11e4`
del ODB de `platino-labs` a un fichero temporal y se pasó con `--source`:

```
169 checks over 30 anchors: 169 reproduce, 0 divergent        RC 0
```

Coincide con `README.md` línea 2101. Desglose de las dos aristas: `90` comprobaciones
librería↔manifiesto + `79` manifiesto↔acta = `169`; `0` divergentes en ambas.

| comprobación del bloque `source` | declarado | medido | veredicto |
|---|---|---|---|
| `blob` (git object id) | `a6975e65920af7f5c66dc238e5938aeba10c11e4` | idéntico | **IDENTICO** |
| `lines` | 1606 | 1606 | igual |
| tablas leídas por AST | 7 | 7 | todas |
| celdas sin ancla (`unanchored`) | — | **0** | sin puntos ciegos declarados |

`0 unanchored` significa que las `7` tablas citadas no tienen ninguna celda que ningún anclaje
declare: el manifiesto no deja celdas «de adorno».

## Dónde vive la acta (y por qué `fantasma` no la ve)

Búsqueda por **objeto**, no por nombre, en `85` repos bajo `~/marlene` (profundidad 3, sin
montajes cloud): el blob aparece en **un solo** ODB, `~/platino-labs`. Su ruta en la historia es
`sim/acta_margen_secciones_20261125.py`, introducida en el commit `f41c4ed6bb6c`
(2026-11-25), y está viva en el worktree
`~/platino-labs/.worktrees/margen-secciones-20261125`:

| medida | valor |
|---|---|
| bytes | 68 394 |
| líneas | 1 606 |
| `git hash-object` | `a6975e65920af7f5c66dc238e5938aeba10c11e4` (idéntico al citado) |
| worktree HEAD | `f41c4ed6bb6c` |
| worktree sucias | `0` |

### `custodia-fantasma`, cuatro pasadas

| pasada | raíz / ajeno | puntero | estrato | `RC` |
|---|---|---|---|---|
| A · literal del manifiesto | sujeto | `sim/acta_margen_secciones_20261125.py` | `SIN_OBJETO` | `2` |
| B · ODB ajeno = raíz de `platino-labs` | sujeto + `platino-labs` | ídem | `SIN_OBJETO` | `2` |
| B′ · ODB ajeno = worktree real | sujeto + worktree | ídem | **`AJENO`** | `2` |
| C · cápsula interior (6 archivos) | sujeto | manifiesto, `acta.py`, `cli.py`, `README.md`, `AGENTS.md`, `pyproject.toml` | **`6/6 INTERIOR`** | `0` |

**B es el hallazgo fino, no un fallo.** `fantasma --ajeno` clasifica `AJENO` solo si la ruta
existe bajo esa raíz **o** si hay un commit que la borró y el objeto sigue en el padre. El blob
está en el ODB de `platino-labs`, pero su ruta no está en la raíz ni fue borrada: vive en un
worktree. Por eso B dice `SIN_OBJETO` y B′ —apuntando al worktree donde sí existe— dice `AJENO`.
El instrumento mide rutas, no busca objetos por contenido en un ODB ajeno; decirlo es parte del
dictamen.

## `custodia-citas` sobre los dos markdown versionados

| fichero | tokens | clases | fantasmas | divergentes |
|---|---|---|---|---|
| `README.md` (123 942 B, 2 216 líneas) | 3 | `HEX40_COMMIT` × 3 | 0 | 0 |
| `AGENTS.md` | 0 | — | 0 | 0 |

Los tres `HEX40_COMMIT` son un artefacto de clase, no tres commits:

- `a6975e65920af7f5c66dc238e5938aeba10c11e4` es el **blob** de la acta (resuelto arriba en
  `platino-labs`);
- `2251d4e63c6e0867dd6a6b28cb446f7853dea0e8` y
  `3a42ad53f0c006d8f4d6f76cebad37f294f0598f` son ids de **Software Heritage**
  (`swh:1:rev:` y `swh:1:dir:`), no de git.

`citas` etiqueta todo 40-hex como `HEX40_COMMIT` y **no** lo resuelve contra ningún ODB. Es una
etiqueta de forma, no una medición de existencia: la resolución del blob se hizo aparte, a mano,
y es la que queda en la tabla de arriba.

## La celda ciega: `source.tables[].line` que el gate no lee

El manifiesto declara, para cada tabla, `name`, `line` y `columns`. El gate del sujeto usa
`name` y `columns` —y las compara contra el AST— pero **nunca lee `line`**. Medido con AST:

| tabla | línea declarada | línea real (`ast.Assign`) | coincide |
|---|---|---|---|
| `TECHOS_P54` | 227 | 227 | sí |
| `BAJAN_P54` | 236 | 236 | sí |
| `FAMILIA_P54` | **240** | **239** | **no** |
| `TECHOS_FUERA_P55` | 267 | 267 | sí |
| `U_FUERA_P55` | 268 | 268 | sí |
| `D_ATADO_FUERA_P55` | 269 | 269 | sí |
| `RAD30_P55` | 278 | 278 | sí |

`6/7` siguen la convención «línea de la asignación»; `FAMILIA_P54` declara la línea de su
primera fila. No hay una convención única que haga coincidir las siete. El gate da `RC 0`
igual, porque no mira ese campo: **la celda está declarada en los datos y no está medida por
nadie**. No se toca el sujeto; se anota como punto ciego reproducible.

Las `columns` tampoco son derivables del acta: las filas de `FAMILIA_P54` son tuplas sin
nombres, así que solo se puede comprobar la **aridad** (`6` declaradas, `6` en la tupla). El
nombre de cada columna lo pone el manifiesto y el gate lo usa como clave; no hay contraste
independiente de esos nombres.

## Herramientas no aplicables al sujeto

Decir «no aplicable» no es decir «verde». Cada una necesita una entrada que el sujeto no
publica:

| herramienta | por qué no aplica |
|---|---|
| `custodia-procedencia` | su sujeto es el atlas sellado del toolkit, no un repo ajeno |
| `custodia-deficit` | exige CSV con filas/columnas y conteos `mu`/arcos; el sujeto publica JSON de anclajes |
| `custodia-capacidad` / `custodia-oraculo` | exigen catálogo de piezas 2D (`c,w`) y ventana; no hay catálogo |
| `custodia-censos` | exige certificados de censo (`interior`/`frontera`/`punteros`/`loci`); no existen |
| `custodia-relacional` | exige catálogo de claves numéricas y `eps`; no hay tal catálogo |

## Reproducción

```bash
cd /Users/marlene/exact-lattice-quantiles

# arista 1
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B -c "
import sys; from exact_lattice_quantiles.cli import main
sys.argv=['exact-lattice-quantiles','verify-acta',
  'src/exact_lattice_quantiles/manifests/acta_margen_secciones_20261125.json']
sys.exit(main())"

# arista 2 (acta extraída del ODB ajeno, sin escribir en el sujeto)
TMP=/var/folders/4b/mh0dlws55t3b9q0s4qtn10q40000gq/T/opencode
git -C /Users/marlene/platino-labs cat-file blob \
  a6975e65920af7f5c66dc238e5938aeba10c11e4 > $TMP/acta.py
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B -c "
import sys; from exact_lattice_quantiles.cli import main
sys.argv=['exact-lattice-quantiles','verify-acta',
  'src/exact_lattice_quantiles/manifests/acta_margen_secciones_20261125.json',
  '--source','$TMP/acta.py']
sys.exit(main())"

# fantasma
cd /Users/marlene/custodia-toolkit
PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py fantasma \
  --raiz /Users/marlene/exact-lattice-quantiles \
  --puntero sim/acta_margen_secciones_20261125.py \
  --ajeno /Users/marlene/platino-labs/.worktrees/margen-secciones-20261125 --json
```

## Lo que este dictamen no prueba

- No ejecuta la suite del sujeto (`README.md` declara `498 tests`): `unittest` puede escribir
  caché y el perímetro manda. Esa cifra queda **citada, no medida** aquí.
- No verifica el DOI ni resuelve los ids de Software Heritage: cero red en el recibo.
- No juzga si los `169` números son *verdaderos* en el mundo: juzga que el manifiesto, la
  librería y la acta coinciden en aritmética exacta (`int`/`Fraction`, sin `float`).
- No prueba que la acta no haya cambiado después: el blob y las 1 606 líneas son los del
  commit `f41c4ed6bb6c`; el worktree está limpio hoy, pero un `git gc` o un nuevo commit
  mueven la frontera y exigen otra corrida.
- `h16=e3b0c44298fc1c14` prueba que no se escribió; no prueba que el sujeto sea correcto.

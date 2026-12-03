# Auditoría externa de `protocol-core` · solo lectura · Acto 8

Sujeto: `/Users/marlene/protocol-core`, HEAD `8171eb7e5551`, versión `0.3.2`, árbol limpio
(`0` sucias con `-uall`). Modo: **solo lectura**. El driver se ejecutó desde el directorio
temporal y no se conserva; todas las invocaciones con `PYTHONDONTWRITEBYTECODE=1 python3 -B`.
Las lecturas sobre `~/platino-labs` (ODB ajeno) también son de solo lectura.

Objetivo: calibrar la frontera externa del instrumento —qué mide de verdad `custodia-audit`
sobre un repositorio ajeno, qué no mide y por qué— y publicar el recibo con huellas.

## Sello de perímetro (`ΔA = 0`)

Receta canónica del handoff (rutas sucias + `sha256` de cada una, ordenadas):

| momento | HEAD | sucias | `h16` |
|---|---|---|---|
| antes | `8171eb7e5551` | 0 | `e3b0c44298fc1c14` |
| después | `8171eb7e5551` | 0 | `e3b0c44298fc1c14` |

`h16` de árbol limpio = `e3b0c44298fc1c14` (digesto de la huella vacía). Igual antes y después:
la auditoría no escribió un byte. `~/platino-labs` se leyó con la misma receta y no se tocó:
`b8c71ef76f57`, `25` sucias, `h16=0ee325420600be08`.

## El instrumento, primero

Los 8 subcomandos y el despachador, medidos **antes** de auditar a nadie:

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

Un instrumento que no pasa su propio test no puede dar un veredicto sobre un tercero; este lo pasa.

## `custodia-citas` sobre los 23 markdown versionados

Universo de resolución: el propio repo **más** las dos carpetas de la bóveda donde
`protocol-core` declara que viven sus pruebas externas
(`platino-labs/empaque-publicacion-defensiva` y `platino-labs/sellos-fecha-cierta-20261009`).
La bóveda entra solo como índice de digestos: no se copia ni se escribe nada.

| medida | valor |
|---|---|
| markdown versionados | `23` |
| `RC 0` | `23/23` |
| tokens de cita | `33` |
| `HEX64_ARCHIVO` (resuelven a un fichero por digesto) | `3` |
| `HEX64_SIN_RESOLVER` | `4` |
| `HEX40_COMMIT` | `6` |
| `TRUNCADO_MARCADO` | `15` |
| `ABREVIATURA_NO_MARCADA` | `5` |
| fantasmas (`HEX64_FANTASMA` / `_CUERPO_` / `_RAIZ_AUSENTE`) | **`0`** |
| divergentes (`HEX64_EXTERNO_DIVERGE`) | **`0`** |
| ids de fila no derivables | **`0`** |

Los `4` sin resolver son digestos de **salidas de ejemplo**, no de objetos que el repo diga
publicar: `GUIONES.md` líneas 70, 131 y 201, y `GUIONES_EN.md` línea 44 (escenarios `a.md`,
copia de `jq-linux-amd64` y digesto de una página). La clase correcta es «sin resolver», no
«fantasma»: la herramienta distingue las dos y no las suma al veredicto.

### Las tres citas que sí cruzan la frontera

`README.md` cita tres `sha256` de la bóveda. Los tres resuelven **byte a byte** en
`~/platino-labs` (no por nombre: por digesto del contenido):

| cita en `README.md` | objeto medido | bytes | líneas | `sha256` |
|---|---|---|---|---|
| `48252c8b92e17d42…` | `empaque-publicacion-defensiva/DECLARACION_DE_LICENCIA_DUAL_20261009.md` | 3 704 | 85 | `48252c8b92e17d421a13e8a5a06ab2649250a4ad0c417623ad38ab77f9c17594` |
| `ad67ece0099f6a03…` | `sellos-fecha-cierta-20261009/SHA256SUMS_SELLO_A` | 1 515 | 14 | `ad67ece0099f6a030cbcaedd3a2dc9bc7bcfcf2d448d830c78e608ace24d75ce` |
| `866fda13c41e771c…` | `empaque-publicacion-defensiva/SHA256SUMS_SELLO_B` | 1 714 | 12 | `866fda13c41e771ced5f2d2f775398c4ce7c168da17eb6d8e3a6c44e4f508b60` |

El README dice del acta «85 líneas · 3 704 B · sha256 `48252c8b…`» y las tres cifras coinciden.
Dice del Sello A «14 rutas» y del Sello B «12 rutas»: los manifiestos tienen exactamente 14 y 12
líneas. La cita deja de ser una promesa y pasa a ser un objeto que se puede recalcular.

## Los dos sellos, verificados por contenido

Con resolución multi-base en `platino-labs` (raíz, `actas/`, `memorias/`), comparando el
`sha256` de cada línea del manifiesto contra el fichero real:

| manifiesto | líneas | `sha256` correcto | ausente | divergente |
|---|---|---|---|---|
| `SHA256SUMS_SELLO_A` | 14 | **14/14** | 0 | 0 |
| `SHA256SUMS_SELLO_B` | 12 | **12/12** | 0 | 0 |

**Lo que esto sí dice y lo que no.** El sello A ata `10` rutas de `platino-labs/protocol-core`
y `4` actas/memorias (`3` en `actas/`, `1` en `memorias/`). El árbol sellado es la **versión
0.1.0** (`platino-labs/protocol-core/pyproject.toml` → `version = "0.1.0"`), mientras el repo
público auditado es **0.3.2**. Comparadas las `10` rutas del núcleo sellado contra el repo
público actual:

```
iguales = 4   (atomic.py, metrics.py, types.py, tests/test_atomic.py)
distintos = 6 (SPEC.md, pyproject.toml, __init__.py, audit.py, test_audit.py, test_metrics.py)
ausentes = 0
```

No hay ausentes. La lectura consistente es deriva de versión: el manifiesto ata la `0.1.0`
congelada y el repo público es `0.3.2`; el sello prueba **qué bytes existían el 2026-10-09**,
no que el `0.3.2` actual sea el `0.1.0` congelado. Leerlo como discrepancia sería un error.

## `custodia-fantasma`: tres pasadas, tres estratos

`--raiz /Users/marlene/protocol-core` en las tres; la segunda añade el ODB ajeno.

| pasada | punteros | `INTERIOR` | `AJENO` | `SIN_OBJETO` | `RC` |
|---|---|---|---|---|---|
| A · plantillas tal como se escriben (`<expediente-…>/…`) | 3 | 0 | 0 | **3** | `2` |
| B · rutas mapeadas en `platino-labs` | 3 | 0 | **3** | 0 | `2` |
| C · cápsula de seis archivos del escaparate | 6 | **6** | 0 | 0 | `0` |

- **A** mide el literal: `<expediente-de-custodia>/…` no es una ruta, es una plantilla; no existe
  y el instrumento lo dice `SIN_OBJETO`, no lo inventa.
- **B** mide la ruta real en el ODB ajeno: `AJENO·/Users/marlene/platino-labs`, `3/3`. `RC 2` aquí
  no es fallo: es «hay punteros fuera del sujeto», que es exactamente el hallazgo.
- **C** mide lo que el README llama «seis archivos, un comando»: verificador, recibo, firma,
  clave y las dos reglas. `6/6 INTERIOR`, `RC 0`.

## Herramientas no aplicables al sujeto

Decir «no aplicable» no es decir «verde». Cada una necesita una entrada que `protocol-core` no
contiene:

| herramienta | por qué no aplica |
|---|---|
| `custodia-procedencia` | su sujeto es el atlas sellado del toolkit (`ATLAS_NIVEL_PROCEDENCIA_PORTABLE.json`), no un repo ajeno |
| `custodia-deficit` | exige CSV con filas/columnas declaradas y conteos `mu`/arcos; el sujeto no publica ese censo |
| `custodia-capacidad` / `custodia-oraculo` | exigen catálogo de piezas 2D (`c,w`) y ventana; no hay catálogo en el sujeto |
| `custodia-censos` | exige certificados de censo (`interior`/`frontera`/`punteros`/`loci`); no existen en el sujeto |
| `custodia-relacional` | exige catálogo de claves numéricas y tolerancia `eps`; no hay tal catálogo |

## Reproducción

```bash
cd /Users/marlene/custodia-toolkit
PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py citas \
  --auditar-markdown /Users/marlene/protocol-core/README.md \
  --raiz /Users/marlene/protocol-core \
  --raiz /Users/marlene/platino-labs/empaque-publicacion-defensiva \
  --raiz /Users/marlene/platino-labs/sellos-fecha-cierta-20261009

PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py fantasma \
  --raiz /Users/marlene/protocol-core --puntero examples/verificar_recibo_externo.py --json
```

## Lo que este dictamen no prueba

- No ejecuta el verificador del sujeto (`verificar_recibo_externo.py`) ni `pytest`: ambos pueden
  escribir caché, y el perímetro manda. La firma Ed25519 del recibo **no** se valida aquí.
- No verifica los tokens RFC 3161 ni las anclas OpenTimestamps: eso vive en la bóveda y exige
  otra corrida, con su propio recibo.
- Los `4` digestos `SIN_RESOLVER` quedan sin objeto: no se afirma que sus preimágenes existan.
- `h16=e3b0c44298fc1c14` prueba que no se escribió; no prueba que el sujeto sea correcto.

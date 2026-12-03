# Dictámenes externos · índice de evidencias

Cuatro recibos de auditoría **en solo lectura** sobre repositorios ajenos, todos
del `2026-12-03`, producidos con `custodia-audit`, más el Acto 12 (el patrón de
esos recibos codificado como falsador) y el Acto 13 (recibo canónico del
detector y auditor de atestaciones Lean 4). Cada dictamen es la autoridad; este
índice solo lo localiza y resume lo que ya está medido.

Regla de la casa: aquí no hay veredictos nuevos. Si una fila de este índice
discrepa con su dictamen, manda el dictamen.

## Cómo verificar una fila

```bash
cd /Users/marlene/custodia-toolkit
shasum -a 256 ejemplos/auditoria_*.md | cut -c1-16
```

El `h16` es el prefijo de 16 hex del `sha256` del fichero. El commit auditado es
el `HEAD` del sujeto en el momento de la medición; no el commit del toolkit.

## Tabla

| acto | sujeto | commit auditado | `h16` del dictamen | bytes | grietas que el dictamen mide |
|---|---|---|---|---|---|
| 8 | `protocol-core` · `/Users/marlene/protocol-core` · v0.3.2 | `8171eb7e5551` | `8f7b9888e86f0424` | 8 167 | manifiestos que citan rutas vivas en `platino-labs` (3 `AJENO`); 4 citas `HEX64` sin resolver y 5 abreviaturas sin marcar; sello de la 0.1.0 contra repo 0.3.2 (4 iguales / 6 distintos / 0 ausentes, deriva de versión) |
| 9 | `exact-lattice-quantiles` · `/Users/marlene/exact-lattice-quantiles` · v0.29.0 | `b2ce6985e7a2` | `520104bc0a1f5845` | 9 674 | celda ciega del gate: `source.tables[].line` no se lee; `FAMILIA_P54` declara `240` y asigna en `239` (6/7 filas siguen la convención); el manifiesto apunta a un acta que solo vive en otro ODB |
| 10 | `evoventa-api` · `Diamond-Dogs-Devs/evoventa-api` | `63d66b6c477c` | `1e1dfb6169943b48` | 13 769 | CI `build-and-test` con 0 pasos de test; `jest` ejecuta 1/3 suites; `test:e2e` apunta a un JSON ausente; `LICENSE` MIT vs `UNLICENSED`; Docker dev `node`+`npm` ejecutando `bun`; 4 controladores sin guarda |
| 11 | `ace-step-ui` · `fspecii/ace-step-ui` | `a1fdf91829ec` | `7355db7e13710057` | 14 442 | 0 pruebas y 0 CI en 24 948 líneas TS; `[MIT License](LICENSE)` con `LICENSE` inexistente (`SIN_OBJETO`, y `AJENO` contra `platino-labs`); React 18.3 vs `^19.2.4`; `setup.sh` llama `npm run migrate` cuando el script es `db:migrate` y silencia el error; 53 ficheros vendor duplicados (`8 344 911` B) |

## El detalle de cada acto

### Acto 8 · `protocol-core`

Sujeto propio de `alexisromtz-lab`, limpio. `custodia-citas` sobre 23 markdown:
33 tokens, 0 fantasmas, 0 divergentes, `RC 0`. Los dos sellos de `platino-labs`
se verifican por contenido: `14/14` y `12/12`. Lo que el acto enseña es que el
sello ata la **0.1.0** congelada y el repo público es **0.3.2**; leerlo como
discrepancia sería un error. Los punteros del README, en cambio, sí cruzan la
frontera: `3/3 AJENO`.

### Acto 9 · `exact-lattice-quantiles`

Sujeto con gate propio. El gate del sujeto: `90 checks / 30 anchors / 0
divergent` `RC 0`; con `--source`, `169 checks / 0 divergent` `RC 0`. El acto
encuentra la celda que el gate no lee (`source.tables[].line`) y el desfase
`240` vs `239` de `FAMILIA_P54`. No es que el sujeto esté roto: es que su gate
es ciego a una columna.

### Acto 10 · `evoventa-api`

Primer sujeto de un tercero, clonado desde URL. El dictamen demuestra que el
instrumento mide un pipeline ausente sin ejecutarlo: 45 rutas, 294 imports,
11/11 módulos cableados, y a la vez `0/93` fuentes con la prueba que su propio
README exige. El clon fue `--depth 1` y se borró; `h16` vacío antes y después.

### Acto 11 · `ace-step-ui`

Segundo sujeto de un tercero y el único repo externo que contiene `~/primer`
(`fspecii/ace-step-ui`; los otros 12 remotos son de `alexisromtz-lab`). El
hallazgo central es de frontera: el README enlaza `LICENSE`, el fichero no
existe, y `fantasma --ajeno` lo clasifica `AJENO` contra `~/platino-labs`. La
licencia que el proyecto declara solo se sostiene mirando fuera del proyecto.

### Acto 12 · el patrón, codificado

No es un quinto dictamen: es el detector que codifica la grieta común de los
Actos 8–11. `ejemplos/auditar_deriva_declarativa.py` (`29 236` B,
`h16=b3f69ebf5fb32ea1`; el Acto 13 le añadió `--recibo`) mide, en solo lectura y
sin ejecutar al sujeto: (D1)
comandos citados en `*.sh`, workflows y README contra `package.json`,
`[project.scripts]` y rutas versionadas; (D2) variables leídas en código contra
plantillas `.env*`; (D3) `source.tables[].line` de manifiestos JSON contra la
línea real de la asignación, medida por AST sobre el blob citado (con `--odb`
para objetos que viven en otro repositorio). `RC 0` conforme, `1` divergencia
crítica, `2` algo no medido, `3` sujeto ilegible.

- `exact-lattice-quantiles` (`b2ce6985e7a2`, `49` versionados, `0` sucias):
  reproduce `FAMILIA_P54` declarada en `240` y asignada en `239` (`delta=-1`,
  `6/7` conformes); `criticos=1`, `RC 1`.
- `protocol-core` (`8171eb7e5551`, `154` versionados, `3` sucias ajenas en
  curso): `34` referencias, `29 INTERIOR`, `5 CONTEXTO`, `0 SIN_OBJETO`; `0`
  falsos positivos críticos, `RC 0`. La ausencia de `.env.example` y el mismo
  nombre en otra ruta se registran como observación, no como grieta.
- Canario sintético: `npm run migrate` frente a `db:migrate`, `process.env.BAR`
  sin plantilla y tabla declarada en `4` asignada en `2` → `criticos=3`,
  `RC 1`.

### Acto 13 · de la deriva declarativa a la atestación formal

El Acto 13 cierra el arco: si el Acto 12 detecta punteros que ya no apuntan a
su objeto, este acto mide si una **prueba formal** sigue atada a la fuente que
dice certificar, sin ejecutar `lake build`. Dos piezas:

- `ejemplos/auditar_deriva_declarativa.py` gana `--json` y `--recibo`: recibo
  canónico en una línea (claves ordenadas, `separators=(",",":")`) con commit,
  árbol, `h16` inicial y final, hallazgos ordenados por arista D1/D2/D3, conteo
  de críticos y `sha256` del propio recibo. Dos corridas con `--recibo` dan el
  mismo `cmp` byte a byte en `exact-lattice-quantiles` (`RC 1`) y en
  `protocol-core` (`RC 0` en la foto `fbd6f7333fce207e`; el árbol siguió
  abierto y una corrida posterior da `RC 1` porque su README cita un fichero
  aún sin trackear).
- `ejemplos/auditar_atestacion_lean.py` (`23 566` B, `h16=e8cd4a8bd396dcac`)
  audita `INDICE_PROGRESIVO.json` y `EVIDENCIA_ESTADO.json` en solo lectura:
  (A) recalcula `bytes`, `lineas` y `sha256` de módulos y artefactos; (B) parsea
  los axiomas registrados por teorema contra la frontera
  `[propext, Classical.choice, Quot.sound]` y escanea el fuente sin comentarios
  ni strings para exigir `0 sorry`; (C) recalcula una raíz Merkle determinista
  con la receta del sujeto. `RC 0` conforme, `1` deriva o axioma prohibido, `2`
  índice ausente o no medido.

Dictamen (`ejemplos/auditoria_atestacion_lean_2026-12-03.md`, `7 267` B,
`h16=c3760ff3ab40a186`) sobre `formalizacion-monotile` (`1986fcac13b2`, limpio):
`12/12` módulos conformes, `30/31` artefactos, `0 sorry`, `22/23` teoremas
dentro de la frontera y **un** axioma `native_decide` en `HatP0.patch_disjoint`
(`P0.lean:1451`); la única deriva de sello es el propio
`scripts/indice_progresivo.py` (`392`→`410` líneas). `criticos=2`, `RC 1`.
Raíz Merkle recalculada:
`e381ca69e6bce74a325dfb7f52f3eedc27a7b7b60eeb9b058a51109ae17de9ea`. Canario
`--self-test` (`4/4`): comentario con `sorry` que no cuenta, `sorryAx`, deriva
de hash e índice ausente.

## Lo que este índice no dice

- No re-mide los sujetos: los conteos son los de cada dictamen, con su fecha y
  su commit.
- No ejecuta código de terceros, no instala dependencias y no corre Docker ni
  CI. Todo lo que los dictámenes afirman es lectura estática, salvo cuando dicen
  explícitamente que corrieron el gate del sujeto.
- No juzga intención ni titularidad: mide objetos, punteros, contratos y
  desfases.
- El Acto 12 no añade veredictos: re-mide en código lo que los Actos 8 y 9 ya
  dictaminaron. `protocol-core` estaba sucio y en movimiento; su foto es la de
  esa corrida.
- El Acto 13 tampoco demuestra teoremas: no ejecuta `lake`, no recompila y no
  comprueba que los axiomas impresos correspondieran a las fuentes. Mide que la
  atestación siga atada a sus ficheros y que no cruce la frontera de confianza.
  `formalizacion-monotile` también se movió durante la sesión; la foto es la de
  `1986fcac13b2`.
- `verify_all.py --handoff-check` sigue en `RC 1` (`2/10` desfasadas por
  escrituras ajenas). Este índice no repina ese snapshot; los valores de cada
  corrida quedan en `journal/2026-12-03.md`.

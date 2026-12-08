# Dictámenes externos · índice de evidencias

Cuatro recibos de auditoría **en solo lectura** sobre repositorios ajenos, todos
del `2026-12-03`, producidos con `custodia-audit`, más el Acto 12 (el patrón de
esos recibos codificado como falsador), el Acto 13 (recibo canónico del
detector y auditor de atestaciones Lean 4), el Acto 14 (leyes de conservación
algebraica sobre certificados y un recibo unificado de las tres aristas), el
Acto 15 (paquete B2B verificable y composición `recibo-dag/1` de una cartera
multi-sujeto), el Acto 16 (paquete aislado por cliente, SARIF para CI y
frontera axiomática declarada) y el Acto 17 (superficie de frontera `ΔG`,
comparador de progresión entre fotos y ficha de superficie en el dictamen de
cliente), el Acto 18 (trayectoria de commits, recibos autocontenidos `K5` y gate
de CI) y el Acto 19 (calibración estructural de `D1`/`D2`/`D3`, leyes `K6` para
los esquemas B2B y diagnóstico completo en una orden), el Acto 20 (benchmark
de tamaño frente a `ΔG`, gate `ci/` ejecutado aislado y leyes `K7` de capacidad
y caudal tipado) y el Acto 21 (defecto de acoplamiento `κ(A,B)`, leyes `K8`
sobre commits externos fijados y endurecimiento del arnés V2). Cada dictamen es la
autoridad; este índice solo lo localiza y resume lo que ya está medido.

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
| 14 | `espectral 93b613827230` · `cifrado 768c5c5bfb5b` · `exact-lattice bd7639dd093b` · `monotile 8d36465de411` | cuatro sujetos | `f87ff9b518795085` | 5 050 | `Σ` de `tabla_conteo`/`tabla_niveles`/`tabla_proyeccion` exactas; cadena de pines `21/21`; acta de `exact-lattice` fuera de su ODB (`INDETERMINADO`); `native_decide` en `HatP0.patch_disjoint` (`NO_APTO`); superficie `187/156` en espectral y `59/55` en monotile |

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

### Acto 14 · conservación algebraica y recibo unificado

Un hash demuestra que el texto no cambió. No demuestra que el texto no se
contradiga: un certificado puede ser internamente imposible y seguir teniendo
`sha256` impecable. El Acto 14 mide la otra mitad, la que el hash no ve.

La idea es simple y vieja: un certificado es un mapa de un conjunto finito de
clases a los enteros. Si declara un resumen **y** las partes, el resumen está
*forzado* por las partes. Eso es una ley de conservación, y se comprueba con
`int` y `fractions.Fraction`, sin `float` y sin ejecutar al sujeto.

Cuatro aristas en `ejemplos/auditar_conservacion_certificados.py`
(`43 737` B, `h16=99031f83ea717d00`):

- **K1 · agregación.** `resumen.chequeos == Σ teoremas[].chequeos`,
  `resumen.fallos == Σ teoremas[].fallos`, `resumen.teoremas == len(teoremas)`,
  `chequeos == len(filas)` y `fallos == filas no ok`. Un veredicto bueno con
  fallos declarados es divergencia, aunque el número cuadre.
- **K2 · homónimos parametrizados.** Una clave con parámetros en el nombre
  (`realizables_q3_n3`) que aparece en dos secciones debe valer lo mismo. Las
  claves **sin** parámetro quedan fuera a propósito (ver más abajo).
- **K3 · partición.** `real + impostores == total` fila a fila,
  `Σ tabla_conteo == total_q{n}`, `Σ clases == clases_totales`,
  `Σ matrices == total_matrices`, `Σ real == realizables`.
- **K4 · custodia.** La cadena `sha256_moduloK` contra el `sha256_fuente` del
  módulo K, los `MANIFIESTO*.sha256`/`MANIFIESTO_M*_SHA256.txt` línea a línea,
  y las constantes `SELLO_*` abiertas contra el fichero cuyo `sha256` coincide.

Medición sobre `investigacion-espectral-fibracion` (`019cbe71611a`, limpio):
`177` leyes, `147` conformes, `0` divergentes, `0` sin medir, `30` fuera de
alcance, `RC 0`. El detalle que importa:

- `tabla_conteo` (38 filas, 5 pares `(q,n)`): las dos columnas son iguales en
  **todas** las filas, y `Σ` cuadra con `16`, `223`, `5 179`, `12 017` y
  `27 456 860`.
- `tabla_niveles_q2_n3` (9 filas): `16` reales + `112` impostores = `128`;
  `tabla_niveles_q3_n3` (27 filas): `223` + `7 969` = `8 192`; el complemento
  `real + impostores = total` cierra en las 36 filas.
- `tabla_proyeccion` (12 filas): `Σ clases = 620 = clases_totales`,
  `Σ matrices = 116 064 000 000 = total_matrices`, `12` perfiles distintos
  `= perfiles_totales`.
- Cadena de pines: `21/21` igualdades entre `sha256_moduloK` y el
  `sha256_fuente` del módulo K. Los manifiestos cierran `7/7` en `M2..M6` y
  `8/8` en `M7`; `sha256_fuente` coincide con el hash del instrumento en `6/6`
  módulos.
- `investigacion-cifrado-grados-libertad` (`768c5c5bfb5b`, limpio): `6/6`
  sellos y manifiesto conformes, incluido `SELLO_PRERREGISTRO`, que abre contra
  `PRERREGISTRO_H1.md` (`5b2b931619eead3c…`).
- `exact-lattice-quantiles` (`b2ce6985e7a2`, limpio): el acta declara `7`
  tablas con líneas estrictamente crecientes, nombres y columnas únicos, `blob`
  hexadecimal de 40, `30` anclas con periodo par y márgenes en `[0,1]`, y `4`
  puntos ciegos declarados.

**Tres refutaciones que valen más que los aciertos.** Cada una era un falso
positivo del propio auditor antes de ser una nota:

1. `perfiles_totales` vale `965` en `T3` y `12` en `T7` del mismo documento. No
   es contradicción: son dos conceptos homónimos. Por eso K2 exige parámetros
   en el nombre; sin ellos, la ley no se aplica.
2. `Σ total` de `tabla_niveles` **no** es `total_q{n}` (`128` vs `16`;
   `8 192` vs `223`). `total_q{n}` cuenta perfiles *realizables*, mientras que
   `tabla_niveles` particiona realizables **más** impostores. La ley correcta
   es `Σ real = realizables`, y se cumple. La primera versión del auditor marcó
   dos divergencias aquí: eran suyas, y se retiraron dejando un `NO_APLICA`
   explícito que explica por qué.
3. `sha256_moduloK` no es el hash del JSON de la evidencia: es el hash del
   **instrumento** del módulo K. Leerlo como hash de fichero habría producido
   21 falsos positivos. Leído bien, es la cadena de custodia entre módulos.

También se descartó antes de codificar `puente_tv` como distribución: sus
valores suman `0`, `2/9`, `8/27`… porque no es una medida de probabilidad.
Y `EVIDENCIA_DFT_MODULO4.json` declara `137` chequeos sin `filas`: el auditor
declara `NO_APLICA` y no inventa la suma que el sujeto no expone.

**El recibo unificado** (`ejemplos/recibo_unificado_custodia.py`, `18 900` B,
`h16=92c5719f401f1ce1`) compone las tres aristas históricas —D (deriva), A
(atestación Lean), K (conservación)— en un solo documento con un solo
veredicto, sin fusionar las mediciones: cada arista conserva su `rc` y su
digesto. El axioma que hace que la composición signifique algo es la
**identidad del sujeto**: tres instrumentos que dicen medir el mismo árbol deben
coincidir en commit, árbol, sucias y `h16`. Si no coinciden, el sujeto cambió
durante la medición y el veredicto no puede ser afirmativo.

Tres estados, y ninguna promesa de más: `APTO` exige que las aristas
aplicables hayan medido y que la identidad cierre; `NO_APTO` señala una
divergencia medida; `INDETERMINADO` es la negativa a dar verde sin medir. Una
arista que el sujeto no declara se marca `—` (fuera de alcance) y **no** cuenta
como fallo: no se puede suspender a quien no presentó ese examen. Un sujeto sin
materia medible tampoco es `APTO`: sería un verde vacío.

| sujeto | D | A | K | dictamen |
|---|---|---|---|---|
| `investigacion-espectral-fibracion` | 0 | — | 0 | `APTO` |
| `investigacion-cifrado-grados-libertad` | 0 | — | 0 | `APTO` |
| `exact-lattice-quantiles` | 2 | — | 2 | `INDETERMINADO` |
| `formalizacion-monotile` | 0 | 1 | — | `NO_APTO` |

Dictamen: `ejemplos/auditoria_unificada_2026-12-03.md` (`5 050` B,
`h16=f87ff9b518795085`); recibo canónico:
`ejemplos/recibo_unificado_2026-12-03.json` (`6 680` B,
`h16=20c28258843bc24f`), digesto
`731c921b91fce8ffc07f807b64f3b1bb0a62ef435b29cdeb75aca5c579ac03db`.
Ambos se re-emitieron en el Acto 17 sobre la foto viva de los cuatro sujetos
(`93b613827230`, `768c5c5bfb5b`, `bd7639dd093b`, `8d36465de411`) para que el
recibo canónico publique su bloque de superficie. La tabla de veredictos no
cambió; los commits y las `sucias` son los que cada fila declara.

Dos matices que el dictamen declara en vez de esconder. `exact-lattice-quantiles`
queda `INDETERMINADO` porque el acta que cita (`a6975e65…`) no está en su propio
ODB: solo aparece en `platino-labs`, fuera del perímetro. Los dos instrumentos
lo dicen por separado —D con `7` anclas no medidas, K con `1`— y esa coincidencia
es la mejor prueba de que la arista funciona. `formalizacion-monotile` avanzó a
mitad del acto de `1986fcac13b2` a `20dd009dbc93`: allí la evidencia ya cierra
`32/32`, pero subsiste un axioma `native_decide` en `HatP0.patch_disjoint`
(`P0.lean`), que la frontera `[propext, Classical.choice, Quot.sound]` no
admite. En la re-emisión del Acto 17 el sujeto está en `8d36465de411` con `15`
sucias y los mismos `4` críticos: el `native_decide` sigue ahí y el `NO_APTO`
también, porque la medición no cambió de dueño.

**H3 no se midió y se declara.** La prueba de campo externa —un cliente real
usando el recibo— habría exigido red y un tercero, ambas cosas fuera de este
perímetro. Queda como hipótesis abierta, no como resultado.

Canarios `--self-test`: `8/8` en el auditor de conservación (agregación,
partición, homónimo, sello roto, acta desordenada, acta ausente, y el caso
negativo que exige **no** marcar `perfiles_totales`), y `5/5` en el recibo
unificado (`APTO`, `NO_APTO`, `INDETERMINADO`, identidad rota e identidad
intacta). Dos corridas idénticas dan `cmp` byte a byte en el recibo y en el
dictamen.

### Acto 15 · paquete B2B y cartera multi-sujeto

Un recibo que solo puede leer quien lo emitió no sirve fuera de casa. El Acto 15
convierte la medición en un **paquete verificable por un tercero**: cinco
ficheros, cero dependencias, cero red, y un verificador que recalcula todo lo
que el paquete afirma.

El paquete vive en `ejemplos/paquete_b2b_2026-12-03/`:

| fichero | bytes | función |
|---|---:|---|
| `recibo_unificado.json` | `9 284` | agregado canónico de los ocho sujetos |
| `recibo_compuesto.json` | `23 183` | composición `recibo-dag/1` de la cartera |
| `verificar_recibo_autonomo.py` | `6 775` | verificador autónomo (solo stdlib) |
| `DICTAMEN_B2B.md` | `9 235` | dictamen ejecutivo legible |
| `MANIFIESTO_SHA256.txt` | `353` | integridad de los otros cuatro |

**H15_1 · verificador autónomo.** `ejemplos/plantilla_verificar_recibo_b2b.py`
tiene `137` líneas (`124` de código), importa solo `hashlib`, `json`, `sys` y
`pathlib`, y **no** importa `custodia`. Recalcula los digestos de los dos
recibos, las leyes de arista y de agregación, la conservación de la composición
y el manifiesto. Su `--self-test` muta **cada byte** de los cinco ficheros
entregados y exige detección total: en este paquete, `48 830/48 830`
mutaciones detectadas, `RC 0`. El verificador normal devuelve el veredicto del
recibo (`RC 1`), y devuelve `RC 3` si el paquete no cierra.

**H15_2 · composición `recibo-dag/1`.** `ejemplos/empaquetar_auditoria_b2b.py`
mide los sujetos, los ordena por etiqueta —no por el orden de entrada— y
compone un DAG con nodo `cartera`, ramas por sujeto, página de digestos y
salida. La agregación es la del recibo unificado: `NO_APTO` domina,
`INDETERMINADO` sobrevive si no hay `NO_APTO`, y una arista ausente es
`no_aplica`, nunca un falso `NO_APTO`. El compuesto declara `conservado=false`,
`sostiene=false`, `veredicto=divergente`, `no_soportadas` con los tres sujetos
que no están intactos y digesto
`f57bc2b5e46db31d29b87d90af44257e1128e6576a89b0140acaef56fabcbcee`.
Su `--self-test` cubre `10/10`: orden independiente byte a byte, propagación de
los tres veredictos, `no_aplica` explícito y mutación de un byte.

**H15_3 · externos reales, sin falsos positivos.** La cartera incluye tres
repositorios ajenos medidos en solo lectura:

| sujeto | commit | D | A | K | dictamen |
|---|---|---:|---:|---:|---|
| `primer/ace-step-ui` | `a1fdf91829ec` | 1 | — | — | `NO_APTO` |
| `agent-browser` | `6323df571ffd` | 0 | — | — | `APTO` |
| `free-claude-code` | `e2fa4b66d944` | 0 | — | — | `APTO` |

`ace-step-ui` es un hallazgo real: `setup.sh:70` ejecuta `npm run migrate`,
pero `package.json` no declara el script (`D1 SIN_OBJETO`), y cuatro variables
críticas (`GEMINI_API_KEY`, `PYTHON_PATH`, `WHISPER_CMD`, `WHISPER_PATH`) se
leen sin declarar. Para llegar a los otros dos sin falsos positivos hubo que
corregir el auditor D, no el sujeto:

1. `LOCALAPPDATA`, `APPDATA`, `PROGRAMFILES`, `SYSTEMROOT`, `USERPROFILE` y
   similares son variables de sistema operativo, no configuración del proyecto.
2. Una variable declarada en una plantilla `.env.*` —incluidas sus líneas
   comentadas— o en documentación versionada (`.md`, `.mdx`, `.rst`, `.txt`)
   está declarada; se registra como `documentadas_en_docs`, no como crítica.
3. `os.environ["X"] = "1"` es una **escritura**, no una lectura: excluir el
   lado izquierdo retiró el falso positivo `PTB_TIMEDELTA` de
   `free-claude-code`.

No hay allowlist por vendor: la exención exige evidencia en el propio fuente o
en su documentación. Así, `VERCEL_OIDC_TOKEN` se exime porque aparece explicado
en el comentario del mismo fuente, y las `FCC_*` porque están en
`smoke/README.md`.

**Determinismo y límites.** Dos corridas sobre una copia congelada de la misma
cartera dan `cmp` byte a byte en los cinco ficheros (`5/5`). Sobre los originales
la reproducibilidad no se puede prometer: los externos reciben escrituras
ajenas mientras se mide. Por eso cada ficha declara `sucias` y `h16`, que fijan
el estado exacto medido; el paquete certifica esa foto, no el futuro del
repositorio. El `--handoff-check` sigue en `RC 1` (`2/10`) y no se repina.

### Acto 16 · cliente único, SARIF y frontera declarada

El Acto 15 servía para enseñar una cartera; el Acto 16 sirve para entregar un
solo cliente sin filtrar los demás. Un paquete B2B no puede contener rutas,
hashes ni recibos de otros repositorios, y un CI no puede adivinar dónde está
la grieta. El Acto 16 añade tres piezas:

**H16_1 · paquete aislado de cuatro ficheros.** `empaquetar_auditoria_b2b.py`
admite `--sujeto-unico RUTA --salida-dir DIR`. Emite exactamente
`DICTAMEN_CLIENTE.md`, `MANIFIESTO_SHA256.txt`, `recibo_cliente.json` y
`verificar_recibo_autonomo.py`; el recibo solo publica la etiqueta del sujeto,
nunca su ruta absoluta, y no incorpora hashes ni documentos de terceros. La
plantilla nueva (`plantilla_verificar_recibo_cliente.py`, `178` líneas en el
Acto 16; `229` tras la validación de superficie del Acto 17) es autocontenida:
recalcula el digesto, las leyes de arista, la coherencia de la frontera y el
manifiesto. Su `--self-test` muta cada byte de los cuatro ficheros y exige
detección total; las cifras del Acto 16 fueron `9 465/9 465` en
`agent-browser`, `10 106/10 106` en `formalizacion-monotile` y `9 996/9 996` en
`ace-step-ui`, y el Acto 17 las re-mide sobre los paquetes finales.

**H16_2 · SARIF 2.1.0 determinista.** `--sarif RUTA.sarif` emite un documento
válido con las reglas `D1` (scripts), `D2` (entorno) y `D3` (anclas). Cada
resultado lleva `level=error` solo para los estados críticos y una `location`
exacta `archivo:linea`; `D1`/`D2` usan el `origen` medido y `D3` apunta a la
línea del manifiesto que contiene la declaración desfasada. Dos corridas
consecutivas del mismo sujeto dan `cmp` idéntico, y el SARIF de la cartera de
ejemplo se ordena por regla, URI y línea, no por el orden de entrada.

**H16_3 · `APTO` no es lo mismo que `APTO_CON_FRONTERA`.** Un axioma
`native_decide` no es deuda nueva si coincide **1:1** con el manifiesto sellado
del propio sujeto (`archivos` de `EVIDENCIA_P1_KERNEL.json`, con
`modificado:false` y sello vigente por `sha256`, `bytes` y `lineas`). En ese
caso el axioma extra deja de contar como crítico y se nombra la frontera; el
dictamen pasa a `APTO_CON_FRONTERA`. Cualquier `sorry`, cualquier axioma extra
no declarado y cualquier sello roto siguen siendo `NO_APTO`. El emparejamiento
normaliza el prefijo de módulo (`HatP0.`) pero no acepta coincidencias por
sufijo arbitrario.

Canarios `--self-test` del empaquetador: `25/25`. Además de los casos del Acto
15, cubren los cinco casos de frontera —axioma documentado
(`APTO_CON_FRONTERA`), segundo `native_decide` no documentado, `sorry`, sello
lineal roto y axioma renombrado—, el paquete de cliente con y sin hallazgos, la
ausencia de referencias ajenas, el determinismo byte a byte y el SARIF con
`D1`/`D3` en `error` y línea exacta.

**Paquetes de ejemplo.** `ejemplos/paquete_cliente_2026-12-03/` contiene tres
clientes y un SARIF:

| cliente | commit | estado | digesto |
|---|---|---|---|
| `agent-browser` | `6323df571ffd` | `APTO` (rc 0) | `c5ac7816c17c1461` |
| `formalizacion-monotile` | `8d36465de411` | `APTO_CON_FRONTERA` (rc 0) | `c9d5c160c11e829c` |
| `ace-step-ui` | `a1fdf91829ec` | `NO_APTO` (rc 1) | `59feac145419c625` |

Los paquetes se regeneraron en el Acto 23 con el bloque **k-ario** de Möbius
(cuatro clases, `15` subconjuntos, `11` coeficientes, `6` pares), el reparto de
Shapley, el núcleo y el defecto de submodularidad. Los commits y veredictos son
los mismos de la foto del Acto 16; la
regeneración usa un clon temporal en el commit fijado (`git clone --shared` +
`checkout`), de modo que el sujeto no se toca y el árbol medido queda limpio.
`custodia.sarif` se re-emitió sobre la cartera de ocho sujetos: `45` resultados
`D1`/`D2`/`D3` (`6 error`, `39 warning`) en `34 377` B; con los tres clientes
tenía `23`. La caída de `D1` de `6` a `1` es deriva real del sujeto
`protocol-core` (su `README` ya no cita cinco veces
`examples/verificar_recibo_externo.py`), no un cambio de regla. El paquete de
`formalizacion-monotile` se generó sobre una copia congelada del sujeto porque
el original recibió escrituras ajenas durante la sesión; la ficha declara
`commit`, `sucias` y `h16`, y no promete el futuro del repositorio.

**Hipótesis estratégica · de la geometría al grado de libertad.** Leído en
conjunto, el corpus no avanza acumulando teoremas: avanza **reduciendo grados
de libertad**. Una separación geométrica, una tabla de cuantiles exactos o un
sello Lean valen porque acotan el espacio de configuraciones realizables y
declaran dónde termina lo demostrado. La custodia mide esa misma frontera en
otro plano: no «¿es correcto?», sino «¿cuántos grados de libertad declara el
sujeto y cuántos puede sostener con evidencia?». De ahí una hipótesis
falsable: el valor comercial no está en el tamaño del repositorio sino en la
**superficie declarada** —número de afirmaciones, axiomas y artefactos— y en la
distancia entre lo declarado y lo realizable. La aplicación externa sería
vender un dictamen de frontera por cliente: bundle verificable y SARIF en su
CI, precio por superficie expuesta y no por líneas de código, y un registro de
fronteras declaradas que permita comparar versiones. La hipótesis cae si los
clientes no pagan por esa frontera o si la medida no anticipa incidentes; hasta
entonces es una hipótesis, no un resultado.

### Acto 17 · superficie de frontera, progresión y CI

Un dictamen dice «apto» o «no apto», pero no dice cuánto declara el sujeto ni
cuánto de eso sostiene. Esa distancia es la materia comercial: un cliente no
compra una lista de hallazgos, compra saber cuántas obligaciones declaró y
cuántas puede respaldar con sus propios artefactos. El Acto 17 la mide con
aritmética exacta y la convierte en tres piezas: una métrica que todo recibo
publica, un comparador de progresión entre dos fotos y una ficha de superficie
con su integración en CI.

**H17_1 · `ΔG = declarada − sostenida`.** Cada unidad es una obligación que el
sujeto declara y que un instrumento intenta sostener, por arista:

| arista | unidad declarada | unidad sostenida |
|---|---|---|
| `D1` | referencia a comando o ruta | referencias que resuelven **dentro** del árbol |
| `D2` | lectura de variable de entorno | lecturas **no críticas** |
| `D3` | tabla declarada en manifiesto | tablas **conformes** |
| `A` | módulo o artefacto declarado | módulos y artefactos **conformes** |
| `K` | ley de conservación declarada | leyes en estado **`CONFORME`** |

La frontera es todo lo demás: contexto externo de `D1` (una referencia que vive
fuera del árbol), lectura de entorno crítica, tabla no conforme, módulo no
conforme y ley no conforme **o no aplicada**. Por eso `ΔG` mide superficie, no
gravedad: un sujeto `APTO` puede tener frontera —herramientas externas, leyes
que no le aplican— sin tener fallos. `cobertura_frac` es `sostenida/declarada`
reducida con `gcd` y sin coma flotante; `escala_superficie` usa umbrales
enteros (`S` < 32, `M` 32–127, `L` ≥ 128). El bloque `superficie_frontera` viaja
en el recibo unificado y en el recibo de cliente, y los verificadores autónomos
lo **recomputan**: exigen `sostenida ≤ declarada`, `brecha = declarada −
sostenida`, la fracción reducida, la escala y la suma de `por_arista`. Una
edición del número sin tocar la aritmética no pasa, aunque se reselle el
digesto.

Cartera de ocho sujetos (`paquete_b2b_2026-12-03/`, foto declarada por cada
fila):

| sujeto | commit | sucias | dictamen | decl. | sost. | `ΔG` | cobertura | escala | frontera |
|---|---|---:|---|---:|---:|---:|---|---:|
| `ace-step-ui` | `a1fdf91829ec` | 0 | `NO_APTO` | 42 | 36 | 6 | `6/7` | M | 0 |
| `agent-browser` | `6323df571ffd` | 0 | `APTO` | 43 | 43 | 0 | `1/1` | M | 0 |
| `exact-lattice-quantiles` | `bd7639dd093b` | 8 | `INDETERMINADO` | 97 | 96 | 1 | `96/97` | M | 0 |
| `formalizacion-monotile` | `8d36465de411` | 3 | `NO_APTO` | 59 | 57 | 2 | `57/59` | M | 1 |
| `free-claude-code` | `e2fa4b66d944` | 0 | `APTO` | 33 | 33 | 0 | `1/1` | M | 0 |
| `investigacion-cifrado-grados-libertad` | `768c5c5bfb5b` | 0 | `APTO` | 11 | 10 | 1 | `10/11` | S | 0 |
| `investigacion-espectral-fibracion` | `019cbe71611a` | 10 | `APTO` | 177 | 147 | 30 | `49/59` | L | 0 |
| `protocol-core` | `59102e4a6423` | 0 | `APTO` | 41 | 36 | 5 | `36/41` | M | 0 |

Total: `503` unidades declaradas, `458` sostenidas, `ΔG = 45`. El caso que
mejor enseña la métrica es `investigacion-espectral-fibracion`: `APTO` con
`ΔG = 30`, porque sus `30` leyes `NO_APLICA` no son fallos, son frontera
declarada. El que más cuesta es `ace-step-ui`: `ΔG = 6` sobre `42` y un
`NO_APTO` que la superficie no maquilla.

**H17_2 · progresión entre fotos.** `empaquetar_auditoria_b2b.py
--comparar-recibos ANTERIOR.json ACTUAL.json [--salida PROGRESION.json]` emite
`recibo_progresion.json` (`recibo-progresion-custodia-v1`) con un orden
lexicográfico declarado: rango del dictamen (`NO_APTO` < `INDETERMINADO` <
`APTO_CON_FRONTERA` < `APTO`) > `brecha_delta_g` > `críticos + no medidos` >
`frontera_declarada`. Subir de rango o bajar cualquier criterio es `MEJORA`;
bajarlo es `REGRESION`; todo igual es `ESTABLE`. `MEJORA` y `ESTABLE` devuelven
`RC 0`; `REGRESION`, `RC 1`; sujetos distintos, sello roto o aritmética de
superficie inconsistente, `RC 3`. El digesto es propio y la salida es
determinista (`cmp` idéntico en dos corridas).

Corrida real: la copia congelada de `formalizacion-monotile` (`8d36465de411`,
limpia) pasó a `NO_APTO` cuando el árbol vivo acumuló escrituras ajenas —
`APTO_CON_FRONTERA -> NO_APTO`, `ΔG +2`, `criticos +2`, digesto
`1c530b5c0b23605e`, `RC 1`—. Comparar la foto consigo misma da `ESTABLE`
(`RC 0`); comparar `monotile` contra `agent-browser` da `RC 3`; y una
manipulación de `sostenida` **resellada** con el digesto recalculado también da
`RC 3`, porque la aritmética se recomputa antes de comparar. Un recibo anterior
al Acto 17 no es comparable: sin `superficie_frontera` no hay orden que
declarar.

**H17_3 · superficie y CI en el dictamen de cliente.** `DICTAMEN_CLIENTE.md`
añade una sección **Superficie expuesta** con la tabla por arista y los totales,
más un snippet de GitHub Actions que emite el paquete (`--sujeto-unico .
--salida-dir custodia --sarif custodia.sarif`), ejecuta
`verificar_recibo_autonomo.py` y publica el SARIF con
`github/codeql-action/upload-sarif@v3`. El contrato de cuatro ficheros no se
toca: la ficha es texto dentro del dictamen, no un quinto fichero. El paquete
sigue cerrando con `RC 0`/`RC 1` según el veredicto y detecta **cada byte**
mutado de sus cuatro ficheros: `13 796/13 796` en `agent-browser`,
`14 583/14 583` en `formalizacion-monotile`, `14 327/14 327` en `ace-step-ui`
y `62 632/62 632` en la cartera de ocho sujetos.

**Determinismo.** Dos corridas completas sobre copias estables dan `cmp` byte a
byte en `14/14` comparaciones: los cuatro ficheros de dos corridas
independientes en dos clientes, los cinco de la cartera y el `.sarif`. El
recibo unificado con `--recibo-salida` y `--dictamen-md` también es idéntico en
dos corridas sobre los mismos dos sujetos. La determinación no depende de la red
ni del reloj: no hay ninguno de los dos en el camino de emisión.

Canarios nuevos del empaquetador: `11` (mejora, estable, regresión por
dictamen, por `ΔG` y por frontera, sujetos distintos, hash manipulado, CLI
determinista, CLI con digesto, CLI con `RC` y recibo real). Total `36/36`;
`recibo_unificado_custodia.py` sube a `8/8` con los tres canarios de superficie
(`APTO` con `ΔG = 2`, `NO_APTO` con `ΔG = 3` e `INDETERMINADO` con `0/1`).

### Acto 18 · trayectoria de commits, recibos autocontenidos y gate de CI

El Acto 18 mide el movimiento, no solo la foto: recorrer los últimos commits de
un sujeto, reconocer los recibos que se verifican a sí mismos y convertir la
política de frontera en un gate que bloquea al cliente. Sigue sin red, sin
reloj y sin escribir en ningún árbol externo.

**H18_1 · `--auditar-trayectoria`.** `--auditar-trayectoria RUTA --n-commits N
[--salida TRAYECTORIA.json]` toma los `N` commits alcanzables desde `HEAD`, los
ordena del más viejo al nuevo, materializa cada uno con `git archive` en una
copia temporal limpia, mide las tres aristas y encadena las fotos con el
comparador del Acto 17. La copia se inicializa como repositorio local con fechas
fijas y se elimina al terminar; el sujeto solo se lee. La identidad del recibo
se normaliza al commit original (`raiz`, `commit`, `arbol`, `sucias = 0`,
`h16 = e3b0c44298fc1c14`), de modo que dos corridas dan el mismo archivo byte a
byte. El `RC` de la trayectoria es el del commit medido como `HEAD`: medir
historia no es un fallo y un `ΔG` que sube sigue siendo frontera, no
divergencia.

| sujeto | commits | rango | `ΔG` | dictamen | transiciones | `RC` |
|---|---:|---|---:|---|---|---:|
| `agent-browser` | 4 | `2c7991c9`→`6323df57` | `0,0,0,0` | `APTO` | `ESTABLE×3` | 0 |
| `ace-step-ui` | 1 | `a1fdf91` | `6` | `NO_APTO` | — | 1 |
| `free-claude-code` | 4 | `a437df59`→`e2fa4b66` | `0,0,0,0` | `APTO` | `ESTABLE×3` | 0 |
| `protocol-core` | 4 | `decee9b1`→`0bdada1f` | `7,7,7,7` | `NO_APTO` | `ESTABLE×3` | 1 |

`agent-browser` declara y sostiene `42`, `42`, `43` y `43` en sus cuatro
commits; `free-claude-code`, `33` en los cuatro; `ace-step-ui` declara `42` y
sostiene `36` en su único commit; `protocol-core` declara `38,41,41,43` y
sostiene `31,34,34,36`, siempre con `ΔG = 7`. `protocol-core` avanzó durante la
sesión: la foto publicada es la de `0bdada1f` y dos corridas consecutivas sobre
ese mismo `HEAD` dieron `cmp` byte a byte. Los cuatro sujetos repitieron
`cmp` idéntico en dos corridas y no dejaron copias temporales. Los digestos de
trayectoria fueron `315abd233e8726c0` (`agent-browser`), `447179955d85afbd`
(`ace-step-ui`), `d19c9858822bf0e7` (`free-claude-code`) y
`42424ca4db9942a0` (`protocol-core`).

**H18_2 · recibos autocontenidos.** `exact-lattice-quantiles` @ `9f17279`
dejó de ser `INDETERMINADO`: sus cuatro recibos de demanda, rotación,
estaciones y capacidad declaran `hash_scope`, traen un `sha256` canónico
(`sha256(json sin sha256, sort_keys, separators=(",",":"), ensure_ascii=True)`),
no usan `float` y su aritmética se deduce de sus propios campos. La arista `K5`
los verifica sin ejecutar código del sujeto: `53/53` leyes conformes, cero
discrepancias y cero falsos positivos. El dictamen es `APTO` con `RC 0`,
`declarada = 160`, `sostenida = 152`, `ΔG = 8`, cobertura `19/20` y escala `L`.

La frontera se re-ancló con una regla estrecha: si `source.path` es una ruta
**externa** y su blob no está en el ODB del sujeto, la tabla citada queda
`NO_APLICA` como `CITA_EXTERNA` y suma a la frontera (`ΔG`), no al fallo ni al
cero. La guardia anti-evasión impide abusar de ella: si `source.path` es una
ruta versionada del sujeto y el blob falta, sigue siendo `NO_MEDIDO`. Así, las
`7` tablas del acta citadas pero no sostenidas aparecen como
`D3 tablas = 7 · citas_externas = 7`, y `K4` cierra `17` leyes (`16` conformes,
`1` no aplica por cita externa). El canario de mutación confirma el sello:
íntegro `RC 0` con `53` leyes; mutado `RC 1` con una discrepancia en
`verificacion.discrepancias` de `recibo_demanda_20261203.json`; `CANARIO OK` y
`RC 0` global.

**H18_3 · `--emitir-gate-ci`.** `--emitir-gate-ci RUTA --salida-dir DIR` escribe
`.github/workflows/custodia-gate.yml` y `custodia/politica_frontera.json`
(`politica-frontera-v1`), con umbrales enteros `(S_decl, ΔG_max,
frontera_axiomatica)`, la lista de axiomas declarados, la superficie base y el
digesto canónico de la política. Copia además un verificador autónomo y la
cadena de auditoría en `custodia/`, para que el workflow no instale nada. El
gate invoca la medición del sujeto y `--sarif`, y bloquea con `RC 1` cuando el
sujeto no es `APTO`, cuando `declarada > S_decl`, cuando `ΔG > ΔG_max`, cuando
aparece un axioma no declarado o crece su número, cuando hay `sorry` o cuando
la frontera trae no declarados. Una política con el digesto manipulado se
rechaza con `RC 3`. No toca el paquete de cuatro ficheros del cliente: no
emite `recibo_cliente.json` ni ningún quinto fichero.

`agent-browser` emitió umbrales `(43, 0, 0)` y el gate dio `GATE VERDE` con
`RC 0`; `exact-lattice-quantiles` emitió `(160, 8, 0)` y también verde. Bajar
`ΔG_max` a `7` produjo `GATE_DELTA_G` y `RC 1`; vaciar los axiomas declarados
en el sujeto con `native_decide` produjo `GATE_AXIOMA` y `RC 1`. Dos emisiones
del gate dieron los ocho ficheros idénticos byte a byte (`diff -rq` vacío). La
política de `agent-browser` selló `66d9432a5a51d707` y la de
`exact-lattice-quantiles`, `422025afb82755d5`.

**Cierre.** `empaquetar_auditoria_b2b.py --self-test` `RC 0` (`53/53`, con
`17` canarios nuevos de trayectoria y gate), `auditar_conservacion_certificados.py
--self-test` `RC 0` (`14/14`), `recibo_unificado_custodia.py --self-test`
`RC 0` (`8/8`), `auditar_atestacion_lean.py --self-test` `RC 0` (`4/4`),
`verify_all.py --self-test` `RC 0` (`24/24`, raíz `b4620fd68bff7e86`) y
`custodia-audit --self-test` `RC 0` (`8/8`). `verify_all --handoff-check` sigue
`RC 1` (`2/10`: espectral y monotile, con escrituras ajenas); no se repina.
`__pycache__ = 0`, temporales borrados y `git status` limpio tras el commit.

### Acto 19 · calibrar la deriva y extender las leyes

El Acto 19 no añade superficie: corrige la que ya se medía. Un falso positivo no
es un hallazgo, es ruido que enseña al cliente a ignorar el dictamen. Por eso
primero se afinan las reglas de `D1`/`D2`/`D3` para que midan el bloque tal como
se ejecuta, después se extienden las leyes de conservación a los tres esquemas
B2B que todavía no tenían verificador, y al final se empaqueta todo el
diagnóstico en una sola orden. Sigue sin red, sin reloj y sin allowlist por
repositorio.

**H19_1 · deriva estructural sin allowlist.** El falso positivo nacía de leer
una referencia de nombre desnudo contra la raíz del sujeto cuando el bloque la
ejecuta en otro directorio: `cd /tmp/auditor`, `cd capsula/`, o una copia con
`cp` que deja el fichero donde el bloque lo espera. La regla nueva resuelve cada
referencia contra el **cwd efectivo del bloque** (siguiendo los `cd` que el
propio bloque escribe), reconoce como `GENERADO` los directorios que el bloque
anuncia (`--salida-dir`, `--*-dir`, una opción con valor terminado en `/` como
`--capsula capsula/`, `mkdir`) y, si un nombre base resuelve a **un único**
fichero versionado, lo acepta como `INTERIOR`; con varias coincidencias sigue
siendo `CONTEXTO`. Un `cd` absoluto solo cuenta como directorio efectivo si el
bloque lo escribe como copia, `mkdir` o salida; si no, es ruta de ejemplo y el
bloque se lee desde la raíz. `D1` críticos son `SIN_OBJETO`, `FUERA_DE_ARBOL`,
`NO_MEDIDO` y `DINAMICO`; `CONTEXTO` y `GENERADO` no son críticos.

| sujeto | commit | D1 decl. | interior | contexto | generado | sin objeto | críticos | dictamen | `RC` |
|---|---|---:|---:|---:|---:|---:|---:|---|---:|
| `protocol-core` | `0bdada1f` | 43 | 43 | 0 | 1 | 0 | 0 | `APTO` | 0 |
| `agent-browser` | `6323df571ffd` | 14 | 14 | 0 | 0 | 0 | 0 | `APTO` | 0 |
| `free-claude-code` | `e2fa4b66d944` | 12 | 12 | 0 | 0 | 0 | 0 | `APTO` | 0 |
| `ace-step-ui` | `a1fdf91829ec` | 17 | 16 | 0 | 0 | 1 | 5 | `NO_APTO` | 1 |

`protocol-core` pasa de `ΔG = 7` a `ΔG = 0` sobre `44` referencias (una de ellas
generada por el propio bloque), y los dos sujetos limpios cierran `14/14` y
`12/12`. `ace-step-ui` conserva el contraejemplo real: `setup.sh:70` ejecuta
`npm run migrate` y `migrate` no existe en `server/package.json`; sus cinco
críticos (`1` de `D1` y `4` de `D2`) siguen intactos y el dictamen sigue
`NO_APTO` con `RC 1`. No hay lista blanca: la regla es la misma para los cuatro.

**H19_2 · leyes sobre los esquemas B2B.** `K6` mide tres esquemas que compartían
forma pero no tenían verificador: `recibo-red/1`, `b2b-layout-v1` y
`recibo-maestro-corpus-v2`. Para cada uno se declara la aritmética exacta
(`Fraction`, cero `float`) y el digesto canónico; `b2b-layout-v1` solo se mide
si el documento declara `sha256` —las entradas `LAYOUT_*.json` comparten esquema
pero no son recibos— y el maestro sella sobre JSON `indent=2`, `sort_keys=True`,
`ensure_ascii=False` más `"\n"`, excluyendo el propio `sha256`.

| sujeto | commit | esquema | leyes | conformes | divergentes | `RC` |
|---|---|---|---:|---:|---:|---:|
| `protocol-core` | `0bdada1f` | `recibo-red/1` | 23 | 23 | 0 | 0 |
| `formalizacion-monotile` | `1a967fba` | `b2b-layout-v1` | 70 | 70 | 0 | 0 |
| `sintesis-corpus-b2b` | `57033977` | `recibo-maestro-corpus-v2` | 25 | 25 | 0 | 0 |

El canario muta **un solo dígito** del cuerpo sin re-sellar y exige que la ley
caiga: `masa` `3 -> 4` en el recibo de red, `vertices` `168 -> 268` en el layout
y `resumen.medidas` `37 -> 47` en el maestro. Cada mutación da `RC 1` con dos
leyes divergentes (digesto y aritmética), una por esquema; el íntegro da `RC 0`.
El `--self-test` de conservación cierra `22/22`.

**H19_3 · `--diagnostico-completo`.** `--diagnostico-completo RUTA
--salida-dir DIR` emite en una sola orden lo que antes exigía tres:
`DIR/cliente/` (los cuatro ficheros autocontenidos), `DIR/diagnostico.sarif`
(aristas `D1`/`D2`/`D3` para el CI) y `DIR/ci/` (workflow, política de frontera
y cadena de auditoría). El paquete tiene `14` ficheros en total y no cita
ninguna ruta absoluta del auditor ni del sujeto: el emisor recorre la salida y
aborta con `RC 3` si encuentra `$HOME` o la ruta del sujeto.

Corrida real: `protocol-core` emite `cliente=4`, `sarif=1`, `ci=9` (`14`
ficheros) con `RC 0`; `sintesis-corpus-b2b` emite lo mismo con `sarif=0`;
`formalizacion-monotile` cierra `sarif=0` y `RC 1` por su dictamen. Dos corridas
sobre el mismo árbol dan `diff -r` vacío en `protocol-core` y
`sintesis-corpus-b2b`; `formalizacion-monotile` difiere solo mientras un proceso
ajeno reescribe su árbol y vuelve a ser idéntico cuando las escrituras paran.
Cero apariciones de `/Users/marlene` en los `14` ficheros de las tres corridas.

**Cierre.** `empaquetar_auditoria_b2b.py --self-test` `RC 0` (`63/63`, con los
canarios nuevos de contexto, SARIF y diagnóstico: determinismo byte a byte,
`cliente=4`, cero rutas y las tres salidas), `auditar_conservacion_certificados.py
--self-test` `RC 0` (`22/22`), `recibo_unificado_custodia.py --self-test`
`RC 0` (`8/8`), `auditar_atestacion_lean.py --self-test` `RC 0` (`4/4`),
`verify_all.py --self-test` `RC 0` (`24/24`, raíz `b4620fd68bff7e86`) y
`custodia-audit --self-test` `RC 0` (`8/8`). `verify_all --handoff-check` sigue
`RC 1` (`2/10`: espectral y monotile, con escrituras ajenas); no se repina.
`__pycache__ = 0`, temporales borrados y `git status` limpio tras el commit.

### Acto 20 · el tamaño no gobierna la frontera

El Acto 20 pone a prueba una intuición cómoda: que un repositorio más grande
declara más obligaciones y, por tanto, tiene más frontera. La intuición es
falsa. El benchmark mide el `HEAD` de ocho sujetos con `git archive` y tabula
`(sujeto, commit, archivos, lineas, S_decl, S_sost, ΔG, cobertura_frac,
estado)`. Dos corridas sobre los mismos `HEAD` dan el mismo fichero byte a byte
(`cmp`) y el documento no cita rutas absolutas.

| sujeto | commit | líneas | `S_decl` | `S_sost` | `ΔG` | cobertura | estado |
|---|---|---:|---:|---:|---:|---|---|
| `ace-step-ui` | `a1fdf91829ec` | 259 385 | 42 | 36 | 6 | `6/7` | `NO_APTO` |
| `agent-browser` | `6323df571ffd` | 158 877 | 43 | 43 | 0 | `1/1` | `APTO` |
| `free-claude-code` | `e2fa4b66d944` | 70 922 | 33 | 33 | 0 | `1/1` | `APTO` |
| `formalizacion-monotile` | `3293291abc59` | 64 641 | 139 | 139 | 0 | `1/1` | `APTO` |
| `protocol-core` | `da176f06d304` | 53 832 | 127 | 122 | 5 | `122/127` | `NO_APTO` |
| `investigacion-espectral-fibracion` | `da70226c18ab` | 32 236 | 197 | 165 | 32 | `165/197` | `APTO` |
| `exact-lattice-quantiles` | `7395faf56473` | 24 775 | 178 | 170 | 8 | `85/89` | `APTO` |
| `sintesis-corpus-b2b` | `0af927d24b4f` | 4 402 | 33 | 25 | 8 | `25/33` | `NO_APTO` |

`sintesis-corpus-b2b` tiene `4 402` líneas y `ΔG = 8`; `free-claude-code` tiene
`70 922` y `ΔG = 0`. El sujeto más grande, `ace-step-ui`, tiene menos brecha
(`6`) que el sexto (`32`). La foto está en
`ejemplos/benchmark_superficie_2026-12-03.json` y se reproduce con
`--benchmark-superficie SALIDA --sujeto R…`.

**Gate aislado.** El `--self-test` de `empaquetar_b2b` copia `ci/custodia/` y
`ci/.github/` junto a un sujeto temporal, ejecuta
`python -I -B custodia/verificar_politica.py --sujeto .` con `cwd` en el
workspace y `PYTHONPATH` vacío, y exige cuatro cosas: árbol íntegro `RC 0` con
`GATE VERDE`; una línea añadida a `P0.lean` `RC 1` con `GATE_AUDITORIA`; una
política re-sellada con `umbrales.delta_g = -1` `RC 1` con `GATE_DELTA_G`; y que
`import custodia` falle, para probar que la cadena no depende del paquete del
auditor.

**`K7` · capacidad y caudal tipado.** El recibo de capacidad se reconstruye
desde su `modelo` con `int` y `Fraction`: ciclos, `Apery` por Dijkstra sobre
residuos, capacidad máxima de la ventana, rejilla uniforme, minutos muertos y
`gamma`. El caudal de `recibo-red/1` se mide por fibra `(sku, unidad)`: cada
partida cierra y un `+5` en un SKU no compensa un `-5` en otro. Medición real en
`HEAD` (ambos árboles estaban sucios): `exact-lattice-quantiles` `7395faf56473`
cierra `14/14` leyes `K7` con `RC 0`; `protocol-core` `da176f06d304` cierra
`26/26` con `RC 0`. Los canarios de un dígito sin re-sellar dan `RC 1`:
capacidad `+1` → `2` leyes divergentes; `sha256` mutado → `1`; partida `+1` →
`5`. El `--self-test` barre cada hoja entera de las fixtures y detecta `42/42`
mutaciones con cero falsos positivos.

**Cierre.** `empaquetar_auditoria_b2b.py --self-test` `RC 0` (`69/69`),
`auditar_conservacion_certificados.py --self-test` `RC 0` (`29/29`),
`recibo_unificado_custodia.py` `RC 0` (`8/8`), `auditar_atestacion_lean.py`
`RC 0` (`4/4`), `verify_all.py --self-test` `RC 0` (`24/24`) y
`custodia-audit --self-test` `RC 0` (`8/8`). `verify_all --handoff-check` sigue
`RC 1` (`2/10`, escrituras ajenas); no se repina.

### Acto 21 · acoplamiento `κ(A,B)`, `K8` externo y arnés V2

Tres frentes que no añaden un veredicto nuevo: convierten una intuición —que la
documentación y el código se sostienen juntos— en una cantidad exacta, extienden
las leyes `K8` a los commits externos que el corpus ya cita, y endurecen el arnés
que audita este repositorio. No se toca ningún archivo sellado, ningún sujeto
externo ni `HANDOFF_ANTIGRAVITY.md`.

**H21_1 · el defecto de acoplamiento.** La frontera `ΔG` no es aditiva sobre una
partición: `ΔG(A ∪ B)` no tiene por qué valer `ΔG(A) + ΔG(B)`. La diferencia es
una cantidad con signo,

`κ(A, B) = ΔG(A ∪ B) − ΔG(A) − ΔG(B)`.

Para medirla se materializa el sujeto completo en un repositorio git efímero y
se repite la medición sobre dos copias disjuntas de sus ficheros versionados:
`A = *.md` (documentación) y `B = resto`. Cada copia se convierte en un sujeto
limpio (`git init` + `commit` local, sin `.git` del original y sin cachés) y se
mide con las mismas tres aristas. `κ < 0` cuenta obligaciones que solo sostiene
la unión: exactamente las referencias que cruzan la frontera documental-código y
que una auditoría por separado contaría como rotas. `κ = 0` indica que cada
parte se sostiene por separado; `κ > 0` contaría obligaciones que aparecen al
separar. No se recorta el signo: `κ` es un entero y `cruzadas = −κ` cuando es
negativo.

Testigo sintético del self-test: `ΔG(unión)=0`, `ΔG(documentación)=1`,
`ΔG(resto)=0` → `κ = −1` con una referencia cruzada; dos corridas dan el mismo
recibo byte a byte. Los tres paquetes de cliente se regeneraron con la medición
nueva:

| sujeto | commit | A (`*.md`) | B (resto) | `ΔG(A)` | `ΔG(B)` | `ΔG(A∪B)` | `κ` | cruzadas | dictamen |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `agent-browser` | `6323df571ffd` | 25 | 325 | 0 | 0 | 0 | 0 | 0 | `APTO` |
| `formalizacion-monotile` | `8d36465de411` | 3 | 55 | 11 | 0 | 0 | −11 | 11 | `APTO_CON_FRONTERA` |
| `ace-step-ui` | `a1fdf91829ec` | 3 | 208 | 4 | 6 | 6 | −4 | 4 | `NO_APTO` |

`agent-browser` está desacoplado: sus 25 documentos y sus 325 ficheros restantes
cierran cada uno por su cuenta. En `formalizacion-monotile`, la unión cierra
`ΔG = 0` pero la documentación sola declara `11` obligaciones que el resto no
sostiene: son exactamente las referencias que cruzan la frontera, y por eso el
dictamen conserva la frontera. En `ace-step-ui`, la documentación aporta `4` y
el resto `6`, pero la unión vuelve a `6`: `κ = −4` mide las cuatro obligaciones
que solo se sostienen al leer documento y código juntos. La copia congelada de
`formalizacion-monotile` en `8d36465de411` mantiene el veredicto publicado del
Acto 16; su `HEAD` actual ya es `APTO` y habría cambiado el fixture.

El verificador autónomo del cliente comprueba que el bloque tenga las ocho
claves, que la partición sea `["documentacion", "resto"]`, que las magnitudes
sean enteras, que `κ = ΔG(unión) − ΔG(A) − ΔG(B)` y que `cruzadas = −κ` cuando
`κ < 0`; un recibo manipulado no cierra. Los tres paquetes regenerados dan
`RC 0`, `RC 0` y `RC 1` (coherentes con `APTO`, `APTO_CON_FRONTERA` y
`NO_APTO`) y dos corridas de emisión son idénticas byte a byte.

**H21_2 · `K8` sobre `HEAD` externo.** Las leyes no se ejecutan contra el árbol
vivo del sujeto: se leen los artefactos JSON del commit fijado con
`git show <commit>:<ruta>`, sin checkout, sin red y sin escribir en el sujeto.
La ley reconstruye la aritmética desde los propios campos y compara con lo
declarado; el sello solo se recalcula cuando el documento declara la convención
`canonical JSON of this object without the sha256 field`.

| fuente | pin | artefacto | lo que cierra |
|---|---|---|---|
| `exact-lattice-quantiles` | `6cdaa7fa2db5` | capacidad | `475 = 440 + 35`, `35/475 = 7/95`, `RETICULO_DOMINA` |
| `exact-lattice-quantiles` | `6cdaa7fa2db5` | estaciones | `950 − 880 = 70`, `70/950 = 7/95`, 2 estaciones, `ACOPLADO_DOMINA`, `frontera_global = false` |
| `investigacion-espectral-fibracion` | `da70226c18ab` | `EVIDENCIA_M9` | `87 = 20+31+19+9+8`, 0 fallos, 5 teoremas, cadena `351/0`, `65/10`, `1305/412`, `6/6` |
| `sintesis-corpus-b2b` | `fd59ee09c5ff` | `RECIBO_MAESTRO_CORPUS` | 15 reglas, 0 discrepancias, 37 medidas, 10 orígenes, `12 936` pares |

Corrida real de este acto: `K8 · leyes=52 conformes=51 divergentes=0
no_medidas=0 no_aplica=1`, `RC 0`, digesto `4666f3cc5baf65a4…` (el Acto 22 la
lleva a `116/116`, sin `NO_APLICA`). La única `NO_APLICA` de entonces era
`K8.cascada_perdida`: ninguno de los tres pines publicaba el recibo de la
cascada, así que no se inventa una ley. Las leyes externas usan hoja vacía y no inflan
los grados de libertad del sujeto (`declaradas=0 atadas=0 libres=0`). Los cinco
canarios de un dígito —capacidad, estaciones, resumen de M9, discrepancias del
maestro y sello— dan `RC 1` con `2`, `5`, `1`, `1` y `2` leyes divergentes; el
self-test de conservación cierra `55/55`.

**H21_2b · detectores heterogéneos y layout uniforme (corrección del Acto 22).**
El mismo `--raiz` reconoce dos familias que no comparten el esquema `recibo-/1`:
el recibo heterogéneo (`hash_scope`, `modelo.estaciones` y `cotas`) y el
`b2b-layout-v1` de 77 fichas geométricas. Las leyes se derivan de los campos y
no de un nombre fijo: agenda (`ciclo = servicio + transición`, citas, minutos),
solicitud, cotas (`producto_divisible ≥ empaquetado_exacto ≥ miope`),
asignación y ventanas (`pérdida` y `fracción`), cancelación (`congelado`,
`reubicado`, `rescate`), exactitud entera y digesto canónico; para los barridos,
los perfiles, los agregados `empaquetado`/`rescate`, el testigo y las
discrepancias contra el oráculo exacto. **Los detectores se prueban con
fixtures.** La corrida externa que este índice atribuía a
`exact-lattice-quantiles` @ `7395faf56473` era falsa: ese commit sólo publica
`src/exact_lattice_quantiles/hetero.py` y `tests/test_hetero.py`, sin
`recibo_heterogeneo.json` ni `barrido_heterogeneo.json`. Sus manifiestos
publicados son capacidad, demanda, estaciones, rotación y ventanas.

| sujeto | pin | artefactos | leyes | resultado |
|---|---|---|---:|---|
| `exact-lattice-quantiles` | `7395faf56473` | `hetero.py` + `test_hetero.py` (sin JSON heterogéneo) | — | se retira la corrida `66/65`; la familia se cubre con fixtures |
| `formalizacion-monotile` | `3293291abc59` | `RECIBO_H12_77_Z12.json` + `LAYOUT_H12_77_Z12.json` | 6 (`K8`) + 14 (`K6`) | `RC 0` |

Los canarios re-sellados de un dígito dan `RC 1` sobre fixtures:
`asignacion.perdida 100 → 101` (`1` crítica) y `vertices 1001 → 1002` en el
layout (`3` críticas: `K6.vertices`, `K8.vertices_aridad` y
`K8.geometria.vertices`). El self-test barre las familias con `16` mutaciones por
campo; en el Acto 22 crece a `68/68`.

**H21_3 · arnés V2.** El subagente auditor sube de `steps: 12` a `steps: 20`,
recibe permiso para los dos self-tests nuevos y para `--externos`, y acceso de
solo lectura a las tres raíces `K8`. El contrato de cierre del proyecto vive en
`.opencode/opencode.jsonc`: cuatro políticas `tool.use` que deniegan `edit` sobre
`/Users/marlene/platino-labs` y `/Users/marlene/plan-ingresos-30d` (con y sin
comodín) y cinco referencias de solo lectura. Las políticas son binarias, nunca
preguntan, y las referencias no conceden permisos por sí mismas: el acceso
externo sigue pasando por `external_directory`. El arnés se cargó con el propio
servidor V2 (`debug config --standalone` y `debug agents --standalone`): el
documento del proyecto se lee sin avisos de validación, el auditor aparece con
`steps: 20` y los permisos expandidos, y las tres raíces externas quedan
habilitadas solo para lectura. No se editó ningún fichero sellado por
`MANIFEST_TOOLKIT.json` (24/24).

**Cierre.** `verify_all.py --self-test` `RC 0` (`24/24`, raíz
`b4620fd68bff7e86`), `custodia-audit --self-test` `RC 0` (`8/8`),
`empaquetar_auditoria_b2b.py --self-test` `RC 0` (`72/72`),
`auditar_conservacion_certificados.py --self-test` `RC 0` (`55/55`),
`recibo_unificado_custodia.py --self-test` `RC 0` (`13/13`) y
`auditar_conservacion_certificados.py --externos` `RC 0` (52 leyes). El SARIF de
la cartera se regeneró con 50 resultados (`11 error`, `39 warning`), 3 reglas y
`0` rutas absolutas. `verify_all --handoff-check` sigue `RC 1` (`2/10`:
`investigacion-espectral-fibracion` y `formalizacion-monotile`, con escrituras
ajenas); es **bloqueo externo**, no se repina. `__pycache__ = 0`, temporales
borrados y `git status` limpio tras el commit.

### Acto 22 · Möbius k-ario y cierre total de `K8`

**H22_1 · el acoplamiento deja de ser binario.** La frontera `ΔG` se descompone
sobre una partición en cuatro clases disjuntas —`documentacion`, `pruebas`,
`cli_ejemplos`, `nucleo`—, con precedencia fija en el clasificador: un
`README.md` dentro de `tests/` sigue siendo documentación y un `test_*.py` dentro
de `examples/` sigue siendo prueba. Para cada subconjunto no vacío `S` se
materializa `g(S) = ΔG(S)` y se calcula el coeficiente de Möbius

```
m(S) = Σ_{T⊆S} (−1)^{|S|−|T|} g(T),   g(∅) = 0.
```

Por inversión de Möbius en el álgebra de incidencia del retículo booleano,
`g(S) = Σ_{T⊆S} m(T)` para **todo** `S`; en particular
`ΔG(A₁∪…∪A_k) = Σ_i m_i + Σ_{i<j} κ_ij + Σ_{|S|≥3} m_S`. Los términos de orden
`≥ 2` son acoplamiento; los de orden `≥ 3`, **sinergia de orden superior**:
obligaciones que ningún par explica. El coste es `2^k − 1` mediciones (la unión
ya estaba medida), `14` nuevas para `k = 4`. Todo es entero; no hay `float`.

El bloque `acoplamiento_k` tiene diez claves exactas y declara `15`
subconjuntos, `11` coeficientes (`6` pares, `4` triples y `1` cuádruple) y `6`
pares. El verificador del cliente recalcula la transformada desde la tabla y
comprueba cada coeficiente, la cobertura de pares y la identidad; un canario que
muta `kappa_total` y **re-sella** el digesto devuelve `RC 3`. `--sujeto-unico`
incluye el bloque por defecto; `--sin-acoplamiento-k` lo omite y
`--acoplamiento-k` lo hace explícito. El self-test del recibo sube a `18/18`
con la **inversión total** (`mobius_inversion_total`: se construye `g` desde
coeficientes conocidos y se exigen los `15` subconjuntos, no sólo la unión).

| cliente | `ΔG` unión | `κ` total | sinergia `≥3` | lectura |
|---|---:|---:|---:|---|
| `agent-browser` | `0` | `-2` | `+2` | `m(cli,doc,núcleo) = +2`: sinergia positiva |
| `formalizacion-monotile` | `0` | `-35` | `0` | acoplamiento puro de pares |
| `ace-step-ui` | `0` | `-4` | `0` | un solo par cruza (`documentacion`·`nucleo`) |

**H22_5 · aditividad de segundo orden y submodularidad, medidas por separado.**
Dos propiedades distintas, que conviene no confundir:

1. **Aditividad de segundo orden.** `ΔG` es suma de términos de uno y dos
   conjuntos si y sólo si `m(S) = 0` para todo `|S| ≥ 3`. `agent-browser` la
   viola: `m(cli_ejemplos, documentacion, nucleo) = +2`. La suma de pares daría
   `κ = −4`, pero el término de tercer orden devuelve `+2` y el total es `−2`.
   Es decir, **una auditoría por pares sobreestima el acoplamiento en 2** en ese
   sujeto: hay obligaciones que sólo aparecen al separar las tres capas a la vez.
2. **Submodularidad.** El criterio exacto no es el signo de `m(S)`, sino el de
   los cumulantes `K_ij(R) = Σ_{U⊆R} m(U∪{i,j}) ≤ 0` para todo `R` y todo par
   `i,j ∉ R` (segundas diferencias). El signo de un coeficiente de orden `≥ 3`
   no decide: el juego de unanimidad `f(S) = 1[S ≠ ∅]` es submodular y tiene
   `m(abc) = +1`. Medido sobre los tres paquetes, `agent-browser` viola el
   criterio con `K = m(cli,documentacion) + m(cli,documentacion,nucleo) =
   0 + 2 > 0` (dos incumplimientos, con `R = {nucleo}` y `R = {nucleo, pruebas}`);
   `formalizacion-monotile` y `ace-step-ui` no lo violan (`0` incumplimientos).

La sinergia no es un residuo decorativo: es un entero con signo que el análisis
binario no puede ver, y el criterio de submodularidad se comprueba sobre
cumulantes, no sobre el signo de un coeficiente aislado.

**H22_2 · `K8` cierra sin `NO_APLICA`.** Se añaden tres fuentes externas y se
elimina la última ley no aplicable:

| fuente | pin | artefacto | lo que cierra |
|---|---|---|---|
| `exact-lattice-quantiles` | `6cdaa7fa2db5` | `recibo_ventanas` | `online = ventanas.minutos − irrecuperable`; `cascada.ventanas = pérdida_vs_empaquetado`; `cascada_perdida` deja de ser `NO_APLICA` |
| `formalizacion-monotile` | `56f83a61b9d2` | `EVIDENCIA_H14_EDGE_T57`, `LAYOUT_H14_77_Z12`, `LAYOUT_H12_77_Z12`, `RECIBO_H12_77_Z12`, `RECIBO_B2B` | `1988` contactos, `494494` pares, geometría, poda, adopción y sello |
| `protocol-core` | `f0abaf45d97d` | `examples/dictamen-red-tipado-b2b/recibo.json` | matriz de incidencia `5×4`, rango `4` por Bareiss entero, núcleo `0`, flujo `100`, masa `3`, `conservado/sostiene = true` |

Corrida real: `K8 · leyes=116 conformes=116 divergentes=0 no_medidas=0
no_aplica=0`, `RC 0`, grados `declaradas=0 atadas=0 libres=0`. La aritmética se
reconstruye desde los campos y se contrasta con lo declarado; las lecturas usan
`git show <commit>:<ruta>`, sin checkout ni red. El self-test de conservación
sube a `68/68` con canarios de un dígito para ventanas, layout, evidencia,
adopción y nodal; cada canario se re-sella antes de medir para probar la
aritmética y no el hash.

**H22_3 · cierre.** Los tres paquetes se regeneraron en sus commits fijados con
clon temporal (`git clone --shared` + `checkout`), árbol limpio y sin tocar el
sujeto; los verificadores dan `RC 0`, `RC 0`, `RC 1` y `0` rutas absolutas. El
SARIF de la cartera queda en `45` resultados (`6 error`, `39 warning`), `34 377`
B, `h16 d593de73fd7429f3`. Batería: `verify_all --self-test` `24/24`,
`custodia-audit --self-test` `8/8`, `empaquetar --self-test` `79/79`,
`recibo_unificado --self-test` `18/18`, `auditar_conservacion --self-test`
`68/68` y `--externos` `116/116`. `verify_all --handoff-check` sigue `RC 1`
(`2/10`: `investigacion-espectral-fibracion` y `formalizacion-monotile`, con
escrituras ajenas); es **bloqueo externo**, no se repina. `__pycache__ = 0` y
temporales borrados.

### Acto 23 · reparto de Shapley, núcleo y submodularidad

**H23_1 · del acoplamiento al reparto.** El Acto 22 descompuso el déficit en
interacciones de Möbius, pero no dijo cuánto corresponde a cada capa. El valor
de Shapley `φ_i = Σ_{S∌i} w_S [c(S∪{i}) − c(S)]`, con
`w_S = |S|!(k−|S|−1)!/k!`, es la contribución marginal media de la capa `i` al
déficit. Se calcula dos veces por caminos independientes —diferencias
marginales e identidad de Möbius `φ_i = Σ_{S∋i} m(S)/|S|`— y el recibo exige que
coincidan. La eficiencia `Σ φ_i = ΔG(unión)` cierra por construcción, y los
jugadores dummy reciben `0`. Todo con `Fraction`: para `k = 4` los pesos son
`1/4, 1/12, 1/12, 1/4` y los denominadores dividen `12`.

Corrida real: `agent-browser` reparte `cli_ejemplos −1/3`, `documentacion −1/3`,
`nucleo 2/3`, `pruebas 0` (suma `0 = ΔG`); `formalizacion-monotile`
`−35/2, 11/2, 12, 0`; `ace-step-ui` `0, 2, 4, 0` (suma `6 = ΔG`). Un `φ_i > 0`
señala la capa donde el déficit se concentra; uno negativo, la que lo absorbe
al entrar en la unión.

**H23_2 · núcleo y exceso.** Un reparto es estable si ninguna coalición queda
gravada por encima del déficit que genera por sí sola: `φ(S) ≤ c(S)` para toda
`S`. El exceso `e(S) = φ(S) − c(S)` mide la violación; `max e ≤ 0` equivale a
pertenecer al núcleo y el testigo es la coalición que más se queja. En
`agent-browser` el máximo es `1/3` con testigo `cli_ejemplos+nucleo`: el reparto
de Shapley no es estable porque la capa `nucleo` arrastra sola `ΔG = 2` y las
otras dos la absorben. En `formalizacion-monotile` y `ace-step-ui` el exceso
máximo es `0` y `φ` está en el núcleo.

**H23_3 · submodularidad.** `δ = max_{A,B} [c(A∪B) + c(A∩B) − c(A) − c(B)]`.
`δ = 0` es la submodularidad exacta (el par `A = B = ∅` da siempre `0`, así que
`δ` nunca es negativo); `δ > 0` prueba que la auditoría por pares no explica el
déficit. `δ₂`, el mismo máximo restringido a segundas diferencias
`c(R∪{i,j}) + c(R) − c(R∪{i}) − c(R∪{j})`, es `≤ 0` exactamente cuando `δ` lo
es, y por el teorema de equivalencia es el criterio que habla el lenguaje de
los `κ` binarios. El teorema que enlaza los dos bloques anteriores —
**submodular ⟹ Shapley en el núcleo** — se verifica sobre `60` juegos
submodulares sintéticos deterministas, además de `60` juegos libres, sin un solo
fallo; el barrido no usa `random` ni red.

Corrida real: `agent-browser` es el único no submodular, `δ = δ₂ = 2`, con
testigo `cli_ejemplos+nucleo` frente a `documentacion+nucleo` (y
`R = {nucleo}`, `i = cli_ejemplos`, `j = documentacion` en segundo orden).
`formalizacion-monotile` y `ace-step-ui` tienen `δ = δ₂ = 0`. La conclusión del
Acto 22 se afina: en `agent-browser` el reparto de Shapley tampoco es estable, y
las dos medidas —núcleo y submodularidad— coinciden en señalar a la capa
`nucleo`.

**H23_4 · propagación y cierre.** El bloque viaja al recibo (`reparto`,
`nucleo`, `submodularidad`), al `DICTAMEN_CLIENTE.md` y al verificador autónomo,
que recalcula `φ` por las dos vías, el exceso máximo con su testigo y `δ`/`δ₂`
desde `delta_g_subconjuntos` sin confiar en el emisor. Los tres paquetes se
regeneraron en sus commits fijados con clon temporal (`git clone --shared` +
`checkout`); verifican `RC 0`, `RC 0`, `RC 1`, pasan sus self-tests de mutación
byte a byte (`37 070`, `37 579`, `39 252` mutantes) y tienen `0` rutas absolutas
reales. Los canarios re-sellados del empaquetador mutan `kappa_total`, un
`φ_i` y `δ`: los tres caen con `RC 3`. Batería: `verify_all --self-test` `24/24`,
`custodia-audit --self-test` `8/8`, `empaquetar --self-test` `81/81`,
`recibo_unificado --self-test` `23/23`, `auditar_conservacion --self-test`
`68/68` y `--externos` `116/116`. `custodia.sarif` no cambia (`45` resultados,
`h16 d593de73fd7429f3`): el SARIF mide declaración, no el reparto del déficit.
`verify_all --handoff-check` sigue `RC 1` (`2/10`, bloqueo externo).

### Acto 24 · nucleolo, least core y criterio de Kohlberg

**H24_1 · del reparto al centro.** El Acto 23 preguntó si `φ` estaba en el
núcleo; el núcleo puede ser grande y contener repartos muy distintos. El
nucleolo `ν` es el centro lexicográfico de los excesos `e_x(S) = x(S) − c(S)`:
primero minimiza el exceso máximo, después el segundo, y así hasta fijar `k−1`
coaliciones. Se calcula con *peeling* de Maschler–Peleg sobre el *least core*,
enumerando los conjuntos activos exactos y resolviendo cada nivel por
eliminación gaussiana con **Bareiss entero** y sustitución final en `Fraction`.
`ε* = min_x max_{S⊊N} e_x(S)` se obtiene por el dual de colecciones balanceadas,
sin `float` y sin red.

El banco determinista de `120` juegos (`60` libres y `60` submodulares, sin
`random`) cierra con `0` fallos y comprueba cuatro identidades: (a) el máximo
exceso de `ν` sobre coaliciones propias es exactamente `ε*`; (b) `ε* ≤ 0` si y
sólo si el núcleo es no vacío, y en ese caso `ν` pertenece al núcleo;
(c) el criterio de Kohlberg —`D(ε) = {S : e_ν(S) ≥ ε}` contiene una colección
balanceada para cada nivel de exceso— se verifica en los `120` juegos; y
(d) `‖φ − ν‖₁ ≥ 0` coincide con la suma de divergencias por clase. El barrido
usa hasta `3` rondas de *peeling*.

Corrida real sobre los tres paquetes:

| cliente | `ε*` | `ν` (cli, doc, núcleo, pruebas) | rondas | `‖φ−ν‖₁` | Kohlberg |
|---|---:|---|---:|---:|---|
| `agent-browser` | `0` | `0, 0, 0, 0` | 1 | `4/3` | sí (2 niveles) |
| `formalizacion-monotile` | `0` | `−35/2, 11/2, 12, 0` | 3 | `0` | sí (4 niveles) |
| `ace-step-ui` | `0` | `0, 2, 4, 0` | 2 | `0` | sí (2 niveles) |

En `agent-browser` el núcleo es no vacío (`ε* = 0`) y el nucleolo es `0`,
mientras el reparto de Shapley queda fuera con exceso máximo `1/3`: el Acto 23
medía inestabilidad de `φ`, no ausencia de núcleo. En los otros dos, `ν = φ` y
la divergencia es `0`.

**H24_2 · propagación a recibos, dictámenes y verificador.** `acoplamiento_k`
publica cuatro sub-bloques nuevos (`nucleolo`, `epsilon_least_core`, `kohlberg`
y `divergencia_shapley_nucleolo`) cuando hay entre dos y cinco clases. La
plantilla autónoma incorpora el mismo kernel exacto con cachés por matriz y por
juego, recalcula `ν` desde `delta_g_subconjuntos` y compara el bloque completo,
no un resumen. `DICTAMEN_CLIENTE.md` presenta `ε*`, `ν`, rondas, niveles,
Kohlberg y `‖φ−ν‖₁`. Dos canarios re-sellados del empaquetador mutan un `ν_i` y
`ε*`: ambos devuelven `RC 3` aunque el digesto se recalcule, porque la
aritmética se recompone antes de comparar.

Los tres paquetes se regeneraron en sus commits fijados con clon temporal
(`git clone --shared` + `checkout`), sin tocar el sujeto:

| cliente | commit | ficheros | veredicto | `RC` | `cmp` 2 corridas |
|---|---|---:|---|---:|---|
| `agent-browser` | `6323df571ffd` | 4 | `APTO` | 0 | byte a byte |
| `formalizacion-monotile` | `8d36465de411` | 4 | `APTO_CON_FRONTERA` | 0 | byte a byte |
| `ace-step-ui` | `a1fdf91829ec` | 4 | `NO_APTO` | 1 | byte a byte |

Los tres `MANIFIESTO_SHA256.txt` verifican (`shasum -c`), los verificadores
autónomos dan `RC 0`, `RC 0`, `RC 1`, sus self-tests mutan cada byte
(`52 261`, `53 204` y `54 571` mutantes, todos detectados) y no hay rutas
absolutas reales.

**H24_3 · `K8` Anillo 9 y `H_ELQ_9`.** Los pines suben a `protocol-core
70f2d13` y `exact-lattice-quantiles db6b834`; además de los JSON ya medidos, se
leen artefactos de texto con `git show` (`COMPOSICION.md`,
`tests/test_composicion.py` y `README.md`). Las leyes nuevas atan la aritmética
declarada: el corte contraído `100` entrantes / `120` salientes deja residual
`−20`, que es la ecuación `−x = 20` sin solución no negativa; el digesto del
anillo 8 (`d194c70f…`) viaja intacto; los cinco testigos P-136 reconstruyen
`5+5+10 = 20`, `20−15 = +5`, el signo opuesto `−5`, el cero que no publica, el
flujo deducido `30` y las `2` deducciones con `2·1 − 0`; y la tabla `H_ELQ_9`
cierra `5 440` casos, `541` pérdidas y `17 920` minutos perdidos de `1 327 120`
solicitados, con `4/9 > 8/19` porque `76 > 72` y
`escasez_semigrupo ≡ menor_catalogo`.

Corrida real: `K8 · leyes=142 conformes=142 divergentes=0 no_medidas=0
no_aplica=0`, `RC 0`; las `26` leyes nuevas se reparten en `3` de
`COMPOSICION.md`, `12` de los tests P-136 y `11` del README de ELQ. El canario
externo muta `9` campos JSON y `5` agujas de texto: `14/14` mutantes caen con
`RC 1`, y el limpio queda en `RC 0` con cero leyes `NO_APLICA`. El self-test de
conservación sigue `68/68`.

**H24_4 · cierre.** Batería: `verify_all --self-test` `24/24`,
`custodia-audit --self-test` `8/8`, `empaquetar --self-test` `83/83`,
`recibo_unificado --self-test` `27/27`, `auditar_conservacion --self-test`
`68/68` y `--externos` `142/142`. `verify_all --handoff-check` sigue `RC 1`
(`2/10`: `investigacion-espectral-fibracion` y `formalizacion-monotile`, ambos
por escrituras ajenas); es **bloqueo externo**, no se repina. `__pycache__` y
`*.pyc`: cero.

### Acto 25 · geometría del least core: vértices, intervalos y valor τ

**H25_1 · del centro a la geometría.** El Acto 24 fijaba el nucleolo `ν`, pero
un punto no dice cuánto puede moverse el reparto sin salir del least core. El
Acto 25 enumera los vértices de
`C_{ε*}(c) = {x ∈ Q^k : x(N) = c(N), x(S) − c(S) ≤ ε*}` por intersección
exacta: la igualdad de eficiencia más `k−1` coaliciones propias activas
`x(S) = c(S) + ε*`. Para `k = 4` son `C(14,3) = 364` sistemas, resueltos con
eliminación entera de Bareiss y sustitución final en `Fraction`; se descartan
los singulares y los que violan alguna cota, se comprueba `e_x(S) ≤ ε*` en
todas las coaliciones propias y se deduplican. De ahí salen los intervalos
`[x_i^min, x_i^max]` y el valor τ de Tijs:

```
M_i = c(N) − c(N\{i})
m_i = max_{S ∋ i} ( c(S) − Σ_{j∈S\{i}} M_j )
τ = m + λ(M − m),  λ = (c(N) − Σm) / (ΣM − Σm)
```

τ se marca `definido` solo si es eficiente y `λ ∈ [0,1]`; `ΣM = Σm` se publica
con `λ = 0`. El barrido determinista de `120` juegos (`60` libres y `60`
submodulares, mismo LCG sin `random`) cierra con `0` fallos,
`vertices_max = 6`, `multivertice = 80` y `tau_definido = 92`; un segundo
barrido simétrico de `60` juegos da `39` τ definidos y `0` fallos. En los casos
mínimos, la unanimidad de tres clases tiene un solo vértice `(1/3,1/3,1/3)` con
`ε* = −1/3` y `τ = ν`; la sinergia pura de dos clases da `(5/2,5/2)` con
`ε* = 5/2`; y el juego de tres clases con `ε* = 1` tiene vértices `(2,1,2)` y
`(3,1,1)`, intervalos `[2,3] × [1,1] × [1,2]` y `ν = (5/2,1,3/2)`
estrictamente dentro. Cada vértice verifica `v(N) = c(N)` y
`max_S(v(S) − c(S)) = ε*`; cada intervalo contiene a `ν`; y `τ(N) = c(N)`.

Corrida real sobre los tres paquetes:

| cliente | `ε*` | vértices | intervalos (cli, doc, núcleo, pruebas) | `τ` | `λ` | `ν` |
|---|---:|---:|---|---:|---:|---|
| `agent-browser` | `0` | 1 | `[0,0]`, `[0,0]`, `[0,0]`, `[0,0]` | `0, 0, 0, 0` | `1` | `0, 0, 0, 0` |
| `formalizacion-monotile` | `0` | 4 | `[−35,0]`, `[0,11]`, `[0,24]`, `[0,0]` | `−105/4, 35/4, 35/4, 35/4` | `3/4` | `−35/2, 11/2, 12, 0` |
| `ace-step-ui` | `0` | 2 | `[0,0]`, `[0,4]`, `[2,6]`, `[0,0]` | `1, 1, 3, 1` | `3/4` | `0, 2, 4, 0` |

En `agent-browser` el least core es un punto y `τ = ν = 0`; en los otros dos el
politopo tiene varios vértices, `ν` cae dentro y `τ` es un reparto distinto: el
valor de Tijs no sustituye al nucleolo, lo contrasta.

**H25_2 · propagación a recibos, dictámenes y verificador.**
`acoplamiento_k` publica tres sub-bloques nuevos (`nucleo_vertices`,
`intervalos_nucleo` y `valor_tau`) cuando hay entre dos y cinco clases. La
plantilla autónoma replica el kernel exacto (`_nk_vertices`,
`_nk_bloque_vertices`, `_nk_bloque_intervalos` y `_nk_tau`), recalcula la
geometría desde `delta_g_subconjuntos` y compara el bloque completo, no un
resumen. `DICTAMEN_CLIENTE.md` presenta los vértices, los intervalos, `τ` y su
`λ`. Los tres paquetes se regeneraron en sus commits fijados con clon temporal
(`git clone --shared` + `checkout`) y conservan exactamente cuatro ficheros:

| cliente | commit | ficheros | veredicto | `RC` | `cmp` verificador |
|---|---|---:|---|---:|---|
| `agent-browser` | `6323df571ffd` | 4 | `APTO` | 0 | byte a byte |
| `formalizacion-monotile` | `8d36465de411` | 4 | `APTO_CON_FRONTERA` | 0 | byte a byte |
| `ace-step-ui` | `a1fdf91829ec` | 4 | `NO_APTO` | 1 | byte a byte |

Los tres `MANIFIESTO_SHA256.txt` verifican con `shasum -a 256 -c`; los tres
verificadores son el mismo fichero que la plantilla y no hay rutas absolutas
reales. Los canarios mutan un dígito dentro de un vértice y dentro de un `τ_i`,
re-sellan el digesto y el manifiesto para que el único defecto sea la
aritmética, y el verificador devuelve `RC 3` con `nucleo_vertices: no coincide`
y `valor_tau: no coincide`, respectivamente. El self-test recorre cada byte de
los cuatro ficheros: `61 561`, `63 284` y `64 102` mutantes, todos detectados.

**H25_3 · `K8` Anillos 10–12, `H_ELQ_10–11` y `M12`.** Los pines suben a
`protocol-core 7173be8`, `exact-lattice-quantiles 49af498` e
`investigacion-espectral-fibracion 041d972`; además de los JSON ya medidos, se
leen `COMPOSICION.md` y `README.md` en sus commits. Las `59` leyes nuevas atan:
los Anillos 10–12 (`2x₁+2x₂=5` con `g=2`; `10 cajas = 120 piezas` contra `100`
deja residual `20`; `12x₁+10x₂=14` con `gcd=2` que divide pero no representa,
primer elemento del semigrupo `22`, `delta_agregado = −14`; techo `(1,1)` con
exceso `8` sobre `30` y `ceil(1/2)=1`; mochila `(1,2)` sin entero para `24` y
`32` con `(1,2)`; testigo de Gomory `(−12,−10)`, término `−24`, módulo `5`,
residuo `2` fuera de `[0,1]`; digestos `d194c70f`, `fa3992cb` y `f34f53f`
intactos); `H_ELQ_10–11` (`10a` REFUTADA con `rho_lib* = 4/9` y
`delta_espera = 0`, testigo `80/180 → 150/180`; `10b` reserva = menor catálogo
con `548` casos, `18 190` minutos y `8/19`; `11a` CONFIRMADA con
`rho_mig* = 11/20` y `delta_irrev = 19/180`; `11b` oráculo `975 715` de
`1 327 120` minutos, congestión `351 405`, y las `6` políticas con
`servido + regret = oráculo`); y `M12` (`112` chequeos, `0` fallos, `6`
teoremas, `86/86` manifiestos, `pin_ok`, `sin_temporal`, `no_escribio` y diez
`sha256` de módulo).

Corrida real: `K8 · leyes=201 conformes=201 divergentes=0 no_medidas=0
no_aplica=0`, `RC 0`; `59` nuevas = `22` de Anillos 10–12, `22` de
`H_ELQ_10–11` y `15` de `M12`. Canario externo: `17/17` mutantes caen con
`RC 1`, el limpio queda en `RC 0` y ninguna ley `NO_APLICA`.

**H25_4 · cierre.** Batería: `verify_all --self-test` `24/24`,
`custodia-audit --self-test` `8/8`, `empaquetar --self-test` `83/83`,
`recibo_unificado --self-test` `33/33`, `auditar_conservacion --self-test`
`68/68` y `--externos` `201/201`. `verify_all --handoff-check` sigue `RC 1`
(`2/10`: `investigacion-espectral-fibracion` y `formalizacion-monotile`, ambos
por escrituras ajenas); es **bloqueo externo**, no se repina. `__pycache__` y
`*.pyc`: cero.

### Acto 26 · métricas afines del least core, Weber y `K8` Anillo 13

**H26_1 · del politopo a sus medidas.** El Acto 25 enumeraba vértices; un
conjunto de puntos no dice dónde está su centro, cuánto volumen ocupa ni cuánto
se aparta del nucleolo. El Acto 26 añade `_bloque_metricas` al kernel exacto:

- **baricentro** = media aritmética de los vértices;
- **centro del cuerpo** por triangulación en la dimensión afín `d ≤ 3`, con un
  punto interior racional (`ν` cuando cae dentro) como ápice;
- **volumen** en carta canónica: se olvida la última clase y se toma la primera
  `d`-tupla de coordenadas inyectiva sobre el hull; `cuadrado_euclideo` es el
  determinante de Gram del hull en el hiperplano, siempre racional;
- **asimetría** = distancia `ℓ1` del baricentro (y del centro) al nucleolo,
  más su versión relativa al ancho total;
- **Weber** = casco convexo de los `k!` vectores marginales, medido y no
  postulado: se comprueba si `ν` y cada vértice caen dentro.

El barrido determinista de `120` juegos cierra con `0` fallos:
`dims = {0: 40, 1: 30, 2: 50}`, `asim > 0` en `11`, `vol > 0` en `80`,
`vol_rac = 81`, `ν ∈ Weber` en `120/120` y `300` vértices dentro del casco. El
caso mínimo de cuatro clases mide `d = 1`, `vol = 1/1` y `ν ∈ Weber`; y el de
tres clases con `ε* = 1` conserva sus dos vértices, cuatro intervalos y `τ`
definido. El self-test del kernel sube a `35/35`.

**H26_2 · propagación a los tres paquetes.** `metricas_nucleo` viaja dentro de
`acoplamiento_k` y la plantilla autónoma replica `_nk_geometria_afin`,
`_nk_metricas` y `_nk_en_envoltura`: recalcula vértices, centro, volumen,
asimetría y Weber desde `delta_g_subconjuntos` y compara el bloque completo.
Los tres paquetes se regeneraron en sus commits fijados, conservan cuatro
ficheros, verifican con `shasum -a 256 -c` y no tienen rutas absolutas:

| cliente | `d` | vértices | baricentro = centro (cli, doc, núcleo, pruebas) | vol. carta | cuad. Gram | asim. `ℓ1` | Weber | digesto | veredicto | `RC` |
|---|---:|---:|---|---:|---:|---:|---|---|---|---:|
| `agent-browser` | 0 | 1 | `0, 0, 0, 0` | `0` | `0` | `0` | `1/1` | `85aaf598a1ef9c4a` | `APTO` | 0 |
| `formalizacion-monotile` | 2 | 4 | `−35/2, 11/2, 12, 0` | `264` | `209 088` | `0` | `4/4` | `d315e33e43199c90` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | 1 | 2 | `0, 2, 4, 0` | `4` | `32` | `0` | `2/2` | `ce6e423117fc0655` | `NO_APTO` | 1 |

En `agent-browser` el cuerpo es un punto (`d = 0`, volumen `0`); en
`ace-step-ui` es un segmento de volumen `4` y cuadrado de Gram `32`; en
`formalizacion-monotile` es un cuadrilátero de volumen `264` y cuadrado
`209 088`, cuya raíz no es racional y por eso se publica el cuadrado exacto.
En los tres, `ν` coincide con el baricentro y la asimetría es `0`; el barrido
demuestra que la métrica no es trivial: `11` de `120` juegos tienen asimetría
positiva.

**H26_3 · `K8` Anillo 13, `H_ELQ_12` y maestro `v3.9.0`.** Los pines suben a
`protocol-core 7f739daa`, `exact-lattice-quantiles a226c076` y
`sintesis-corpus-b2b 3f0a9703`; se añaden dos textos,
`COMPOSICION.md` (Anillo 13) y el `README.md` de ELQ (`H_ELQ_12`). Las `48`
leyes nuevas atan:

- **Anillo 13** (`16`): `2x₁ + x₂ = 2` y `x₁ + 2x₂ = 2` dan
  `3(x₁ + x₂) = 4`, imposible porque `4` no es múltiplo de `gcd(3,3) = 3`,
  con control entero `(1,2)` para `2x₁ + x₂ = 4`, `x₁ + 2x₂ = 5`; el hull
  entero de `2x₁ + 2x₂ + 3x₃ = 2` cae de dimensión `2` a `1` con dos puntos y
  relaciones `x₁ + x₂ = 1`, `x₃ = 0`; la capacidad compartida deja `3x₁ = 5`
  sin entero, publica módulo `3` y residuo `1`, y con capacidad `9` el entero
  `(1,1)` existe; el Farkas extendido publica `y = 1`, `γ = (1,)`, fila
  `2 + 1 = 3 > 0` y término `5 + 1 = 6`; los digestos `d194c70f`, `fa3992cb`
  y `f34f53f` siguen intactos; y el verificador autónomo da `RC 1`, `RC 0` y
  `RC 2` para válido-no-conservador, conservador y mutación de un byte.
- **`H_ELQ_12`** (`17`): la curva por tramos `11/20` en `[0, 291/4]`,
  `12/13 − c/195` en `[291/4, 810/11)`, `6/11` en `[810/11, 900/11)`,
  `1 − c/180` en `[900/11, 100)` y `4/9` en `[100, ∞)`; continuidad en
  `291/4` (`12/13 − (291/4)/195 = 11/20`), en `900/11`
  (`1 − (900/11)/180 = 6/11`) y colapso en `c* = 100`; la regla causal
  ejecuta `10` migraciones sobre un censo de `5 440` casos con `0`
  violaciones; el arrepentimiento se descompone exacto
  `17 920 = 380 + 17 540 = 440 − 60 + 17 540`, con `8` casos que recuperan
  `440` minutos y `2` que pierden `60`; y el paquete de capacidad homogénea
  declara `migraciones_ejecutadas: 0`.
- **Maestro `v3.9.0`** (`15`): `nucleolo` (`B_4` con `ε* = 1/1`, `2` vértices
  y `ν` fuera de ellos; `B_5` de coste con `ε* = 0/1` y `Σν = c(N) = 0`;
  Kohlberg verificado; divergencia `ℓ1` `4/3`), `mobius` (sinergia de orden
  superior `2`, `κ_total = −2`, `15` subconjuntos y reconstrucción sin
  discrepancias) y `cohomología` (`5` nodos, `5` aristas, rango `4`,
  `dim H₀ = 1`, `dim H₁ = 1`, norma armónica
  `8 445 091 729 936/67 691 577 540 125`, gauge `φ₀ = 0` y torsión de Smith
  `2`).

Corrida real: `K8 · leyes=249 conformes=249 divergentes=0 no_medidas=0
no_aplica=0`, `RC 0`; `48` nuevas = `16` de Anillo 13, `17` de `H_ELQ_12` y
`15` del maestro. Canario externo: `17/17` mutantes caen con `RC 1`, el limpio
queda en `RC 0` y ninguna ley `NO_APLICA`.

**H26_4 · cierre.** Batería: `verify_all --self-test` `24/24`,
`custodia-audit --self-test` `8/8`, `empaquetar --self-test` `88/88`,
`recibo_unificado --self-test` `35/35`, `auditar_conservacion --self-test`
`68/68` y `--externos` `249/249`. Los tres verificadores de paquete dan
`RC 0`, `RC 0` y `RC 1`, con sus tres digestos. `verify_all --handoff-check`
sigue `RC 1` (`2/10`: `investigacion-espectral-fibracion` declarado
`5e038ff92c6e/0` / actual `10ea7aee46a8/0`, y `formalizacion-monotile`
declarado `beb9e3a7808c/0` / actual `030702a963dc/7`); es **bloqueo externo**,
no se repina. `__pycache__` y `*.pyc`: cero.

### Acto 27 · dividendos de Harsanyi, brecha dual Weber–Núcleo y `K8` Anillo 14

**H27_1 · inversión de Möbius y obstrucción de segundo orden.** El reparto de
Shapley se puede leer sin marginales, invirtiendo la función de conjuntos:
`Δ(T) = Σ_{R⊆T} (−1)^{|T|−|R|} c(R)` con `c(∅) = 0`, reconstrucción exacta
`c(S) = Σ_{∅≠T⊆S} Δ(T)` y `φ_i = Σ_{T∋i} Δ(T)/|T|`. El kernel añade
`dividendos_harsanyi` a `acoplamiento_k`: el espectro por orden (términos, suma,
suma absoluta, positivos, negativos, ceros, máximo y mínimo), los coeficientes
positivos de orden `≥ 2` y la reconstrucción sobre los `2^k` subconjuntos.

La corrección que impone la matemática es precisa: `Δ(T) > 0` para `|T| ≥ 2`
**no** prueba no-submodularidad. La obstrucción exacta es la segunda diferencia
`δ₂(R; i, j) = c(R∪{i,j}) + c(R) − c(R∪{i}) − c(R∪{j})`, y `δ₂ ≤ 0` sobre todo
par y todo `R` disjunto caracteriza la submodularidad. El bloque publica
`delta_segundo_orden`, su testigo `(R; i, j)` y `submodular`. Por Weber–Derks,
para estos juegos, «los `k!` marginales caen en el núcleo» equivale a
submodularidad; el barrido lo comprueba, no lo postula.

El banco determinista de `120` juegos cierra con `0` fallos: `60` submodulares
con `24/24` marginales en el núcleo y `60` no submodulares, todos con algún
marginal fuera (`0/24` en `50` de ellos); `60` tienen algún dividendo positivo
de orden `≥ 2` y `60` alguna segunda diferencia positiva. La implicación
recíproca —dividendo positivo `⟹` no submodular— falla en los `60`
submodulares con sinergia de orden superior. El contraejemplo mínimo
submodular tiene `Δ({a,b,c}) = +1` y `6/6` marginales dentro; el no submodular
tiene `δ₂ = 5`, `0/6` dentro y exceso `5/1`. El self-test del kernel sube a
`38/38`.

**H27_2 · propagación a los tres paquetes.** `dividendos_harsanyi` viaja dentro
de `acoplamiento_k` y la plantilla autónoma rehace la inversión de Möbius desde
`delta_g_subconjuntos`: recalcula dividendos, Shapley por dividendos, espectro,
segundas diferencias y brecha dual, y rechaza el bloque si un solo racional no
coincide. Los tres paquetes se regeneraron en sus commits fijados, conservan
cuatro ficheros, pasan `shasum -a 256 -c` y no tienen rutas absolutas:

| cliente | `δ₂` | submodular | pos. orden ≥ 2 | `φ` (cli, doc, núcleo, pruebas) | en núcleo | exc. máx | digesto | veredicto | `RC` |
|---|---:|---|---:|---|---:|---:|---|---|---:|
| `agent-browser` | 2 | no | 1 | `−1/3, −1/3, 2/3, 0` | `16/24` | `2/1` | `571918ce7f738de9` | `APTO` | 0 |
| `formalizacion-monotile` | 0 | sí | 0 | `−35/2, 11/2, 12, 0` | `24/24` | `0/1` | `0e3fb024bf86ab15` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | 0 | sí | 0 | `0, 2, 4, 0` | `24/24` | `0/1` | `7aaa0bb6a95bfe8f` | `NO_APTO` | 1 |

En `agent-browser` la sinergia positiva `Δ({cli, doc, núcleo}) = 2` convive con
`δ₂ = 2` sobre `R = {núcleo, pruebas}`: el juego no es submodular y `8` de los
`24` marginales quedan fuera del núcleo, así que el reparto de Shapley no es
estable. En los otros dos el juego es submodular y los `24` marginales caen
dentro. La plantilla contra el paquete del Acto 26, que no trae el bloque,
devuelve `RC 3` por «claves» y «nucleolo: bloques ausentes»; contra los
paquetes del Acto 27 cierra en `RC 0/0/1`.

**H27_3 · `K8` Anillo 14, `H_ELQ_13` y `auditoria-circuitos-fp v0.3.0`.** Los
pines suben a `protocol-core f8a17d52`, `exact-lattice-quantiles 6ba3c8f9` y
se añade `auditoria-circuitos-fp 23e42791`. Las `43` leyes nuevas atan:

- **Anillo 14** (`15`): caja `2·2·1 = 4` con `P_Z = {(1,0,0),(0,1,0)}` y
  `ρ = 1/2` (acoplamiento `(0,1)`); brecha `3/2` racional en `(1, 1/2, 0)`
  contra `11` entero en `(0, 1, 1)`, `19/2`; reparación L1 de
  `12x₁ + 10x₂ = 24` en `(1, 1)` con residuo `−2` y distancia `2`; y
  `3x₁ + 2x₂ = 5`, `3x₁ + 3x₂ ≤ 9` con `(1, 1)` exige bajar la capacidad a
  `5`, decremento mínimo `4`.
- **`H_ELQ_13`** (`10`): `7` migraciones, `385` minutos brutos, `0`
  regresiones, `17 920 = 385 + 17 535`; el trío miope gana `+55` y pierde
  `15 + 45 = 60`, de modo que `385 = 380 + 5`; el piso minimax sigue `4/9`.
- **`auditoria-circuitos-fp v0.3.0`** (`18`): `6` casos, `4`
  `insatisfacible_clausura`, la frontera `falso_unsat_x2_menos_2` en
  `sin_solucion_fp_sin_certificado` y `presupuesto_control` en
  `presupuesto_agotado`; cada identidad `Σ h_i·f_i ≡ 1` se rehace con
  polinomios dispersos módulo `101`, sin ejecutar Buchberger; `pow(2, 50, 101)
  = 100` prueba que `x² − 2` no tiene raíz en `F_101` y sí en `F_101²`; y los
  `101` testigos fantasma `(101t, 101t)` de `x² = 0, y − x = 0` se leen del
  texto.

Corrida real: `K8 · leyes=292 conformes=292 divergentes=0 no_medidas=0
no_aplica=0`, `RC 0`; `43` nuevas = `15` de Anillo 14, `10` de `H_ELQ_13` y
`18` de `v0.3.0`. Canario externo: `22/22` mutantes caen con `RC 1`, el limpio
queda en `RC 0` y ninguna ley `NO_APLICA`.

**H27_4 · cierre.** Batería: `verify_all --self-test` `24/24`,
`custodia-audit --self-test` `8/8`, `empaquetar --self-test` `92/92`,
`recibo_unificado --self-test` `38/38`, `auditar_conservacion --self-test`
`68/68` y `--externos` `292/292`. Los tres verificadores de paquete dan `RC 0`,
`RC 0` y `RC 1`, con sus tres digestos. `verify_all --handoff-check` sigue
`RC 1` (`2/10`: `investigacion-espectral-fibracion` declarado
`5e038ff92c6e/0` / actual `10ea7aee46a8/0`, y `formalizacion-monotile`
declarado `beb9e3a7808c/0` / actual `030702a963dc/8`); es **bloqueo externo**,
no se repina. `__pycache__` y `*.pyc`: cero.

### Acto 28 · índice de Banzhaf, proyección eficiente y `K8` Anillo 15

**H28_1 · Banzhaf por dos caminos y defecto de eficiencia.** El kernel añade
`banzhaf` a `acoplamiento_k` con el índice de Banzhaf por inversión de Möbius,
`β_i = Σ_{T∋i} Δ(T)/2^{|T|−1}`, y lo contrasta con la definición directa
`(1/2^{k−1}) Σ_{S∌i} (c(S∪{i}) − c(S))` sobre los `2^{k−1}` subconjuntos.
Banzhaf no es eficiente en general: el defecto
`Δ_eff = Σ_i β_i − c(N) = Σ_T (|T|/2^{|T|−1} − 1) Δ(T)` solo recibe términos
de orden `≥ 3`. La proyección ortogonal sobre el hiperplano eficiente es
`β̃ = β − (Δ_eff/k)·1`; para `k = 4` los coeficientes son `0, 0, −1/4, −1/2`.
El bloque publica `β`, `β̃`, `Δ_eff`, la divergencia exacta
`‖φ − β̃‖₁` (y la bruta `‖φ − β‖₁`), el exceso máximo de `β̃` y
`banzhaf_en_nucleo`, además de la descomposición de `φ − β` por orden de
interacción. La implicación que sí se sostiene es `Δ_eff ≠ 0 ⟹` hay
interacción de orden `≥ 3`; el recíproco no, porque los defectos pueden
cancelarse. Con `k = 2` el defecto es siempre `0`.

El juego ternario puro `Δ({a,b,c}) = 5` lo separa todo: `β = 5/4` por clase
(suma `15/4`), `Δ_eff = −5/4`, `β̃ = 5/3 = φ` y `‖φ − β̃‖₁ = 0`; aun así el
reparto eficiente queda fuera del núcleo, con exceso `10/3` en `{a,b}`. En el
barrido determinista de `120` juegos hay `59` defectos no nulos, `1` cancelado,
`60` juegos con interacción de orden superior y `69` con `β̃` en el núcleo. El
self-test del kernel sube a `42/42`.

**H28_2 · propagación a los tres paquetes.** La plantilla autónoma incorpora
`_nk_bloque_banzhaf`: rehace `β` desde `delta_g_subconjuntos`, comprueba la vía
directa, `Δ_eff`, la proyección eficiente, la descomposición por orden y el
exceso, y devuelve `RC 3` si un solo racional no coincide. El empaquetador añade
cuatro canarios H28_2 (índice, eficiente, defecto y divergencia) y sube a
`96/96`. Los tres paquetes conservan sus cuatro ficheros y sus manifiestos:

| cliente | `β` (cli, doc, núcleo, pruebas) | `β̃` | `Δ_eff` | `‖φ−β̃‖₁` | en núcleo | exc. máx | digesto | veredicto | `RC` |
|---|---|---|---:|---:|---|---:|---|---|---:|
| `agent-browser` | `−1/2, −1/2, 1/2, 0` | `−3/8, −3/8, 5/8, 1/8` | `−1/2` | `1/4` | no | `3/8` | `048066ea12aea27d` | `APTO` | 0 |
| `formalizacion-monotile` | `−35/2, 11/2, 12, 0` | igual | `0/1` | `0/1` | sí | `0/1` | `15525e8e7518d476` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | `0, 2, 4, 0` | igual | `0/1` | `0/1` | sí | `0/1` | `df3bbc65c08c8e42` | `NO_APTO` | 1 |

En `agent-browser` el defecto `−1/2` procede solo del orden `3`
(`−1/4 · 2`) y del orden `4` (nulo); la proyección mueve cada cuota `+1/8` y
deja un exceso de `3/8` en `{cli, núcleo, pruebas}`. En los otros dos no hay dividendos de orden `≥ 3`, `β = φ` y la proyección
no cambia nada.

**H28_3 · `K8` Anillo 15: cohomología, `v0.4.0` y `H_ELQ_14b`.** Los pines
fijan `cohomologia-consistencia-ia 03f6283`, `auditoria-circuitos-fp 56a39e0`
y `exact-lattice-quantiles 5e909ce`. Las `266` leyes nuevas llevan el corpus
externo de `292` a `558` (`0` divergentes, `0` no medidas, `0` no aplica):

- **Cohomología** (`196`; `184` en el recibo, `5` en el README y `7` en la
  teoría). Los `13` haces se reparten en `6` sobre `Q`, `6` sobre `Z` y `1`
  sobre `Z/2`; el auditor rehace el rango del borde, `dim H⁰`, `dim H¹`, la
  parte libre y la torsión como `|det|` o producto de factores invariantes.
  El banco determinista (`100`, semilla `20261204`, LCG
  `1103515245/12345 mod 2^31`) cierra Euler–Poincaré en `100/100` sobre `Q` y
  `100/100` sobre `Z/m`, con `0` fallos y las huellas publicadas. Los `1872`
  casos de ciclos cumplen `(P−1) | R`: escala `2` con `P=4`, torsión `3`;
  escala `3` con `P=8`, torsión `7`; signos orientables con parte libre `1`;
  Möbius con `P=−1` y torsión `2`. La identidad de pesos se comprueba sobre
  `4096` pares —no `2⁶` subconjuntos, sino `2¹²` pares— con `m=6`, `B=2`,
  `w_i = B^m + B^{m−1−i}` y `0` fallos; el calibre canónico da
  `aristas_paralelas → [2]` (peso `9`), `triangulo_afin → [2]` (peso `9`) y
  `triangulos_compartidos → [2,4]` (peso `69`).
  La corrección matemática es explícita: la ley «el nucleolo está en el
  núcleo» **no** vale para el juego de consistencia, que es de
  beneficio/sinergia (`v(S)=1` si el subhaz inducido es incompatible) y puede
  tener núcleo vacío. En `triangulos_compartidos` el nucleolo declarado
  `(1/3, 1/3, 1/6, 1/6)` viola la coalición `{0,1,2}` (`5/6 < 1`). El auditor
  mide eficiencia, racionalidad individual y Shapley recomputado sobre las
  `n!` permutaciones; el juego de coste de reparación, que sí admite núcleo,
  vive en `atribucion_coste` (`(2/3, 2/3, 1/3, 1/3)` con exceso `0`).
- **`auditoria-circuitos-fp v0.4.0`** (`62`; `53` en el recibo, `4` en el
  README y `5` en la teoría). Los `4` casos de pertenencia a ideal/radical se
  rehacen en `F_p[x,t]`: la identidad directa `g = Σ h_i·f_i` solo se publica
  para `implicado_ideal`; el caso radical se certifica con
  `1 = Σ h_i·f_i + h_t(1−tg)` y cofactores en tres variables, y el producto de
  polinomios alinea grados a la derecha en vez de truncar. Los `5` casos
  p-ádicos viven sobre `F_5`, con rango jacobiano y nulidad exactos, testigo
  dual `λᵀJ = 0` y `λᵀc ≠ 0` (obstrucción `c=4`, testigo `[1]`), ramas
  `2/0/1`, discriminantes `4/3/0`, y la cúspide con una sola rama.
- **`H_ELQ_14b`** (`8`). Las tablas de `118`, `358` y `912` estados se leen con
  sus raíces `14/17`, `27/38` y `3/5`, la trayectoria
  `coloca, migra, coloca` sobre `165` minutos y el testigo
  `((30, 45), (30, 60, 90))`.

Canario externo: `27/27` mutantes de un dígito caen con `RC 1` y el limpio
queda en `RC 0` con `0` leyes `NO_APLICA`; las agujas nuevas cubren el recibo
de cohomología, su README y su teoría, el README `v0.4.0` y el `readme14`.

**H28_4 · cierre.** Batería: `recibo_unificado` `42/42`,
`empaquetar_b2b` `96/96`, `auditar_conservacion` `68/68`, `verify_all`
`24/24` y `custodia-audit` `8/8`. Los tres verificadores de paquete dan `RC 0`
con `102 039`, `103 766` y `104 463` mutaciones. `verify_all --handoff-check`
sigue `RC 1` (`2/10`: `investigacion-espectral-fibracion` declarado
`5e038ff92c6e/0` / actual `10ea7aee46a8/0`, y `formalizacion-monotile`
declarado `beb9e3a7808c/0` / actual `090552257c4c/0`); es **bloqueo externo**,
no se repina ni se edita el handoff. `__pycache__` y `*.pyc`: cero.

### Acto 29 · proyección euclídea exacta sobre el least core y `K8` Anillo 16

**H29_1 · `π_C(x)` por conjunto activo y KKT.** El Acto 28 proyectaba Banzhaf
sobre el hiperplano eficiente; este acto proyecta sobre el conjunto factible.
Con `C = {x : 1·x = c(N), 1_S·x ≥ c(S)+ε* ∀S⊊N}`, la condición KKT de
`π_C(y) = argmin_{x∈C} ‖x−y‖²` es `x−y = Σ_{S∈A} μ_S 1_S + μ_N 1` con
`μ_S ≥ 0`. El kernel enumera los soportes propios de tamaño `0..n−1` con filas
independientes junto a `1`, resuelve `G w = rhs` (`G_ij = ⟨a_i,a_j⟩`,
`rhs_i = c(S_i)+ε*−⟨a_i,y⟩`, última fila `c(N)−⟨1,y⟩`), forma `x = y + Aᵀw`
con `μ = −w`, exige `μ_S ≥ 0` y factibilidad primal
`x(S) − (c(S)+ε*) ≤ 0`, y toma el primer candidato en orden
`(tamaño, lexicográfico)`. En el juego de déficit la restricción es
`x(S) ≤ c(S)+ε*`: el signo del residuo y el de `μ` son los que la matemática
impone, no los de la convención de beneficio.

La holgura pitagórica `‖y−ν‖² = ‖y−π‖² + ‖π−ν‖² + holgura` con
`holgura = −2⟨y−π, ν−π⟩ ≥ 0` mide cuánto se separa el nucleolo de la
geodésica. En `agent-browser` (`cli, doc, núcleo, pruebas`):

| objetivo | `y` | `π_C(y)` | `‖y−π‖²` | `‖y−ν‖²` | holgura |
|---|---|---|---|---|---|
| Shapley `φ` | `−1/3, −1/3, 2/3, 0` | `0, 0, 0, 0` | `2/3` | `2/3` | `0` |
| Banzhaf `β̃` | `−3/8, −3/8, 5/8, 1/8` | `0, 0, 0, 0` | `11/16` | `11/16` | `0` |

con `μ_{pruebas} = 4/3` y `3/2`, `μ_{cli,núcleo} = μ_{doc,núcleo} = 1` y
`μ_N = −4/3` y `−11/8`. El barrido determinista de `120` juegos (`240`
proyecciones) cierra con `0` fallos, `141` coincidencias con el nucleolo y
`43` holguras estrictamente positivas: `π = ν` es una coincidencia medida, no
una regla. El kernel pasa a `46/46`.

**H29_2 · plantilla y paquetes.** La plantilla rehace la proyección con
`_nk_proyeccion_least_core` y `_nk_bloque_proyeccion`, exige el bloque para
`n ≤ 4` y lo rechaza para `n > 4`; el empaquetador lo renderiza y añade tres
canarios (`99/99`). Los paquetes regenerados desde los commits fijados dan
`agent-browser` `1031ec51bb5f0f04` (`APTO`, `RC 0`), `formalizacion-monotile`
`25a5f6cdc1183e35` (`APTO_CON_FRONTERA`, `RC 0`) y `ace-step-ui`
`a03c28eef3c1a981` (`NO_APTO`, `RC 1`), con `shasum` limpio y `0` rutas
absolutas.

**H29_3 · `K8` Anillo 16.** Los pines se mueven a `protocol-core 22cb366` y
`formalizacion-monotile 0905522`; las `38` leyes nuevas llevan el corpus de
`558` a `596/596`. El Anillo 15 de `protocol-core` cubre la reparación
ponderada, el radio direccional con alcanzabilidad y `Δ_I = −1/2`
(`RC 1/0/2`). H16 remide la corona desde `LAYOUT_CORONA_Z12.json`:
`V=790, E=891, F=101, χ=0`, `β=[1,1,0]`, `componentes=1`,
`frontera=421+10=431`, `38` T-junctions, `n=101`, `escala=2` y base
`LAYOUT_H14_77_Z12.json`; el recuento ingenuo de polígonos crudos (`E=925`)
no vale porque las T-junctions subdividen. El README se contrasta con su
propia tabla (`526−603+77=0`, `790−891+101=0`), el rombo
`4−5+2=1=1+1−1` y el payload `β₀−β₁+β₂=χ`. El canario externo pasa a
`31/31`.

**H29_4 · cierre.** `recibo_unificado` `46/46`, `empaquetar_b2b` `99/99`,
`auditar_conservacion` `68/68` y `--externos --canario-externos` `596/596` y
`31/31`, `verify_all` `24/24` y `custodia-audit` `8/8`. Los tres
verificadores de paquete dan `RC 0/0/1` con `113 727`, `114 317` y `115 190`
mutaciones. `verify_all --handoff-check` sigue `RC 1` (`2/10`) por el mismo
bloqueo externo.

### Acto 30 · dualidad Bondareva–Shapley exacta y `K8` externo

**H30_1 · certificado dual y casco afín tenso.** El least core se calcula con
`ε* = min{ε : x(N)=c(N), x(S) ≥ c(S)+ε ∀S⊊N}`. Su dual son las colecciones
balanceadas de coaliciones propias, `λ_S ≥ 0` con `Σ_S λ_S = 1`; con
`μ = Σ_{S∋i} λ_S` (la cobertura es la misma para toda clase `i`), la identidad
primal–dual exacta es

```
μ·c(N) − Σ_S λ_S·c(S) = ε*.
```

El conjunto tenso es `E*(c) = {S ⊊ N : v(S) = c(S)+ε* para todo vértice v del
least core}`; coincide con la unión de los soportes de todas las colecciones
minimales óptimas. Su rango fija la dimensión afín,
`dim C_ε* = k − rango{1_N, 1_S : S ∈ E*}`, contrastada contra el rango de los
vértices. El margen del núcleo se publica como `−ε*` (no negativo si el núcleo
no es vacío) y el subgradiente como `∂ε*/∂c(N) = μ`, `∂ε*/∂c(S) = −λ_S`.

El kernel añade `CRITERIO_BONDAREVA`, `_colecciones_optimas` y
`dualidad_bondareva`, y lo inserta en `acoplamiento_k` para `2 ≤ n ≤ 5`. Cuatro
canarios nuevos llevan el self-test a `50/50`: `dualidad_k2` (`ε* = 1/2`,
`μ = 1/2`, `2` tensas, `dim = 0`, margen `−1/2`), `dualidad_k4` (`ε* = 0`,
`5` colecciones, `6` tensas, `dim = 1`), `dualidad_agent_browser`
(`21` colecciones, `12` tensas, rango `4`, `dim = 0`) y `dualidad_barrido`
(`120` juegos, `0` fallos, `dim ∈ {0: 40, 1: 30, 2: 50}`, `col_max = 3`,
`tensas_max = 6`; coberturas observadas `1/2, 1/3, 2/3, 2/5, 3/4, 3/5`).

En los tres paquetes el núcleo resulta no vacío y la identidad, el casco tenso
y la dimensión cierran por las dos vías:

| paquete | `ε*` | margen | colecciones | tensas | rango | `dim` | `dim` vértices |
|---|---:|---:|---:|---:|---:|---:|---:|
| `agent-browser` | `0` | `0` | 21 | 12 | 4 | 0 | 0 |
| `formalizacion-monotile` | `0` | `0` | 1 | 2 | 2 | 2 | 2 |
| `ace-step-ui` | `0` | `0` | 5 | 6 | 3 | 1 | 1 |

**H30_2 · plantilla, paquetes y canarios.** La plantilla incorpora
`_nk_collecciones_optimas` y `_nk_dualidad`, rehace el bloque desde las
partidas y exige igualdad exacta con `dualidad_bondareva` cuando `n ≤ 5`; para
`n > 5` exige que el bloque esté ausente. El empaquetador añade la sección
«Dualidad Bondareva–Shapley y casco afín tenso» al dictamen legible y tres
canarios (`cliente_k_dual_peso`, `cliente_k_dual_dimension`,
`cliente_k_dual_margen`), que devuelven `RC 3` ante un peso, una dimensión o un
margen incoherentes; su self-test pasa a `102/102`.

Los paquetes se regeneraron desde clones `--shared` en los commits fijados:

| paquete | digesto | veredicto | RC |
|---|---|---|---|
| `agent-browser` | `df0580979e99c4a4` | `APTO` | 0 |
| `formalizacion-monotile` | `4fa33ee1dc2a9c12` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | `23dfff1b8c325384` | `NO_APTO` | 1 |

`shasum -a 256 -c` cierra en los tres, no aparece ninguna ruta `/Users/marlene`
y dos emisiones desde la misma raíz de medición son idénticas byte a byte. Los
digestos de arista incorporan la raíz medida —propiedad del recibo de arista
desde el Acto 18—, así que dos clones distintos del mismo commit coinciden en
etiqueta, commit, árbol, `h16`, veredicto y cierre del paquete, pero no en esos
digestos opacos.

**H30_3 · `K8` externo: ELQ `857565b` y ACFP `9c6bda0`.** Los pines se mueven
a `exact-lattice-quantiles 857565b` y `auditoria-circuitos-fp 9c6bda0`
(`v0.6.0`). Las `35` leyes nuevas llevan el corpus externo de `596` a `631/631`
(`0` divergentes, `0` no medidas, `0` no aplica).

- **H_ELQ_15** (`8`): la brecha telescopa por paso (`R_0 − V^π = Σ_t δ_t`),
  con `R_0 = 33/41`, `V^π = 30/41`, `V* = 27/38` y `δ = (3/41, 0, 0, 0)`; las
  órbitas cubren `6`, `24` y `120` órdenes, las medias son `80/99`, `175/246`
  y `871/1650`, y el cociente deja `70`, `204` y `525` clases con valores
  `35/59`, `102/179` y `175/304`, con `0` discrepancias.
- **H_ELQ_16** (`9`): la cadena `V*_[0,B] ≥ V*_[a,b] ≥ V^π_[a,b]` parte la
  brecha en `Δ_ventana = 7/17` más `0` de arrepentimiento; la tabla acotada
  tiene `496` estados, el cociente canónico pasa `496 → 126` y la
  bisimulación a `100`, conservando `62/165/380` frente a `70/204/525`; las
  políticas óptimas alcanzan `7/17`, `7/17` y `11/32` con brechas `4/51`,
  `4/51` y `3/64`.
- **ACFP README v0.6.0** (`9`): H_ZK_10–12, potencia pura por variable,
  `dimension = |base_estandar|`, cabecera `.wtns` v2 y colisión modular
  `(p−8, 0)` con `out = 1` en `LessThan(3)`.
- **ACFP recibo v6** (`9`): cuatro circuitos binarios iden3 (`.r1cs` v1,
  `.wtns` v2) sobre BN254, con los `8` SHA-256 de `.r1cs`/`.wtns` recalculados;
  el cociente da `dim = 1` en `0..7` y `0` en `8` y `p−1` para `num2bits3`
  blindado, `1,1,0` para `less_than3`, y el `.wtns` exhibe dos testigos
  distintos con el mismo público.

El canario externo añade tres mutaciones (arriba a `34/34`): una por cada
texto nuevo de ELQ (`readme15`, `readme16`) y una para el README de ACFP.

**H30_4 · cierre.** `recibo_unificado` `50/50`, `empaquetar_b2b` `102/102`,
`auditar_conservacion` `68/68` y `--externos --canario-externos` `631/631` y
`34/34`, `verify_all` `24/24` y `custodia-audit` `8/8`. Los tres verificadores
de paquete dan `RC 0/0/1`. `verify_all --handoff-check` sigue `RC 1` (`2/10`)
por el mismo bloqueo externo, que no se repina.

## Acto 31 · derivada de Danskin, cámara de optimalidad y `K8` Anillo 18

El Acto 30 dio el certificado dual de `ε*(c)`. El Acto 31 pregunta cuánto
aguanta: cuántas colecciones balanceadas son óptimas, qué dimensión tiene su
politopo, y cuánto se puede mover `c` antes de que `ε*` deje de ser lineal.

**H31_1 · derivada direccional exacta y umbral `t*`.** Para el primal
`ε* = min_x max_{S⊊N}[x(S) − c(S)]` con `x(N) = c(N)`, una colección
balanceada óptima `λ` tiene pendiente `−λ·δc` bajo `c ↦ c + t·δc`. Si `m` es
el número de colecciones óptimas y `dim = rank_ℚ{λ^(r) − λ^(1)}`, la derivada
de Danskin es

```
D = min_r (−λ^(r)·δc) = −δc(N) + min_r Σ_{S⊊N} λ_S^(r)·δc(S),
```

constante mientras la colección minimizadora no cambie. El radio de cámara es
el mayor `t*` tal que `ε*(c + t·δc) = ε* + t·D`; se calcula como el mínimo
`(ε* − obj_b(c)) / (s_b − D)` sobre las colecciones balanceadas minimales
propias con `obj_b(c) < ε*` y `s_b > D`, y vale `∞` si no existe tal colección.

- **Dirección uniforme** (`δc(S) = 1` para `∅ ≠ S ⊊ N`, `δc(N) = 0`):
  `Σ_S λ_S = 1` hace que toda colección tenga pendiente `−1`, luego `D = −1` y
  `t* = ∞`: la cámara uniforme es global en los `120` juegos. No distingue
  juegos; sirve de control.
- **Dirección por clase** (pesos `w_i = i+1` sobre las clases ordenadas,
  `δc(S) = Σ_{i∈S} w_i` para `S` propia y `δc(N) = 0`): la pendiente es
  `−μ^(r)·W`, de donde `D = −W·min_r μ^(r)` y `t*` finito en los `120` juegos.

El kernel añade `sensibilidad_dual`, cableado en `acoplamiento_k`. Tres canarios
nuevos llevan el self-test de `50/50` a `53/53`, y el barrido de `120` juegos
(`60` libres y `60` submodulares) cierra con `0` fallos, `dim ∈ {0: 86, 2: 32,
1: 2}`, `col_max = 3`, `t*` finito en los `120` y `t*_max = 4`; la identidad de
cámara y el cruce del muro en `2t*` se comprueban en cada juego.

| paquete | `m` | `dim` | baricéntrica | `D` uniforme | `t*` uniforme | `D` por clase | `t*` por clase |
|---|---:|---:|---:|---:|---|---:|---|
| `agent-browser` | 21 | 8 | `227/420` | `−1` | `∞` | `−10/3` | `3/5` |
| `formalizacion-monotile` | 1 | 0 | `1/2` | `−1` | `∞` | `−5` | `11/5` |
| `ace-step-ui` | 5 | 3 | `1/2` | `−1` | `∞` | `−10/3` | `6/5` |

**H31_2 · plantilla, empaquetador y paquetes.** La plantilla incorpora
`_nk_sensibilidad`: rehace el bloque desde las partidas y exige igualdad exacta
con `sensibilidad_dual` en `acoplamiento_k` cuando `n ≤ 5`. El empaquetador
renderiza la sección «Sensibilidad dual: derivada de Danskin y cámara» y añade
tres canarios (`cliente_k_sens_*`), que devuelven `RC 3` ante una derivada, un
radio o un politopo incoherentes; su self-test pasa de `102/102` a `105/105`.
Los tres paquetes se regeneraron desde clones `--shared` en los commits fijados
(`agent-browser 6323df5`, `formalizacion-monotile 8d36465`, `ace-step-ui
a1fdf91`):

| paquete | digesto | veredicto | RC |
|---|---|---|---|
| `agent-browser` | `8d7bc0f65ceb2c36` | `APTO` | 0 |
| `formalizacion-monotile` | `62a9cfafcc984d53` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | `d8acaa46f6228f8f` | `NO_APTO` | 1 |

`shasum -a 256 -c` cierra en los tres, no aparece ninguna ruta `/Users/marlene`
y dos emisiones desde la misma raíz son idénticas byte a byte. Los tres
verificadores son byte a byte iguales a la plantilla (`h16`
`866bffe07b5c646a`) y sus self-tests dan `142614/142614`, `128409/128409` y
`132113/132113`, todos `RC 0`. Los digestos de arista siguen incorporando la
raíz medida: dos clones del mismo commit coinciden en etiqueta, commit, árbol,
`h16`, veredicto y cierre, pero no en esos digestos opacos.

**H31_3 · `K8` Anillo 18: COH `77163ec`, PC `e328085`, FM `40b4835`.** Los
pines externos se mueven a `cohomologia-consistencia-ia 77163ec` (`v0.4.0`),
`protocol-core e328085` (Anillo 16) y `formalizacion-monotile 40b4835` (H17).
El corpus externo pasa de `631` a `767/767` (`0` divergentes, `0` no medidas,
`0` no aplica). El repin es seguro: los artefactos de FM
(`EVIDENCIA_H14_EDGE_T57.json`, `LAYOUT_H14_77_Z12.json`, `RECIBO_B2B.json`,
`LAYOUT_CORONA_Z12.json`) y el recibo de PC son idénticos byte a byte entre el
commit viejo y el nuevo; solo cambia el `RECIBO_COHOMOLOGIA.json`
(`a585e8c09a66c373 → a8d993e1916aa4c2`).

- **COH v0.4.0** conserva `sistemas` (`13`), `banco`, `ciclos` y `ponderado`, y
  añade tres bloques. `copa`: `500` casos (`Q:167, Z:167, Zm:166`),
  `cociclos_ok = 500`, `descenso_ok = 500`, `2` productos no nulos, `366` casos
  con `H¹` y huella `284152ea41db592c…`; el toro da `rango_forma = 2`,
  `rango_imagen = 1`, la cuña `0,0` y en `RP²` la clase `[α∪α] ≠ 0` con
  `n0,n1,n2 = 6,15,10`. `morfismos_z`: `200` casos, `commutan = 200`, con
  `transferencia.rango_Q = [1,0,0]`, `rango_Q_reducido = [0,0,0]` y
  `rango_F2 = [1,1,1]`; en `RP²` entero `dim H¹ = 0`, `torsión H² = 2` y
  `factores_H² = [2]`. `vietoris_rips`: críticos del círculo `0/1, 2/1, 8/1`
  (barra `H¹` de `2/1` a `8/1`) y de la esfera `0/1, 2/1, 4/1` (barra `H²` de
  `2/1` a `4/1`), `200` permutaciones y `discrepancias = []`. El recibo sube a
  `0.4.0` con `H_COH_1…9` y el README pasa de `5` a `9` hipótesis.
- **PC Anillo 16** (leyes `16a/16b/16c` y banco `P-161a…j`): `LIMITE_DUALES =
  20000`; el dual `λ = (−3,1)` lleva `b` a `−6`, el reticulado a `[−6,0]` y
  certifica distancia `2` en `20` duales; las direcciones `+1/+2` dan radios
  `4/3/2` con `interferencia = min(4,3) − 2 = +1`, y la diagonal límite topa en
  radio `16` con `interferencia = −12 = −(16 − min(4,4))`. El defecto ternario
  cierra `Δ₃ = déficit(ABC) − Σ déficit(simples) − Σ Δ₂(pares)`.
- **FM H17** (`readme17`): `alpha` con `7` entradas `±1`, `z_gen` un ciclo de
  `10` aristas y `⟨α,z_gen⟩ = 1`, `⟨α,z_ext⟩ = −1`, `⟨α,z_int⟩ = 1`;
  `delta_cero` con `77` caras; H14 (`β₁ = 1`) no rellenable frente a H15
  (disco, `β₁ = 0`) rellenable; `0` `sorry/admit/axiom/native_decide`, `240`
  líneas, `15` claves, `22` módulos / `101` teoremas y `17` grupos con
  `1 694 043` casos.

El canario externo sube a `37/37`: el limpio cierra en `RC 0` con `767` leyes y
cada mutante (un dígito en un artefacto, o una aguja única en un texto) en
`RC 1`. Las tres mutaciones nuevas son `LIMITE_DUALES = 20000` en PC,
`` `alpha` tiene **7 entradas `±1`** `` en FM y `copa.certificacion.cociclos_ok`
en COH.

**H31_4 · cierre.** `recibo_unificado` `53/53`, `empaquetar_b2b` `105/105`,
`auditar_conservacion` `68/68` y `--externos --canario-externos` `767/767` y
`37/37`, `verify_all` `24/24` y `custodia-audit` `8/8`. Los tres verificadores
de paquete dan `RC 0/0/1`. `verify_all --handoff-check` sigue `RC 1` (`2/10`)
por el mismo bloqueo externo, que no se repina.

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
- El Acto 14 tampoco demuestra teoremas ni corre el sujeto: mide que un
  certificado no se contradiga (agregación, partición, homónimos, cadena de
  pines). Un `APTO` ahí significa «lo declarado y lo medido no se contradicen en
  las aristas cubiertas», no «la matemática es correcta». La prueba de campo
  externa (H3) no se hizo: habría exigido red y un tercero.
- El Acto 15 tampoco re-mide al verificar: el paquete compone recibos ya
  medidos y prueba que no se contradicen, no que el sujeto sea correcto. La
  composición `recibo-dag/1` declara su límite dentro del propio documento. Los
  externos siguen vivos: `sucias` y `h16` fijan la foto, no su porvenir.
- El Acto 16 aísla la foto por cliente y la expone en SARIF, pero no convierte
  el SARIF en un veredicto: `D1`/`D2`/`D3` son aristas declarativas, no una
  prueba de corrección. `APTO_CON_FRONTERA` significa «la deuda axiomática
  declarada coincide con el sello vigente y no hay `sorry`», no «el teorema es
  verdadero». La copia congelada de `formalizacion-monotile` fija una foto
  histórica; el original puede haber cambiado.
- El Acto 17 mide **superficie**, no valor ni gravedad: `ΔG` cuenta unidades
  heterogéneas por arista y no las pondera, así que un `ΔG` grande puede ser
  una ley que no aplica y uno pequeño puede esconder un fallo crítico. El orden
  de progresión es una convención declarada, no una ley natural: `APTO ->
  APTO_CON_FRONTERA` cuenta como `REGRESION` porque el rango lo dice, no porque
  el sujeto empeore. La comparación exige dos fotos del **mismo** sujeto y un
  recibo del Acto 17 o posterior; no reconstruye recibos viejos.
- El Acto 18 mide **movimiento**, no corrección: `--auditar-trayectoria`
  materializa el árbol de cada commit, no su build ni sus dependencias, y solo
  alcanza commits que sigan existiendo en el ODB; un enlace simbólico no se
  materializa. `CITA_EXTERNA` es una frontera declarada, no una tabla
  comprobada: `exact-lattice-quantiles` es `APTO` con `7` tablas externas y
  `ΔG = 8`, y un recibo autocontenido prueba que el recibo no se contradice, no
  que el modelo sea correcto. El gate de CI compara umbrales, no demuestra
  teoremas: un axioma declarado sigue siendo deuda, y un `RC 1` por `ΔG` pide
  revisión, no certifica un fallo. `protocol-core` se movió durante la sesión;
  la foto es la de `0bdada1f`.
- El Acto 20 mide **superficie contra tamaño**, no las dos cosas a la vez: el
  benchmark congela el `HEAD` de cada sujeto en una fecha y no prueba que el
  `ΔG` se mantenga; `no_monotono` es una propiedad de esa foto, no una ley. El
  gate aislado re-sella la política del caso `delta_g` para probar que el umbral
  se aplica, así que no demuestra detección de una política manipulada. `K7`
  reconstruye cifras declaradas, no valida que el modelo de capacidad sea el
  adecuado para el negocio; una capacidad aritméticamente coherente puede
  seguir siendo una mala decisión.
- `verify_all.py --handoff-check` sigue en `RC 1` (`2/10` desfasadas por
  escrituras ajenas). Este índice no repina ese snapshot; los valores de cada
  corrida quedan en `journal/2026-12-03.md`.
- El Acto 23 reparte el déficit, no lo justifica: `φ_i` es una convención
  axiomática (eficiencia, simetría, dummy, aditividad), y hereda la
  heterogeneidad de `ΔG`, así que un `φ_i` grande puede ser muchas leyes
  menores y uno pequeño un fallo crítico. Que `φ` no esté en el núcleo señala
  inestabilidad del reparto, no culpa de una capa; que `δ > 0` prueba que la
  lectura por pares no basta, no qué interacción de orden superior es la causa.
  La equivalencia `δ ≤ 0 ⟺ δ₂ ≤ 0` vale para funciones de conjuntos sobre un
  universo finito; el barrido la comprueba sobre `120` juegos, no la demuestra.
- El Acto 24 calcula el nucleolo sobre el juego declarado `c(S) = ΔG(S)`, no
  sobre el sistema real: un `ν` exacto sigue siendo una convención de reparto,
  y los niveles del *peeling* dependen de la tabla de `delta_g_subconjuntos`,
  no de que esa tabla describa bien el sujeto. Kohlberg se comprueba
  numéricamente en `120` juegos y en los tres paquetes; no es una prueba
  formal. Las leyes `K8` del Anillo 9 leen la aritmética que declaran
  `COMPOSICION.md`, los tests P-136 y el README de ELQ: verifican que el texto
  no se contradice, no que el test externo se ejecute ni que la cota `4/9` sea
  óptima. `ε* = 0` significa «el núcleo es no vacío», no «el reparto es justo».
- El Acto 25 enumera los vértices del least core, no todas las caras: la
  intersección de `x(N) = c(N)` con `k−1` coaliciones activas da los puntos
  extremos, no la parametrización del politopo. Los intervalos son cotas
  coordenada a coordenada, no una descripción del conjunto: dos repartos con
  las mismas cotas pueden diferir en el resto. El valor τ de Tijs es una
  convención distinta del nucleolo —la recta entre las contribuciones
  marginales máxima y mínima—, así que `τ ≠ ν` no es un error, y `τ` puede no
  estar definido cuando `λ ∉ [0,1]`; el barrido lo mide (`92/120` definidos),
  no lo demuestra. Los vértices se calculan sobre `c(S) = ΔG(S)`, igual que el
  Acto 24: describen la geometría de esa tabla, no la del sistema real.
- El Acto 26 mide la geometría del least core, no la bondad del reparto: el
  baricentro y el centro son convenciones afines, y la triangulación solo es
  exacta para dimensión afín `d ≤ 3` (en cotas mayores se publica `aplica:
  false`, no una aproximación). El volumen en carta olvida la última clase y
  depende de la carta elegida; el `cuadrado_euclideo` es invariante, pero su
  raíz puede no ser racional, y entonces no se inventa un `float`. La
  asimetría `ℓ1 = 0` dice que `ν` coincide con el baricentro en esa tabla, no
  que el reparto sea justo. `ν ∈ Weber` se comprueba por envoltura convexa de
  los `k!` marginales, no demuestra que el juego sea convexo ni que el núcleo
  no esté vacío. Las leyes `K8` del Anillo 13 y de `H_ELQ_12` leen la
  aritmética que declaran los textos: verifican que no se contradicen, no que
  la LP externa se ejecute ni que la curva minimax sea óptima. El censo de
  `5 440` casos es el que declara el README de ELQ, no uno re-ejecutado aquí.
- El Acto 29 proyecta sobre el least core de la tabla `c(S) = ΔG(S)`, no sobre
  el sistema real, y la enumeración de soportes es exacta para `n ≤ 5`: el
  primer candidato factible es óptimo por KKT, pero eso no demuestra que `ε*`
  sea el de un juego externo ni que la tabla describa bien al sujeto. Que
  `π = ν` en `agent-browser` es una coincidencia medida (`141/240` en el
  barrido), no una ley general; la holgura pitagórica positiva en `43` casos
  recuerda que la geodésica no siempre pasa por el nucleolo.
- El Acto 30 certifica el dual del least core de la tabla `c(S) = ΔG(S)`, no la
  justicia del reparto: `margen_nucleo = −ε* ≥ 0` dice que esa tabla tiene
  núcleo no vacío, no que el sistema real lo tenga. La identidad se comprueba
  sobre las colecciones minimales óptimas del dual —no sobre todo el dual
  continuo— y el casco tenso se contrasta con los vértices exactos para
  `2 ≤ n ≤ 5`; fuera de ese rango el bloque se rechaza, no se aproxima. Las
  leyes nuevas de ELQ y ACFP leen lo que los textos y el recibo v6 declaran:
  verifican que no se contradicen y que los SHA-256 de `.r1cs`/`.wtns`
  recomputan, no que los circuitos se ejecuten ni que la colisión modular
  comprometa un despliegue.

## Acto 32 · transición de cámaras, salto de derivada y umbral del núcleo (`K8` Anillo 19)

El Acto 31 midió el primer muro: hasta `t*`, `ε*` es lineal y la colección
óptima no cambia. El Acto 32 cruza ese muro: recorre la envolvente entera por
cámaras, certifica el signo del salto de derivada y localiza el umbral exacto
en que el least core se restaura (`ε* ≤ 0`), que puede llegar antes que `t*`.

**H32_1 · convexidad de `ε*`, salto en el muro y `t_núcleo`.** Cada colección
balanceada minimal propia aporta una recta afín `obj_b(c) + t·s_b`; `ε*(c+t·δc)`
es su envolvente superior, luego es convexa, continua y su derivada derecha
`D(t)` no decrece. En la cámara `j`,

```
ε*(c + t·δc) = v_j + (t − t_j)·D_j,
```

y el primer muro `t₁` resuelve `obj_b + t·s_b = v₀ + t·D₀` con `s_b > D₀`. Allí
`ΔD = D⁺ − D⁻ ≥ 0` es la curvatura positiva de la envolvente. El margen
`m = −ε*` es cóncavo y sufre el salto opuesto: `m'(t₁⁺) − m'(t₁⁻) = −ΔD ≤ 0`.
El bloque publica ambas caras (`delta_derivada`, `salto_margen`) para que el
signo no se pueda confundir. El umbral de restauración del núcleo es

```
t_núcleo = inf { t ≥ 0 : ε*(c + t·δc) ≤ 0 },
```

finito solo si alguna cámara tiene `D_j < 0` y `v_j > 0` y el cruce
`t_j + (−v_j)/D_j` cae dentro de ella; si `D_j ≥ 0` con `v_j > 0`, el valor no
vuelve a cruzar el cero y `t_núcleo = ∞`.

El kernel añade `_lineas_dual`, `_camara`, `_trayectoria_camaras`,
`derivada_derecha_muro`, `salto_concavidad_muro`, `umbral_nucleo_clase`,
`num_camaras_hasta_nucleo` y `transicion_camara`, con `CRITERIO_TRANSICION`, y
lo cablea en `acoplamiento_k`. Cuatro canarios llevan el self-test de `53/53` a
`57/57`:

- `transicion_k2`: una sola cámara, `ε* = 1/2`, `D = −3/2`, sin muro,
  `t_núcleo = 1/3` con `ε_previo = 1/4` en `t = 1/6`; `t* = ∞`. Demuestra que
  `t_núcleo` y `t*` miden cosas distintas.
- `transicion_agent_browser`: dos cámaras, muro en `3/5` con
  `D⁻ = −10/3 → D⁺ = −5/2`, `ΔD = 5/6`, salto de margen `−5/6` y
  `t_núcleo = 0`.
- `transicion_tres_camaras`: tres cámaras en `t = 0, 5/6, 7/6` con
  `ε* = 1/3, −3, −4` y `D = −4, −3, −2`; `ΔD = 1`, `t_núcleo = 1/12 < t* = 5/6`
  y `ε_previo = 1/6` en `t = 1/24`.
- `transicion_barrido`: `120` juegos, `0` fallos, cámaras
  `{2: 39, 3: 55, 4: 17, 5: 7, 6: 2}`, `238` muros y los `238` con salto
  estrictamente positivo; `t_núcleo` finito en los `120`, positivo en `44` y
  máximo `4/5`. En cada juego se comprueba la identidad lineal en el punto
  medio de cada cámara, el salto estricto en cada muro y que el lado previo al
  umbral sigue positivo.

Los tres paquetes reales conservan la misma estructura:

| paquete | cámaras | trayectoria `(t → ε*, D⁺)` | primer muro | `ΔD` | salto margen | `t_núcleo` |
|---|---:|---|---:|---:|---:|---:|
| `agent-browser` | 2 | `0 → 0, −10/3` · `3/5 → −2, −5/2` | `3/5` | `5/6` | `−5/6` | `0` |
| `formalizacion-monotile` | 3 | `0 → 0, −5` · `11/5 → −11, −10/3` · `61/10 → −24, −5/2` | `11/5` | `5/3` | `−5/3` | `0` |
| `ace-step-ui` | 2 | `0 → 0, −10/3` · `6/5 → −4, −5/2` | `6/5` | `5/6` | `−5/6` | `0` |

**H32_2 · plantilla, empaquetador y paquetes.** La plantilla incorpora
`_nk_transicion`: reconstruye las rectas duales desde las partidas y exige
igualdad exacta con `transicion_camara` cuando `2 ≤ n ≤ 5`; los `120` juegos del
barrido coinciden dict a dict. El empaquetador renderiza la sección «Transición
de cámaras y umbral del núcleo» y añade tres canarios
(`cliente_k_trans_camara`, `cliente_k_trans_muro`, `cliente_k_trans_umbral`),
que devuelven `RC 3` ante una cámara, un salto o un umbral incoherentes; su
self-test pasa de `105/105` a `108/108`. Los paquetes se regeneraron desde los
mismos clones fijados:

| paquete | digesto | veredicto | RC |
|---|---|---|---|
| `agent-browser` | `b27b9c24324cfda5` | `APTO` | 0 |
| `formalizacion-monotile` | `4784921588276ad9` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | `f04733b72b680d81` | `NO_APTO` | 1 |

`shasum -a 256 -c` cierra en los tres y no aparece ninguna ruta `/Users/marlene`.
Los tres verificadores vuelven a ser byte a byte iguales a la plantilla (`h16`
`be34367ed7fe8817`) y sus self-tests dan `154053/154053`, `139918/139918` y
`143371/143371`, todos `RC 0`.

**H32_3 · `K8` Anillo 19: FM `7f72b6b`, ELQ `f4b85b5`, PC `64eb804`, ACFP `67b0a78`, puente `bda526e`.**
Los pines externos se mueven a `formalizacion-monotile 7f72b6b` (H19),
`exact-lattice-quantiles f4b85b5` (`H_ELQ_17`), `protocol-core 64eb804`
(Anillo 17), `auditoria-circuitos-fp 67b0a78` (`v0.7.0`) y se añade
`puente-unificado-obstruccion bda526e` (`v0.1.0`); `cohomologia-consistencia-ia`
conserva `77163ec`. El corpus externo pasa de `767` a `879/879` (`0`
divergentes, `0` no medidas, `0` no aplica), con `112` leyes nuevas: `39` de FM
`readme19`, `16` de ELQ `readme17`, `14` de PC `anillos17`, `18` de ACFP
(`readme07` + `teoria07`) y `25` del puente (`readme` + `teoria`). Las leyes
antiguas de FM `readme16`/`readme17`, ELQ `readme16`, PC `anillos16` y ACFP
`readme06` siguen conformes en los commits nuevos.

- **FM H19 §31**: la tabla `77×24 = 1848`, `101×24 = 2424`, `76×24 = 1824`;
  D12 de orden `24` con `12/12` matrices, `det₄ = +1`, giro `det = +1` y
  reflejo `det = −1`; `S = ±64`, `S_ext = −4960`, `S_int = +32`, bordes
  `−4928`, `−6464`, `−4864`, con `S_borde ≡ 0 (mod 64)` y
  `S_int ≡ 32 (mod 64)`; Lean de `194` líneas, `[propext]`, sin
  `sorry/admit/axiom/native_decide` y `lake build` en `50` trabajos; `24`
  módulos / `115` teoremas, `17` grupos / `1 694 043` casos y `59` artefactos.
  Como `S_ext` no es múltiplo de `64`, la ley concreta certifica
  `|S_borde − S_ext| = 32`, que despeja `|S_int| = 32`.
- **ELQ `H_ELQ_17`**: `V*_puro = 14/17 ≤ V*_mixto = 14/17 ≤ V*_presciente = 1`
  y `Δ_mix = 0`; la matriz `4 × |Σ|` sobre `{30,45,60,90}³` cubre `64`
  secuencias. La tabla de partición se rehace exacta para `3`, `4` y `5`
  reservas: la brecha es suma de tres términos no negativos con
  `Delta_memoria = 0`, y salen `14/17, 27/38, 3/5` como `V*_[0,B]` frente a
  `7/17, 7/17, 11/32` como `V*_[a,b]`. Las bifurcaciones se publican:
  `λ = 1/80` (`54 → 55` clases) y salto de valor en `λ = 27/70`, de `14/17` en
  `3/8` a `19/30`, sobre `211` candidatos.
- **PC Anillo 17**: el semigrupo `{2a + 3b}` en la caja `[0,3]×[0,2]` alcanza
  `{0,2,3,…,10,12}` y omite `1` y `11`; `M = [[2,3]]`, `b = 4` y caja `[0,1]²`
  dan `{−5,−3,−2,0}`, que certifica distancia `1` en `−4`; radios `4/3` con
  caja segura `[0,1]×[0,4]` e interferencias `(2,2), (3,1), (3,2), (3,4)`;
  límites `20000`, `256`, `8` y `200000`; Möbius `0` en el árbol y `3` en el
  triángulo; el cuerpo del anillo 16 conserva su digest byte a byte.
- **ACFP v0.7.0**: H_ZK_13 (matrices de multiplicación, Krylov, `dim_krull = 2`
  y `U = [1,2]`; `maleabilidad_benigna_bn254` con `dim A = 8` y `M_out = 0`;
  `ambiguedad_salida_bn254` de grado `8` con raíces `0..7`) y H_ZK_14
  (`less_than3` con anuladores `∏(a−i)` y `∏(b−j)`; los testigos
  `d = (1,1,1,0)` y `d = (p−1,0,0,1)` dan salidas `1` y `0` con el mismo
  `(a,b) = (0,1)`; `64` especializaciones y `dim = 1`). El README clasifica
  los cinco estados de la salida y la TEORÍA enuncia §18 y §19.
- **Puente v0.1.0**: `C₃` con `det A = 2`, Smith `(1,1,2)`, `L_Z = 2`,
  `L_Q = 1`, `Δ = 1` y Stokes `1`; `C₄` de rango `3`, núcleo `(1,−1,1,−1)` y
  `Δ = 0`; árbol de rango `2`, `H¹ = 0` y `Δ = 0`. Least core `ε* = 1/3` en
  `(1/3,1/3,1/3)` para `C₃` y `0` para `C₄`/árbol; Shapley
  `(1/3,1/3,1/3)`, `(3/4,1/12,1/12,1/12)`, `(1/6,1/6,2/3)`; Banzhaf
  `(1/2,1/2,1/2)`, `(7/8,1/8,1/8,1/8)`, `(1/4,1/4,3/4)`; proyección de
  Shapley `0`, `1/12`, `1/6`; Bellman `V* = 2`, `V_rolling = 0`, `Σδ = 2`.
  El README declara `120` pruebas, `53` del self-test y `35` del verificador.

El canario externo sube de `37/37` a `44/44`: el limpio cierra en `RC 0` con
`879` leyes y cada mutante en `RC 1`. Las siete agujas nuevas son
`` | H14 (anillo) | 77 | 1848 | `` en FM, `V*_puro = 14/17` en ELQ,
``los radios son `4/3` `` en PC, `` `v0.7.0`: H_ZK_13 `` y
`## 18. Operadores de multiplicación` en ACFP, y `` `V* = 2` `` y
`C_3:  det A = 2` en el puente.

Límites medidos:

- La transición se mide sobre la tabla `c(S) = ΔG(S)` para `2 ≤ n ≤ 5`, no
  sobre el least core del sistema real. En los tres paquetes `ε*(0) = 0`, de
  modo que `t_núcleo = 0` ejercita la rama ya restaurada; los `44/120` umbrales
  positivos del barrido son los que prueban la rama de cruce.
- La convexidad y el signo `ΔD ≥ 0` son exactos para `ε*`; el margen cambia de
  signo porque `m = −ε*`. El bloque publica las dos caras y los canarios fijan
  ambas, pero eso no demuestra que la tabla describa al sujeto.
- Las leyes del Anillo 19 recomputan la aritmética de tablas y recibos
  declarados en los commits fijados; no ejecutan Lean, Rust ni la LP externa.
  Certifican que los textos y los artefactos no se contradicen, no que los
  programas se comporten como declaran.

## Acto 33 · reparación mínima del núcleo y `K8` Anillo 20

El Acto 32 midió cuándo `ε*` cruza el cero. El Acto 33 responde a la pregunta
que faltaba: si el juego no está en el núcleo, **cuál es la corrección mínima
que lo devuelve al núcleo y cuánto cuesta**. El problema es un LP exacto sobre
las coaliciones propias; su dual reparte peso sobre las colecciones
balanceadas minimales con exceso positivo. Primal y dual se resuelven con
símplex racional (Bland, base de holguras, recuperación de precios) y el
certificado KKT se publica completo, sin que el verificador del cliente tenga
que replicar el símplex.

**H33_1 · `δc*`, dualidad exacta y ahorro frente al rayo.** Sea `c` el juego de
coste y `N` la gran coalición. La reparación busca

```
min  Σ_{S⊊N} w_S · δc(S)
s.a. Σ_{i∈S} w_{S,i} · δc(S) ≥ e_b   para cada colección balanceada minimal b,
     δc(S) ≥ 0,   δc(N) = 0,
```

donde `e_b = Σ_{S∈b} w_{S,b}·c(S) − c(N)` es el exceso de la colección. El
dual es `max Σ e_b θ_b` con `Σ_b w_{b,i} θ_b ≤ w_i` y `θ_b ≥ 0`. La dualidad
fuerte es exacta: si `δ` y `θ` son óptimos, `Σ w_S δc(S) = Σ e_b θ_b`. El
certificado comprueba factibilidad primal, factibilidad dual, igualdad de
objetivos y holgura complementaria en las dos direcciones (primal tensa donde
`θ_b > 0`, dual tensa donde `δc(S) > 0`). El juego reparado es
`c' = c + δc`, con `δc(N) = 0`; por construcción `ε*(c') ≤ 0`, y si `ε*(c) > 0`
se exige la frontera exacta `ε*(c') = 0`. El peso por defecto es `w_S = |S|`;
el kernel acepta cualquier peso positivo y el self-test repite el barrido con
`w_S = 1`.

La comparación con el rayo por clase usa la dirección aditiva
`δc(S) = Σ_{i∈S} (i+1)`, cuyo coste hasta el umbral es
`coste_rayo = W_clase · t_núcleo` con
`W_clase = Σ_S w_S · Σ_{i∈S}(i+1)`. El ahorro publicado es
`coste_rayo − coste_minimo` y nunca es negativo: el LP elige la corrección más
barata, el rayo solo es una dirección factible.

El kernel añade `_simplex_max`, `_precios_duales` y
`reparacion_minima_nucleo`, con `CRITERIO_REPARACION`, y lo cablea en
`acoplamiento_k`. Tres canarios llevan el self-test de `57/57` a `60/60`:

- `reparacion_k2`: `c(a) = c(b) = 1`, `c(ab) = 3`; `ε* = 1/2`. El LP compra
  `δc(a) = 1` con coste `1`, deja `ε* = 0` y dual activo `θ = 2`; el rayo por
  clase cuesta `3 · 1/3 = 1`, luego el ahorro es `0`.
- `reparacion_k4`: el juego real de cuatro clases ya tiene `ε* = 0`; el
  certificado es trivial (`δ = 0`, coste `0`) y no inventa reparación.
- `reparacion_barrido`: `120` juegos, `0` fallos, `44` con `ε* > 0`, `29`
  costes distintos, coste máximo `107/2`, soporte máximo `7`, dual activo
  máximo `8` y `27` colecciones activas como máximo. Los `44` juegos
  reparados tienen ahorro estrictamente positivo frente al rayo, con máximo
  `82`. Para cada juego se reconstruye `c' = c + δc`, se vuelve a medir
  `ε*(c') = 0` y se repite el certificado con `w_S = 1`.

**H33_2 · plantilla, empaquetador y paquetes.** La plantilla incorpora
`_nk_reparacion`: valida el certificado sin símplex (entradas de `δ`,
`δc(N) = 0`, factibilidad primal y dual, igualdad de objetivos, KKT,
`ε*(c') ≤ 0`, frontera exacta y ahorro no negativo) y reconstruye la
comparación con el rayo por clase. Los `120` juegos del barrido coinciden dict
a dict. El empaquetador renderiza la sección «Reparación mínima del núcleo
(Bondareva–Shapley)» y añade cinco canarios (`cliente_k_reparacion`,
`cliente_k_reparacion_kkt`, `cliente_k_reparacion_rayo`,
`cliente_k_reparacion_delta` y `cliente_k_reparacion_frontera`), que devuelven
`RC 3` ante un certificado, un precio, un ahorro o un `δ` incoherentes; su
self-test pasa de `108/108` a `113/113`.

Los tres paquetes se regeneraron desde los mismos clones fijados
(`agent-browser 6323df5`, `formalizacion-monotile 8d36465de411`,
`ace-step-ui a1fdf91`):

| paquete | digesto | veredicto | RC | `ε*` original | coste | ahorro |
|---|---|---|---:|---:|---:|---:|
| `agent-browser` | `5ac4b467ca1ef983` | `APTO` | 0 | `0/1` | `0/1` | `0/1` |
| `formalizacion-monotile` | `4458bf3603385fc7` | `APTO_CON_FRONTERA` | 0 | `0/1` | `0/1` | `0/1` |
| `ace-step-ui` | `9c2bc77c8d723374` | `NO_APTO` | 1 | `0/1` | `0/1` | `0/1` |

`shasum -a 256 -c` cierra en los tres y no aparece ninguna ruta `/Users/marlene`.
Los tres verificadores son byte a byte iguales a la plantilla (`h16`
`20836e9a14d656a4`) y sus self-tests dan `171269/171269`, `157134/157134` y
`160587/160587`, todos `RC 0`. En los tres paquetes `ε* = 0`: la rama de
reparación positiva solo la ejercitan los `44` juegos del barrido y el canario
`reparacion_k2`.

**H33_3 · `K8` Anillo 20: FM `d4dd25d`, ELQ `72da65c`, PC `6163989`, ACFP `150ffb4`, puente `bda526e`.**
Los pines externos se mueven a `formalizacion-monotile d4dd25d` (H20),
`exact-lattice-quantiles 72da65c` (`H_ELQ_18`), `protocol-core 6163989`
(Anillo 18) y `auditoria-circuitos-fp 150ffb4` (`v0.9.0`); el puente conserva
`bda526e`, `cohomologia-consistencia-ia` conserva `77163ec`, y
`investigacion-espectral-fibracion`/`sintesis-corpus-b2b` conservan sus pins.
El corpus externo pasa de `879` a `961/961` leyes (`+82`: FM `29`, PC `16`,
ACFP `19`, ELQ `18`), `0` divergentes, `0` no medidas y `0` no aplica.

- **FM H20**: `Gal(ℚ(ζ₁₂)/ℚ) ≅ C₂ × C₂` de orden `4`, intersección con `D₁₂`
  de orden `2` y extensión de orden `48` (**no `96`**: el README lo refuta
  con la intersección de orden `2`). Los cuatro layouts cierran
  `comprobaciones = vértices + aristas + caras`, con totales `f = 331`,
  vértices `17212`, aristas `17212`, caras `1324` y comprobaciones `35748`;
  el cierre declara `25` módulos, `122` teoremas y `60` artefactos, y la
  isometría exacta vive en `ℤ[√3]`.
- **PC Anillo 18**: la pareja `(0,1)` con multiplicadores `(2,−1)` certifica
  distancia `3` frente a la cota escalar `2`; la celda `(2,0)` tiene brecha
  entera-racional `1`; la Möbius cableada da `μ({2,3}) = Δ({2,3}) = 1`,
  `Δ({1,2,3}) = −1`, soporte `5` e inversa; la compatibilidad con los anillos
  `5` a `17` se exige byte a byte.
- **ACFP v0.9.0**: H_ZK_17 satura con la variable de Rabinowitsch,
  regularidad `(t > x₁ > … > x_k)` y cofactores explícitos
  `f^r g = Σ h_i f_i (mod p)`; las dos ramas de la fibra
  (`fibra_anade_puntos`, `fibra_anade_y_excluye_puntos`) publican su estado.
  H_ZK_18 publica la función y el polinomio de Hilbert afines: siete casos con
  dimensiones `0,0,0,1,2,2,3`, multiplicidades `1,2,2,3,1,2,3`,
  estabilización `s0 = 0,1,1,0,0,1,0` y la identidad
  `e = dim! · lc(HP) ∈ ℤ≥1` recalculada con `Fraction`; `grlex` y `lex`
  conservan el número de monomios estándar.
- **ELQ `H_ELQ_18`**: escalera paramétrica con tres caídas que telescopian
  `97/510 + 23/210 + 40/357 = 7/17 = V*(0) − V*(1)`; los `211` candidatos
  dejan `210` pares consecutivos sin violaciones de anidamiento, `33` clases y
  rango `64 = 118 − 54`; el cociente no es monótono y el README publica sus
  dos contraejemplos. El certificado de escalera es opt-in
  (`--certificado-escalera`), exige `--desde-json` y `--paquete-diagnostico`,
  implica Bellman y solo añade ficheros.

El canario externo sube de `44/44` a `48/48`: el limpio cierra en `RC 0` con
`961` leyes y cada mutante en `RC 1`. Las cuatro agujas nuevas son
``**no 96**`` en FM, ``la pareja `(0,1)` con multiplicadores `(2,-1)`
certifica `3` `` en PC, `\(\tfrac12s^3+2s^2+\tfrac52s+1\)` en ACFP y
`` `210` consecutive pairs `` en ELQ. La función `k8_acfp_readme09` se
registró también en el pin (`readme09 → README.md`): sin esa clave no se
ejecutaba y su mutación quedaba filtrada en silencio.

Límites medidos:

- El LP minimiza el coste declarado `Σ w_S δc(S)`, no el número de coaliciones
  tocadas ni el daño económico real. Cambiar `w_S` cambia el óptimo; por eso el
  barrido publica las dos reglas y el ahorro se mide contra el mismo `w_S`.
- La reparación garantiza `ε* ≤ 0` y, si había déficit, `ε* = 0`; no garantiza
  que el reparto sea único ni que el núcleo reparado contenga al reparto de
  Shapley.
- En los tres paquetes el juego ya está en el núcleo (`ε* = 0`), de modo que la
  rama positiva solo se ejercita en el barrido y en `reparacion_k2`.
- Las leyes del Anillo 20 recomputan la aritmética de tablas y recibos
  declarados en los commits fijados; no ejecutan Lean, Rust, Sage ni la LP
  externa. Certifican que los textos y los artefactos no se contradicen, no
  que los programas se comporten como declaran.

## Acto 34 · cara óptima, reparación canónica L2 y `K8` Anillo 21

El Acto 33 devolvía el juego al núcleo con la reparación de **coste ℓ1
mínimo**, pero ese LP puede tener muchas soluciones: cualquier punto de la
cara óptima `F*` gasta lo mismo. El Acto 34 cierra esa ambigüedad con una
segunda norma y demuestra que la elección es única.

**H34_1 · `F*`, dimensión exacta y `δc†`.** Sea `c` el juego, `e_b` el exceso
de cada colección balanceada minimal y `coste*` el mínimo del LP de H33. La
cara óptima es

```
F* = { δ ≥ 0 : Aᵀδ ≥ e,  Σ_S w_S · δ(S) = coste* },
```

con `δ(N) = 0`. Sobre `F*` se minimiza la energía cuadrática ponderada
`E₂(δ) = Σ_S w_S · δ(S)²`. Como `w_S > 0` y `E₂` es estrictamente convexa, el
minimizador `δc†` existe y es **único**; no depende del símplex que se haya
usado para hallar `coste*`.

La dimensión de la cara se calcula sin muestrear:

```
dim F* = n − rango( {1_i : δ_i = 0 en todo F*} ∪
                     {A_{·,λ} : (Aᵀδ)_λ = e_λ en todo F*} ∪ {w} ),
n = 2^k − 2.
```

Cada vector se obtiene resolviendo LPs primales con traslación; el resultado
se contrasta por una segunda vía dual exacta. `dim F* = 0` equivale a que la
reparación ℓ1 sea única, y entonces `δc† = δc*` con reducción de energía `0`.

El certificado es un KKT cuadrático exacto:

```
2 w_S δc†(S) = α w_S + Σ_λ θ_λ λ_S + ν_S,
θ_λ ≥ 0,  ν_S ≥ 0,  α libre,
θ_λ (Aᵀδc† − e)_λ = 0,  ν_S δc†(S) = 0.
```

El kernel añade `_dim_cara_optima_primal`, `_dim_cara_optima_dual`,
`_resolver_kkt` y `reparacion_canonica_l2`, con
`CRITERIO_REPARACION_L2`, y lo cablea en `acoplamiento_k`. `reparacion`
permite reutilizar el bloque ℓ1 y `contraste_dual` activa la segunda vía.

El barrido de `120` juegos cierra `0` fallos: `100` tienen `dim F* = 0`
(reparación ℓ1 única), `12` tienen dimensión `1`, `3` dimensión `2` y `5`
dimensión `3`. La energía baja estrictamente en `17` juegos, exactamente los
que tienen `δc† ≠ δc*`. Tras reparar, la dimensión del núcleo se reparte
`{0: 69, 2: 42, 1: 9}` y el contraste primal/dual no discrepa en ningún caso.
Dos canarios fijan la geometría:

- `reparacion_l2_k2`: cara de dimensión `1`, energía `1 → 1/2`; el KKT
  reparte el peso entre la igualdad y la no negatividad.
- `reparacion_l2_tres`: cara de dimensión `2`, energía `2 → 2/3`
  (reducción `4/3`) y `δc†` reparte `1/3` en cada par; la dimensión dual
  coincide con la primal.

**H34_2 · plantilla, empaquetador y paquetes.** La plantilla incorpora
`_nk_reparacion_l2`: no replica el solver cuadrático. Rehace la cara desde las
partidas, comprueba factibilidad, coste y no negatividad, cierra el KKT
cuadrático con los multiplicadores publicados, exige reducción no negativa y
`ε*(c + δc†) ≤ 0`, y verifica que `dim = 0` implica `δc† = δc*`. La dimensión y
el núcleo reparado se contrastan por la vía dual ya disponible. Un paquete del
Acto 33 sin el bloque nuevo se rechaza con `RC 3`; no se acepta como
compatible.

El empaquetador renderiza «Reparación canónica de energía mínima (L2)» y añade
cinco canarios (`cliente_k_reparacion_l2_ausente`, `..._positiva`,
`..._energia`, `..._delta` y `..._kkt`), que devuelven `RC 3` ante un bloque
ausente, una energía, un `δ` o un KKT incoherentes. Su self-test pasa de
`113/113` a `118/118`.

Los tres paquetes se regeneraron desde los mismos clones fijados
(`agent-browser 6323df5`, `formalizacion-monotile 8d36465de411`,
`ace-step-ui a1fdf91`):

| paquete | digesto | veredicto | RC | `dim F*` | `dim` núcleo reparado |
|---|---|---|---:|---:|---:|
| `agent-browser` | `be9c10e838f90765` | `APTO` | 0 | 0 | 0 |
| `formalizacion-monotile` | `a720e0c48c412791` | `APTO_CON_FRONTERA` | 0 | 0 | 2 |
| `ace-step-ui` | `18fc699a4ebf54dd` | `NO_APTO` | 1 | 0 | 1 |

`shasum -a 256 -c` cierra en los tres y no aparece ninguna ruta `/Users/marlene`.
Los tres verificadores son byte a byte iguales a la plantilla (`h16`
`20836e9a14d656a4`) y sus self-tests dan `188116/188116`, `173981/173981` y
`177434/177434`, todos `RC 0`. En los tres `dim F* = 0`, luego `δc† = δc*` y la
energía canónica es `0/1`: la rama no trivial solo la ejercitan el barrido y
los canarios.

**H34_3 · `K8` Anillo 21: PC `887abe4`, ELQ `9da6590`, ACFP `f2a8a8c`.**
`protocol-core` sube al Anillo 19, `exact-lattice-quantiles` a `H_ELQ_19`
(`v0.46.0`) y `auditoria-circuitos-fp` a `v1.0.0` (`H_ZK_19`–`H_ZK_20`); los
demás pines conservan su commit. El corpus externo pasa de `961` a
`1074/1074` leyes (`+113`), con `0` divergentes, `0` no medidas y `0` no
aplica. El canario externo sube de `48/48` a `52/52`: el limpio cierra en
`RC 0` y cada mutante de un dígito en `RC 1`.

- **PC Anillo 19**: la distancia exacta de `M = [[-3],[-3],[-3]]`,
  `b = [-2,-2,-2]` es `3`; la pareja del Anillo 18 solo certifica `2`, y la
  partición `((0),(1,2))` con multiplicadores `(-1,-1,-1)` certifica el
  óptimo. El certificado publica `pasos_cg = 2`,
  `metodo = dualidad_fuerte_rango2` y el techo `LIMITE_RANGO2 = 20000`. La
  curvatura cruzada de la malla, los choques y el primer Betti del árbol y del
  triángulo cierran con `geometria_malla` explícita y detalle de celdas.
- **ELQ `H_ELQ_19`**: diagrama de fases causal. Las tres caídas telescopian
  `97/510 + 23/210 + 40/357 = 7/17 = V*(0) − V*(1)`; el arrepentimiento es
  positivo en `9 + 8 + 3 = 20` de `211` candidatos, con máximo `23/210` y `0`
  violaciones. La memoria canónica conserva `126`, `603` y `2396` clases;
  `olvida_ocupacion` colapsa a `63`, `170` y `408` y pierde `79/357`, `79/357`
  y `103/672`. La fibra testigo separa `11/21` y `4/21` en `1/3`, medida
  distinta de la pérdida `79/357`.
- **ACFP v1.0.0**: `H_ZK_19` publica una intersección por eliminación de
  bloques, dos descomposiciones por saturación y tres radicales en dimensión
  cero; la multiplicidad baja `2 → 1` solo en la raíz doble, las tres piezas
  conservan dimensión `0` y el radical es idempotente. En la raíz doble el
  Nullstellensatz fuerte da `en_ideal = False`, `en_radical = True` y
  exponente mínimo `2`. `H_ZK_20` rehace las sizigias de los dos casos
  (`3` y `13` tuplas), verifica `Σ s_i·f_i ≡ 0` y preserva los invariantes de
  Hilbert; la poda elimina el generador `4` de `5` sin cambiar el ideal.

Límites medidos:

- La norma es ℓ2 ponderada por `w_S`; otro peso o la norma ℓ∞ darían otro
  representante. La unicidad es del **problema**, no de una simetría del juego.
- La fórmula de dimensión usa `n = 2^k − 2` coaliciones propias y LPs exactos;
  para `k` grande el coste crece y el kernel no promete el barrido completo.
- El verificador autónomo valida el certificado publicado, no vuelve a
  resolver la geometría ni el QP; comprueba que el testigo cierra, no que sea
  el único posible.
- Las leyes del Anillo 21 recomputan aritmética y textos de los commits
  fijados; no ejecutan Lean, Rust, Sage ni el solver externo. Certifican
  coherencia entre artefactos, no el comportamiento de los programas.

## Acto 35 · núcleo restaurado, nucleolo exacto y `K8` Anillo 22

El Acto 34 dejó el juego reparado `c̃ = c + δc†` con una reparación canónica
única en ℓ2, pero no medía la geometría del núcleo resultante ni situaba el
reparto de Shapley respecto de él. El Acto 35 cierra esa pieza.

**H35_1 · `x†`, `ν` y distancia ℓ2.** Sobre `c̃` se recalcula `φ(c̃)` y se
forma el núcleo

```
C₀(c̃) = { x ∈ R^k : x(N) = c̃(N),  x(S) ≤ c̃(S) para toda S ⊊ N }.
```

La proyección `x† = π_{C₀(c̃)}(φ(c̃))` es el punto más cercano del convexo y
su KKT exacto es

```
x† − φ = −Σ_S μ_S · 1_S − μ_N · 1,
μ_S ≥ 0,   μ_S · (x†(S) − c̃(S)) = 0.
```

El nucleolo `ν(c̃)` se rehace por peeling lexicográfico. La distancia no usa
la igualdad pitagórica clásica: usa la descomposición de la proyección sobre un
convexo cerrado,

```
‖φ − ν‖² = ‖φ − x†‖² + ‖x† − ν‖² + h,
h = −2 ⟨φ − x†, ν − x†⟩ ≥ 0,
```

donde `h ≥ 0` es la desigualdad variacional de `x†`. La igualdad clásica solo
se da cuando `h = 0`. `φ(c̃)` está en el núcleo restaurado si y solo si la
holgura mínima sobre coaliciones propias es `≥ 0`, si y solo si `x† = φ(c̃)`;
si `dim C₀(c̃) = 0`, el convexo es un punto y `x† = ν`.

La distancia se publica como cuadrado exacto `Fraction` y como forma radical
`a/b·√r` con `r` libre de cuadrados (`es_racional = (r = 1)`), de modo que
`2√2` viaja como `2/1*sqrt(2)` y `√(9/4)` como `3/2`, sin `float`.

El barrido de `120` juegos cierra `0` fallos: `dim C₀(c̃) = 0` en `69`,
`= 1` en `9` y `= 2` en `42`; `φ(c̃) ∈ C₀(c̃)` en `71`; `x† = ν` en `99`;
la distancia es racional en `60` e irracional en `60`. Cuatro canarios fijan
la geometría:

- `nucleo_restaurado_dim0`: `φ = (3, −3/2, 7/2)`, `x† = ν = (8/3, −4/3, 11/3)`,
  `d = 1/6·√6`, holgura mínima `−1/6`, testigo `{a, c}`, `h = 0`.
- `nucleo_restaurado_fuera_core`: `dim = 2`, `φ ≠ x† ≠ ν`,
  `‖φ − ν‖² = 11/3` (`1/3·√33`), `‖φ − x†‖² = 1/3`, `‖x† − ν‖² = 2`,
  `h = 4/3`; la descomposición da `11/3 = 1/3 + 2 + 4/3` sin igualdad.
- `nucleo_restaurado_en_core`: `φ = x†`, `dim = 2`, `h = 0` y
  `d(φ, ν) = 1/8·√122` (`61/32`).
- `nucleo_restaurado_k2`: `x† = ν = φ = (5, 5)`, `d = 0`, formas radicales
  `3/2` (racional) y `2/1·√2` (radicando `2`).

El kernel añade `CRITERIO_NUCLEO_RESTAURADO`, `_factor_entero`,
`_forma_radical`, `nucleo_restaurado_canonico` y
`_proyeccion_least_core(nivel=...)`, y lo cablea en `acoplamiento_k`
reutilizando los certificados ℓ1 y ℓ2 ya medidos. Su self-test pasa de `64/64`
a `69/69`.

**H35_2 · plantilla, empaquetador y paquetes.** La plantilla incorpora
`_nk_nucleo_restaurado`: rehace `φ(c̃)`, comprueba que `x†` es factible en
`C₀(c̃)`, cierra el KKT de proyección con los multiplicadores publicados y
contrasta la distancia y la holgura `h`. Un paquete del Acto 34 sin el bloque
nuevo se rechaza con `RC 3`. El empaquetador renderiza «Núcleo restaurado,
nucleolo y distancia ℓ2 de Shapley» y añade cinco canarios
(`cliente_k_nucleo_restaurado_positivo`, `..._proyeccion`, `..._k3`,
`..._kkt`, `..._holgura`), todos `RC 3` ante un bloque, una proyección, un
multiplicador o una holgura incoherentes. Su self-test pasa de `118/118` a
`123/123`.

Los tres paquetes se regeneraron desde los mismos clones fijados
(`agent-browser 6323df5`, `formalizacion-monotile 8d36465de411`,
`ace-step-ui a1fdf91`):

| paquete | digesto | veredicto | RC | `dim C₀` | `d(φ, ν)` |
|---|---|---|---:|---:|---|
| `agent-browser` | `9fcd6476825cc7ea` | `APTO` | 0 | 0 | `1/3·√6` |
| `formalizacion-monotile` | `f537ea900a2637e8` | `APTO_CON_FRONTERA` | 0 | 2 | `0` |
| `ace-step-ui` | `ad739d3748c44920` | `NO_APTO` | 1 | 1 | `0` |

`shasum -a 256 -c` cierra en los tres, no aparece ninguna ruta `/Users/marlene`
y los tres verificadores son byte a byte iguales a la plantilla (`h16`
`f220958879d2f7cc`); sus self-tests dan `208165/208165`, `193382/193382` y
`196907/196907`, todos `RC 0`. En `agent-browser` el núcleo restaurado es un
punto (`dim = 0`), `x† = ν`, `φ` queda fuera, `h = 0` y `d = 1/3·√6`; en los
otros dos `φ = x† = ν` y la distancia es `0`.

**H35_3 · `K8` Anillo 22: PC `a1ef317`, ACFP `2804fa6`, PUO `faac8a6`.**
`protocol-core` sube al Anillo 22, `auditoria-circuitos-fp` a `v1.2.0`
(`H_ZK_23`–`H_ZK_24`) y `puente-unificado-obstruccion` a `v0.4.0`; los demás
pines conservan su commit porque sus repos están sucios y no se repinan. El
corpus externo pasa de `1074` a `1135/1135` leyes (`+61`), con `0`
divergentes, `0` no medidas y `0` no aplica. El canario externo sube de `52/52`
a `59/59`: el limpio cierra en `RC 0` y cada mutante de un dígito en `RC 1`.

- **PC Anillo 22**: espectro exacto del Gram de ciclos. Para
  `G(K4) = ((3,1,1),(1,3,1),(1,1,3))`, Newton da `x³ − 9x² + 24x − 20`, con
  traza `9`, norma de Frobenius `33` y determinante `20`; Cayley-Hamilton se
  evalúa en potencias ascendentes `(−e₃, e₂, −e₁, 1)` y da la matriz nula. Los
  menores principales son `(3, 8, 20)`, los pivotes de congruencia
  `(3, 8/3, 5/2)` (producto `20`) y los invariantes de Smith `(1, 2, 10)`.
  Sobre `F₂` el rango cae a `1`, el déficit par es `2` y `v₂(20) = 2`. El
  triángulo da `(3,)` con déficit `0`; dos triángulos que comparten arista dan
  `(1, 8)` con déficit `1`; dos disjuntos dan `(3, 3)`, rango `F₂` `2` y
  déficit `0`. Las banderas `espectro_gram`, `congruencia_gram` y `smith_gram`
  son opt-in y no rompen los Anillos 5 a 21.
- **ACFP `H_ZK_23`**: homología de Koszul y fibra de Noether. Con cuatro
  generadores hay `binom(4,2) = 6` sizigias; la sucesión regular agota `Syz₁`
  cuando la intersección es completa (`c = codim`), y `⟨xy, xz⟩` no lo es
  (`codim = 1 ≠ c = 2`). La sizigia no Koszul `z·(xy) − y·(xz) = 0` existe en
  grado `2`; las cinco fibras BN254 se enumeran y la planitud se define por
  `plano = independiente and e_fibra == e_global`.
- **ACFP `H_ZK_24`**: ambigüedad de salida. El `is_zero_vulnerable_bn254`
  acepta `out = 0` y `out = 1` con entrada `0`; el blindado rechaza `out = 0`
  y fuerza `out = 1`. La forja fija el sha256
  `9a69d8e6865e05b43f394cf998acd133ff9805423b7d6fa6bc4e768ca7a6cb54`; el
  auditor da `RC 0` para `seguro_unico`, `RC 2` para `vulnerable_forjable` y
  `RC 1` si un artefacto es inválido.
- **PUO `v0.4.0`**: persistencia exacta de la filtración. El bloque
  `persistencia_consistencia` publica `H_UNI_13-16` y es aditivo. `C₃` da
  finitas `[2,0,0]` y esenciales `[1,1,0]` (grado `1`, aridad `2`, orden `3`);
  `C₄` `[3,3,1,0]`/`[1,0,0,0]`; `P₃` `[2,1,0]`/`[1,0,0]`; el ternario
  `[3,3,0,0]`/`[1,0,1,0]` (grado `2`, aridad `3`, orden `4`); `S³` no es
  uniforme y `H_UNI_14/15` no aplican. Declara `283 pruebas` y aritmética
  `int`/`Fraction` sin `float`.

Límites medidos:

- La norma es ℓ2 euclídea sobre los valores del juego; la proyección depende
  de esa métrica. Otra norma daría otro `x†` y otra distancia.
- La igualdad pitagórica clásica no es general: solo cierra cuando la holgura
  variacional `h` se anula, que es el caso `φ ∈ C₀` o `dim C₀ = 0`.
- El verificador autónomo valida el certificado publicado, no vuelve a
  resolver la proyección ni el peeling; comprueba que el testigo cierra, no
  que sea el único posible.
- Las leyes del Anillo 22 recomputan aritmética entera y textos de los commits
  fijados; no ejecutan Lean, Rust, Sage ni el solver externo. Certifican
  coherencia entre artefactos, no el comportamiento de los programas.

## Acto 36 · margen de Chebyshev del núcleo y `K8` Anillo 23

El Acto 35 restauró el núcleo `C₀(c̃)` y midió la distancia ℓ2 de `φ(c̃)` a él,
pero no medía cuánto margen interior tiene el núcleo ni cómo se mueve el
reparto cuando una coalición gana capacidad. El Acto 36 cierra esa pieza con
el radio inscrito de Chebyshev y su derivada direccional.

**H36_1 · `ρ*`, centro `x^Cheb` y sensibilidad de `x†`.** Sobre
`c̃ = c + δc†` se resuelve el programa exacto

```
ρ* = max_x min_{S ⊊ N} (c̃(S) − x(S)),   x(N) = c̃(N).
```

El óptimo `x^Cheb` es el centro de la mayor bola ℓ∞ inscrita en el núcleo
restaurado y `ρ*` es su margen interior. La identidad que ordena el acto es

```
ρ*(c̃) = −ε*(c̃),
```

válida para todo `x` eficiente porque
`min_S (c̃(S) − x(S)) = −max_S (x(S) − c̃(S))`; por tanto el conjunto de
centros de Chebyshev es exactamente el least core `C_{ε*}(c̃)` y `x^Cheb` es
su baricentro vértice a vértice. El certificado dual es una colección
balanceada `η_S ≥ 0`, `Σ_S η_S = 1`, cobertura común `β = Σ_{S∋i} η_S`, con
`ρ* = Σ_S η_S c̃(S) − β c̃(N)`.

La hipótesis del acto anterior se corrige: `ρ* = 0 ⟺ dim C₀ = 0` es falsa.
Lo correcto es

```
ρ* > 0  ⟺  dim C₀(c̃) = k − 1   (interior relativo no vacío);
ρ* = 0  cubre toda cara propia dim C₀ = 0, 1, …, k − 2.
```

La brecha de estabilidad separa el centro del reparto de Shapley,

```
brecha = ρ* − holgura_min(x†) ≥ 0,
```

con `holgura_min(x) = min_{S⊊N} (c̃(S) − x(S))`; `x†` es centro de Chebyshev
si y solo si `brecha = 0`. La sensibilidad del reparto ante un aumento de
capacidad en la coalición crítica `S*` es la derivada afín exacta

```
d = Aᵀ (A Aᵀ)⁻¹ e_{S*},   A d = e_{S*},   Σ_i d_i = 0,
```

donde `A` apila las filas indicadoras del soporte KKT activo y la fila de
eficiencia; `S*` es la faceta del soporte con mayor multiplicador o, si el
soporte está vacío, la coalición de menor holgura. Todo es `int` y
`Fraction`: cero `float`, cero red, cero reloj.

El barrido de `120` juegos cierra `0` fallos: `ρ* = −ε*` en `120/120`;
`ρ* > 0` en `75` y `ρ* = 0` en `45`; `dim C₀` vale `0` en `39`, `1` en `3`,
`2` en `3` y `3` en `75` (coincide con `k − 1` exactamente cuando `ρ* > 0`);
`dim` del least core vale `0` en `69`, `1` en `9` y `2` en `42`;
`x† = x^Cheb` en `105`; `brecha > 0` en `15`; la derivada no es nula en `49`.
Cuatro canarios fijan la geometría:

- `margen_chebyshev_k2`: con `k = 2`, el núcleo puntual da `ρ* = 0` y
  `x^Cheb = (1, 1)`; el juego con interior da `ρ* = 1` y `x^Cheb = (2, −1)`.
- `margen_chebyshev_dim0`: `dim C₀ = 0` con `ρ* = 0`,
  `x^Cheb = (8/3, −4/3, 11/3)` y dirección `d = (1, −1, 0)` (`Σ d_i = 0`).
- `margen_chebyshev_brecha`: `ρ* = 1/2`, `holgura_min(x†) = 1/3`,
  `brecha = 1/6`; el dual óptimo es la colección `{a, c} + {b, d}`.
- `margen_chebyshev_simetrico`: `ρ* = 5`, `x^Cheb = (0, 0, 0)` y `6`
  vértices en el least core.

El kernel añade `CRITERIO_MARGEN_CHEBYSHEV`, `_vertices_nivel`,
`_direccion_soporte` y `margen_chebyshev_nucleo`, y lo cablea como bloque
`margen_chebyshev` dentro de `acoplamiento_k` sin tocar el key-set de
`nucleo_restaurado_canonico`. Su self-test pasa de `69/69` a `74/74`.

**H36_2 · plantilla, empaquetador y paquetes.** La plantilla incorpora
`_nk_margen_chebyshev`: rehace `c̃` desde el delta canónico ℓ2, recalcula el
bloque completo con `_nk_margen_calcula` y exige igualdad exacta, incluidos
el certificado dual balanceado y la dirección `d`. Un paquete sin el bloque
nuevo se rechaza con `RC 3`. El empaquetador renderiza «Margen inscrito de
Chebyshev del núcleo» y añade cuatro canarios
(`cliente_k_margen_positivo`, `..._radio`, `..._brecha`, `..._ausente`), todos
`RC 3` ante un radio, un centro, una brecha o un bloque incoherentes. Su
self-test pasa de `123/123` a `127/127`.

Los tres paquetes se regeneraron desde los mismos clones fijados
(`agent-browser 6323df5`, `formalizacion-monotile 8d36465de411`,
`ace-step-ui a1fdf91`):

| paquete | digesto | veredicto | RC | `dim C₀` | `ρ*` | brecha |
|---|---|---|---:|---:|---:|---:|
| `agent-browser` | `dab2fac840bef6ad` | `APTO` | 0 | 0 | 0 | 0 |
| `formalizacion-monotile` | `f62184ff39c14c22` | `APTO_CON_FRONTERA` | 0 | 2 | 0 | 0 |
| `ace-step-ui` | `1b88cd8fb0d9d70e` | `NO_APTO` | 1 | 1 | 0 | 0 |

`shasum -a 256 -c` cierra en los tres, no aparece ninguna ruta `/Users/marlene`
y los tres verificadores son byte a byte iguales a la plantilla; sus
self-tests dan `224131/224131`, `209290/209290` y `212813/212813`, todos
`RC 0`. En los tres `x† = x^Cheb` y la brecha es `0`. En `agent-browser` el
núcleo es un punto (`dim C₀ = 0`), el centro es `(0, 0, 0)` y la derivada ante
capacidad en `pruebas` es `d = (−1, −1, 1, 1)` con `‖d‖² = 4`; en
`formalizacion-monotile` el soporte KKT es vacío (`dim C₀ = 2`), el centro es
`(−35/2, 11/2, 12, 0)` y `d = 0`; en `ace-step-ui` el centro es `(0, 2, 4, 0)`
y también `d = 0`.

**H36_3 · `K8` Anillo 23: PC `1d3e15e`, ELQ `6f20e09`, PUO `dde5f88`,
FM `0d1d99f`.** `protocol-core` sube al Anillo 23, `exact-lattice-quantiles`
publica `H_ELQ_21`, `puente-unificado-obstruccion` sube a `v0.5.0` y
`formalizacion-monotile` publica `H23`; `auditoria-circuitos-fp` (`2804fa6`)
y `cohomologia-consistencia-ia` (`77163ec6`) conservan su pin porque sus
repos están sucios y no se repinan. El corpus externo pasa de `1135` a
`1207/1207` leyes (`+72`), con `0` divergentes, `0` no medidas y `0` no
aplica. El canario externo sube de `59/59` a `64/64`: el limpio cierra en
`RC 0` y los `64` mutantes de un dígito en `RC 1`.

- **PC Anillo 23**: gram orientado, Hodge mínimo y cotas espectrales. Con la
  incidencia orientada de `K4`, `G̃ = ((3,1,−1),(1,3,1),(−1,1,3))` y
  `τ = det G̃ = 16`, frente a `det G = 20` del Gram sin signo (brecha `4`);
  Smith `(1, 4, 4)`, `B̃_C mod 2` rango `3`/déficit `0`, `G̃ mod 2` rango
  `1`/déficit `2` y `v₂ = 4`. La adjunta
  `adj(G̃) = ((8,−4,4),(−4,8,−4),(4,−4,8))` cumple `G̃·adj = 16·I`; el flujo
  armónico es `f_arm = (−1/2, 0, 1/2, −1/2, 0, −1/2)`, `E_Hodge = 1` y
  `B̃_C f_arm = (1, 1, 1)`. Las cotas dan `tr adj = 24`, `λmin = 2/3`,
  `λmax = 9`, `κ = 27/2` y el polinomio `x³ − 9x² + 24x − 16`; las tres
  banderas son opt-in y la forma vieja no se rompe.
- **ELQ `H_ELQ_21`**: cociente suficiente, valor de información y fibras. Las
  tablas de `k = 3, 4, 5` dan `63/84/100/126`, `170/263/379/603` y
  `408/737/991/2396`; el reparto aditivo es control `21/93/329`,
  observación `16/116/254` y canónica `26/224/1405` (total `63/433/1988`),
  con `Delta_memoria = 0`. El valor de información cae
  `19/30 → 16/27 → 11/21` con pérdidas `11/270` y `13/189`, y
  `Delta_causal = −23/210`; el testigo de cobertura empata en valor pleno y
  pierde `107/357`. Las tres caídas son una mixta y dos de holgura, ninguna
  de soporte (`(1, 2, 0, 0)`); el verificador autónomo cierra en
  `84/263/737`.
- **PUO `v0.5.0`**: dualidad de Alexander, Euler con signo y reparación.
  `K* = {S ⊆ [n] : [n] \ S ∉ K}`, `H̃_i(K*) ≅ H̃_{n−3−i}(K)` y
  `χ̃(K) = (−1)^{n−1} χ̃(K*)`. Los testigos `C₃` (`χ̃ = −1/−1`), ternario
  (`1/−1`) y `S³` (`−1/1`) fijan el signo; reparar el único fallo baja el
  `dof` de `1` a `0` con coste `1`, y el contraejemplo de dos triángulos
  **sube** el `dof` de `1` a `2`. Declara `353 pruebas`.
- **FM `H23`**: sistema de raíces `A2`, grupo de Weyl y retículo de pesos.
  Seis raíces de norma `2` con productos `{−2,−1,1,2}`; Cartan
  `((2,1),(1,2))` de determinante `3`; tres reflexiones, `24` pares con
  producto de orden `3` y `12` con producto identidad; Weyl `S₃` de orden
  `6`, `D6` de orden `12` y seis pesos minimales. Los layouts dan
  `2365/935/549/386`, `SistemaRaicesA2H23.lean` no contiene `sorry`,
  `1030/1030` combinaciones y `63` artefactos.

Límites medidos:

- `ρ*` es un margen ℓ∞ (bola inscrita), no euclídeo; otra norma daría otro
  centro y otro radio.
- La identidad `ρ* = −ε*` se apoya en `x` eficiente; certifica el enlace con
  el least core, no vuelve a resolver el solver externo.
- El centro se publica como baricentro de los vértices del least core: es
  canónico, pero no el único punto con margen `ρ*`.
- La derivada `d` es la derivada afín sobre el soporte KKT publicado; si el
  soporte es vacío (interior relativo) la derivada es `0` y no describe
  cambios de faceta.
- El verificador autónomo rehace `c̃` desde el delta ℓ2 publicado, recalcula
  el bloque y exige igualdad exacta; no vuelve a medir el juego original ni
  re-ejecuta el solver externo.
- Las leyes del Anillo 23 recomputan aritmética entera y textos de los
  commits fijados; no ejecutan Lean, Rust, Sage ni el solver externo.
  Certifican coherencia entre artefactos, no el comportamiento de los
  programas.

## Acto 37 · geometría facial del núcleo y `K8` Anillo 24–25

El Acto 36 midió el radio de Chebyshev `ρ*` del núcleo `C₀(c̃)` completo, pero
cuando el núcleo es una cara propia `ρ* = 0` no distingue un vértice de una cara
de dimensión positiva. El Acto 37 añade las coaliciones rígidas, la identidad de
rango que fija `dim C₀` y el radio inscrito de Chebyshev **intrínseco** sobre
`aff(C₀)`.

**H37_1 · coaliciones rígidas, `ρ*_int` e identidad de rango.** Sobre
`c̃ = c + δc†` se aíslan las coaliciones que valen `c̃(S)` en todo el núcleo,

```
S_rig(c̃) = { ∅ ≠ S ⊊ N : min_{v vértice de C₀} v(S) = c̃(S) }.
```

Por las igualdades implícitas, `aff(C₀) = {x : x(N)=c̃(N), x(S)=c̃(S) ∀S∈S_rig}`
y

```
dim C₀ = k − rango( {e_N} ∪ {e_S : S ∈ S_rig} ),
```

con `e_S` el indicador de `S`. Sobre esa cara se resuelve el LP exacto

```
ρ*_int = max_{x ∈ C₀, ρ ≥ 0} ρ    s.a.  x(S) + ρ ≤ c̃(S)  ∀ S ∉ S_rig,
```

trasladado por el baricentro exacto de los vértices para que la base de
holguras sea factible; el dual tiene `α` y `β_S` libres y `λ_S ≥ 0` con
`Σ λ_S ≥ 1`. La equivalencia medida es `ρ*_int > 0 ⟺ dim C₀ ≥ 1`; si
`dim C₀ = 0` entonces `ρ*_int = 0`; si `S_rig = ∅` y `dim C₀ = k−1` entonces
`ρ*_int = ρ*`; y una cara degenerada `0 < dim C₀ < k−1` da `ρ* = 0 < ρ*_int`.

El barrido de `120` juegos cierra `0` fallos: `ρ*_int > 0` en `81`, `dim C₀`
vale `0/1/2/3` en `39/3/3/75`, las coaliciones rígidas se reparten
`{0:75, 2:3, 3:1, 4:5, 5:5, 6:8, 7:2, 8:11, 9:2, 10:5, 11:3}`, el interior es
pleno en `75`, la cara es degenerada en `6`, el núcleo es un vértice en `39`,
`ρ*_int = ρ*` en los `75` juegos de interior pleno y la brecha intrínseca es
positiva en `6`. Cuatro canarios (`interior_relativo_k2`, `..._degenerada`,
`..._dim0`, `..._pleno`) fijan los casos puntual, degenerado, vértice e
interior pleno. El kernel añade `CRITERIO_INTERIOR_RELATIVO` e
`interior_relativo_nucleo`, cableado como `interior_relativo_nucleo` dentro de
`acoplamiento_k` sin tocar el key-set de `nucleo_restaurado_canonico`; su
self-test pasa de `74/74` a `79/79`.

**H37_2 · plantilla, empaquetador y paquetes.** La plantilla incorpora
`CRITERIO_INTERIOR_RELATIVO`, `_nk_simplex_max`, `_nk_precios_duales`,
`_nk_interior_calcula` y `_nk_interior_relativo`: rehace `c̃` desde el delta
canónico ℓ2, recalcula el bloque y exige igualdad exacta, incluidos `S_rig`, el
rango, `ρ*_int` y el dual. La comprobación cruzada de `120` juegos da `0`
discrepancias y un paquete sin el bloque se rechaza con `RC 3`. El empaquetador
renderiza «Interior relativo del núcleo y radio intrínseco» y añade cuatro
canarios (`cliente_k_interior_vertice`, `..._radio`, `..._rigidas`,
`..._ausente`); self-test `127/127` → `131/131`.

Los tres paquetes se regeneraron desde los clones fijados:

| paquete | digesto | veredicto | RC | `dim C₀` | `ρ*_int` | `S_rig` |
|---|---|---|---:|---:|---:|---:|
| `agent-browser` | `c5ac7816c17c1461` | `APTO` | 0 | 0 | 0 | 12 |
| `formalizacion-monotile` | `c9d5c160c11e829c` | `APTO_CON_FRONTERA` | 0 | 2 | 11/2 | 2 |
| `ace-step-ui` | `59feac145419c625` | `NO_APTO` | 1 | 1 | 2 | 6 |

En `agent-browser` el núcleo es un vértice con doce coaliciones rígidas y
`ρ* = ρ*_int = 0`; `formalizacion-monotile` tiene una cara de `dim 2` con
`ρ* = 0 < ρ*_int = 11/2`; `ace-step-ui` tiene una cara de `dim 1` con
`ρ* = 0 < ρ*_int = 2`. En los tres `identidad_rango` y `dimension_cierra` son
ciertos, `interior_pleno` es falso, `primal_factible` es cierto y `lp_aplica`
solo en las dos caras degeneradas. `shasum -a 256 -c` cierra, no aparece
ninguna ruta `/Users/marlene` y los verificadores son byte a byte iguales a la
plantilla; self-tests `241917/241917`, `228125/228125` y `231833/231833`, todos
`RC 0`.

**H37_3 · `K8` Anillo 24 y 25: PC `5ddd2bb5`, FM `a7c432ac`, PUO `4979b7ec`,
ACFP `bda7870d`.** El corpus externo pasa de `1207` a `1327/1327` leyes
(`+120`), con `0` divergentes, `0` no medidas y `0` no aplica; el canario
externo sube de `64/64` a `75/75`, con el limpio en `RC 0` y los `75` mutantes
de un dígito en `RC 1`.

- **PC Anillo 24**: flujo cíclico `(1/2,0,−1/2,1/2,0,1/2)` y gradiente
  `(1/2,1,3/2,1/2,1,1/2)`, ortogonales, energías `6/5/1` y razón `1/6`;
  Foster con `τ = 16`, trazas `48/48` y resistencias `1/2`; `tr(G̃²) = 33`,
  `tr(adj²) = 288`, `λmin = 16/17`, `λmax = 6`.
- **PC Anillo 25**: `L⁺` con `3/16` en la diagonal y `−1/16` fuera, que cumple
  `L L⁺ L = L` y `L⁺ L L⁺ = L⁺`; Kirchhoff `3/2/1`; cirugía `16 = 8+8`,
  `3 = 1+2`, `1 = 0+1`; cofactores `16` y `3`; `φ = (−3/4,−1/4,1/4,3/4)`.
- **FM `H24`**: `64` artefactos (`4522695` bytes, `95550` líneas), `28` Lean /
  `35` Python / `1` JSON; `FusionPesosA2H24.lean` `9009` bytes, `235` líneas y
  `sha256 6e0e8c275fc65e64…`; `29` módulos, `155` axiomas, `2881` teoremas y
  `322` definiciones; censo `6/935/549/193/193/386`.
- **PUO `v0.6.0`**: `H_UNI_21`–`H_UNI_24` en
  `joins_y_reparacion_secuencial`; testigos de Euler `−1/0/1/−1/0/−1`;
  `463` pruebas, `195` y `253` comprobaciones.
- **ACFP `v1.3.0`**: `H_ZK_25` (lugar discriminante de Noether, cinco filas y
  dos rechazos) y `H_ZK_26` (restricción `w_in w_inv + w_out − 1 = 0`, filas
  `in_0`/`in_7`, `RC 0/1/2` y `FronteraInconsistente`).

Se corrigieron nueve divergencias iniciales (nombres ordenados, bandera de poda,
`\neq 0`, normalización de `−`, doble identidad de pseudoinversa, Kirchhoff,
cofactores y `` `K` propio ``) y se añadieron dos leyes declaradas
(`24.declarado` con `tr(G̃²) = 33` y `25.declarado` con
`φ = (−3/4,−1/4,1/4,3/4)`) para certificar las magnitudes que el texto proclama.

Límites medidos:

- `S_rig` se enumera desde los vértices exactos de `C₀`; certifica igualdad
  vértice a vértice, no sustituye un cálculo simbólico del retículo de caras.
- La identidad de rango usa eliminación entera sobre `{e_N} ∪ {e_S}`; mide la
  dimensión de la cara descrita por las igualdades, no la del politopo completo.
- `ρ*_int` es un margen ℓ∞ sobre `aff(C₀)`; si todas las coaliciones propias
  son rígidas (`dim C₀ = 0`) se publica `0` por definición.
- El verificador autónomo rehace `c̃` desde el delta ℓ2 publicado, recalcula el
  bloque y exige igualdad exacta; no vuelve a medir el juego original ni
  re-ejecuta el solver externo.
- Las leyes de los Anillos 24 y 25 recomputan aritmética entera y textos de los
  commits fijados; no ejecutan Lean, Rust, Sage ni el solver externo.
  Certifican coherencia entre artefactos, no el comportamiento de los programas.

## Acto 38 · politopo extremo exacto, propagación y `K8` 1521

**H38_1 · representación `V` exacta del núcleo.** El kernel publica
`bloque["politopo_extremo_nucleo"]` con los vértices extremos canónicos
`vertices_extremos` (ordenados y sin repetir), `num_vertices_extremos`,
`baricentro_extremo`, `diametro_cuadratico_nucleo`, `par_diametral`,
`distancia_l2_baricentro_shapley` (radical más cuadrado racional),
`permutaedro_completo = (m == k!)` y
`es_permutaedro_shapley = permutaedro_completo ∧ x̄ = φ`. Reutiliza
`_vertices_nivel(c_rep, clases, 0)` con `Fraction`, y la verificación
`vertices_extremos_verificados` reenumera el nivel cero. Barrido de `120`
juegos: `fallos=0`, `diametro>0` en `81`, `m=1` en `39` y `m_max=22`; tres
canarios de mutación; self-test del kernel en `83/83`.

**H38_2 · propagación al paquete autónomo.** La plantilla registra
`CRITERIO_POLITOPO_EXTREMO`, `_nk_politopo_calcula` y `_nk_politopo_extremo`
en `nucleolo_k.nombres`; el verificador recomputa el bloque completo y lo
contrasta por diccionario y por conjunto de claves, igual que
`_nk_interior_relativo`. Kernel contra plantilla: `120` juegos, `total 120
mal 0`. El empaquetador añade la sección `DICTAMEN` y los canarios
`cliente_k_politopo_positivo`, `cliente_k_politopo_diametro`,
`cliente_k_politopo_permutaedro` y `cliente_k_politopo_ausente`; self-test
`135/135`.

Paquetes regenerados con cuatro ficheros cada uno, `shasum -c` en `RC 0`,
verificador byte a byte igual a la plantilla y sin rutas del hogar:

| paquete | digesto | veredicto | RC |
|---|---|---|---:|
| `agent-browser` | `ee8ec1b5e703e3fe` | `APTO` | 0 |
| `formalizacion-monotile` | `30d6a1550c8e943a` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | `809d09e26b3792f9` | `NO_APTO` | 1 |

**H38_3 · `K8` al corpus externo ampliado.** El corpus pasa de `1327` a
`1521/1521` leyes (`+194`), con `0` divergentes, `0` no medidas y `0` no
aplica; el canario externo sube de `75/75` a `86/86`, con el limpio en `RC 0`
y los `86` mutantes de un dígito en `RC 1`.

- **PC `e8273f9` · Anillos 26 y 27.** Zeta espectral, Ihara–Bass y
  Ricci–Forman (`ζ(0)=3`, momentos `12,48,192`, polar `3/4`, `det*=64=4·16`;
  `P3` `4/10/28`, `4/3`, `3`; arista `2/4/8`, `1/2`, `2`; Ricci `+4/+12/+24`,
  `+3/+9`, `+2`, `0`). Hashimoto (`12` arcos y `24` unos en `K4`, `6` y `6` en
  `K3`, `8` en `C4`), `N_1=N_2=0`, `N_3=6T`, momentos `(0,0,24,24,0,96)`,
  `(0,0,6,0,0,6)` y `(0,0,0,8,0,0)`; Gauss–Bonnet `κ_v = 6 − 2 deg(v) + t(v)`
  con `t(v) = (1/2) Σ_{e∋v} t(e)` entero, `K4` `(3,3,3,3)`, `K3` `(3,3,3)`,
  `C4` `(2,2,2,2)`, arista `(4,4)`, y `Σκ = 6χ₂ + (2|E| − 3T)`.
- **ELQ `6056d4d` · `H_ELQ_23`.** Cociente global mínimo con filas
  `(3,496,63,48,68,84,100,126)` y cierre `2278/2278`, `(4,2158,170,132,221,
  263,379,603)` y `24310/24310`, `(5,6416,408,297,631,737,991,2396)` y
  `198765/198765`; valores `7/17,7/17,11/32`, holgura `16/42/106`,
  transiciones `160/612/1916`, horizontes `3/8:1, 7/8:18, 1:31, none:14`,
  volumen `4672` y contracción `384→144`.
- **ACFP `v1.4.0` `00d684b`.** `H_ZK_27` (Jacobiano formal, `codim = n − d`,
  tres fixtures de suavidad) y `H_ZK_28` (cadenas R1CS, un solo eslabón
  vulnerable hace forjable, `RC 0/2/1`).
- **PUO `v0.7.0` `334d4ef`.** Smith, `h`-vector y dualidad entera: `RP²`
  `f=[6,15,10]`, `T_1=[2]`, `h=[1,3,6,0]`, `Σh=10` y `8−24+30−10=4`;
  `H_UNI_27` y `H_UNI_28` con `n−3−i` y `n−4−i`; ocho testigos.
- **COH `v0.8.0` `ecbc937`.** Par relativo y cohomología persistente exacta:
  disco `H_rel=(0,0,1)`, `H_K=(1,0,0)`, `H_L=(1,1,0)`, rangos `j=(0,0,0)`,
  `i=(1,0,0)`, `δ=(0,1)`; toro F₂ `(0,2,1)/(1,2,1)/(1,0,0)` con `[1]≠0` y
  `17` representantes; `200` pares (`67/67/66`) y `23` con `δ≠0`; `250`
  filtraciones, `1572` barras y `661` esenciales.
- **FM `H25` `6d7a8db`.** Inmersión de Coxeter `iota`/`y` y cúbica de Weyl
  `I₃=(2a+c)(−a+c)(−a−2c)` con `I₃² + 27(ac(a+c))² = 4Q³`; censo `935`,
  espejos `386`, mínimas `440`, dobles `109`, caras `331` y `ΣI₃=−540`; el
  `CoxeterInvariantesA2H25.lean` mide `197` líneas, `17` teoremas y nueve
  `#print axioms`, con `sha256 68fe48fd…`.

Se mantienen intactos los pines base ya medidos; los cuatro cierres nuevos se
añaden como pines con sufijo (`-v14`, `-v07`, `-v08`, `-h25`), con
`artefactos: {}` y solo textos, para no mover leyes previas.

Límites medidos:

- El politopo extremo certifica la envolvente `V` del núcleo exacto; no
  enumera todas las caras de dimensión intermedia.
- `permutaedro_completo` exige exactamente `m = k!`; con `m` menor publica
  `False` sin inferir el orden del politopo.
- Las leyes de los pines nuevos recomputan aritmética entera y contrastan
  textos de commits fijados; no ejecutan Lean, Sage ni verificadores externos.

## Acto 39 · geometría del regateo, propagación y `K8` 1703

**H39_1 · caja de negociación y centros del núcleo restaurado.** El kernel
publica `bloque["regateo_y_centros_nucleo"]` a partir de los vértices extremos
`V(c~)` de H38. Define el desacuerdo `d_i = min_{v∈V} v_i`, el utópico
`u_i = max_{v∈V} v_i` y el rango `Δ_i = u_i − d_i ≥ 0`; la solución de
Kalai–Smorodinsky es `x^KS = d + τ*Δ` con
`τ* = (c~(N) − Σ_i d_i) / Σ_i Δ_i` en `[0,1]` (o `d` si `Δ(N) = 0`), y se
certifica `ks_en_nucleo` por exceso máximo sobre todas las coaliciones propias,
con coalición testigo cuando falla. Además publica la excentricidad cuadrática
del baricentro `E₂²(x^Bar)` y la banda diametral de Jung–Bohnenblust
`D₂²/4 ≤ E₂²(x^Bar) ≤ D₂²`, la cota de caja `Σ_i Δ_i² ≥ D₂²` y las distancias
cuadráticas exactas entre los cuatro centros (baricentro, proyección canónica,
Chebyshev intrínseco y Kalai–Smorodinsky). Todo es `int` y `Fraction`.

El hexágono `v(S) = Σ` de los `|S|` mayores de `{0,1,2}` da `d = (0,0,0)`,
`u = (2,2,2)`, `τ = 1/2`, `x^KS = (1,1,1) = x^Bar`, `E₂² = 2`, `D₂² = 8`,
`ΣΔ² = 12` y los cuatro centros coincidentes. El caso rígido (`dim C₀ = 0`)
da `τ = 0`, `E₂² = D₂² = 0`. Barrido de `120` juegos: `fallos = 0`,
`ks_en_nucleo = 120`, `ks_fuera = 0`, `banda = 120`, `caja = 120`,
`τ` en los extremos en `39`. Búsqueda exhaustiva/aleatoria de `231 535`
juegos `k = 3` y `16 418` `k = 4` no halló ningún `ks_en_nucleo = False`
natural: la rama de violación se certifica con un canario sintético, no con un
juego natural, y así se documenta (hallazgo empírico, no teorema).

**H39_2 · propagación al paquete autónomo.** La plantilla registra
`_nk_regateo_calcula` y `_nk_regateo_centros` en `nucleolo_k.nombres`; el
verificador recalcula el bloque desde el `g` reparado y lo contrasta por
diccionario y conjunto de claves. Kernel contra plantilla: `120` juegos,
`total 120 mal 0`; el hexágono se rehace en el paquete. El empaquetador añade
la sección `DICTAMEN` y los canarios `cliente_k_regateo_positivo`,
`cliente_k_regateo_hexagono`, `cliente_k_regateo_tau`,
`cliente_k_regateo_bandera`, `cliente_k_regateo_excentricidad` y
`cliente_k_regateo_ausente`; self-test `141/141`.

Paquetes regenerados con cuatro ficheros cada uno, `shasum -c` en `RC 0`,
verificador byte a byte igual a la plantilla y sin rutas del hogar:

| paquete | digesto | veredicto | RC |
|---|---|---|---:|
| `agent-browser` | `6e22a49fa24291f1` | `APTO` | 0 |
| `formalizacion-monotile` | `bd6bb72dc7e95eec` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | `eba8fc70bcbc2b64` | `NO_APTO` | 1 |

**H39_3 · `K8` al corpus externo ampliado.** El corpus pasa de `1521` a
`1703/1703` leyes (`+182`), con `0` divergentes, `0` no medidas y `0` no
aplica; el canario externo sube de `86/86` a `98/98`, con el limpio en `RC 0`
y los `98` mutantes de un dígito en `RC 1`. Los ocho pines son sufijados
(`artefactos: {}`, solo textos), de modo que ninguna ley anterior se mueve.

- **PC `9642a26` · Anillo 28.** Geodésicas primas por inversión de Möbius
  (`π_prim(k) = (1/k) Σ_{d|k} μ(k/d) N_d`), ecuación funcional de Ihara–Bass
  (`Q₀ = 1 + 2u² − 8u³ − 3u⁴ − 16u⁵ + 8u⁶ + 16u⁸` en `K4`, exponente `2`,
  grado `8`, `q = 3`) y Hodge simplicial 2D (`K4` `β = (1,0,1)`, `χ = 2`,
  `6 = 5 + 1 + 0`; `C4` `β = (1,1,0)`, `4 = 3 + 0 + 1`).
- **PC `70a4ec6` · Anillo 29.** Energía de Dirichlet–Tellegen
  (`E_útil = ‖grad‖² = ⟨φ,b⟩`, parásita `‖rizo‖² + ‖armónica‖²`), corte
  mínimo y Cheeger (`K4` `h = 2/3`, `α = 1/3`, `R = 4/3`; `K3` `1, 0, 3/2`;
  `C4` `1/2`; `P4` `1/3`; partido `h = 0`, `α = 1`) con la banda
  `h²/2 ≤ R(S) ≤ 2h`.
- **FM `779afc1` · `H26` y `H27`.** Dualidad de Mordell–Eisenstein
  `I₃² + 27J₃² = 4Q³` con censo `193/193/549/935`, `331` caras y `ΣJ₃ = 0`;
  polinomio de Chevalley–Weyl `P(t) = t³ − Qt + J₃`, Verlinde
  `S·conj(S) = 3I₃`, carácter de borde `Φ = 356` y reparto de caras
  `181/150`.
- **FM `8e467fa` · `H28`.** `3C₂(a,b) = a² + ab + b² + 3a + 3b`, `15` pesos
  dominantes, `E_Q = 2034`, `E_red = 1707` y `2034 − 1707 = 327 = 3·109`;
  clases de cara `(13,6,1,3,3,4,28)` y `(14,8,0,3,3,5,26)`.
- **ELQ `b513ec8` · `H_ELQ_24`.** Costes de cierre `48/66/68`, `132/220/221`
  y `297/628/631`; `64` escenarios, `9952` puntos, `8` regret positivos,
  `8` disyunciones y `32/51` de suma de regret irreducible.
- **ACFP `daa4a84` · `H_ZK_29` y `H_ZK_30`.** Cono tangente, multiplicidad
  de Samuel y clasificación (`num2bits3_podado_cono_bn254`,
  `raiz_doble_cono_bn254`, `cruce_nodal_cono_bn254`,
  `is_zero_blindado_cono_bn254`); DAG R1CS con abanico, corte mínimo y los
  diamantes `dag_diamante_cero_vulnerable_bn254` /
  `dag_diamante_siete_seguro_bn254`.
- **PUO `48700d6` · `v0.9.0`.** Ideal de Stanley–Reisner
  `I_K = (x_{M_1},…,x_{M_r})`, identidad de Hilbert–Poincaré, criterio de
  Reisner (`RP²` falla solo sobre `F_2`), Morse de Forman y dualidad
  Morse–Alexander (`H_UNI_33` a `H_UNI_36`, ocho testigos).
- **COH `fe8a1b4` · `v0.10.0`.** Orientación discreta sobre `F_2`
  (`Sq¹ = β`, `Sq¹∘Sq¹ = 0`, página `E₂` de Bockstein, clase de Wu `ν₁`),
  botella de Klein como `RP² # RP²` y Wasserstein-1 exacta
  (`H_COH_20` y `H_COH_21`; `150` subcomplejos, `250` filtraciones, `1572`
  barras, `0` fallos).

Límites medidos:

- La caja de negociación usa solo los vértices extremos del núcleo; no
  enumera caras intermedias ni mide el núcleo fuera de `V`.
- `ks_en_nucleo` se certifica coalición por coalición; no se infiere de la
  geometría del politopo.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.

## Acto 40 · núcleo igualitario, corte de caja y `K8` 1942

**H40_1 · reparto igualitario y holgura coalicional.** El kernel publica
`bloque["equidad_y_holgura_nucleo"]` sobre el núcleo reparado de H33. Proyecta
`(T/k)·1` sobre `C₀` con `_proyeccion_least_core(..., nivel=0)` y certifica
`x^Egal` por KKT primal/dual; mide la varianza
`(1/k)Σ_i (x_i − T/k)²`, la holgura coalicional
`min_{S⊊N} (x(S) − v(S))` de los cinco centros (baricentro, proyección
canónica, Chebyshev intrínseco, Kalai–Smorodinsky y el igualitario) y el
centro de máxima holgura. La igualitaria es Lorenz-maximal en la clase
eficiente (afirmación medida, no exigida). Teorema de corte de caja: para
`k ≤ 3`, `C₀ = [d,u] ∩ H_N`; para `k = 4` puede fallar. Hexágono `k = 3`:
`x^Egal = (1,1,1)`, varianza `0`, caja de `6` vértices exacta, holgura `1` en
los cinco centros. Núcleo rígido: `(8/3,−4/3,11/3)`, varianza `14/3`, caja de
`1` vértice. Testigo `k = 4` (banco libre, índice `1`): `10` vértices de caja
fuera del núcleo (primero `{c,d}`, exceso `9/2`), `x^Egal = (0,0,0,0)`,
`x^KS ∈ C₀`, máxima holgura `1/2` (`chebyshev_intrinseco`). Barrido de `120`
juegos: `fallos = 0`, `caja_exacta = 42`, `caja_no = 78`,
`egal_en_nucleo = 120`, `var > 0 = 72`, `kkt = 120`, `max_egal = 0`,
`lorenz_max = 120`. Kernel `92/92`.

**H40_2 · propagación al paquete autónomo.** La plantilla fija
`CRITERIO_EQUIDAD_HOLGURA` y las funciones `_nk_equidad_calcula` y
`_nk_equidad_holgura`, que recalculan el bloque desde el `g` reparado y lo
contrastan por diccionario y criterio. El empaquetador añade la sección
`DICTAMEN` y seis canarios: `cliente_k_equidad_positivo`,
`cliente_k_equidad_hexagono`, `cliente_k_equidad_varianza`,
`cliente_k_equidad_caja_bandera`, `cliente_k_equidad_k4_testigo` y
`cliente_k_equidad_ausente`; self-test `147/147`.

Paquetes regenerados con cuatro ficheros cada uno, `shasum -c` en `RC 0`,
verificador byte a byte igual a la plantilla y sin rutas del hogar:

| paquete | digesto | veredicto | RC |
|---|---|---|---:|
| `agent-browser` | `85500bd3e6fc9a1e` | `APTO` | 0 |
| `formalizacion-monotile` | `45f6a8686d5ee5be` | `APTO_CON_FRONTERA` | 0 |
| `ace-step-ui` | `f13283ee9780cbf1` | `NO_APTO` | 1 |

**H40_3 · `K8` al corpus externo ampliado.** El corpus pasa de `1703` a
`1942/1942` leyes (`+239`), con `0` divergentes, `0` no medidas y `0` no
aplica; el canario externo sube de `98/98` a `108/108`, con el limpio en
`RC 0` y los `108` mutantes de un dígito en `RC 1`. Los seis pines son
sufijados (`artefactos: {}`, solo textos), de modo que ninguna ley anterior
se mueve.

- **PC `2e36ba7` · Anillo 30.** Sensibilidad Rayleigh `N-1`
  (`ΔE_útil(e) = P_e / (1 − R_eff(e))`, `Σ P_e = E_útil`, `K4` suma `5` y la
  arista `(0,3)` cuesta `9/2`; `K3` cuesta `16/3`; todo puente cuesta `0`),
  centralidad de Stephenson–Zelen (`R_tot(u) = m L⁺_uu + Kf/m`,
  `Kf = m Tr(L⁺)`, `I(u) = m / R_tot(u)`; `8/3`, `9/4`, `8/5`, `P4`
  `1`/`2/3`) y partición de Gauss (`Φ_Gauss(S*) = Σ_{v∈S*} b_v`,
  `α(S*) ≤ α(C\S*)`; `K4` `1/3` con flujo `−4`, `K3` `0`/`1/2`).
- **ELQ `43f0910` · `H_ELQ_25`.** `cover = packing` sobre `229` grupos
  (`154` no triviales, peor cover `18`, `0` fallos), cadena
  `126 > 100 > 84 > 68 > 66 > 48`, conflicto cero en las cuatro primeras
  etapas, `20` órbitas de `S3`, atlas de supervivencia `211 × 64` y defecto de
  valor `12 → 0 → 2293`; silla mixta con valor `1/k` y brecha `0`.
- **ACFP `8501322` · `v1.6.0`, `H_ZK_31` y `H_ZK_32`.** Red trifásica de tres
  nudos, identidad de Tellegen–Joule (`Σ_v V_vJ_v = Σ_e R_eI_e²`),
  `V = (1,−1/3,−2/3)`, `I = (4/3,1/3,−5/3)`, `P = 14/3`; simetría `Z/3Z` y
  colapso de tensión `V² − V_src V + RP` (normal `Δ = 1`, crítico
  `Δ = 0` con Samuel `2`); micro-red R1CS de `8` cables, `6`/`5`
  restricciones y RC `0`/`2`/`1`.
- **ACFP `479bcdc` · `v1.7.0`, `H_ZK_33` y `H_ZK_34`.** Malla de Thomson de
  `4` nudos y `5` aristas, KKT `Bᵀμ = 2RI`, `I = (3,1,1,−2,1)`,
  `V = (0,−3,−5,−8)`, `P = 35`; corrientes circulantes `35 + 10` y
  `35 + 12`; silla-nodo con discriminantes `225`, `−491`, `0` y `0`; R1CS de
  `12`/`10` restricciones, forja `[1,45,…]` y multiplicidad `4` frente a `2`.
- **PUO `3ba8ec3` · `v0.10.0`, `H_UNI_37`–`40`.** Fórmula de Hochster
  `β_{i,j}(S/I_K)` con el sumando vacío `β_{0,0} = 1`, `pdim` `1/1/2/3-4/5`,
  vector crítico del toro `[1,2,1,0,0,0,0]`, Morse `d₁ = [[0]]`,
  `d₂ = [[2]]`, copa `RP²` `0/2/0` y cota de Lusternik–Schnirelmann.
- **PUO `34933ea` · `v0.11.0`, `H_UNI_41`–`44`.** Auslander–Buchsbaum
  `depth + pdim = n`, deficiencia `δ_CM`, dualidad de Terai y
  Eagon–Reiner, tabla `15 → 1` con `7` colapsos para `Δ³`, UCT con
  `T₁ = [2]` y `β_*(F₂) = [1,1,1,0,0,0]`.

Límites medidos:

- El teorema de corte de caja solo se exige para `k ≤ 3`; en `k = 4` se
  certifica el testigo, no una equivalencia general.
- La dominancia de Lorenz de `x^Egal` se mide en la clase eficiente del
  banco; no se enuncia para juegos arbitrarios.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.

## Acto 41 · estabilidad del least core, grados de libertad y `K8` 2120

El Acto 41 mide la **estabilidad** del núcleo, no su geometría facial: cuánto
se puede degradar el reparto antes de salir de él y cuánta libertad queda
dentro. El kernel sube de `92` a `99` casos, el empaquetador de `147` a `153`
y el corpus externo de `1942` a `2120` leyes.

**H41_1 · ε-núcleo, tricotomía y grados de libertad.** Para `ε ∈ ℚ` se
define `C_ε(c) = {x : x(N) = c(N), x(S) − c(S) ≤ ε ∀S}` y
`ε* = min {ε : C_ε ≠ ∅}`. La tricotomía distingue `INTERIOR_NO_VACIO`
(`ε* < 0`), `FRONTERA_CRITICA` (`ε* = 0`) y `OBSTRUCCION_BALANCEADA`
(`ε* > 0`, núcleo vacío por dualidad de Bondareva–Shapley). Se publica
`radio_estabilidad = −ε*`, un testigo primal (baricentro de los vértices de
`C_{ε*}`, con `exceso_max = ε*`), `dof_critico = k − rango{1_N, 1_S : S ∈ E*}`
y `dof_nucleo = dim C_0` (`None` si el núcleo es vacío). La ley de dimensiones
`C_{ε*} ⊆ C_0 ⟹ dof_critico ≤ dof_nucleo` se mide, no se postula, y su
conversa se refuta con el `K_2` canario (`0/1`).

Barrido sobre `120` juegos: `fallos = 0`, con
`FRONTERA_CRITICA = 1`, `INTERIOR_NO_VACIO = 75` y
`OBSTRUCCION_BALANCEADA = 44`; `240` traslaciones, `120` escalados y `480`
cotas de Lipschitz–Bondareva `(1 + μ_max)‖d‖∞` conformes. Cinco canarios
(`k_2`, `k_3` hexágono, `k_4` interior, `k_4` obstrucción y `k_4` frontera)
más el contraste `estabilidad_k4` con `dualidad_bondareva`
(`reg = FRONTERA_CRITICA`, `dof = 1/1`, `radio = 0/1`); self-test `99/99`
(`+7` sobre los `92` del Acto 40).

**H41_2 · propagación a plantilla y empaquetador.** La plantilla fija
`CRITERIO_ESTABILIDAD` y registra `_nk_cobertura_maxima`,
`_nk_estabilidad_calcula` y `_nk_estabilidad`, que recalculan el bloque desde
el `g` reparado y lo contrastan por diccionario, criterio y grados de
libertad. El empaquetador añade la sección `DICTAMEN` tras la equidad y seis
canarios:
`cliente_k_estabilidad_{positivo,hexagono,obstruccion,dof,radio,ausente}`;
self-test `153/153` (`+6` sobre los `147` del Acto 40). Los `ε*` de los tres
paquetes son `0/1`, así que el régimen se contrasta con la holgura y no solo
con el signo: `APTO → ε* ≤ 0`, `APTO_CON_FRONTERA → ε* = 0`,
`NO_APTO → ε* > 0`.

Paquetes regenerados con cuatro ficheros cada uno, `shasum -c` en `RC 0`,
verificador byte a byte igual a la plantilla y sin rutas del hogar:

| paquete | digesto | veredicto | RC | régimen | `dof_critico` / `dof_nucleo` |
|---|---|---|---|---:|---|---|
| `agent-browser` | `d9fbc13e5337745a` | `APTO` | 0 | `FRONTERA_CRITICA` | `0` / `0` |
| `formalizacion-monotile` | `c4f7fff9c5c81b9c` | `APTO_CON_FRONTERA` | 0 | `FRONTERA_CRITICA` | `2` / `2` |
| `ace-step-ui` | `2793800b44f03469` | `NO_APTO` | 1 | `FRONTERA_CRITICA` | `1` / `1` |

**H41_3 · `K8` al corpus externo ampliado.** El corpus pasa de `1942` a
`2120/2120` leyes (`+178`), con `0` divergentes, `0` no medidas y `0` no
aplica; el canario externo sube de `108/108` a `117/117`, con el limpio en
`RC 0` y los `117` mutantes de un dígito en `RC 1`. Los cuatro pines nuevos
son sufijados (`artefactos: {}`, solo textos), de modo que ninguna ley ya
medida se mueve, y cada texto lleva una aguja con dígito y `count == 1`
sobre `git show`.

- **PC `16f5418` · Anillos 31–33.** Contingencia LODF con `X = D L⁺ Dᵀ`
  (simétrica e idempotente), `LODF(e′ ← e) = X_{e′,e}/(1 − R_eff(e))`,
  conservación nodal y `K4` con `±1/2` frente a `±1` en `K3` y `C4`, arista
  crítica `(0,3)`; distancia biarmónica
  `d_biharm²(u,v) = (M2)_{uu} + (M2)_{vv} − 2(M2)_{uv}` con
  `d_biharm² ≥ ½ R(u,v)²` (igualdad en `K4` y `K3`) y amortiguamiento
  `Λ = Kf/B_biharm` acotado por Cauchy–Schwarz; contingencias dobles de
  Schur–Woodbury (`Δ₂ ≥ 0`, `Δ₂ = 0` si y solo si el par desconecta),
  curvatura de Devriendt `κ = R_C⁻¹ 1` y momentos espectrales `T_k`
  (Schatten `T₂² ≤ T₁T₃`); Foster `Tr(X) = n − c`, defecto de corte,
  tiempos de impacto de Kemeny y detector de Braess (la pata de `K_{1,3}`
  baja `K_f` en `8/3` y sube `K` en `1/24`).
- **ELQ `47d55cd` · `H_ELQ_26`.** Núcleo de acción sobre los `666` cliques
  (tamaños `{1:33, 2:1, 4:1, 6:1, 8:2}`, `{1:136, 2:3, 4:12, 6:1}` y
  `{1:407, 2:48, 4:17, 8:4}`, nunca vacíos), Burnside `(64 + 3·16 + 2·4)/6
  = 20` órbitas `{1:4, 3:12, 6:4}`, descendente que nunca empeora
  (`166718` contra `164425`, `+2293`) y silla universal `1/k_g` sobre `229`
  grupos.
- **ELQ `01b21fd` · `H_ELQ_27`.** Nervio de `666` maximales y `678` caras,
  Euler reducido `437 = 666 − 229`, Möbius `−666 = −χ`, split de Reynolds
  `64 = 20 + 4 + 40` con la componente signo exactamente cero (rangos
  `10 + 0 + 4 = 14` contra `11`, solape `3`), Parseval
  `246203960/3 + 22402/3 = 82075454` y frente de Pareto
  `C(m) = Σ_{i≤m} 1/k_i` con breakpoints hasta
  `(229, 18, 5719838/45045)` y brecha primal–dual cero.
- **FM `5cad300` · `H29`–`H32`.** Ley universal por tesela
  (`L = a+b+6`, `Φ = a+b−3`, `E_Q = a+4b+18`, `331/331` caras), doble
  conteo `2648 = 8·331` y `17874 = 54·331`, partición de Kostant–Weyl y
  errata del centro de `SU(3)` (`ℤ/3`, no el toro); índice de Dynkin entero
  `I₂ = dim·3C₂/12` con los quince residuos `0` y Euler celular
  `χ = V − E + F = 2 − b`; Gauss–Bonnet `Σδ_V + Σδ_F = 2χ` con
  `Σδ_F = −3791` y fusión tensorial de `A2`; norma ciclotómica de
  `Z[ζ₁₂]` (`4N = (2U+W)² + 3W²`, multiplicativa), anomalía cúbica
  `A3/120` antisimétrica y Hodge–Euler con el pegado `4 = 2·2`.

Límites medidos:

- La tricotomía y las leyes de grados de libertad se miden sobre `120`
  juegos racionales; no se enuncian para `n > 6`.
- `dof_nucleo = None` cuando el núcleo es vacío: la desigualdad
  `dof_critico ≤ dof_nucleo` solo se exige en los casos con núcleo no vacío.
- Los tres paquetes comparten `ε* = 0/1`; el régimen no distingue `APTO` de
  `APTO_CON_FRONTERA`, que se separa por el estado de la frontera.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.


## Acto 42 · nucleolo de Schmeidler, cascada de Kohlberg y `K8` 2279

El Acto 42 cierra la triangulación entre tres repartos que hasta ahora se
medían por separado: el nucleolo `η`, el reparto igualitario proyectado
`x^Egal` y el valor de Shapley `φ`. El kernel sube de `99` a `103` casos, el
empaquetador de `153` a `158` y el corpus externo de `2120` a `2279` leyes.

**H42_1 · nucleolo exacto, Kohlberg y triangulación.** El nucleolo es el
mínimo lexicográfico del vector de excesos `e_x(S) = x(S) − c(S)`. La cascada
exacta reutiliza el peeling de Maschler–Peleg y publica en cada etapa `r` el
nivel `ε_r`, las coaliciones apretadas `E_r` y una **colección balanceada
explícita** de pesos `λ_S > 0` con soporte en
`D(ε_r) = {S propia : e_η(S) ≥ ε_r}`: el certificado de Kohlberg. La cascada
termina cuando `rango{1_N, 1_S : S fija} = k`, de modo que
`dof_residual = k − rango = 0` certifica unicidad. Sobre el mismo juego se
calcula `φ_i = Σ_{S ⊆ N∖{i}} |S|!(k−|S|−1)!/k! (c(S∪{i}) − c(S))` y
`x^Egal = π_{C_ε*}((c(N)/k)·1)`, y se publican las distancias exactas
`‖η−x^Egal‖₁`, `‖·‖∞`, `‖η−φ‖₁` y `‖·‖∞`. La pertenencia a `C_0` se decide
desde cero: `η ∈ C_0 ⟺ ε* ≤ 0`, y `φ`/`x^Egal` por exceso máximo `≤ 0`.

Barrido sobre los mismos `120` juegos deterministas: `fallos = 0`,
`dof_residual = 0` en `120/120`, Kohlberg verificado en `120/120` y `492`
pesos estrictamente positivos. La triangulación clasifica `η ∈ C_0` en `76`
juegos, `x^Egal ∈ C_0` en `76` y `φ ∈ C_0` en `70`: en `6` juegos Shapley
sale del núcleo mientras `η` y `x^Egal` lo preservan. Cuatro canarios nuevos
(`nucleolo_kohlberg_{k2,divergencia,k4}` y el barrido) llevan el self-test a
`103/103`.

**H42_2 · propagación a plantilla, empaquetador y paquetes.** La plantilla
fija `CRITERIO_NUCLEOLO_KOHLBERG` y añade `_nk_pesos_kohlberg`,
`_nk_shapley_exacto`, `_nk_nucleolo_kohlberg_calcula` y
`_nk_nucleolo_kohlberg`, que recomputan el bloque entero desde `g` y lo
contrastan clave por clave. El empaquetador añade la sección del dictamen y
cinco canarios:
`cliente_k_nucleolo_{kohlberg,divergencia,peso,residual,ausente}`; self-test
`158/158` (`+5`). Los tres paquetes se regeneraron desde sus commits fijados
(`8d36465`, `6323df5`, `a1fdf91`) para no repinear frentes en movimiento:

| paquete | digesto | veredicto | RC | régimen | `dof_critico` / `dof_nucleo` | residual | `‖η−φ‖₁` | `‖η−φ‖∞` |
|---|---|---|---|---:|---|---:|---:|---:|---:|
| `agent-browser` | `ee22c98b977f0fbc` | `APTO` | 0 | `FRONTERA_CRITICA` | `0` / `0` | `0` | `4/3` | `2/3` |
| `formalizacion-monotile` | `9e0644fc4c05a806` | `APTO_CON_FRONTERA` | 0 | `FRONTERA_CRITICA` | `2` / `2` | `0` | `0/1` | `0/1` |
| `ace-step-ui` | `bd3b9336f6f670b5` | `NO_APTO` | 1 | `FRONTERA_CRITICA` | `1` / `1` | `0` | `0/1` | `0/1` |

Los tres comparten `ε* = 0/1`; el perfil lexicográfico `θ(η)` y
`‖η−φ‖∞ = 2/3` del primero frente a `0/1` de los otros dos desempatan su
comportamiento. `shasum -c` en `RC 0` y los tres verificadores autónomos en
`--self-test` `RC 0`.

**H42_3 · `K8` al corpus externo ampliado.** El corpus pasa de `2120` a
`2279/2279` leyes (`+159`), con `0` divergentes, `0` no medidas y `0` no
aplica. Dos pines sufijados nuevos (`artefactos: {}`, solo textos) re-miden
`formalizacion-monotile` en `6847443` (H33) y
`puente-unificado-obstruccion` en `d80266b` (v0.14.0, `H_UNI_53`–`H_UNI_57`),
sin mover ninguna ley ya medida. El canario externo sube de `117` a `126`
comprobaciones de un dígito.

- **FM `6847443` · H33.** `D12` sobre `Z[ζ₁₂]` con `x⁴ = x² − 1`,
  `T(a₀,a₁,a₂,a₃) = (−a₃,a₀,a₁+a₃,a₂)`, `σ = (a₀+a₂,a₁,−a₂,−a₁−a₃)`,
  `T⁶ = −1`, `T¹² = 1`, `σ² = 1`, `TσT = σ`, `σTσ = T¹¹`, `24`
  aplicaciones separadas por la huella en `(1,x)` y órbita de `1` de tamaño
  `12`; capa unitaria `u² + uw + w² = 1` con las seis unidades de Eisenstein
  y las doce raíces en tres cúbicas de multiplicidad `4`; Weyl `S3` con
  trenza `s₁s₂s₁ = s₂s₁s₂`, Casimir
  `C₂ = p² + pq + q² + 3p + 3q` y denominador `(p+1)(q+1)(p+q+2)`
  antisimétrico; Poincaré `(V,E,F) ↦ (F,E,V)` con los cinco complejos
  (`526/603/77`, `530/606/77`, `519/594/76`, `790/891/101`,
  `2365/2694/331`) y el Lean `WeylA2DihedroD12PoincareH33` (392 líneas,
  `14 125` bytes, 17 definiciones, 38 teoremas, `0` `sorry`).
- **PUENTE `d80266b` · v0.14.0.** Proyectores racionales de Eckmann–Hodge
  `P = B(BᵀB)⁻¹Bᵀ`, partición `ker L_k ⊕ im d_{k+1} ⊕ im d_kᵀ`,
  `Tr(Π_harm) = β_k`, principio de Dirichlet y energías exactas (`3`, `4/6/4`,
  `6/15/18/9`, `7/21/14`, `1/9`, `8/3`); curvatura de Forman–Ricci
  `Ric_F(σ) = (k+1) + #cofac_{k+1}(σ) − Σ_{ρ<σ}(#cofac_k(ρ) − 1 −
  #cofac_{k+1}(σ))`, en aristas `4 + 3t(e) − deg(u) − deg(v)`, Bochner
  discreto (`min Ric_F ≥ 1 ⟹ β_k = 0`) y las familias `C_n`/`Δ^{n−1}`;
  Reisner en `Q/F_2/F_3` con `RP²` roto solo en `F_2` y `T²` con
  `h = [1,4,10,−1]`; Eagon–Reiner
  `reg(I_{Δ^dual}) = n − dim Δ − 1` y sincronía `RP²` con Reisner; cierre
  `H_UNI_57` del bloque aditivo `hodge_forman_reisner`.

Límites medidos:

- La cascada se mide para `2 ≤ k ≤ 5`; no se enuncia para `k > 6`.
- La unicidad se certifica por rango exacto del subespacio fijado, no por
  optimalidad de un solver genérico.
- `x^Egal` se proyecta sobre `C_ε*`; coincide con la proyección sobre `C_0`
  exactamente cuando `ε* ≤ 0`.
- Los paquetes se regeneraron desde los commits fijados en sus recibos
  anteriores (`8d36465`, `6323df5`, `a1fdf91`); el frente
  `formalizacion-monotile` sigue avanzando y no se repina desde aquí.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.

## Acto 43 · anatomía de las divergencias de Shapley y `shapley_en_nucleo`

El Acto 43 aísla las seis divergencias que el barrido de H42_1 dejó abiertas y
propaga el indicador exacto `shapley_en_nucleo` a plantilla, empaquetador y
paquetes. Kernel: `105/105`; empaquetador: `160/160`.

**H43_1 · anatomía exacta.** `anatomia_divergencia_shapley` publica, por
juego divergente, la coalición de máximo exceso de `φ` (mínima en orden
canónico entre empates), su exceso exacto `> 0`, el testigo del par que rompe
la submodularidad (`c(A)+c(B)−c(A∪B)−c(A∩B) > 0`) y la reparación
`Δ = η − φ` con `‖Δ‖₁` y `‖Δ‖∞`. Sobre los `120` juegos se certifican
exactamente `6` divergencias:
`abd:1/2`, `abc:1/4`, `bd:2/3`, `bc:5/3`, `ad:1/3`, `bd:5/6`, con
`‖Δ‖∞ = 3/2, 3/4, 5/4, 7/6, 7/6, 5/4`. Canario `k_3`: `S* = {a,b}`, exceso
`1/3`, `Δ = (−2/3,1/3,1/3)`, `‖Δ‖₁ = 4/3`, `‖Δ‖∞ = 2/3`, defecto `2`.

**H43_3 · propagación.** El bloque de H42 publica ahora `shapley_en_nucleo`
(`bool`) y `exceso_max_shapley` (`Fraction`), recomputados por
`_nk_nucleolo_kohlberg` y cubiertos por dos canarios nuevos
(`cliente_k_shapley_en_nucleo`, `cliente_k_exceso_max_shapley`). Los tres
paquetes se regeneran desde los mismos commits fijados:

| paquete | digesto | veredicto | RC | `φ ∈ C₀` | exceso | `‖η−φ‖∞` |
|---|---|---|---|---:|---|---:|---:|
| `agent-browser` | `2f79b8dd19fcc3be` | `APTO` | 0 | `false` | `1/3` | `2/3` |
| `formalizacion-monotile` | `a77408f978151f8f` | `APTO_CON_FRONTERA` | 0 | `true` | `0/1` | `0/1` |
| `ace-step-ui` | `90f14de8fc17e194` | `NO_APTO` | 1 | `true` | `0/1` | `0/1` |

**H43_2 · `k = 6` (bloqueo declarado).** La cascada exacta no se extiende a
`k = 6` dentro de esta ventana: el peeling resolvería `C(62,5) = 6 471 002`
sistemas por etapa y el dual de colecciones balanceadas enumeraría
`C(62,6) = 61 474 519` soportes antes de filtrar. No se publica una versión
parcial que pudiera sobreestimar `ε*`; queda como frente abierto con la
condición de cierre: enumerador de colecciones balanceadas minimales
(`n = 6`) y búsqueda de bases exactas del LP primal, ambos sin `float`.

## Acto 44 · nucleolo por Simplex exacto, propagación y `K8` 2315

El Acto 44 sustituye el oráculo combinatorio de H43_2 por un **Simplex
primal-dual exacto** que sí llega a `k = 6`, propaga el bloque
`nucleolo_simplex` al verificador autónomo y añade las leyes externas
`H_UNI_63`–`H_UNI_67` y `H_ELQ_28`. Kernel: `109/109`; empaquetador:
`166/166`; corpus externo: `2315/2315`.

**H44_1 · `cascada_simplex_nucleolo`.** El least core se resuelve como el
programa lineal `max ε` sujeto a `x(S) + ε ≤ c(S)` para toda coalición
propia y `x(N) = c(N)`, con **base revisada** `B⁻¹ = W/D` en `int`, regla de
Bland (sin ciclar, sin `float`) y arranque en caliente entre etapas: el
óptimo de una etapa entra como base factible de la siguiente. Cada etapa
publica el nivel `ε_r`, las coaliciones apretadas `E_r`, los multiplicadores
`λ_S` y el certificado dual balanceado `t·Σ_S Z_S = 1_N` con
`Σ_S λ_S·1_S = 1_N` y `λ_S ≥ 0`. El bloque `nucleolo_simplex` añade
`grados_libertad`, `verificado`, `pivotes` y las leyes de KKT recomputadas.

El contraste con el peeling de Maschler–Peleg es exacto donde ambos caben:
`120` juegos canónicos `k = 4` con `x` y niveles idénticos (`fallos = 0`) y un
juego `k = 5` adicional (semilla `202`, `fallos = 0`). Para `k = 6`, fuera del
alcance del peeling, `16` juegos deterministas cierran con residuo `0`,
certificado dual balanceado en `16/16` y `pivotes_max = 112`, muy por debajo
de la cota declarada de `400`. El canario de bloque sobre el último juego
`k = 6` publica `ε* = 1/4`, `dof = 0`, `4` pesos y `56` pivotes.

**H44_2 · propagación a plantilla, empaquetador y paquetes.** La plantilla
`verificar_recibo_cliente.py` reimplementa el mismo Simplex en `_nk_*`
(`_NkSimplex`, `_nk_cascada_simplex`, `_nk_simplex_bloque`), lo añade a
`nombres`/`extra` y lo exige en el paquete: un recibo sin `nucleolo_simplex`
no cierra. El empaquetador añade seis canarios (`cliente_k_simplex`,
`_valor`, `_epsilon`, `_peso`, `_residual`, `_ausente`). Los tres paquetes se
regeneran desde los commits fijados (`6323df5`, `8d36465`, `a1fdf91`):

| paquete | digesto | veredicto | RC | `ε*` | pivotes | dual |
|---|---|---|---:|---:|---:|---|
| `agent-browser` | `3a58f559c1837af5` | `APTO` | 0 | `0/1` | 11 | balanceada |
| `formalizacion-monotile` | `db4e4a4e054e4085` | `APTO_CON_FRONTERA` | 0 | `0/1` | 29 | balanceada |
| `ace-step-ui` | `657f7898c05a9155` | `NO_APTO` | 1 | `0/1` | 19 | balanceada |

Dos emisiones desde la misma raíz de medición son idénticas byte a byte
(`cmp` en los `12` ficheros), `shasum -a 256 -c` cierra en los tres, los
verificadores son byte a byte la plantilla (`h16 0534a8d864d7a80d`), `0`
rutas absolutas y `0` recibos ajenos. Mutar un dígito de un `num` del recibo
—con el manifiesto sin re-sellar y con el manifiesto re-sellado— devuelve
`RC 3` en ambos casos: el verificador recalcula `banzhaf` y el `digesto`, no
solo el sello.

**H44_3 · leyes externas `H_UNI_63–67` y `H_ELQ_28`.** Dos pines nuevos,
sufijados para no mover ninguna ley ya medida:
`puente-unificado-obstruccion-v13` (`f94cce6`, textos `README.md` y
`TEORIA_UNIFICADA.md`) y `exact-lattice-quantiles-v28` (`c6851ba`,
`README.md`). Se miden `36` leyes nuevas: la identidad núcleo–transversal
`ε*(K) = 1 − 1/τ*(K)` sobre `v_K(S) = 1 ⇔ S ∉ K`, el certificado
`t·ΣZ = 1` sin solver, el toro de `7` vértices con `τ* = 7/3` y `ε* = 4/7`,
el veto `ε* = 0 ⇔ τ* = 1 ⇔ ∩ M(K) ≠ ∅`, la monotonía de la reparación, el
`1/3` como espejismo del juego de capacidad, el cierre `7767` complejos /
`486` reparaciones y la optimalidad acotada al par `(x,Z)`, no a una base de
Simplex concreta; y, en ELQ, el bosque de Buneman (`666` árboles aislados,
Wiener `0`), el split de Reynolds `3 + 7 + 1 = 11`, `ρ = M1²/M2` exacto, la
frontera `U*(1041) = 5719838/45045 = 75/1 + 2341463/45045`, el gap `1/6` de
la codicia en `b = 358` y los `563` breakpoints sobre `1042` puntos. Cada
texto nuevo lleva una aguja única y su mutante de un dígito; el limpio cierra
`RC 0` y `2315/2315` leyes conformes, `0` divergencias, `0` `NO_MEDIDO`.

Límites medidos:

- El peeling solo sirve de oráculo hasta `k = 5` (`C(62,4)` sistemas); `k = 6`
  se mide con Simplex y `16` juegos, no con enumeración exhaustiva.
- `nucleolo_simplex` se publica hasta `k ≤ 5` en `acoplamiento_k`; los tres
  paquetes son `k = 4`, así que la plantilla verifica todo lo que se emite.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.
- Los paquetes se regeneraron desde los commits fijados en sus recibos
  anteriores; `formalizacion-monotile` sigue avanzando y no se repina.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 45 · τ de Tijs en `k=7`, propagación y `K8` 2425

Acto 45 escala la cascada Simplex a `k=7`, triangula el valor de Tijs `τ` con
el nucleolo `η` y el valor de Shapley `φ`, propaga el bloque a plantilla,
empaquetador y paquetes, y añade cuatro pines externos nuevos. Aritmética
`int` y `Fraction`; cero `float`, cero red, cero reloj.

**H45_1 · cascada `k=7` y triangulación `η–τ–φ`.** `cascada_simplex_nucleolo`
resuelve `12` juegos canónicos `k=7` (`126` coaliciones, `8` variables) con
`fallos=0`, `dof=0`, certificado dual balanceado `12/12` y `τ` definido
`12/12`; `pivotes_max=107` y `etapas=23`, muy por debajo de la cota `400`.
La función nueva `tau_triangulacion(deltas, clases)` (método
`tau-triangulacion-v1`) publica `η`, `τ` y `φ`, la bandera
`tau_cuasi_balanceado = (ε* ≤ 0)`, la pertenencia medida al núcleo de los
tres vectores y las distancias `l1`/`linf` de los tres pares. No se postula
`τ ∈ N`: se mide con los excesos de `τ` y se publica `tau_en_nucleo`. Sobre
los juegos cuasi-balanceados `k=3..6` se comprueban eficiencia, simetría,
covarianza estratégica, coincidencia `η=φ=τ` en `k=2` y la comparación
`||η−τ||∞` vs `||η−φ||∞`. El canario `k=7` mide `dEτ=1609/400`. El bloque
`tau_triangulacion` entra en el gate `k≤5` del recibo, junto a
`nucleolo_simplex`, sin ampliar el resto del gate.

**H45_2 · propagación a plantilla, empaquetador y paquetes.** La plantilla
`verificar_recibo_cliente.py` reimplementa el bloque en `_nk_tau_triangulacion`
(idéntico al kernel, comparado con `!=`), lo añade a `nombres`/`extra` y lo
exige en el paquete: un recibo sin `tau_triangulacion` no cierra. El
empaquetador añade cinco canarios (`cliente_k_tau_triangulacion`,
`_tau_en_nucleo`, `_tau_distancia`, `_tau_ausente`, `cliente_k7_simplex_tau`).
Los tres paquetes se regeneran desde los commits fijados (`6323df5`,
`8d36465`, `a1fdf91`):

| paquete | digesto | veredicto | RC | `ε*` | pivotes | dual | `dEτ` |
|---|---|---|---:|---:|---:|---|---|
| `agent-browser` | `afa2db0cb9416218` | `APTO` | 0 | `0/1` | 11 | balanceada | `0/1` |
| `formalizacion-monotile` | `afc4c85710cdee8d` | `APTO_CON_FRONTERA` | 0 | `0/1` | 29 | balanceada | `35/4` |
| `ace-step-ui` | `18b13ba982dcb497` | `NO_APTO` | 1 | `0/1` | 19 | balanceada | `1/1` |

Dos emisiones desde la misma raíz son idénticas byte a byte (`cmp` en los
`12` ficheros), `shasum -a 256 -c` cierra en los tres, los verificadores son
byte a byte la plantilla (`h16 0534a8d864d7a80d`), `0` rutas absolutas y `0`
recibos ajenos. Mutar un dígito de un `num` del recibo —con el manifiesto sin
re-sellar y con el manifiesto re-sellado— devuelve `RC 3` en ambos casos.

**H45_3 · leyes externas: anillo 34, H_ZK_39–40, transporte v3.8.0 y H37.**
Cuatro pines nuevos, sufijados para no mover ninguna ley ya medida:

- `protocol-core-a34` (`1ed4a79`, `COMPOSICION.md`): anillo 34, energía de
  Kirchhoff por arista (`E_e = Σ i² = n_C d²_biharm`, `Σ E_e = K_f = n_C T₁`,
  `η_e = E_e/K_f`), particiones exactas (`K4` `1/6` en las seis, `K_f=3`,
  `T₁=3/4`), impedancia multiterminal por KKT (`R_eff(A,B)=α−β`), monotonía de
  Rayleigh, corte resistivo de Cheeger, sándwich `1/|∂S| ≤ R_eff(S,S̄) ≤ …`,
  constantes `2,1,1/2,1` y `66 495` comparaciones sin violación (`18` leyes).
- `auditoria-circuitos-fp-v18` (`949a25b`, `README.md` y
  `TEORIA_CIRCUITOS_FP.md`): Tutte bivariado por contracción–delección,
  `T_{K4}=x³+3x²+2x+4xy+2y+3y²+y³`, evaluaciones `16,38,38,24,24`, dualidad
  de Whitney, flujos `F_G(p)=(−1)^{|E|−|V|+c}T_G(0,1−p)`, `24` flujos en
  `K4` y `4` en `C3`; R1CS con `13` cables, `10` restricciones, testigo
  `f=(3,−1,−2,4,−1,3)`, forja `f=(3,−1,−2,1,2,0)` con `RC 2` (`13+19` leyes).
- `sintesis-corpus-b2b-v38` (`1cfdeee`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): transporte v3.8.0 con `74` ciclos
  (`20/30/24` por longitud `3/4/5`), holonomía unidad `74/74`, desviación
  `0/1`, `60` triángulos triviales, ley `g_ij=d_j/d_i`; pre-núcleolo de coste
  con `ν` eficiente, dos niveles balanceados, dual de Kohlberg y divergencia
  `l1=4/3`; falsador de torsión `3/2` que rompe `15` ciclos (`22+8` leyes).
- `formalizacion-monotile-h37` (`e6406aa`, `LAYOUT_H37_Z12.json` y
  `README.md`): entrelazamiento `A2` (`m=C_A2 k`, `2Q=3kᵀCk`, adjunta y no
  Cartan), `μ²=(7,8,0,−4)` con `(μ²)²−14μ²+1=0`, `M_Spec²=[[11,8],[4,3]]`,
  `M_pop=[[7,1],[6,1]]` unimodular, poblaciones `(1,0),(7,6),(55,48),…`,
  Euler–Poincaré de `6` términos `C=(14,26,30,20,6,1)`, Betti
  `(1,1,8,8,3,0)`, `χ=3`, Mayer–Vietoris `0+1−1=0`, corpus truncado `χ=2` y
  Lean `427` líneas sin `sorry` (`13+17` leyes). El sello del layout se
  recalcula sobre su cuerpo sin `sha256` y coincide (`9cc9f972…b663a182`).

Se miden `110` leyes nuevas: el corpus externo pasa de `2315` a `2425`, con
`0` divergencias, `0` `NO_MEDIDO` y `0` `NO_APLICA`. Cada texto nuevo lleva
una aguja única y su mutante de un dígito; el limpio cierra `RC 0` y el
canario externo exige `136/136`.

Límites medidos:

- La cascada Simplex cubre `k≤7`; el peeling solo sirve de oráculo hasta
  `k=5`.
- `tau_triangulacion` se publica en el gate `k≤5`; los tres paquetes son
  `k=4`, así que la plantilla verifica todo lo que se emite.
- No se afirma `τ ∈ N` por cuasi-balanceo: se publica la bandera medida.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 46 · dividendos de Harsanyi, Banzhaf y `K8` 2691

Acto 46 formaliza la descomposición de Harsanyi por inversión de Möbius,
certifica la submodularidad y la supermodularidad por el signo de los
dividendos, añade el índice de Banzhaf como cuarto vértice del cuadrángulo
`(η, φ, τ, β)`, propaga el bloque a plantilla, empaquetador y paquetes, y
suma tres pines externos. Aritmética `int` y `Fraction`; cero `float`, cero
red, cero reloj.

**H46_1 · caracterización de signo y cuadrángulo `(η, φ, τ, β)`.** La función
`_defecto_signo` recorre los `2^k × 2^k` pares `(A, B)` y mide
`δ = max[g(A∪B)+g(A∩B)−g(A)−g(B)]` y `δ⁻ = min` del mismo corchete, con sus
testigos. Contrasta esas banderas con el signo de los dividendos de orden
`≥ 2` y certifica las dos equivalencias: `g` submodular `⟺` todo `Δ(S) ≤ 0`
y `g` supermodular `⟺` todo `Δ(S) ≥ 0`. Sobre `30` juegos (`k=3..7`; seis
familias: aditivo, capacidad, cuadrático, mayoría, no submodular y
pseudoaleatorio) la reconstrucción de Möbius cierra `30/30`, `φ` por
diferencias coincide con `φ` por dividendos `30/30`, Banzhaf directo con
Banzhaf–Möbius `30/30`, y se miden `13` juegos submodulares y `16`
supermodulares. La identidad de Shapley–Harsanyi
`φ_i = Σ_{S∋i} Δ(S)/|S|` y la de Banzhaf–Harsanyi
`β_i = Σ_{S∋i} Δ(S)/2^(|S|−1)` se comprueban, no se postulan.

`_banzhaf_mobius` publica `β` bruto por las dos vías, la discrepancia entre
ellas y la proyección eficiente `β~ = β − Δ_eff/k`; el defecto `Δ_eff` solo
recibe dividendos de orden `≥ 3`. `tau_triangulacion` añade `β~`,
`banzhaf_en_nucleo` medido con los excesos, las distancias `l1`/`linf` con
`β` (`distancias_banzhaf`, `dist_inf_eta_banzhaf`,
`dist_inf_phi_banzhaf`, `dist_inf_tau_banzhaf`) y el bloque `cuadrangulo`
con la eficiencia y la pertenencia al núcleo de los cuatro vectores, en el
orden `η, φ, τ, β`. El canario `cuadrangulo_harsanyi` verifica `9` juegos
`k=3..5`: `β~` cae en el hiperplano eficiente, las distancias se recalculan
y `2` de los `9` tienen `β ∈ N`. `dividendos_harsanyi` añade
`caracterizacion_signo`, `harsanyi_soporte_no_nulo` (órdenes y términos no
nulos) y `banzhaf_dividendos` con la identidad y el defecto de eficiencia.

**H46_2 · propagación a plantilla, empaquetador y paquetes.** La plantilla
`verificar_recibo_cliente.py` reimplementa `_nk_defecto_signo`,
`_nk_banzhaf_mobius`, `_nk_bloque_dividendos` y `_nk_tau_triangulacion`
(idénticos al kernel, comparados con `!=`) y exige el bloque: un recibo sin
`dividendos_harsanyi` o sin `banzhaf_en_nucleo` no cierra. El empaquetador
añade cinco canarios (`cliente_k_harsanyi_signo`, `_harsanyi_soporte`,
`cliente_k_banzhaf_dividendos`, `cliente_k_banzhaf_nucleo`,
`cliente_k_eta_banzhaf`), cada uno con re-sellado y `RC 3` esperado. Los tres
paquetes se regeneran desde los commits fijados (`6323df5`, `8d36465`,
`a1fdf91`):

| paquete | digesto | veredicto | RC | `ε*` | pivotes | `β ∈ N` | `‖η−β‖∞` |
|---|---|---|---:|---:|---:|---|---|
| `agent-browser` | `f2c269964ce68fb1` | `APTO` | 0 | `0/1` | 11 | no | `5/8` |
| `formalizacion-monotile` | `b2d83dcf2e6db073` | `APTO_CON_FRONTERA` | 0 | `0/1` | 29 | sí | `0/1` |
| `ace-step-ui` | `53e16a6b5dd661c2` | `NO_APTO` | 1 | `0/1` | 19 | sí | `0/1` |

Dos emisiones desde la misma raíz son idénticas byte a byte (`cmp` en los
`12` ficheros), `shasum -a 256 -c` cierra en los tres, los verificadores son
byte a byte la plantilla (`h16 6b20ac1e4650b13c`), `0` rutas absolutas y `0`
recibos ajenos. Mutar un dígito de un `num` del recibo —con el manifiesto sin
re-sellar y con el manifiesto re-sellado— devuelve `RC 3` en ambos casos.

**H46_3 · leyes externas: H39, circuitos v2.1.0 y corpus v3.10.0.** Tres pines
nuevos, sufijados para no mover ninguna ley ya medida:

- `formalizacion-monotile-h39` (`5ff7a53`, `LAYOUT_H39_Z12.json` y
  `README.md`): retículo hermítico `G_H ≅ A₂ ⊕ A₂` (`det G_H = 9 = 3²`,
  `det G_K = 1`), isometría `SᵀG_H S = C_A2 ⊕ C_A2`, `2 401 = 7⁴` puntos de
  la forma cuadrática, acoplamiento `M_s² = 3I`, `M_sᵀG_H = 3G_K` y
  conmutación con `G_H`; deflación inversa `M_Spec = [[3,2],[1,1]]`,
  `M_μ = [[2,3],[1,2]]` y `M_Spec⁻¹P = P M_μ̄ = [[1,1],[0,1]]`; adjunción
  celular `χ(C+Δ) = χ(C) + d₀ − d₁ + d₂` con `h14→h15` (`Δ=(4,3,0)`, `χ`
  de `0` a `1`), `limpio→total` (`Δ=(1846,2100,255)`) y `corona→total`
  (`Δ=(1575,1803,230)`) sobre `15 625 = 5⁶` complejos; cono diferencial
  `d₁∘d₂ = d₂∘d₃ = 0` en `1 645` casos; layout `5 852` polígonos sin solape,
  `494 494` pares y poda `491 886`; Lean `425` líneas, `19`
  definiciones/estructuras, `29` teoremas, `0` `sorry` (`67` leyes).
- `auditoria-circuitos-fp-v21` (`15b8b08`, `RECIBO_CIRCUITO_FP.json`,
  `README.md` y `TEORIA_CIRCUITOS_FP.md`): H_ZK_41 polinomio cromático
  `P_G(q)` recomputado desde sus monomios en `7` grafos (`B3, C3, C4, K13,
  K4, Pata, W`) para `q ≤ 5`, `χ` como menor `q` con `P(q) > 0` y conteo
  bruto; dualidad planar `P_G(q) = q·F_{G*}(q)` en `5` pares planos
  (`C3, C4, K13, K4, W`), coeficiente a coeficiente; H_ZK_42 coloración
  propia en R1CS binario con `F_101` (`91` leyes).
- `sintesis-corpus-b2b-v310` (`386bf23`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): corpus v3.10.0 con `5` dominios, `37`
  medidas y `17` orígenes sellados; retículo `INTEGRO < DRIFT_AVANCE_HEAD <
  CORRUPCION_ARTEFACTO` con join/meet y sus `6` leyes; cohomología entera
  `dim H⁰ = dim H¹ = 1`, Hodge con `φ₀ = 0/1`; acoplamiento de `20`
  cierres con defecto y pérdida `0`; Möbius `b5` sobre `31` subconjuntos,
  `κ_total = −2`, sinergia `2` y Shapley–núcleo coincidentes (`108` leyes).

Se miden `266` leyes nuevas: el corpus externo pasa de `2425` a `2691`, con
`0` divergencias, `0` `NO_MEDIDO` y `0` `NO_APLICA`. Cada texto nuevo lleva
una aguja única y su mutante de un dígito; el limpio cierra `RC 0` y el
canario externo exige `146/146`.

Límites medidos:

- `dividendos_harsanyi` y `tau_triangulacion` viven en el gate `k≤5`; el
  bloque `banzhaf` se publica en todos los `k` que admite el recibo.
- La caracterización por signo se contrasta con `δ` y `δ⁻`; no sustituye la
  comprobación de las `2^k × 2^k` parejas en cada juego.
- Los tres paquetes siguen siendo `k=4`, así que la plantilla verifica todo
  lo que emite, pero no ejercita `k=6/7`.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 53 · un invariante, tres aritméticas: grados de libertad

Acto 53 mide el mismo invariante —los grados de libertad de un objeto rígido—
en tres aritméticas distintas: el rango exacto de la matriz de rigidez del
icosaedro sobre `Q(√5)`, la dimensión de un código autodual sobre `F₂` y la
nulidad del centralizador de un cono nilpotente sobre `ℤ[J]`. Los tres bloques
viajan en `acoplamiento_k` con cualquier número de clases, porque no dependen
de la tabla k-aria: son propiedades del icosaedro y de su álgebra. Se propagan
a plantilla y empaquetador, y se añaden cuatro pines externos. Aritmética `int`
y `Fraction`; cero `float`, cero red, cero reloj.

**H53_1 · rigidez de Maxwell sobre `Q(√5)`.** `_h53_solidos` construye los
cinco sólidos platónicos con coordenadas en `Q(√5)`: el icosaedro usa
`φ = (1+√5)/2` y su inverso, el resto coordenadas enteras. Para cada sólido se
enumeran las aristas por la distancia mínima y se arma la matriz de rigidez
`R(p)` de tamaño `E × 3V`, con las columnas por vértice y la fila
`(p_i − p_j, 0, …, p_j − p_i, …)`. El rango se calcula por eliminación de
Gauss exacta sobre `Q(√5)` (pares `(a, b)` que representan `a + b√5`), sin
normalizar por `float`: `dof = 3V − 6 − rango`. Los cinco sólidos dan rangos
`6/12/12/30/30` y grados de libertad `0/6/0/0/24` en el orden tetraedro,
cubo, octaedro, icosaedro y dodecaedro. Se certifica además que los seis
movimientos triviales (tres traslaciones y tres rotaciones) están en el
núcleo y son independientes (`rango 6`), y que la triangulación de cada
sólido —añadir una diagonal a cada cara— lleva los cinco a `dof 0`. El bloque
publica `verificado: True` solo si las cinco cuentas cierran.

**H53_2 · el código de Golay y el Leech sobre `F₂`.** La adyacencia del
icosaedro (`12` vértices, `5` vecinos) genera el código de Golay binario
`[24, 12, 8]`: `B_i = 1 ⊕ A_i` y las filas `(e_i | B_i)` generan un código
autodual, doblemente par, de `4096` palabras. El espectro de pesos es
`1 + 759x⁸ + 2576x¹² + 759x¹⁶ + x²⁴`; hay `759` octadas que forman el sistema
de Steiner `S(5, 8, 24)` (`42504` bloques de `5` cubiertos exactamente una
vez). El código punzonado `[23, 12, 7]` es perfecto: sus `4096` bolas de radio
`3` cubren las `2²³` palabras. Los síndromes reparten los `4096` cosets en
`2325` líderes de peso `≤ 3` y `1771` de peso `4`; los `10626` vectores de peso
`4` se agrupan en `1771` grupos de `6` (pares de octadas). El Leech de norma
mínima `4` se cuenta por tipos: `1104 + 97152 + 98304 = 196560` vectores,
con `norma_32` verificada.

**H53_3 · el cono nilpotente `T² = 0` sobre `ℤ[J]`.** Sea
`J = specM − 2I` con `specM = [[2,1,0,−1],[2,2,1,0],[0,1,2,2],[−1,0,1,2]]`;
entonces `J² = 3I`. Se recorre la caja `{−1,0,1}⁸` de matrices por bloques
`T = [[A, B],[C, E]]` con `A, B, C, E ∈ ℤ[J]` (`6561` matrices) y se comprueba
que `T² = 0` equivale exactamente a `g = −a`, `h = −b`,
`a² + 3b² + ce + 3df = 0` y `2ab + cf + de = 0` (`6561` equivalencias), y que
`det(T) = (u² − 3v²)²` con `u = ag + 3bh − ce − 3df` y
`v = ah + bg − cf − de` (`6561` determinantes). La familia `D(u,v)` da `625`
pares nilpotentes en `[−12,12]²`. El centralizador de `diag(rotM, rotM)` y
`diag(conjM, conjM)` en `M₈` tiene rango `56` y nulidad `8`; la
parametrización por bloques es inyectiva (`8 → 64`) y su imagen cae en el
centralizador. Las `24` simetrías de `D₁₂` actuadas sobre `25` pares dan `600`
equivariancias. La ventana de Pell-3 `(2+√3)ⁿ` cierra `13` pares con
identidad, ventana racional, ancho y monotonía; el bloque publica las seis
cuentas.

**H53_4 · propagación y pines externos.** La plantilla reimplementa
`_nk_rigidez_maxwell`, `_nk_golay_sindrome` y `_nk_cono_nilpotente` con
aritmética propia y compara por igualdad estricta; un recibo sin los tres
bloques no cierra en `k ≤ 5`. El empaquetador añade cuatro canarios
(`cliente_k_h53_presente` y tres mutaciones de un dígito sobre `rango`,
`palabras` y `caja`, con `RC 3` esperado) y un bloque legible con los rangos,
los líderes y el centralizador. Cuatro pines nuevos, sufijados para no mover
leyes ya medidas:

- `formalizacion-monotile-h54` (`b2f0bf5`, `PUBLICACION_H54.json` y
  `README.md`): teoremas y cono nilpotente de rango `8` con `12000` testigos;
  el texto fija `791 líneas` de formalización.
- `sintesis-corpus-b2b-v322` (`ceaa674`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): corpus v3.22.0 con el retículo de Leech
  (`4096` cosets, `12` grados) y los `10626` vectores de peso `4` en `1771`
  grupos de `6`.
- `exact-lattice-quantiles-v63` (`76f042a`, `README.md`): `36` ápices
  estériles y `52` vértices activos en el diseño de deconing.
- `auditoria-circuitos-fp-v210` (`4c9cb37`, `README.md`,
  `TEORIA_CIRCUITOS_FP.md`): el circuito de `7` cables y la reciprocidad
  `T_G(2,0) = T_{G*}(0,2)`.

El recibo de circuitos sigue en `v2.8.0`, así que su pin es solo de texto
(`artefactos: {}`) y no se finge un documento que no existe en el commit.

Se miden `53` leyes nuevas: el corpus externo pasa de `3432` a `3485`, con `0`
divergencias, `0` `NO_MEDIDO` y `0` `NO_APLICA`. Cada texto nuevo lleva una
aguja única y su mutante de un dígito; el limpio cierra `RC 0` y el canario
externo exige `225/225`.

Límites medidos:

- `rigidez_maxwell` enumera la caja completa de `3⁸ = 6561` matrices; no es
  una prueba de rigidez de todos los politopos, solo de los cinco sólidos y
  de sus triangulaciones.
- El código de Golay se genera desde el icosaedro y se contrasta con sus
  propios recuentos; no se apoya en una tabla externa.
- Los tres bloques viven fuera del gate `k ≤ 5`: se emiten con cualquier
  `clases`, y la plantilla los admite sin relajar el resto de claves.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.
- `--handoff-check` mantiene el bloqueo externo intencional.

## Acto 52 · juego de descensos, Gram de Weber y espectro de Bruhat

Acto 52 lee las clases de descenso de `S_n` como un juego cooperativo de
`n−1` jugadores, contrasta su varianza de Weber con la forma cuadrática
`dᵀGd` del Gram de Weber y separa el espectro del permutoedro en la rama de
Kendall (no entera en `n=4`) y la de Cayley (entera por ganchos). Sobre esa
geometría resuelve la resistencia efectiva exacta del permutoedro y cierra
la identidad de Foster. Propaga los tres bloques a plantilla y
empaquetador, y suma seis pines externos con `63` leyes nuevas. Aritmética
`int` y `Fraction`; cero `float`, cero red, cero reloj.

**H52_1 · juego de descensos.** `juego_descensos(clases)` toma `n = k`
clases y `m = n−1` jugadores, con
`v(S) = #{σ ∈ S_n : Des(σ) ⊆ S}` sobre las `n!` permutaciones. La inversión
de Möbius booleana devuelve exactamente las clases de descenso —los números
de cintas de las composiciones— y el Shapley de los `m` jugadores es
eficiente. La fila euleriana coincide con
`A(n,k) = (k+1)A(n−1,k) + (n−k)A(n−1,k−1)` y suma `n!`; la varianza de los
`m!` marginales de Weber coincide con `dᵀGd` del Gram. La fibra `des = inv`
es cerrada por meet (`3`, `5` y `8` órdenes para `n = 3, 4, 5`) y no por
join: el contraejemplo mínimo es `213 ∨ 132 = 321`. En `n=4` la varianza
vale `36/1` y en `n=5`, `60347/36`. Ocho leyes: `mobius_cintas`,
`suma_cintas`, `euleriano_recurrencia`, `euleriano_suma`,
`shapley_eficiencia`, `varianza_gram`, `fibra_meet` y `fibra_join_no`.

**H52_2 · Gram de Weber.** `gram_weber(clases, dividendos, varianza)`
publica la forma cerrada
`G_{T,T'} = |T ∩ T'| (1/|T ∪ T'| − 1/(|T||T'|))` y la contrasta con la suma
directa sobre los `k!` órdenes para `k ≤ 4`; en `k=5` conserva la cerrada y
mide rango y núcleo. Las filas de singletones son nulas, `ker G` es el
subespacio aditivo de dimensión `k` y `rango G = 2^k − 1 − k`: `4`, `11` y
`26` para `k = 3, 4, 5`, con `7`, `15` y `31` coaliciones. El cruce
`dᵀGd = Var(W)` se hace sobre `k = n−1` clases y solo para `n = 4, 5`
(`36/1` y `60347/36`), porque la validación directa exige `k ≥ 3`. Seis
leyes: `simetria`, `singleton_nulo`, `validacion_directa`,
`rango_universal`, `nucleo_aditivo` y `varianza_gram`.

**H52_3 · espectro de Bruhat y `R_eff`.** `espectro_bruhat(clases)`
factoriza el Laplaciano de Kendall y el de Cayley sobre `S_n` para
`n = 3, 4`. El de Kendall es entero en `n=3`, pero en `n=4` aparecen las
cuadráticas irreducibles `x² − 8x + 14`, `x² − 6x + 6` y `x² − 4x + 2`
sobre `Q(√2, √3)`; el de Cayley es siempre entero, con autovalores
`n(n−1)/2 − contenido` y multiplicidades `(f^μ)²` por la fórmula de
ganchos (`6`, `24` y `120` en `n = 3, 4, 5`). La resistencia efectiva del
permutoedro se obtiene invirtiendo el Laplaciano reducido; para `n ≥ 4` no
depende solo de la distancia de Kendall (en `n=4` las distancias `1` a `5`
tienen dos valores). Foster cierra
`Σ_e R_e = |V| − 1 = 5` en `n=3` y `23` en `n=4`. Nueve leyes:
`kendall_factoriza`, `cayley_factoriza`, `kendall_no_entero`,
`cayley_entero`, `joven_suma`, `joven_autovalores`, `foster`,
`r3_constante` y `r4_no_constante`.

**H52_4 · leyes externas: H52, corpus v3.21.0, ELQ v0.64.0, anillos 43/44,
circuitos v2.9.0 y puente v0.21.0.** Seis pines sufijados nuevos, sin tocar
los anteriores:

- `formalizacion-monotile-h52` (`f4cde16`, `README.md` y
  `PUBLICACION_H52.json`): cotización racional exacta de `√3` con `49`
  conos, `36` acciones y `48` aciclicos sobre `295 323` comprobaciones;
  centralizador de dimensión `2` con `0` nilpotentes no nulos (`1 237`
  comprobaciones); naturalidad de `6` unidades (`109 350` casos); `3 963`
  cotizaciones con tope `30`; `556` líneas y `22 967` bytes, `36` teoremas
  sin `sorry`; esquema `publicacion-h52-v1`, `12` archivos, `93`
  artefactos, `57` módulos, `928` teoremas, sello `61dd578b…acebd93f` y
  axiomas `[propext, Classical.choice, Quot.sound]`. `15` leyes.
- `sintesis-corpus-b2b-v321` (`fd44b69`, `SINTESIS_TEORICA_CORPUS.md` y
  `RECIBO_MAESTRO_CORPUS.json` v3.21.0): las `759` octadas de Mathieu
  cubren `287 661` pares, con intersección `11 385` / `170 016` / `106 260`,
  `30` / `448` / `280` por octada y ningún par en `1, 3, 5, 6, 7`; los
  `11 385` complementos disjuntos forman `3 795` tríos y el estabilizador
  `2^4 : A_8` tiene orden `322 560 = 20 160 × 16`, con
  `|M_24| = 244 823 040`; resistencia platónica de los cinco sólidos con
  `K_f = 3, 58/3, 13/2, 28, 548/3`, Kemeny `9/4, 29/4, 13/3, 35/3,
  137/5` y trazas Penrose `3/4, 29/12, 13/12, 7/3, 137/15`; sello
  `c4e6ffa4…bab1666c`. `20` leyes.
- `exact-lattice-quantiles-v62` (`f2fc591`, `README.md`): clausura de
  Galois `cl({6}) = {2, 3}`, `4 595` pares de Möbius, `512` aristas y
  `2 043` triángulos con curvatura total `6 653` y óptimos propios `2, 8,
  35`; sello `764b35fb…7d9bc28b`. `6` leyes.
- `protocol-core-a4344` (`b8d9e55`, `COMPOSICION.md`): el anillo 43
  (Kron–Schur, Foster y espectro antipodal) publica la fila del tetraedro
  (`16`, `8`, `2`, `1/2`, `3`, `16/3`) y la del icosaedro (`12`, `30`,
  `19`, `0`, `11`), con `|P'_L(0)| = nτ` y firma `7ca32027`; el anillo 44
  (triángulo, Dirichlet–Neumann y bosques) da la terna `(4/3, 4/3, 4/3)`
  del tetraedro, `R' = R/(1+R)` y la factorización
  `(x² + 10x + 20)³` del icosaedro con firma `1e87e9ec`. `8` leyes.
- `auditoria-circuitos-fp-v29` (`9e66497`, `README.md` y
  `TEORIA_CIRCUITOS_FP.md`): biciclos sobre `F_2` con `b(K_4) = 2` y
  `T_G(−1,−1) = (−1)^{|E|}(−2)^{b(G)}`; redundancia de restricciones
  `(n_cables − 1) − dof = m − redundancia = r`. `6` leyes.
- `puente-unificado-obstruccion-v21` (`fe801df`, `README.md` y
  `TEORIA_UNIFICADA.md`): rigidez exacta sobre `1 098` grafos con `n ≤ 5`,
  `128` con `|E| = 2n−3` y `108` de Laman frente a `20` que no; la 16-celda
  da `24` aristas frente a `18` restricciones; el icosaedro en `Q(√5)` con
  `arista² = 4`, `R² = 5/2 + (1/2)√5` y `h = [1, 9, 9, 1]`. `8` leyes.

Se miden `63` leyes nuevas: el corpus externo pasa de `3369` a `3432`, con
`0` divergencias y `0` `NO_MEDIDO`. Hay `74` pines y `217` mutantes (`52` de
artefacto y `165` de texto); cada
texto nuevo lleva una aguja única y su mutante de un dígito.

Los tres paquetes se regeneran desde los commits fijados (`6323df5`,
`8d36465`, `a1fdf91`) y viajan con la plantilla nueva, que ya verifica
`juego_descensos`, `gram_weber` y `espectro_bruhat` en `k=4`.
`empaquetar_auditoria_b2b.py` añade cuatro casos H52 —presencia de los tres
bloques y tres mutaciones re-selladas con `RC 3`— y la sección
`### Descensos, Gram de Weber y espectro de Bruhat` en el dictamen:

| paquete | digesto | veredicto | RC | `Var(W)` | `rango G` | `des=inv` | Foster |
|---|---|---|---:|---:|---:|---:|---:|
| `agent-browser` | `b37a56328b721ec8` | `APTO` | 0 | `36/1` | 4 | 5 | `23/1` |
| `formalizacion-monotile` | `3dc49bc0beb53a7f` | `APTO_CON_FRONTERA` | 0 | `36/1` | 4 | 5 | `23/1` |
| `ace-step-ui` | `25477c0126b956dd` | `NO_APTO` | 1 | `36/1` | 4 | 5 | `23/1` |

Dos emisiones son idénticas byte a byte (`cmp` en `12` ficheros),
`shasum -a 256 -c` cierra en los tres, los verificadores son byte a byte la
plantilla (`h16 66cf8da9b6aaa36f`), `0` rutas absolutas y `0` recibos ajenos. El self-test del
verificador cierra en `RC 0` en los tres.

Límites del acto: la fibra `des = inv` se mide hasta `n=5` y el canario
`juego_descensos` solo cubre `n=3,4,5`; el espectro de Bruhat no invierte el
`120×120` de `S_5`, solo usa los ganchos de `n=5`; `gram_weber` valida la
forma cerrada contra la directa solo en `k ≤ 4`, y el cruce con la varianza
se publica en `k = n−1` (no en `k=n`) para no repetir el juego. Las leyes
de los pines nuevos contrastan aritmética entera y textos de commits
fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.
`--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 51 · triángulo euleriano, Worpitzky y geometría de Harsanyi–Weber

Acto 51 mide el triángulo euleriano de descensos sobre `S_n`, contrasta la
identidad de Worpitzky y cuenta la fibra `des = inv` como sumas directas de
bloques identidad `1` y trasposiciones `21`. Sobre el mismo juego, separa
núcleo y Shapley por sus dividendos de Harsanyi: distancia euclídea exacta
`‖ν − φ‖₂²` y varianza de los `k!` marginales de Weber. Propaga ambos
bloques a plantilla, empaquetador y paquetes, y suma dos pines externos con
`28` leyes nuevas. Aritmética `int` y `Fraction`; cero `float`, cero red,
cero reloj.

**H51_1 · triángulo euleriano, Worpitzky y la fibra `des = inv`.**
`euleriano_worpitzky(clases)` enumera las `n!` permutaciones para `n=2..5`,
cuenta descensos y contrasta la fila con la recurrencia
`A(n,k) = (k+1) A(n−1,k) + (n−k) A(n−1,k−1)`, la palindromía, la suma
`n!` y la identidad de Worpitzky `x^n = Σ_k A(n,k) C(x+k,n)` para
`x = 0..8`. Mide `1, 1`; `1, 4, 1`; `1, 11, 11, 1` y
`1, 26, 66, 26, 1`, con sumas `2, 6, 24, 120`. La cota `des ≤ inv` se
comprueba en todo `S_n`; la fibra de igualdad se cuenta dos veces —por
igualdad de las dos estadísticas y por descomposición directa en bloques
`1`/`21`— y da `2, 3, 5, 8` órdenes, es decir `F(n+1)`. Siete leyes:
`palindromia`, `suma_factorial`, `recurrencia`, `worpitzky`,
`des_menor_igual_inv`, `descenso_inversion_fibonacci` y
`estructura_bloques_1_21`.

**H51_2 · distancia `ν–φ` y varianza de Weber.**
`geometria_harsanyi_weber(deltas, clases, dividendos, nucleolo)` reutiliza
el bloque `harsanyi-mobius-v1`: la reconstrucción `w(S) = Σ_{T⊆S} d_T` y el
Shapley–Harsanyi `φ_i = Σ_{T∋i} d_T/|T|` en los `15` dividendos de `k=4`.
Sobre ese punto publica `‖ν − φ‖₂²` componente a componente y la varianza
de los `k!` marginales de Weber sobre el baricentro `φ`. Cinco leyes:
`reconstruccion_harsanyi`, `shapley_harsanyi`, `distancia_no_negativa`,
`varianza_no_negativa` y `baricentro_shapley`. En el aditivo ambas medidas
se anulan; en `cubierta` valen `1/36` y `7/4`; en `solape`, `cuadratico` y
`noConvCore` la distancia es `0` y la varianza vale `43/2`, `20` y `13/3`:
el núcleo coincide con Shapley pero la sinergia de orden superior existe.
Las dos columnas no se deducen una de la otra.

**H51_3 · leyes externas: Anillo 42 y H48.** Dos pines sufijados nuevos, sin
tocar los anteriores:

- `protocol-core-a42` (`7789088`, `COMPOSICION.md`): el anillo 42 apila tres
  lecturas sobre el 41 con la cascada
  `distancia_regular_platonicos → kirchhoff_menor_forests (42a) →
  energia_dirichlet_armonicas (42b) → arboles_generadores_platonicos (42c)`;
  `42a` publica los cofactores del tetraedro (`16`, `64`, `48`, `3/4`) y
  del icosaedro (`5 184 000`, `62 208 000`, `145 152 000`, `7/3`), `42b` ata
  la energía de Dirichlet a `E(g) = gᵀ L g = 1/R` y publica las capas del
  cubo (`(144/7, 16, 24/5)` y `(7, 9, 10/3)`), y `42c` cierra el perfil
  forestal del dodecaedro (`98 496 000`, borde `19`, `190` pares); firma de
  red `b309f445`, `P-421h` y `P-421i`. `8` leyes.
- `formalizacion-monotile-h48` (`36b1eda2`, `README.md` y
  `PUBLICACION_H48.json`): simetría generacional `M_Spec^{±n}` con
  polarización bilateral `Q_H(u,v) = (u² + 3v²) G_H + 6uv G_K`,
  recurrencia de coeficiente `14`
  (`a_{2(n+2)} = 14 a_{2(n+1)} − a_{2n}`), característico
  `det(tI − J) = (t² − 3)²`, escisión del cono con `1 645` cadenas y
  `66 040` comprobaciones, puentes de Pell-3
  (`a_n a_{n+1} − 3 b_n b_{n+1} = 2`) y congruencias `3 ∤ a_n`,
  `3 | b_n ⟺ 3 | n`; Lean de `660` líneas y `26 448` bytes, layout de
  `13 585` bytes con sha `a6e4bb41…4c63521b`; la publicación declara
  esquema `publicacion-h48-v1`, `12` archivos, `88` artefactos, `53`
  módulos, `798` teoremas, sello `b9906cb2…` y axiomas
  `[propext, Classical.choice, Quot.sound]`. `20` leyes.

Se miden `28` leyes nuevas: el corpus externo pasa de `3341` a `3369`, con
`0` divergencias y `0` `NO_MEDIDO`. Cada texto nuevo lleva una aguja única y
su mutante de un dígito; el limpio cierra `RC 0` y el canario externo exige
`204/204` (`2` textos y `1` artefacto mutados).

Los tres paquetes se regeneran desde los commits fijados (`6323df5`,
`8d36465`, `a1fdf91`) y viajan con la plantilla nueva, que ya verifica
`euleriano_worpitzky` y `geometria_harsanyi_weber` en `k=4`:

| paquete | digesto | veredicto | RC | `‖ν − φ‖₂²` | `Var(W)` | `F(3..6)` |
|---|---|---|---:|---:|---:|---|
| `agent-browser` | `cce8ba76de7cd000` | `APTO` | 0 | `2/3` | `2/1` | `2, 3, 5, 8` |
| `formalizacion-monotile` | `ebb6fcc7197b169c` | `APTO_CON_FRONTERA` | 0 | `0/1` | `785/2` | `2, 3, 5, 8` |
| `ace-step-ui` | `2e5cdccc7f3a8df8` | `NO_APTO` | 1 | `0/1` | `8/1` | `2, 3, 5, 8` |

- Dos emisiones son idénticas byte a byte (`12` ficheros), `shasum -a 256 -c`
  cierra en los tres, los verificadores son byte a byte la plantilla nueva
  (`h16 7f7f85a5f3a77438`), `0` rutas absolutas y `0` recibos ajenos.
- El paquete `agent-browser` separa lo que el resto no: núcleo y Shapley
  distan `2/3` y la varianza de Weber vale `2/1`; en los otros dos la
  distancia se anula pero la sinergia de orden superior sigue viva
  (`785/2` y `8/1`).
- `ace-step-ui` mantiene `NO_APTO` con `RC 1` por su frontera, igual que en
  el Acto 50; el paquete se emite y se verifica igualmente.

Límites medidos:

- El triángulo euleriano se enumera hasta `n=5` (`120` permutaciones); la
  identidad de Worpitzky se comprueba en `x = 0..8`.
- `geometria_harsanyi_weber` reutiliza los dividendos y el núcleo ya
  calculados: no resuelve otro LP ni reenumera vértices.
- Los dos pines contrastan aritmética entera y textos de commits fijados; no
  ejecutan Lean, Sage, Rust, Julia ni verificadores externos.
- Las leyes nuevas se aceptan de forma condicional en la plantilla para no
  invalidar recibos anteriores a H51.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 50 · Kendall–Cayley, Ollivier–Ricci y núcleo minimax

Acto 50 mide dos métricas del retículo de Bruhat débil sin suponerlas: la
distancia de Kendall contra la de Cayley sobre los `(n!)²` pares de órdenes,
y la curvatura de Ollivier–Ricci del permutoedro arista a arista con
transporte exacto. Sobre el mismo objeto de juego, el núcleo se publica como
punto fijo minimax: `θ(ν)` ordenado frente a `θ(φ)` de Shapley, dominancia
lexicográfica y pesos `λ_σ` que lo escriben como combinación convexa de
marginales de Weber. Suma doce pines externos con `157` leyes nuevas.
Aritmética `int` y `Fraction`; cero `float`, cero red, cero reloj.

**H50_1 · Kendall contra Cayley y curvatura medida.** `kendall_cayley(clases)`
enumera `n!` órdenes y compara `inv(σ⁻¹τ)` con `n − c(σ⁻¹τ)` en los
`(n!)²` pares. Publica las trece leyes medidas: cota `0 ≤ d ≤ C(n,2)`,
simetría, identidad, fórmula con `w₀`, diámetro, adyacencia de Cayley,
complementación por la derecha `d(σ, τw₀) = C(n,2) − d(σ, τ)`, invariancia
por la izquierda, y la ley de igualdad exacta «evita `{321, 3412}`», que da
`2, 5, 13, 34` órdenes en `n=2..5` — es `F(2n−1)`, no `F(2n)`.
`ollivier_ricci(clases)` usa la caminata perezosa `1/2` en el vértice y
`1/(2(n−1))` en cada vecino, calcula `W₁` por flujo de coste mínimo entero y
publica `κ = 1 − W₁` sin imponer planitud.

Medición exacta, no supuesto:

- `S₃`: `6` aristas, `6` planas, `0` curvas. El triángulo de Bruhat es plano.
- `S₄`: `36` aristas, `24` planas y `12` con `κ = −1/3`. Solo el generador
  central `s₂` curva; `s₁` y `s₃` quedan planas con `12` aristas cada una.

El spec previo que suponía `κ = 0` en todas las aristas de `S₄` queda
refutado por medición. En `k=4` Kendall publica `576` pares, `312`
igualdades, `264` estrictas, diámetro `6` y `13` órdenes de igualdad
(`F(7) = 13`); en `n=5`, `14 400` pares y `4 080` igualdades (`F(9) = 34`).

**H50_2 · núcleo como punto fijo minimax.** `nucleolo_punto_fijo(deltas,
clases)` reutiliza el `nucleolo_simplex` ya calculado y añade la lectura
minimax: `θ(x)` es el vector ordenado de excesos `x(S) − v(S)` sobre las
coaliciones propias, y se publican `θ(ν)` y `θ(φ)`, la dominancia
`θ(ν) ⪯lex θ(φ)`, el índice de la primera diferencia, el baricentro de Weber
`ν = Σ λ_σ m_σ` con soporte de Carathéodory, y la contención en el núcleo
cuando es no vacío. Nueve leyes: eficiencia, `lex_minimo`, `theta_ordenado`,
`baricentro`, `soporte_carateodory`, `reconstruccion`, `nucleolo_en_nucleo`,
`simetria_shapley` y `lex_estricto`. En el juego de cubierta de `k=4` el
núcleo vale `(1/3, 2/3, 5/3, 1/3)`, el baricentro usa `4` marginales, el
núcleo tiene `6` vértices y la dominancia es estricta; en el juego simétrico
`ν = φ` (dominancia no estricta) y en el aditivo el soporte se reduce a `1`.

**H50_3 · leyes externas: Anillo 40, H46, corpus v3.16.0, v0.60.0, circuitos
v2.7.0 y puente v0.19.0, más Anillo 41, H47, corpus v3.18.0, v0.61.0,
circuitos v2.8.0 y puente v0.20.0.** Doce pines sufijados nuevos, sin tocar
los anteriores:

- `protocol-core-a40` (`22f8871`, `COMPOSICION.md`): el anillo 40 apila tres
  lecturas sobre el 39 con la cascada
  `flujo_thomson_platonicos → kemeny_hitting_commute (40a) →
  sturm_normalizado_cheeger (40b) → kemeny_hitting_platonicos (40c)`;
  el sandwich normalizado publica `K₄` con igualdad
  (`9/4`, `4/9`, `4/3`, `2/3`) y el dodecaedro `137/5`, `5/137`, `95/137`
  sin conductancia enumerada; firma de red `c8ec77bf` y `P-401i`. `6` leyes.
- `formalizacion-monotile-h46` (`d36fb0b`, `README.md` y
  `PUBLICACION_H46.json`): ecuación cuadrática universal `X² − 2a_n X + I = 0`
  con característico `(t² − 2a_n t + 1)²`, Pell-3 `(a₃,b₃) = (26,15)` y
  `(a₆,b₆) = (1351,780)`, Lean de `581` líneas y `22 937` bytes, y la
  rotación de Puppe `Cono(j) ≃ C[1]`; la publicación declara `51` módulos,
  `720` teoremas, `86` artefactos, sello `1bab6ce2…` y tres axiomas.
  `12` leyes.
- `sintesis-corpus-b2b-v316` (`11c382e`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): corpus v3.16.0 con `5` dominios, `37`
  medidas, `17` orígenes, `17` verificados, `5` sellos, `0` en curso, `4`
  leyes y sello `6f5964fc…`; el transporte publica el espectro del Gram con
  `b₁ = −300`, rango `16`, nulidad `4`, `traza_gram = 300` y razón
  `41941/34650`, y el retículo declara bi-Heyting/Esakia con `9` pares y
  frontera explícita (falla tercero excluido y no contradicción). La síntesis
  conserva autoría, tesis y cinco motores, y abre la sección `4.17` con grado
  `20`, `380` parejas y siete órbitas. `16` leyes.
- `exact-lattice-quantiles-v60` (`a68653f`, `README.md`): la igualdad del
  totiente es exactamente `ω = 2`; censo `52` primos, `72` semiprimos, `23`
  con tres primos y `210` con cuatro; márgenes extremos `7` (`L=30`) y `74`
  (`L=210`); tricotomía de nervios con `18` cliques maximales; `9` diseños
  óptimos sobre `8` periodos y `60` con dos óptimos de coste `17`. `8` leyes.
- `auditoria-circuitos-fp-v27` (`d2d88da`, `RECIBO_CIRCUITO_FP.json`,
  `README.md` y `TEORIA_CIRCUITOS_FP.md`): esquema `recibo-v27` y sello
  `5ac6cd2c…`; H_ZK_59 mide el flujo sin ceros en `λ = 2,3,4,5` con
  `K₄` en `0, 0, 6, 24` y `K₁₃` con `3` puentes; H_ZK_60 publica los dos
  casos de `V₄` en R1CS (blindado `21/34/6/20/0` con `RC 0`, cero permitido
  `21/33/12/20/0` con `RC 2`); H_ZK_61 recorre tres fixtures jacobianos con
  `8`, `2` y `1` auditorías. `21` leyes.
- `puente-unificado-obstruccion-v19` (`664296d`, `README.md` y
  `TEORIA_UNIFICADA.md`): H_UNI_79–83 con pseudoinverso
  `L_k⁺ = (L_k + P_harm,k)⁻¹ − P_harm,k`, polinomio-K, Morse reducido, el
  testigo `rp2 → [1,6,15,10] → [1,1,1]` con `d₂^M = (2)`, `188` complejos
  propios y `30` grados Moore–Penrose con `120` ciclos de energía mínima.
  `12` leyes.
- `protocol-core-a41` (`9e9310e`, `COMPOSICION.md`): el anillo 41 apila tres
  lecturas sobre el 40 (Rayleigh sobre árboles, asimetría de Tetali y radial
  de las platónicas); publica `τ = 16` y `p_e = 1/2` en el tetraedro, el
  sandwich biarmónico de `K₄` (`3/4`, `3/16`, igualdad) y del dodecaedro
  (`137/15`, `3197/450`, sin igualdad), y los números de intersección
  `(3,2,1,1,1,0)` del dodecaedro; firma `27b7de23` y `P-411j`. `7` leyes.
- `formalizacion-monotile-h47` (`e0ea0a8`, `README.md` y
  `PUBLICACION_H47.json`): generador hiperbólico `J = M_Spec − 2I` con
  `J² = 3I`, `tr J = 0`, `det J = 9` y `J·M = M·J`, isometrías
  `JᵀG_HJ = 3G_H` y `JᵀG_KJ = 3G_K`; Catalan de Pell-3
  `a₁a₃ − a₂² = 3b₁²` y `a_{n−k}a_{n+k} − a_n² = 3b_k²`; Lean de `548`
  líneas y `21 440` bytes; la publicación declara `12` archivos, `52`
  módulos, `755` teoremas, `87` artefactos, sello `cfd26cb0…` y tres
  axiomas, con bloques de `182`, `130`, `90` y `1 233 750`
  comprobaciones. `14` leyes.
- `sintesis-corpus-b2b-v318` (`9180edb`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): corpus v3.18.0 con `5` dominios, `37`
  medidas, `17` orígenes y sellos, sello `f39eb9f3…`; el espectro platónico
  cubre `5` sólidos, factoriza sobre `Z[φ]` y aísla el factor `[1,0,−5]` en
  icosaedro y dodecaedro; el tetraedro da `(t+1)³(t−3)` con suma `12` y el
  icosaedro `√5` con multiplicidad `3` y `3`, suma `60`; el resolvente de
  grado `16` fija `c₁₆ = 10146213000000000000`, factorización
  `[[8,4],[11,5],[25,6],[63,1]]` y sandwich `34650/41941`–
  `12062550/41941`. La síntesis abre `4.19` con `6/12/30` aristas. `17`
  leyes.
- `exact-lattice-quantiles-v61` (`8f15adea`, `README.md`): reducción radical
  `Δ*(L) = Δ*(rad L) + (L − rad L)//2` sobre `239` periodos, con `148` libres
  de cuadrados, `14` potencias y `77` mixtos; ahorro atómico `9 294` y
  ganancia estricta `4 049`; el lift propio falla en `56` de `187` periodos;
  `188` diseños óptimos sobre `884` rejillas y `720` portadores; doble ciclo
  con trazas `12/12` y régimen sincronizado `(6,9,3)`. `8` leyes.
- `auditoria-circuitos-fp-v28` (`12bd55e`, `RECIBO_CIRCUITO_FP.json`,
  `README.md` y `TEORIA_CIRCUITOS_FP.md`): esquema `recibo-v28` y sello
  `03ab94cc…`; H_ZK_62 mide ciclos y cortes sobre `F₂` en seis grafos (`K₄`
  `3/3`, `8/8`, intersección `4`, suma `16`, `T(2,2)=64`, `T(2,1)=T(1,2)=38`;
  `C₄` `3/1`, `8/2`, `2`, `8`, `16`, `15`, `5`); H_ZK_63 certifica el
  espacio de ciclos de `K₄` en R1CS (`11` cables, `14` restricciones, `8`
  modelos, rango `10`, `RC 0`) y expone el subrestringido (`11`
  restricciones, rango `9`, `dof 1`, `RC 2`); H_ZK_64 separa calibre sellado
  (`33` cables, `45` restricciones, `1` modelo, `RC 0`) de maleable (`33`,
  `42`, `2`, `RC 2`); el kit llega a doce fixtures. `22` leyes.
- `puente-unificado-obstruccion-v20` (`1cae53d`, `README.md` y
  `TEORIA_UNIFICADA.md`): sección 20 con Morse–Betti
  `P_M(t) − P_Δ^k(t) = (1+t)Q^k(t)`, el testigo `rp2` donde `Q^F2 = 0` pero
  `Q^Q = Q^F3 = t`, pseudo-determinante `det*(L₁) = 40310784` y fila
  `[7776, 40310784, 5184]`, y `h`-vector con `h_D = (−1)^D χ(Δ)` y `toro_7`
  `[1,4,10,−1]`; la teoría cierra con `7` límites y `5` leyes. `14` leyes.

Se miden `157` leyes nuevas: el corpus externo pasa de `3184` a `3341`, con
`0` divergencias, `0` `NO_MEDIDO` y `0` `NO_APLICA`. Cada texto nuevo lleva
una aguja única y su mutante de un dígito; los seis artefactos JSON nuevos
llevan además su mutante de un entero.

En los tres paquetes (`k=4`) los bloques nuevos viajan verificados:
`kendall_cayley` publica `576` pares con `312` igualdades y `13` leyes,
`ollivier_ricci` publica `36` aristas con `24` planas y `12` curvas, y
`nucleolo_punto_fijo` publica `ν`, `θ` y el baricentro de Weber con `9`
leyes. La plantilla reimplementa `_nk_kendall`, `_nk_ollivier` y
`_nk_nucleolo_fijo` con comparación exacta; kernel y plantilla coinciden.
Las claves nuevas se aceptan de forma condicional para no invalidar recibos
anteriores.

Límites medidos:

- Kendall se enumera hasta `n=5` (`14 400` pares); `n=6` no se enumera por
  coste.
- Ollivier–Ricci se mide en `S₃` y `S₄`; en `k=5` el bloque no viaja porque
  el transporte exacto sobre `120` vértices no es tratable en este toolkit.
- `nucleolo_punto_fijo` reutiliza el `nucleolo_simplex` ya calculado; no
  resuelve el LP otra vez, y su lectura del núcleo usa `_vertices_nivel`.
- Los doce pines contrastan aritmética entera y textos de commits fijados;
  no ejecutan Lean, Sage, Rust, Julia ni verificadores externos.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 49 · teorema de Stanley, zonotopo de raíces y `K8` 3184

Acto 49 cierra el retículo de Bruhat débil con el teorema de Stanley: las
cadenas maximales se cuentan por DFS y se contrastan con la fórmula de
ganchos `(C(n,2))!/∏_{i<j}(2(j−i)−1)`, la involución `w₀` revierte el orden
y el defecto de Birkhoff `|J(P_n)|−n!` se publica medido en vez de
silenciarse. El mismo objeto se mira desde la geometría: el zonotopo de
raíces de `A_{n−1}` genera el permutoedro y sus soportes `h_W` frente a
`h_Core` deciden la convexidad de un juego `k=4` coalición a coalición.
Propaga ambos bloques a plantilla, empaquetador y paquetes, y suma cinco
pines externos con `48` leyes nuevas. Aritmética `int` y `Fraction`; cero
`float`, cero red, cero reloj.

**H49_1 · Stanley, involución `w₀` y defecto de Birkhoff.**
`stanley_birkhoff(clases)` enumera las `n!` permutaciones y la Hasse del
orden débil, cuenta las cadenas maximales de la identidad a la cima por DFS
y las contrasta con la fórmula de ganchos de Stanley: `1, 2, 16` y `768`
para `n=2..5`, con gancho `45` y forma `[6,45]` en `n=4`. La involución
`ι(σ) = σ·w₀` se aplica como reversión de la one-line y se verifican sus
tres propiedades exactas: orden dos, `inv(ι(σ)) = C(n,2) − inv(σ)` y
reversión del orden (`σ ≤ τ ⟺ ι(τ) ≤ ι(σ)`); con las tablas de join y meet
se comprueban las dos leyes de De Morgan, `ι(σ∨τ) = ι(σ)∧ι(τ)` e
`ι(σ∧τ) = ι(σ)∨ι(τ)`. Los join-irreducibles del orden débil son `2ⁿ−n−1`
(`1,4,11,26`), no `n−1`; sus ideales de orden, enumerados por máscaras solo
hasta `n=4` (11 elementos, `2 048` subconjuntos), miden `2, 9` y `150`
frente a las `n!` cadenas, y el defecto vale `0, 3` y `126`: la débil no es
distributiva y el defecto se publica. En `n=5` el bloque marca
`birkhoff.aplica = false` en vez de enumerar `2^26` subconjuntos. Nueve
leyes exactas y contrato de `10` claves.

**H49_2 · zonotopo de raíces y soportes `h_W` frente a `h_Core`.**
`zonotopo_soporte(deltas, clases)` enumera las `2^{C(n,2)}` elecciones de
un extremo por par y mide cuántas sumas distintas produce
`Σ_{i<j}[e_j,e_i]+1`: `7, 38` y `291` para `n=3..5`, todas dentro del
permutoedro, con las `n!` permutaciones presentes y facetas
`Σ_{i∈S} x_i ≥ C(|S|+1,2)` sobre el hiperplano `Σx_k = C(n+1,2)`
(`14` facetas y `10` en `n=4`). Sobre `k=4` compara las funciones de
soporte `h_W(1_S)` —máximo sobre los `k!` marginales de Weber— y
`h_Core(1_S)` —máximo sobre los vértices de `_vertices_nivel` en el
núcleo— en las `14` coaliciones propias: la igualdad `14/14` equivale a
convexidad, y el hueco máximo se publica con su testigo. Cinco juegos
`k=4` cierran `0` fallos: `aditivo`, `cubierta` y `solape` dan `14/14` y
`convexo = true`; `cuadratico`, no convexo con núcleo vacío, cae en el caso
vacuo (`aplica = false`); `noConvCore`, no convexo con núcleo no vacío, da
`6/14` con testigos de un elemento. Siete leyes y contrato de `8` claves.

**H49_3 · leyes externas: Anillo 39, H44, corpus v3.15.0, v0.59.0 y
circuitos v2.6.0.** Cinco pines sufijados nuevos, sin tocar el puente
v0.18.0 ya pinneado:

- `protocol-core-a39` (`06608bf`, `COMPOSICION.md`): el anillo 39 apila
  tres lecturas sobre el 38 con la cascada
  `wiener_kirchhoff_platonicos → shapley_resistivo_foster (39a) →
  sandwich_sturm_conectividad (39b) → flujo_thomson_platonicos (39c)`;
  `39a` publica el Shapley del rango gráfico, `39b` cierra el sandwich
  racional `n/K_f = 1/T₁ < λ₂ ≤ n(n−1)/K_f` y la tabla resistiva del
  tetraedro (`6` aristas, `1/2`, `1/2`, suma `3`). `6` leyes.
- `formalizacion-monotile-h44` (`193f12b`, `README.md`): deflación entera
  del Spectre con `D·specM = specM·D = I` y `det(D) = 1`, escalado
  cuadrático con `13` potencias y `20` igualdades matriciales, homotopía
  de conos y Bézout de Pell-3 con el signo correcto
  `aₙb_{n+1} − a_{n+1}bₙ = 1`; el certificado
  `DeflacionSpectreHomotopiaConoBezoutPellH44.lean` se nombra. `6` leyes.
- `sintesis-corpus-b2b-v315` (`0c79444`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): corpus v3.15.0 con `5` dominios, `37`
  medidas, `17` orígenes, `17` verificados, `5` sellos, `0` en curso, `4`
  leyes y sello `a2cc12da…`; custodia declara `8` sujetos, `503`
  sostenidas, `458` con `45` de frontera y dictamen `NO_APTO`; la síntesis
  mantiene autoría y ORCID, la tesis de que una proyección aislada no
  certifica la cantidad conjunta, los cinco motores, el sello canónico, el
  rango `4` y `dim H⁰ = 1`. `11` leyes.
- `exact-lattice-quantiles-v59` (`9f37a22`, `README.md`): semiprimos, poset
  de divisores y nervio cordal, con `H_ELQ_36-38` opt-in, la ley de Euler
  en un semiprimo (`Δ*(pq) = saving = (s−c) = φ(pq)/2`), `72` semiprimos
  (`43` impares y `29` pares) y saving total `2 893 = 5 786/2`; la tabla
  publica el semiprimo `221 = 13·17` con `7/55`, y la cobertura se decide
  por divisores maximales. `5` leyes.
- `auditoria-circuitos-fp-v26` (`657777e`, `RECIBO_CIRCUITO_FP.json`,
  `README.md` y `TEORIA_CIRCUITOS_FP.md`): esquema `recibo-v26`,
  `p = 101`, `3` casos y `4` circuitos binarios, sello `4c1adbe1…`;
  H_ZK_56 deriva cromáticamente `β = dim ker L_k` en seis grafos
  (`1,1,0,2,0,1` para `C₃, C₄, K₁,₃, K₄, Pata, W`) con cota
  `T_G(2,0) ≥ |V|β` (`3,4,0,8,0,4`) y `T_G(2,0) = 24,6,14,8,18,72`;
  H_ZK_57 fija el calibre `u₂−u₁ = 1+δ₀+2δ₁` sobre `K₄`: la versión
  sellada certifica `1` modelo y la maleable se declara vulnerable con `2`
  modelos (`33` cables, `45` y `42` restricciones, `β₁ = 63` y `57`);
  H_ZK_58 publica el perfil estructural con `β₁ = |E|−|V|+c`. `20` leyes.

Se miden `48` leyes nuevas: el corpus externo pasa de `3136` a `3184`, con
`0` divergencias, `0` `NO_MEDIDO` y `0` `NO_APLICA`. Cada texto nuevo lleva
una aguja única y su mutante de un dígito; el limpio cierra `RC 0` y el
canario externo exige `179/179` (`6` textos y `4` artefactos mutados).

En los tres paquetes (`k=4`) los bloques nuevos viajan verificados:
`stanley_birkhoff` publica `16` cadenas, `150` ideales y defecto `126`, y
`zonotopo_soporte` publica las `38` sumas del zonotopo y las `14` filas de
soporte. La plantilla reimplementa `_nk_stanley` y `_nk_zonotopo` con
comparación exacta; kernel y plantilla coinciden byte a byte. Las claves
nuevas se aceptan de forma condicional para no invalidar recibos anteriores.

Límites medidos:

- La enumeración de ideales por máscaras se corta en `n=4`; en `n=5` el
  bloque declara `aplica = false` y publica solo join-irreducibles.
- `zonotopo_soporte` mide soportes solo en `k=4`; en `k=3` y `k=5` publica
  el zonotopo y deja `soporte.aplica = false`. En `k=5` no se enumeran
  vértices del núcleo por coste (`_vertices_nivel` sobre `120` vértices).
- Los soportes usan `_vertices_nivel(deltas, clases, 0)`: miden el núcleo
  declarado, no vuelven a resolver el LP.
- Los cinco pines contrastan aritmética entera y textos de commits fijados;
  no ejecutan Lean, Sage, Rust, Julia ni verificadores externos.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 47 · permutoedro de Shapley, conjunto de Weber y `K8` 3059

Acto 47 formaliza el permutoedro de Shapley: los `k!` órdenes de las clases
producen `k!` marginales eficientes, su baricentro es exactamente `φ` y su
casco convexo `W(c)` —el conjunto de Weber— contiene al núcleo, con igualdad
si y solo si el juego es convexo. Propaga el bloque a plantilla, empaquetador
y paquetes, corrige la caracterización por signo del Acto 46 y suma tres
pines externos. Aritmética `int` y `Fraction`; cero `float`, cero red, cero
reloj.

**H47_1 · permutoedro exacto y recíproco de Ichiishi.** `permutoedro_exacto`
recorre los `k!` órdenes de las `k` clases, acumula el valor de cada prefijo
y emite el marginal `m^p_i = c(pre_i(p)+i) − c(pre_i(p))`; el baricentro
`(1/k!) Σ_p m^p` se compara con `φ` término a término y el casco `W(c)` se
obtiene como `conv{m^p}` agrupando marginales repetidos. El núcleo se
recomputa con `_vertices_nivel` sobre los deltas y se contrastan las ocho
leyes: marginales eficientes (`Σ_i m^p_i = c(N)`), baricentro igual a
Shapley, `C ⊆ W`, `W = C ⟹ φ ∈ C`, `W = C ⟹ dim W = dim C`,
`0 ≤ dim ≤ k−1`, dimensiones coherentes y el recíproco
`W = C ⟹ convexo` (Ichiishi), medido en cada juego con `0` excepciones.
Sobre `49` juegos (`k=3,4,5`; siete familias) kernel y plantilla coinciden
sin una sola discrepancia; una sonda de `63` juegos no produce fallos y las
dimensiones se reparten `10×0` y `11×2` en `k=3`, `7×0` y `14×3` en `k=4`,
`7×0` y `14×4` en `k=5`.

**Corrección del Acto 46.** El «contraejemplo del recíproco» que se había
anotado era un artefacto de `submodular_por_signo`: la función `cubierta` es
submodular y su `δ⁻` era falso. `_defecto_signo` y `CRITERIO_HARSANYI_SIGNO`
se corrigen en kernel y plantilla, y el bloque publica `testigo_signo` y
`contraejemplo_signo`; los `36` juegos del self-test de H46 siguen verdes.
`permutoedro_exacto` decide la convexidad con `submodular_por_defecto`, no
con el signo agregado.

**H47_2 · propagación a plantilla, empaquetador y paquetes.** La plantilla
reimplementa `_nk_permutoedro` (idéntico al kernel, comparado con `!=`) y
exige el bloque en `nucleolo_k` y `acoplamiento_k`: un recibo sin
`permutoedro_exacto` no cierra. El empaquetador añade tres canarios
(`cliente_k_permutoedro_weber`, `_baricentro`, `_nucleo`), cada uno con
re-sellado y `RC 3` esperado, y una sección
`### Permutoedro de Shapley y conjunto de Weber` en el dictamen. Los tres
paquetes se regeneran desde los commits fijados (`6323df5`, `8d36465`,
`a1fdf91`):

| paquete | digesto | veredicto | RC | `k!` | marginales | `dim W` | `W = C` |
|---|---|---|---:|---:|---:|---:|---|
| `agent-browser` | `3c74de13603ea496` | `APTO` | 0 | 24 | 3 | 2 | no |
| `formalizacion-monotile` | `a6dccc3ed755598d` | `APTO_CON_FRONTERA` | 0 | 24 | 4 | 2 | sí |
| `ace-step-ui` | `dfc5f5305ccebf69` | `NO_APTO` | 1 | 24 | 2 | 1 | sí |

Dos emisiones desde la misma raíz son idénticas byte a byte (`cmp` en los
`12` ficheros), `shasum -a 256 -c` cierra en los tres, `0` rutas absolutas y
`0` recibos ajenos. Mutar un dígito de un `num` del recibo —con el manifiesto
sin re-sellar y con el manifiesto re-sellado— devuelve `RC 3` en ambos casos.

**H47_3 · leyes externas: H40, circuitos v2.3.0 y corpus v3.13.0.** Tres
pines nuevos, sufijados para no mover ninguna ley ya medida:

- `formalizacion-monotile-h40` (`1c549fc`, `LAYOUT_H40_Z12.json` y
  `README.md`): layout de `77` vértices y `5 852` polígonos sin solape
  (`494 494` pares, poda numérica y proyectiva `491 886`, `1 988`
  contactos); unidad bilateral `μ = 2+2z−z³ = 2+√3` y `μ̄ = 2−2z+z³ = 2−√3`
  con `μ·μ̄ = 1` y `μⁿ·μ̄ⁿ = 1` en `9` potencias; Cassini bilateral
  `a_{n+2}a_n − a_{n+1}² = 3` y `b_{n+2}b_n − b_{n+1}² = −1` en `9` términos
  (`7` comprobaciones); potencia cerrada `μⁿ = a_n + 2b_n z − b_n z³`; norma
  maestra con `det G_H = 9 = 3²`, `det G_K = 1` y
  `4N(v) = (vᵀG_H v)² − 3(vᵀG_K v)²` recomputada en los `625 = 5⁴` puntos de
  `[−2,2]⁴` con determinante `4×4` exacto; cono acíclico en `225` ternas y
  preimágenes `(0,y)`, `z`, `0` (`56` leyes).
- `auditoria-circuitos-fp-v23` (`3a7d0da`, `RECIBO_CIRCUITO_FP.json`,
  `README.md` y `TEORIA_CIRCUITOS_FP.md`): H_ZK_47 flujos sin ceros de
  Tutte en `6` grafos con `K₄ → k³−6k²+11k−6` y `W → k²−3k+2`, dualidad
  planar `P_K4(k) = k·F_K4(k)` con evaluaciones `0, 0, 24, 120` para
  `k = 2..5`; H_ZK_48 flujo mod `4` sin ceros en R1CS binario: `29` cables,
  `38` restricciones y `0` flujos con cero en la variante sellada frente a
  `32` restricciones y `6` flujos con cero en la forjable; fiabilidad de
  Tutte en `1/4, 1/2, 3/4` con `T_{K4}(1/2) = 19/32` y la identidad del
  medio `T(1/2)·2^E`; conectividad de Tutte con su versión forjable (`183`
  leyes).
- `sintesis-corpus-b2b-v313` (`20d8bc7`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): corpus v3.13.0 con `5` dominios, `37`
  medidas, `17` orígenes sellados y `5` sellos; Banzhaf frente a
  convexidad en `6` juegos (`B₅`, `B₄` y sus variantes de coste y ahorro):
  `1 024` parejas en `B₅`, `256` en `B₄`, `l1_banzhaf_nu` y `l1_banzhaf_phi`
  recomputados desde `marginal`, `vector`, `nu` y `phi`, con
  `aditivo ⟺ modular` en las dos direcciones (`B₄`: `8` violaciones de
  submodularidad, `24` de supermodularidad); transporte con `74` ciclos,
  `15` curvos y energía `15/4`, `60/60` triángulos que cierran; retículo
  distributivo con `27` ternas, adjunción de Heyting `27` ternas y Galois
  `54` muestras / `162` pares (`129` leyes).

Se miden `368` leyes nuevas: el corpus externo pasa de `2691` a `3059`, con
`0` divergencias, `0` `NO_MEDIDO` y `0` `NO_APLICA`. Cada texto nuevo lleva
una aguja única y su mutante de un dígito; el limpio cierra `RC 0` y el
canario externo exige `156/156`.

Límites medidos:

- `permutoedro_exacto` vive en el gate `k≤5` y exige `2 ≤ k`; los tres
  paquetes son `k=4`, así que el camino `k=5` solo lo ejercita el self-test.
- El coste crece con `k!`: `k=4` tarda entre `0,03` y `0,11 s` por juego y
  `k=5` entre `1,9` y `8,4 s`; el bloque no se emite fuera del gate.
- La convexidad se decide con `submodular_por_defecto` sobre las
  `2^k × 2^k` parejas; el signo de los dividendos se publica como testigo,
  no como sustituto.
- Las leyes de los pines nuevos contrastan aritmética entera y textos de
  commits fijados; no ejecutan Lean, Sage, Rust ni verificadores externos.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

## Acto 48 · retículo de Bruhat, `q`-factorial y núcleo de Weber exacto

Acto 48 formaliza el orden débil de Bruhat sobre las `n!` permutaciones de
las `n` clases: el número de inversiones gradúa el retículo de `0` a
`C(n,2)` con niveles de Mahonian `[n]_q!`, la frontera del permutoedro
publica su `f`-vector con `f_{n−r} = r!·S(n,r)` y Euler
`χ = 1−(−1)^{n−1}`, y el conjunto de Weber `W(c)` se contrasta con el
núcleo mediante el criterio exacto de Shapley–Ichiishi: `c` convexa si y
solo si todos los marginales `m^p` viven en `C(c)`. Propaga ambos bloques a
plantilla, empaquetador y paquetes, y suma cinco pines externos. Aritmética
`int` y `Fraction`; cero `float`, cero red, cero reloj.

**H48_1 · Bruhat débil, Mahonian y `f`-vector.** `bruhat_mahoniano(clases)`
enumera las `n!` permutaciones de las `n` clases, mide `inv(σ)` y contrasta
once leyes: los niveles de inversión coinciden coeficiente a coeficiente con
el `q`-factorial `[n]_q! = ∏_{m≤n}(1+q+…+q^{m−1})`
(`n=3`: `1,2,2,1`; `n=4`: `1,3,5,6,5,3,1`; `n=5`:
`1,4,9,15,20,22,20,15,9,4,1`), la simetría palindrómica
`I(k) = I(C(n,2)−k)`, el diámetro `C(n,2)` con la permutación inversa como
única cima, la distancia geodésica desde la identidad igual a `inv`, las
cubiertas por transposición adyacente, el join y el meet únicos de cada par,
las cadenas maximales `n!/∏(ganchos de la escalera) = 1,2,16,768` para
`n=2..5` —igual al número de tableaux estándar de forma `(n−1,…,1)`—, la
frontera `∂Π_{n−1}` con `f_{n−r} = r!·S(n,r)` y Euler `0` para `n` par y
`2` para `n` impar, y la no modularidad para `n ≥ 3` con su desviación
publicada (`172` pares no modulares y desviación máxima `3` en `n=4`).

Corrección de diseño: los join-irreducibles del orden débil no son `n−1`
sino `2ⁿ−n−1` (`1,4,11,26` para `n=2..5`), verificado por enumeración. El
`f`-vector de la frontera es `(6,6)` en `∂Π_2`, `(24,36,14)` en `∂Π_3` y
`(120,240,150,30)` en `∂Π_4`.

**H48_2 · Weber y Shapley–Ichiishi exacto.** `_combinacion_convexa(puntos,
objetivo)` devuelve un `λ` racional revalidado o `None`; `_en_envoltura`
delega en él. `weber_nucleo_exacto(deltas, clases, nucleolo)` recorre los
`k!` órdenes, publica los marginales agrupados, comprueba que el baricentro
es exactamente `φ` (`0` discrepancias), que cada vértice del núcleo vive en
`W` con testigo `λ`, el conteo de violaciones y el exceso máximo con el
signo `exceso(S) = x(S)−c(S) ≤ 0`, y decide el criterio de Shapley–Ichiishi
`convexo ⟺ todos los marginales en el núcleo`. La batería `k=3..5` mide
cinco juegos —aditivo, cubierta, solape, cuadrático con núcleo vacío y no
convexo con núcleo no vacío— con `0` fallos y `10` leyes. En los tres
paquetes (`k=4`) `formalizacion-monotile` y `ace-step-ui` dan `24/24`
marginales en el núcleo y exceso `0/1`; `agent-browser` da `16/24` y
exceso máximo `2/1`, coherente con `convexo = false`.

**H48_3 · leyes externas: H42, corpus v3.14.0, circuitos v2.5.0, puente
v0.18.0 y Anillo 37.** Cinco pines sufijados nuevos:

- `formalizacion-monotile-h42` (`d642acd`, `LAYOUT_H42_Z12.json`,
  `PUBLICACION_H42.json` y `README.md`): `n=77`, `1 001` vértices y `5 852`
  polígonos sin solape (`COLISION_INTERIOR: 0`, `SIN_SOLAPE: 5 852`), `1 988`
  contactos, `494 494` pares y poda `491 886`; centralizador `μ = 2+2z−z³`
  con `specM` la multiplicación por `μ` en `ℤ[ζ₁₂]`, `175` comprobaciones
  de conmutación con las `24` simetrías, divisibilidad `b_m | b_{km}` en
  `64` comprobaciones con escalas `1,8`, D'Ocagne en `91` comprobaciones
  hasta `12`, `17` comprobaciones orbitales con energía que escala por `24`
  y sumas dodecagonal y hexagonal nulas, y sucesión larga con `1 645`
  cadenas y `80 605` comprobaciones hasta `[−2,2]`; la publicación declara
  `614` teoremas, `47` módulos, `82` artefactos y los `3` axiomas de Lean.
- `sintesis-corpus-b2b-v314` (`1cee5c9`, `RECIBO_MAESTRO_CORPUS.json` y
  `SINTESIS_TEORICA_CORPUS.md`): corpus v3.14.0 (`5` dominios, `37` medidas,
  `17` orígenes, `17` verificados, `5` sellos, `0` en curso, `4` leyes);
  `nucleolo-least-core-v3` con `2` juegos y convenio de coste
  `x(S) <= c(S)`, `exceso(S) = x(S) − c(S)`; `shapley-nucleo-b5-v1` con
  `0` discrepancias y exceso `0/1`; Möbius en `31` subconjuntos sin fallos;
  retículo distributivo de `5` dominios y `17` orígenes con `join` global
  `INTEGRO` y `27` ternas; adjunción de Heyting `27` pares / `27` ternas; y
  el ciclo de `5` nodos con `H₀ = H₁ = 1`, rango `4` y `‖·‖₁ = 0`.
- `auditoria-circuitos-fp-v25` (`631edf3`, `RECIBO_CIRCUITO_FP.json`,
  `README.md` y `TEORIA_CIRCUITOS_FP.md`): esquema
  `auditoria-circuitos-fp/recibo-v25`, `p = 101`, `3` casos y `4` circuitos
  binarios; H_ZK_53 con el invariante `β = dim ker L_k` en los seis grafos
  (`1,1,0,2,0,1` para `C₃, C₄, K₁,₃, K₄, Pata, W`) y las orientaciones
  bipolares totales `6,12,0,24,8,14`; H_ZK_54 con el circuito bipolar de
  `K₄` en R1CS; poda binaria de `5` a `4` restricciones que conserva ideal,
  Hilbert, frontera y testigo.
- `puente-unificado-obstruccion-v18` (`03f46b7`, `README.md` y
  `TEORIA_UNIFICADA.md`): sección 18 con la obstrucción de frontera vista
  por seis lentes y sección 23 con la ortogonalidad de Eckmann–Hodge, la
  dualidad de Alexander–Hochster y la curvatura de Forman, con
  `β = dim ker L_k` y la identidad de McKean–Singer.
- `protocol-core-a37` (`b53f0b7`, `COMPOSICION.md`): el anillo 37 como otra
  mitad del 36, con la cascada `dualidad_resistiva_planar →
  impedancia_transferencia_kirchhoff (37a) → momentos_newton_girard (37b) →
  euler_resistivo_platonicos (37c)`; `Z_edge = BᵀL⁺B`, Newton–Girard sobre
  el polinomio reducido y el Euler resistivo de los platónicos
  (dodecaedro `20/30/12` con `137/15` y `548/3`, cota de isotropía
  `548 > 361`, y solo el tetraedro autodual se certifica consigo mismo).

Se miden `77` leyes nuevas: el corpus externo pasa de `3059` a `3136`, con
`0` divergencias, `0` `NO_MEDIDO` y `0` `NO_APLICA`. Cada texto nuevo lleva
una aguja única y su mutante de un dígito; el limpio cierra `RC 0` y el
canario externo exige `169/169` (`7` textos y `6` artefactos mutados).

Límites medidos:

- `bruhat_mahoniano` enumera `n!` permutaciones y `n!²` pares; se ejercita
  en `n=2..5` y no se emite en el recibo general, donde viaja como bloque
  del acoplamiento `k`.
- La convexidad se decide con `submodular_por_defecto` sobre las
  `2^k × 2^k` parejas y el criterio de Ichiishi solo la confirma; el exceso
  se mide con el signo de coste, no de beneficio.
- Los cinco pines contrastan aritmética entera y textos de commits fijados;
  no ejecutan Lean, Sage, Rust, Julia ni verificadores externos.
- La publicación H42 se sella sobre su cuerpo sin `sha256`; el layout se
  verifica con la misma receta.
- `--handoff-check` mantiene el bloqueo externo intencional: `RC 1`, `2/10`.

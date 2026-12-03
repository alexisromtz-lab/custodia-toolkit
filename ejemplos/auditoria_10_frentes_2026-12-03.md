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

> **Resuelto en el Acto 3.** No eran deuda: son una dependencia externa **declarada** y presente
> en `~/lanzamiento-corpus/posicionamiento-director`. Ver §«Acto 3» más abajo. El texto original
> se conserva porque describe lo que el barrido intra-repo sí midió.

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

### H4 cerrado · los 30 ids derivan de sus filas

Medición independiente en solo lectura: se cargaron las `EVIDENCIA_*.json` del frente
(excluida `EVIDENCIA_PENDIENTES_M7.json`, que es salida del propio M7), se recolectaron las
15 filas `T*-F*` y se aplicó la receta publicada —`json.dumps(sort_keys=True,
ensure_ascii=False, separators=(",", ":"))` + `sha256[:16]`— con código propio, sin importar
el módulo del frente:

```
filas_unicas_T=15  conflictos_de_id=0
M7  ok=15 bad=0 ausente=0
TOP ok=15 bad=0 ausente=0
TOTAL ok=30 bad=0 ausente=0
```

Las 15 filas de `PREPRINT_PENDIENTES_M7.md` y las mismas 15 de
`PREPRINT_TOPOLOGIA_COCIENTE_ARBOLES.md` coinciden con el digesto recalculado:
`T1-F1 → 143069f1127316fd`, `T2-F1 → 7b1f7a7123428c93`, `T3-F6 → a9533f01f1042787`.
No hay colisión de id con contenido distinto.

Lo que faltaba no era la preimagen: era que el índice de `citas` no carga preimágenes desde
las evidencias. El frente ya las publica y derivan. `NO_MEDIDO` era del instrumento, no del
corpus.

### H5 · Punteros fantasma: 14 de 148, y solo 4 son deuda

| clase | n | punteros |
|---|---|---|
| dataset o fuente declarada fuera del repo | 4 | `preregistro_100.json`, `muestra_100_supresiones.json`, `familias_511.json`, `FAMILIAS_PLANTILLA_511.md` — existen en la bóveda, ver Acto 3 |
| déficit auto-declarado por el propio preprint | 1 | `02_NOTA_MATEMATICA_ZENODO.md` (M5 dice «ausente») |
| mención de herramienta de terceros | 2 | `versioneer.py`, `_version.py` |
| referencia a otro espacio de trabajo | 6 | los cinco `b2b*`/`marimo*`/`LINKEDIN*` de funtores, más `.zenodo.json` |
| script ajeno no registrado en el censo | 1 | `verificar_cierre_turno.py` (rastreado en `platino-labs`) |

El censo de ODB ajenos que se pasó a `--ajeno` cubrió los 10 frentes y este toolkit, no
`platino-labs`; de ahí que un script de `platino-labs` cayera en `SIN_OBJETO`.

### H5 resuelto · los 14 punteros, uno a uno

Barrido acotado en solo lectura, podando `Library`, `Google Drive`, `Nube`, `node_modules`,
`.venv`, `site-packages`, `.git` y `.lake` (las dos búsquedas que se colgaron antes fue por
los montajes de nube, no por el número de ficheros). Para cada puntero: ruta real, `bytes` y
`sha256[:16]`. Donde no hay fichero se dice **ausente**, sin inventar ruta.

| puntero | clase | resolución en disco | bytes | `h16` |
|---|---|---|---|---|
| `preregistro_100.json` | dataset | `lanzamiento-corpus/posicionamiento-director/` | 30 083 | `ef8d355c82d0f373` |
| `muestra_100_supresiones.json` | dataset | ídem | 141 646 | `80eac7f6e477f292` |
| `familias_511.json` | dataset | ídem | 3 002 | `a65970c07e39f5f3` |
| `FAMILIAS_PLANTILLA_511.md` | dataset | ídem | 17 101 | `aed853275e29558a` |
| `02_NOTA_MATEMATICA_ZENODO.md` | déficit M5 | `lanzamiento-corpus/investigacion-y-posicionamiento/` | 6 456 | `242f76fd0d216b3a` |
| `b2b01_posthog_hogvm.json` | funtores | `lanzamiento-corpus/leads-ts-py/recibos_pares_declarados/` | 950 | `a4bef2460eb37e53` |
| `b2b02_flagsmith_csv.json` | funtores | ídem | 881 | `be3cafc3f666a57e` |
| `marimo_sse.json` | funtores | ídem | 476 | `0c625bae977fbd2f` |
| `COMPRADORES_TS_PY_10.md` | funtores | `lanzamiento-corpus/leads-ts-py/` | 18 842 | `413684816e7e9b27` |
| `LINKEDIN_LISTO_PARA_ENVIAR.md` | funtores | ídem | 23 911 | `4c7bf57497c8fce8` |
| `verificar_cierre_turno.py` | script ajeno | `platino-labs/tools/` (+ worktrees) | 18 098 | `24a057e4315b752e` |
| `versioneer.py` | herramienta 3.ª | **ausente en disco**: ninguna copia local | — | — |
| `_version.py` | herramienta 3.ª | solo copias vendorizadas de terceros (Pillow, litellm, stripe, ray…) | — | — |
| `.zenodo.json` | espacio ajeno | **clase** con 16 instancias en 16 repos/worktrees | — | — |

Lectura: los 10 punteros con identidad única resuelven a fichero y se pueden verificar por
contenido; `versioneer.py` y `_version.py` son dependencias de herramienta (no objetos del
corpus), y `.zenodo.json` no es un fichero, es un nombre repetido en 16 repos. El déficit que
M5 declaraba (`02_NOTA_MATEMATICA_ZENODO.md` «ausente») está **fuera del repo pero presente
en la bóveda**: era un puntero relativo más, no un objeto perdido.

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

## Acto 3 · H1 resuelto: los 4 artefactos existen, sellados, fuera de los repos

Barrido de solo lectura (Opción a). El frente **ya declaraba la ruta**: no estaba escondida, el
barrido del Acto 2 no la siguió.

- `verificador_algebra_ast.py:62` → `DIR_RECIBOS = "~/lanzamiento-corpus/posicionamiento-director"`
- `EVIDENCIA_ALGEBRA_AST.json:146` → `"dir": "~/lanzamiento-corpus/posicionamiento-director"`
- `PREPRINT_ALGEBRA_PARTICIONES_AST_ES.md:369` → receta literal `sha256sum ~/lanzamiento-corpus/…`

### Medición de identidad (contenido, no nombre)

Los tres sellos de 12 caracteres son prefijos de `sha256`; se comparó el digesto completo:

| artefacto | bytes | `sha256` medido | sello contratado | |
|---|---|---|---|---|
| `preregistro_100.json` | 30083 | `ef8d355c82d0f373…54efe` | `ef8d355c82d0` | ✅ |
| `muestra_100_supresiones.json` | 141646 | `80eac7f6e477f292…c86ec` | `80eac7f6e477` | ✅ |
| `familias_511.json` | 3002 | `a65970c07e39f5f3…7498e` | `a65970c07e39` | ✅ |
| `FAMILIAS_PLANTILLA_511.md` | 17101 | `aed853275e29558a…54d00` | sin sello (locus §2/§3/§5) | — |

El cuarto no se sella en `EVIDENCIA_ALGEBRA_AST.json`; su función es ser el **locus** que el
verificador cita, y contiene las tres secciones invocadas (`§2` l.51, `§3` l.67, `§5` l.132).
Identificarlo por digesto habría sido inventar un sello: no lo hice.

### El objeto se sostiene sobre esos recibos

Ejecutado en `investigacion-algebra-ast`, `PYTHONDONTWRITEBYTECODE=1 python3 -B`, sin escribir:

- `verificador_algebra_ast.py --self-test` → **`RC 0`** · `18/18` filas · A4.1 6/6 · A4.2 8/8 · A4.3 4/4
- `verificador_algebra_ast.py --verificar EVIDENCIA_ALGEBRA_AST.json` → **`RC 0`** · `18/18`

Es decir: los tres teoremas no se sostienen sobre un nombre de fichero, se sostienen sobre
**estos bytes**. Si la bóveda se mutara, el frente devolvería `NO_MEDIDO` (`RC 2`), no verde.

### Exhaustividad de la búsqueda

| búsqueda | resultado |
|---|---|
| `find /Users/marlene` por los 4 nombres, podando `node_modules`, `.lake`, `.venv`, `venv`, `.git`, `Library`, `.cache`, `.Trash` | **exactamente 4 coincidencias**, las 4 en la bóveda |
| `git log --all -- <nombre>` en los 10 frentes + `platino-labs` + `custodia-toolkit` | **ninguna**: jamás fueron rastreados |
| `git ls-files` en los 13 repos | ausentes (ya medido en Acto 2) |
| 13 bundles locales (`*.bundle`) importados en repos temporales, `ls-tree -r` por cada ref | **ninguno los transporta**. 11 importaron en frío; 2 eran *thin* (`carga-normal-13-commits`, `platino-labs-delta`) y se importaron sobre los prerequisitos de `platino-labs`; tampoco los llevan |
| ¿la bóveda es un repo? | **no** (`fatal: not a git repository`) |

### Lo que esto cambia, y lo que no

- **No hay artefacto perdido.** H1 no era deuda de datos: era un puntero relativo a un
  directorio fuera del repo que el propio frente declara tres veces. El Acto 2 lo marcó
  `SIN_OBJETO` porque `medir_fantasma --raiz` solo mira dentro de la raíz.
- **Sí hay un riesgo real, distinto:** los cuatro viven en **copia única, sin control de
  versiones y sin bundle**. La bóveda no tiene `.git`, así que no hay historia ni recuperación
  ante borrado. Eso es durabilidad, no verificabilidad.
- El frente **no se toca**: la ruta es su contrato y funciona. La deuda accionable es de
  respaldo, y se resuelve fuera de este perímetro (o se declara en el handoff como dependencia
  externa, no como faltante).

`h16` de la bóveda: `568e1f717ae7f9ca` en la medición original; **corregido en el Acto 4**
(ese número no se reproduce con la receta declarada): `8d466c7b6d719c4b` sobre los 27 ficheros
de `posicionamiento-director`. Todas las operaciones fueron de lectura.

## Acto 4 · Durabilidad cerrada: respaldo sellado (escritura fuera del perímetro, autorizada)

El dueño autorizó crear `/Users/marlene/respaldos-boveda/` y respaldar allí
`~/lanzamiento-corpus`. El origen se abrió solo en lectura; la escritura quedó confinada al
directorio nuevo.

### Corrección de un dato del Acto 3

`568e1f717ae7f9ca` **no se reproduce** con la receta que el Acto 3 declaró
(`relpath\0sha256(contenido)`). Se probaron **210 variantes** de codificación (prefijo
relativo/absoluto, separadores `\0 \n \t espacio | :`, digest hex/raw, orden `sorted`/`os.walk`,
con y sin salto final): ninguna coincide. Los cuatro sellos **sí** coinciden byte a byte, de
modo que no hubo mutación: el número estaba mal derivado, no el objeto.

Receta canónica desde ahora (separador y orden explícitos, sin ambigüedad):

```bash
python3 -B -c 'import os,sys,hashlib as h;d=sys.argv[1];rs=sorted(os.path.relpath(os.path.join(r,f),d) for r,_,fs in os.walk(d) for f in fs);print(len(rs),h.sha256(b"".join(r.encode()+b"\0"+h.sha256(open(os.path.join(d,r),"rb").read()).hexdigest().encode()+b"\n" for r in rs)).hexdigest()[:16])' "$D"
```

| conjunto | ficheros | `h16` |
|---|---|---|
| `~/lanzamiento-corpus/posicionamiento-director` (dependencia de `H1`) | 27 | `8d466c7b6d719c4b` |
| `~/lanzamiento-corpus` (bóveda completa, 13 MB) | 968 | `d9edaf85f1683b1c` |

También se corrige el alcance: la bóveda entera tiene **968** ficheros; los **27** son el
subconjunto `posicionamiento-director`. El respaldo cubre los 968 y sella aparte los 27.

### Lo que se escribió

| objeto | bytes | `sha256` |
|---|---|---|
| `lanzamiento-corpus-2026-12-03.tar.gz` | 2 049 844 | `bee7560c3a1ab077…` |
| `lanzamiento-corpus-2026-12-03.bundle` | 2 095 603 | `68ab7859ca909834…` |
| `LEEME_RESTAURACION_2026-12-03.md` | 2 912 | `5d034b1c1286967d…` |
| `MANIFEST_LANCAMIENTO_CORPUS_2026-12-03.sha256` | 4 149 | `7dbcdc9c9de691a5…` |

El manifiesto tiene **30 líneas**: los 27 ficheros de `posicionamiento-director`, más el
`.tar.gz`, el `.bundle` y el `LEEME`. Usa rutas relativas a `/Users/marlene`, así que se valida
con `cd /Users/marlene && sha256sum -c …` → **`RC 0`**. No se incluye a sí mismo (evita la
autorreferencia): su `sha256` se publica aquí y en la bitácora.

El `.bundle` es un repo git de **un commit** (`6dc579030b49`), 968 ficheros, historia completa,
`sha1` de git. El `.tar.gz` tiene **1051 entradas** (968 ficheros + 83 directorios).

### Pruebas de restauración, no de listado

| prueba | comando | resultado |
|---|---|---|
| manifiesto contra el origen | `sha256sum -c --quiet` | **`RC 0`** · 30/30 |
| bundle íntegro | `git bundle verify` | **`RC 0`** · *complete history* |
| tar íntegro | `python3 -m tarfile -t` | **`RC 0`** |
| restaurar tar | `python3 -m tarfile -e` + `diff -r` | **`RC 0`** · 0 líneas · 968/968 · 0 distintas |
| restaurar bundle | `git clone` + `diff -r --exclude=.git` | **`RC 0`** · 968/968 · 0 distintas |
| manifiesto contra el tar restaurado | `sha256sum -c` (27) | **`RC 0`** |

Aviso medido: `/usr/bin/tar` (bsdtar) **extrae** `DUEÑO` como `DUEÑO` (NFD). El contenido es
idéntico, pero `diff -r` marca dos nombres y un `sha256sum -c` fallaría por ruta. Con
`python3 -m tarfile -e` la restauración es exacta (`diff -r` `RC 0`). El `.bundle` no tiene ese
problema. Queda escrito en el `LEEME`.

### Perímetro

| objeto | antes | después |
|---|---|---|
| `posicionamiento-director` (27) | `8d466c7b6d719c4b` | `8d466c7b6d719c4b` |
| `~/lanzamiento-corpus` (968) | `d9edaf85f1683b1c` | `d9edaf85f1683b1c` |
| `platino-labs` | `b8c71ef76f57` · 25 sucias · `0ee325420600be08` | idéntico |
| 10 frentes | HEAD y `0` sucias (`e3b0c44298fc1c14`) | idéntico |

`ΔA = 0`. El respaldo **no tocó** el origen: solo lo leyó.

### Límite honesto

El respaldo está en el **mismo disco**. Cubre borrado accidental, edición y corrupción lógica;
**no** cubre un fallo de disco. Para eso hay que copiar `~/respaldos-boveda/` (4 152 508 B) a un
SSD externo o a nube. Eso queda fuera de este acto y de este perímetro.

## Veredicto

10/10 frentes con `ΔA = 0` (`h16` y HEAD idénticos antes/después). `392` tokens de cita con
`0` divergencias. `222` hashes resueltos a archivo. Tras el Acto 3, **la deuda de `algebra-ast`
se disuelve**: los 4 artefactos existen, sus `sha256` coinciden con los sellos y el verificador
del frente da `RC 0` (`18/18`) sobre ellos; lo que falta no es el objeto, es su respaldo
(copia única fuera de todo repositorio).

Tras el Acto 6, **no queda ningún `NO_MEDIDO` interno**: los `30` ids de fila de automatas
derivan de sus 15 filas persistidas (`30/30`), y los 14 punteros de H5 quedan resueltos —10 con
fichero, `bytes` y `sha256` medidos; 2 como herramientas de terceros sin copia local; y
`.zenodo.json` como clase con 16 instancias—. Fuera del corpus solo quedan el build de Lean de
`formalizacion-monotile` (no re-ejecutado para no escribir `.lake/`) y la copia externa del
respaldo; ninguno es deuda de datos.

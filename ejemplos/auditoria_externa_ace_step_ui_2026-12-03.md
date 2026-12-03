# Auditoría externa de `ace-step-ui` · solo lectura · Acto 11

Sujeto: `https://github.com/fspecii/ace-step-ui.git`
Clon: `git clone --depth 1 --no-tags`, rama `main`, HEAD
`a1fdf91829ec6f7b98844f80e323529cd155dbf2`, commit
`2026-06-27T20:15:23+03:00` (`fix: update Get in Touch badge to
webdesignstudio.london`), `211` ficheros versionados, `32 812 545` bytes.
Sin fichero `LICENSE`; el `README` se declara MIT.

Modo: **solo lectura** sobre un clon aislado en
`/tmp/custodia-acto11-ace-step-41525/repo`, borrado al cerrar el acto. No se
escribió nada dentro del clon; el script de medición vive fuera de él. `~/primer`
se inspeccionó en solo lectura (`271977b3ba79`, `284` sucias) y no se tocó;
`~/platino-labs` se leyó para la pasada `--ajeno` y sigue `b8c71ef76f57`, `25`
sucias.

## Por qué este sujeto (y no «el siguiente de la cola»)

No hay cola de repos externos en `~/primer`. Lo medido: `13` subdirectorios con
`remote.origin`; `12` apuntan a `alexisromtz-lab` (repos propios, entre ellos
`protocol-core`, ya auditado en el Acto 8) y **uno solo** es de un tercero:
`ace-step-ui`, de `fspecii`, limpio (`0` sucias) y con código real. `evoventa-api`
no está en `~/primer`: en el Acto 10 se clonó desde su URL. Por eso el sujeto de
este acto es el único repo externo que el espacio de trabajo contiene de verdad;
no se inventó un objetivo ni se tocó la cola inexistente.

## Sello de perímetro (`ΔA = 0`)

| momento | HEAD | sucias | `h16` | `tree16` (211 ficheros) |
|---|---|---|---|---|
| inicio | `a1fdf91829ec` | 0 | `e3b0c44298fc1c14` | `ceb5f6ae3c7f32bf` |
| cierre | `a1fdf91829ec` | 0 | `e3b0c44298fc1c14` | `ceb5f6ae3c7f32bf` |

`h16 = e3b0c44298fc1c14` es el digesto de la huella vacía: el conjunto de rutas
sucias es vacío al inicio y al cierre. `tree16` es `sha256` de
`ruta\0sha256(fichero)\n` ordenado por ruta: prueba que las lecturas no mutaron
el clon, no juzga su contenido.

## El instrumento, primero

| herramienta | `--self-test` | señal |
|---|---|---|
| `custodia-procedencia` | `RC 0` | digesto de banco |
| `custodia-citas` | `RC 0` | `casos=11 fallos=0` |
| `custodia-deficit` | `RC 0` | `canarios 5/5` |
| `custodia-capacidad` | `RC 0` | `ok:true` |
| `custodia-oraculo` | `RC 0` | `7 filas` |
| `custodia-fantasma` | `RC 0` | `rc_2_con_perdidos` |
| `custodia-censos` | `RC 0` | `split_roto_se_detecta` |
| `custodia-relacional` | `RC 0` | conformidad y exceso |
| `custodia-audit --self-test` | `RC 0` | `subcomandos 8/8` |
| `verify_all.py --self-test` | `RC 0` | `digestos 24/24` |

## Inventario medido

| medida | valor |
|---|---|
| ficheros versionados | 211 |
| bytes | 32 812 545 |
| TypeScript (`.ts` + `.tsx`, sin `.d.ts`) | 59 |
| líneas TypeScript | 24 948 |
| JavaScript (`.js`, casi todo vendor) | 59 |
| Python | 6 |
| markdown | 3 |
| pruebas (`*.test.*` / `*.spec.*` / `test/`) | **0** |
| workflows CI | **0** |
| Docker / compose / deploy | **0** |
| `LICENSE` versionado | **0** |
| `license` en `package.json` | **ausente** |

El peso no está en el código: `docs/demo.gif` son `14 231 859` B (`43 %`),
`audiomass-editor/` `8 462 107` B (`25 %`) y `server/audio-editor/` `8 749 890` B
(`26 %`). El TypeScript completo son `1 055 132` B, el `3 %`. Entre el GIF y los
dos árboles vendorizados, el `96 %` del repo son bytes que no son fuente propia.

## Citas: cero

`custodia-citas` sobre los dos markdown con contenido (`README.md`, 553 líneas,
18 414 B; `I18N_USAGE.md`):

```
conteo {}  fantasmas []  divergentes []        RC 0
```

No hay ni un token de 40 hex en todo el árbol: el README no cita commits y el
proyecto no documenta procedencia por digesto. Un repo sin una sola cita no
puede tener citas divergentes; eso es un cero verdadero, no un verde del
instrumento.

## `custodia-fantasma`: el `LICENSE` que existe en otro repo

Cuatro pasadas con `--raiz` en el clon:

| pasada | punteros | estrato | `RC` |
|---|---|---|---|
| A · operativos del README | `server/.env.example`, `setup.sh`, `setup.bat`, `start.sh`, `start.bat`, `start-all.sh`, `stop-all.sh`, `docs/demo.gif`, `package.json`, `server/package.json`, `I18N_USAGE.md` | `11/11 INTERIOR` | `0` |
| B · `LICENSE` | `LICENSE` | **`SIN_OBJETO`** | `2` |
| B′ · `LICENSE` con ODB ajeno | `LICENSE` contra `~/platino-labs` | **`AJENO`** | `2` |
| C · `server/.env` (destino de un `cp`) | `server/.env` | `SIN_OBJETO` | `2` |

- **B** es la grieta principal. El README, línea 539, escribe
  `[MIT License](LICENSE)`. Ese `LICENSE` **no existe** en el sujeto.
- **B′** remata la medición: el único `LICENSE` que el instrumento encuentra al
  ofrecerle el ODB de `platino-labs` es el de **otro repositorio**. La licencia
  que el README enlaza solo se sostiene mirando fuera del sujeto. `AJENO` aquí
  no es un fallo del instrumento: es el hallazgo.
- **C** es un `SIN_OBJETO` esperado: `.env` es el destino de un `cp`, no un
  fichero que deba venir en el clon. Se declara para no confundirlo con B.

## La grieta principal: licencia declarada, licencia ausente

| evidencia | valor |
|---|---|
| badge `License-MIT` en `README.md:38` | presente |
| enlace `[MIT License](LICENSE)` en `README.md:539` | apunta a `LICENSE` |
| `LICENSE` / `COPYING` versionados | **0** |
| campo `license` en `package.json` | **ausente** |
| `--ajeno ~/platino-labs` | `AJENO` (`RC 2`) |

El proyecto se presenta como «open source» y MIT, pero no incluye el texto de la
licencia ni la declara en su manifiesto. Para un tercero que quiera reutilizarlo,
la única prueba disponible está en un repositorio distinto. Este dictamen no
resuelve la titularidad: mide que la afirmación no tiene objeto dentro del
sujeto.

## Pruebas y CI: cero de los dos

| contrato | medido |
|---|---|
| ficheros de prueba | 0 |
| dependencias de test (`jest`, `vitest`, `mocha`, `node:test`) | 0 |
| script `test` en `package.json` | ausente |
| script `test` en `server/package.json` | ausente |
| `.github/workflows/` | ausente |
| Docker / compose | ausente |

El único script con «test» en el nombre es
`server:storage:test` → `tsx src/scripts/test-storage.ts`, una comprobación
manual de almacenamiento, no una suite. Con `24 948` líneas de TypeScript y
`0` pruebas, el README no puede sostener un pipeline: no hay nada que correr en
CI ni comando que ejecute una regresión. Se mide el hueco, no se juzga la
intención.

## Scripts de arranque: dos flujos que no coinciden

| observación | fuente | medición |
|---|---|---|
| `setup.sh` migra con | `setup.sh:70` | `npm run migrate` |
| el script real del servidor | `server/package.json:9` | `db:migrate` |
| error del comando | `setup.sh:70` | `2>/dev/null \|\| echo "...skipping..."` |
| `setup.sh` escribe | `setup.sh:36-51` | `.env` en la **raíz**, con `ACESTEP_PATH`, `PORT`, `FRONTEND_PORT`, `DATABASE_PATH` |
| plantilla versionada | `.env.example` | 9 claves, **ninguna** de esas cuatro salvo `PORT`/`DATABASE_PATH` |
| `setup.sh` usa `cat > .env` | `setup.sh:36` | **sobrescribe** un `.env` copiado de la plantilla |
| `FRONTEND_PORT` lo lee el frontend | `vite.config.ts:9` | no: el puerto está fijo en `3000` |
| `FRONTEND_PORT` lo lee alguien | `start.sh:32,41` | solo se imprime |

Consecuencia por lectura: quien siga `./setup.sh` obtiene un `.env` de cuatro
claves que reemplaza la plantilla de nueve; el servidor cae entonces al
`JWT_SECRET` por defecto del código (`ace-step-ui-local-secret`), que es
exactamente el valor de la plantilla. La migración no corre y el mensaje de
error se silencia. No se ejecutó `setup.sh` (instala dependencias y escribe).

## Contrato de entorno

`17` nombres `process.env.*` en el código; `9` claves en `.env.example`
(idéntico a `server/.env.example`):

| clave usada y no plantillada | ¿default en código? |
|---|---|
| `ACESTEP_PATH` | sí, vecino `../ACE-Step-1.5`; `setup.sh` la escribe |
| `PYTHON_PATH` | sí, autodetección |
| `WHISPER_CMD`, `WHISPER_PATH` | opcionales, con reserva |
| `DATASETS_DIR`, `DATASETS_UPLOADS_DIR` | sí, rutas por defecto |
| `PATH` | del sistema, no es configuración |
| `GEMINI_API_KEY` / `API_KEY` | **no**: `services/geminiService.ts:3` cae a `''` |

`vite.config.ts:39-40` inyecta `GEMINI_API_KEY` desde el `.env` de la raíz, y el
README **no la menciona** en ningún sitio (0 coincidencias). Quien clone y siga
las instrucciones obtiene las funciones de IA con clave vacía, sin aviso. Las
otras siete tienen reserva y por eso no rompen el arranque.

Dos plantillas idénticas (`diff` vacío) y dos cargas de `dotenv` con rutas
distintas: `server/src/config/index.ts:5` lee el `.env` del directorio actual y
`server/src/index.ts:11` lee `../../.env` sin `override`. Funciona por
acumulación, no por diseño; se mide la duplicación, no se corrige.

## Deriva doc ↔ manifiesto

| afirmación | fuente | medido | veredicto |
|---|---|---|---|
| React 18.3 | badge `README.md:32` | `"react": "^19.2.4"` | **deriva** |
| React 18 | tabla «Tech Stack», `README.md:139` | `^19.2.4` | **deriva** |
| TailwindCSS 3.x | badge `README.md:34` | solo `<script src="https://cdn.tailwindcss.com">` en `index.html:23`; 0 dependencias, 0 config | no verificable: CDN sin versión fijada |
| SQLite / better-sqlite3 | tabla | `server/package.json` | conforme |
| Express | tabla | `server/package.json` | conforme |
| MIT | badge + enlace | sin `LICENSE`, sin campo `license` | **sin objeto** |
| `git clone …/ace-step-ui` | README | `remote.origin` coincide | conforme |

## Duplicación y vendor

| medida | valor |
|---|---|
| `audiomass-editor/` | 56 ficheros, 8 462 107 B |
| `server/audio-editor/` | 57 ficheros, 8 749 890 B |
| ficheros con contenido **idéntico** entre ambos | **53** |
| bytes duplicados exactos | **8 344 911** |
| grupos de contenido duplicado en todo el repo | 55 |
| artefactos de build versionados (`server/audio-editor/dist`, `server/public/demucs-web`) | presentes |

Dos copias del mismo editor de audio, una al lado de la otra, con `53` ficheros
byte a byte iguales. No es un juicio estético: significa que cualquier parche en
el vendor hay que aplicarlo dos veces, y que el `8 %` del repo es la misma
información repetida. El `53` sale de comparar `sha256` por fichero, no de mirar
nombres.

## Imports (léxico, no type-checking)

| medida | valor |
|---|---|
| especificadores en `.ts`/`.tsx` | 288 |
| externos (paquete declarado o builtin) | 126 |
| relativos resueltos | 161 |
| artefacto de plantilla (`from "${activeModel ?? …}"`) | 1 |
| **sin resolver reales** | **0** |
| relativos en `server/src` | 58 |
| de esos, sin extensión `.js` (NodeNext) | **0** |

El servidor usa `module: NodeNext` con extensión `.js` en los 58 imports
relativos, que es lo que `tsc` exige. El frontend resuelve sin alias. Que los
imports resuelvan no prueba que compile: `tsc` y `vite build` **no se
ejecutaron**.

## Herramientas no aplicables al sujeto

| herramienta | por qué no aplica |
|---|---|
| `custodia-procedencia` | su sujeto es el atlas sellado del toolkit, no un repo ajeno |
| `custodia-deficit` | exige CSV con filas/columnas y conteos `mu`/arcos; el sujeto no los publica |
| `custodia-capacidad` / `custodia-oraculo` | exigen catálogo 2D (`c,w`) y ventana; no hay catálogo |
| `custodia-censos` | exigen certificados de censo (`interior`/`frontera`/`punteros`/`loci`) |
| `custodia-relacional` | exige catálogo de claves numéricas y `eps`; no hay tal catálogo |

## Superficie (medido, sin juicio de intención)

| medida | valor |
|---|---|
| rutas del servidor | 9 módulos (`auth`, `songs`, `generate`, `users`, `playlists`, `contact`, `referenceTrack`, `lora`, `training`) |
| middleware JWT | `server/src/middleware/auth.ts` (`jsonwebtoken`, 3 verificaciones) |
| secreto por defecto | `ace-step-ui-local-secret`, idéntico al de la plantilla |
| caducidad del token | `365d` (`server/src/config/index.ts:47`) |
| `.env` versionados | 0 (solo las dos plantillas) |
| CORS | `FRONTEND_URL` con default `http://localhost:5173` |

El comentario del propio código dice «not critical security» sobre el JWT. Se
mide el hecho: un clon sin configuración firma sesiones de un año con un secreto
público en el repo. No se ejecutó el servidor.

## Lo que este dictamen no prueba

- No instala dependencias ni ejecuta `npm install`, `tsc`, `vite build`,
  `tsx`, el servidor, `setup.sh` ni los `.bat`. Los conteos son lecturas
  léxicas y estáticas.
- No ejecuta la app ni llama a la API de ACE-Step, Gemini, Pexels o Demucs.
- No corre Docker ni CI: el sujeto no tiene ninguno de los dos.
- El clon es `--depth 1`: no hay historia, autores ni ficheros borrados; por eso
  `fantasma` no puede observar `RESUCITABLE`.
- No resuelve la licencia ni la titularidad, solo mide que la afirmación MIT no
  tiene objeto en el sujeto.
- `h16` y `tree16` prueban que no se escribió en el clon; no prueban que el
  sujeto sea correcto ni seguro.
- No se tocó `~/platino-labs`, `~/primer`, los árboles concurrentes ni el
  snapshot de `handoff-check`.

## Reproducción

```bash
S=/tmp/custodia-acto11-ace-step-41525/repo
git clone --depth 1 --no-tags https://github.com/fspecii/ace-step-ui.git "$S"

cd /Users/marlene/custodia-toolkit
PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py citas \
  --auditar-markdown "$S/README.md" --raiz "$S"

PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py fantasma \
  --raiz "$S" --puntero server/.env.example --puntero setup.sh --puntero setup.bat \
  --puntero start.sh --puntero start.bat --puntero start-all.sh --puntero stop-all.sh \
  --puntero docs/demo.gif --puntero package.json --puntero server/package.json \
  --puntero I18N_USAGE.md --json

PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py fantasma \
  --raiz "$S" --puntero LICENSE --json                      # SIN_OBJETO, RC 2
PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py fantasma \
  --raiz "$S" --puntero LICENSE --ajeno /Users/marlene/platino-labs --json  # AJENO, RC 2
```

## Cierre

- `custodia-audit --self-test` → `RC 0` (`8/8`); `verify_all.py --self-test` →
  `RC 0` (`24/24`).
- `verify_all.py --handoff-check` → **`RC 1`**, `2/10` desfasadas por escrituras
  ajenas: `~/investigacion-espectral-fibracion` y `~/formalizacion-monotile`.
  No se tocan ni se repinan; el journal fija los valores de la corrida de cierre.
- Clon temporal borrado; `git status --short` del toolkit = 0; tag `v0.1.0` en
  `8f945fd9c5cc`; commit y push de este acto en `origin/main`.

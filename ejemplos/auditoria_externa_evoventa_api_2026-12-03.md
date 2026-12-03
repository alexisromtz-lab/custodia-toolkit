# Auditoría externa de `evoventa-api` · solo lectura · Acto 10

Sujeto: `https://github.com/Diamond-Dogs-Devs/evoventa-api.git`
Clon: `git clone --depth 1 --no-tags`, rama `main`, HEAD
`63d66b6c477c288fa7ea717b6bc3583249eb5e1d`, commit `2026-12-03T14:36:26-06:00`
(`Merge pull request #16 from Diamond-Dogs-Devs/feat/add-business-service`), `136`
ficheros, `330 107` bytes. Licencia del fichero `LICENSE`: MIT.

Modo: **solo lectura** sobre un clon aislado en
`/tmp/custodia-acto10-evoventa-38337/repo`, borrado al cerrar el acto. No se
escribió nada dentro del clon. `~/primer` se miró en solo lectura: es un repo de
trabajo (`271977b3ba79`, `284` sucias), no una cola de repos externos, y no se
tocó. `~/platino-labs` no se modificó: se leyó su HEAD/estado y sigue
`b8c71ef76f57`, `25` sucias.

## Sello de perímetro (`ΔA = 0`)

| momento | HEAD | sucias | `h16` (sucias) | `tree16` (136 ficheros) |
|---|---|---|---|---|
| inicio | `63d66b6c477c` | 0 | `e3b0c44298fc1c14` | `c3979a90fa3ccf0e` |
| cierre | `63d66b6c477c` | 0 | `e3b0c44298fc1c14` | `c3979a90fa3ccf0e` |

`h16 = e3b0c44298fc1c14` es el digesto de la huella vacía: el conjunto de rutas
sucias es vacío al inicio y al cierre. `tree16` es un digesto adicional sobre el
árbol completo, `sha256` de `ruta\0sha256(fichero)\n` ordenado por ruta: sirve
para probar que las lecturas no mutaron el clon, no para juzgar su contenido.

## El instrumento, primero

| herramienta | `--self-test` | señal |
|---|---|---|
| `custodia-procedencia` | `RC 0` | digesto de banco |
| `custodia-citas` | `RC 0` | `casos=11 fallos=0` |
| `custodia-deficit` | `RC 0` | `canarios 5/5` |
| `custodia-capacidad` | `RC 0` | `ok:true` |
| `custodia-oraculo` | `RC 0` | `7 filas`, `rojas=[]` |
| `custodia-fantasma` | `RC 0` | `rc_2_con_perdidos` |
| `custodia-censos` | `RC 0` | `split_roto_se_detecta` |
| `custodia-relacional` | `RC 0` | conformidad y exceso |
| `custodia-audit --self-test` | `RC 0` | `subcomandos 8/8` |
| `verify_all.py --self-test` | `RC 0` | `digestos 24/24` |

## Inventario medido

| medida | valor |
|---|---|
| ficheros versionados | 136 |
| bytes | 330 107 |
| TypeScript | 99 (93 en `src/`, 3 en `test/`, 3 en `scripts/`) |
| módulos Nest | 12 (11 de feature + `app.module.ts`) |
| controladores | 11 |
| rutas HTTP declaradas | 45 (`GET` 21, `POST` 10, `PATCH` 7, `DELETE` 7, `PUT` 0) |
| modelos Prisma | 10 |
| migraciones Prisma | 12 |
| esquemas Prisma | 3 |
| variables de entorno exigidas | 9 |

## Citas y punteros

`custodia-citas` sobre `README.md` (1 086 B, 19 líneas):

```
conteo {}  fantasmas []  divergentes []        RC 0
```

No hay ni un token de 40 hex en el único markdown del repo. Un barrido de todo
el árbol encuentra tres coincidencias en `bun.lock`, y las tres son la misma
cadena de versión de dependencia
(`@prisma/engines-version@7.1.1-3.c2990dca591cba766e3b7ef5d9e8a84796e47ab7`),
no citas documentales.

`custodia-fantasma` con los punteros operativos del README:

| pasada | punteros | estrato | `RC` |
|---|---|---|---|
| operativa | `.env.template`, `docker-compose.prod.yml`, `docker-compose.yml`, `test`, `src`, `src/modules/orders/orders.service.ts` | `6/6 INTERIOR` | `0` |
| ejemplo pedagógico | `test/modules/orders/orders.service.test.ts` | `SIN_OBJETO` | `2` |

El único `SIN_OBJETO` es la ruta de ejemplo de la regla de pruebas, no un
inventario que el README prometa que existe. El clon es `--depth 1`: no hay
historia para observar `RESUCITABLE` ni ODB ajeno, así que `AJENO = 0` y
`RESUCITABLE = 0` son límites del clon, no veredictos sobre el proyecto.

## La grieta principal: la regla de pruebas no la cumple el propio repo

El README (línea 19) declara:

> Cada archivo TypeScript modificado en `src/` debe tener una prueba con la misma
> ruta relativa y sufijo `.test.ts` o `.spec.ts`.

Medición estructural sobre los 93 TypeScript de `src/`:

| medida | valor |
|---|---|
| `src/*.ts` | 93 |
| con espejo `test/<misma ruta>.{test,spec}.ts` | **0** |
| ficheros de prueba en `test/` | 3 |
| de esos, que siguen la regla | **0** |
| huérfanos respecto de la regla | 3 (`businesses.service.spec.ts`, `origin-policy.test.ts`, `test-branch.test.ts`) |

Los dos tests que sí apuntan a código de `src/` se saltan un directorio de la
ruta relativa:

| fuente | espejo que exige la regla | test real | falta |
|---|---|---|---|
| `src/modules/businesses/businesses.service.ts` | `test/modules/businesses/businesses.service.spec.ts` | `test/businesses/businesses.service.spec.ts` | `modules/` |
| `src/common/security/origin-policy.ts` | `test/common/security/origin-policy.test.ts` | `test/common/origin-policy.test.ts` | `security/` |

Consecuencia por lectura del selector (`scripts/test-branch.ts`, líneas 55–97):
para un cambio en cualquiera de los 93 fuentes, los candidatos no existen, el
selector lo añade a `missing` y el comando termina con error. El test de
`businesses` existe y prueba el servicio correcto, pero `test:branch` no lo
selecciona por un cambio en ese servicio. **No se ejecutó `bun`** (no está
instalado), así que esto es lectura del selector, no una corrida.

El mismo mapa se ve en los dos runners:

| runner | ficheros que toma | medido |
|---|---|---|
| `jest` (`testRegex: .*\.spec\.ts$`, `package.json:80`) | 1 de 3 | sólo `businesses.service.spec.ts` |
| `bun test` (`bunfig.toml`, `root = "./test"`) | 3 de 3 | por configuración; no ejecutado |

Y `bun run test:e2e` apunta a `test/jest-e2e.json` (`package.json:23`), fichero
que **no existe**: el script queda colgando de un manifiesto que promete un
destino ausente.

## Manifiestos y contratos

| contrato | fuente | medido | veredicto |
|---|---|---|---|
| licencia | `LICENSE` dice MIT; `package.json:7` dice `UNLICENSED` | contradicción | **deriva** |
| entorno | `.env.template` vs 9 claves Joi de `src/config/envs.ts` | 9/9 presentes | conforme |
| imports | 294 especificadores en `src/`, `test/`, `scripts/` | 0 sin resolver (resolución léxica) | conforme |
| alias | 2 imports `@/...`; Jest sólo mapea `^src/` | `jest` no resuelve `@/` si llega a esos ficheros | latente |
| módulos | 11 módulos de feature importados en `AppModule` | 11/11; 0 ids sin importar | conforme |
| rutas | 45 decoradores `@Get/@Post/@Patch/@Delete` | 0 duplicados método+ruta | conforme |
| Prisma | 10 modelos, 12 migraciones, `url = env("DATABASE_URL")` | coherente por lectura | no ejecutado |
| `test:e2e` | `test/jest-e2e.json` | ausente | **destino roto** |
| `prisma.schema` | carpeta `prisma/schema` con 3 `.prisma` | existe; el CLI no se ejecutó | no medido |

El alias `@/` aparece en `src/modules/finance/finance.controller.ts` y en
`src/modules/register/dtos/register-user.dto.ts`. `nest build` lo resolvería por
`tsconfig.paths`; `jest` no, porque su `moduleNameMapper` sólo tiene
`^src/(.*)$`. No hay test que hoy importe esos dos ficheros, así que la grieta
está latente, no activa.

## Despliegue: README, Docker y CI

### Docker de desarrollo

| observación | fuente | medición |
|---|---|---|
| imagen base | `dockerfile:1` | `node:21-alpine3.19` |
| instalación | `dockerfile:8` | `RUN npm install` (copia `bun.lock`, no `package-lock`) |
| comando del contenedor | `docker-compose.yml:11` | `npm run start:dev` |
| script invocado | `package.json:12` | `bun run prisma:docker && nest start --watch` |
| binario `bun` en la imagen | `dockerfile` | **no se instala** (`dev_installs_bun = false`) |

Consecuencia por lectura: el contenedor de desarrollo arranca con `npm`, ejecuta
un script cuya primera orden es `bun`, y la imagen `node:21-alpine3.19` no trae
`bun`. El primer comando falla antes de llegar a `nest`. No se ejecutó Docker
(no está instalado en esta máquina).

Otras dos lecturas del mismo bloque:

- `docker-compose.yml:6` usa `build: .` sin `dockerfile:`. El fichero se llama
  `dockerfile` en minúscula, y el nombre por defecto es `Dockerfile`. En un
  sistema de ficheros sensible a mayúsculas (Linux/CI) el build no encuentra el
  fichero; en macOS puede resolverlo por insensibilidad del volumen. No se
  ejecutó.
- `docker-compose.yml:27` declara `- .:/postgres:/var/lib/postgresql/data`, con
  tres segmentos. La sintaxis corta de volúmenes es `origen:destino[:modo]`; el
  tercer segmento no es un modo válido. Es lectura estática: no se corrió
  `docker compose config`.

Además, el README de desarrollo hace en el paso 3 un build del compose de
**producción** (`docker-compose.prod.yml`, que ejecuta `prisma migrate deploy`
dentro del build) y en el paso 4 un build del compose de **desarrollo**. El
primer build no es el que se usa después y exige una base de datos alcanzable
durante la construcción.

### CI y hooks

| observación | fuente | medición |
|---|---|---|
| job | `.github/workflows/ci.yml` | `build-and-test` |
| pasos | 7: checkout, setup bun, install, prisma generate, migrate, lint, build | **0 pasos de test** |
| `bun test` / `test:branch` en CI | — | no aparecen |
| servicio `nats` | `ci.yml:30-31` | `nats:latest` declarado |
| cliente NATS | `package.json` | no hay dependencia NATS; el cache usa `ioredis` |
| `REDIS_URL` en CI | `ci.yml` | ausente; `envs.ts:32` la exige |
| lint | `package.json:17` + CI | `eslint ... --fix`: corrige en CI en vez de sólo verificar |
| pre-push | `.husky/pre-push:1` | `bun test & bun run build` ( `&`, no `&&` ) |

El `&` del hook lanza las pruebas en segundo plano y deja que el código de
salida del hook sea el de `bun run build`: un fallo de tests no bloquea el push.
El job se llama `build-and-test` pero no corre pruebas; el servicio NATS no tiene
cliente en el código, y Redis —que sí se usa— no está ni como servicio ni como
variable en CI. Todo esto es lectura de los ficheros; no se ejecutó el workflow.

## Superficie y secretos (medido, sin juicio de intención)

| medida | valor |
|---|---|
| controladores | 11 |
| con `@UseGuards` | 7 (`auth`, `clients`, `products`, `inventory`, `users`, `finance`, `orders`) |
| sin `@UseGuards` | 4 (`app`, `businesses`, `cloudinary`, `prospect`) |
| guarda global `APP_GUARD` | 0 |
| `.env` versionados | 0 (sólo `.env.template`) |
| secreto JWT en plantilla | `JWT_SECRET=secretkey123` |
| contraseña de base en plantilla/compose/CI | `123456` |

`cloudinary` expone `DELETE /api/cloudinary?publicId=...` sin guarda; `businesses`
expone CRUD sin guarda; `prospect` es el alta pública. No se juzga si es
intencional: se mide que la superficie destructiva de Cloudinary no tiene
autenticación declarada. El `123456` de `prisma/seeds/index.ts:33` es parte de un
teléfono (`5512345678`), no una credencial; se excluye del conteo.

## Herramientas no aplicables al sujeto

| herramienta | por qué no aplica |
|---|---|
| `custodia-procedencia` | su sujeto es el atlas sellado del toolkit, no un repo ajeno |
| `custodia-deficit` | exige CSV con filas/columnas y conteos `mu`/arcos; el sujeto no los publica |
| `custodia-capacidad` / `custodia-oraculo` | exigen catálogo 2D (`c,w`) y ventana; no hay catálogo |
| `custodia-censos` | exigen certificados de censo (`interior`/`frontera`/`punteros`/`loci`) |
| `custodia-relacional` | exige catálogo de claves numéricas y `eps`; no hay tal catálogo |

## Lo que este dictamen no prueba

- No instala dependencias ni ejecuta `tsc`, `jest`, `bun test`, `nest build`,
  `prisma generate` ni la aplicación. Los conteos de imports, rutas y módulos
  son lecturas léxicas, no type-checking ni ejecución.
- No corre `docker compose config` ni levanta contenedores: Docker no está
  instalado. Las observaciones de Docker son lectura estática y así se etiquetan.
- El clon es `--depth 1`: no hay historia, autores ni ficheros borrados. Por eso
  `fantasma` no puede observar `RESUCITABLE` ni un ODB ajeno.
- No resuelve la licencia ni la titularidad: sólo mide que `LICENSE` dice MIT y
  `package.json` dice `UNLICENSED`.
- `h16` y `tree16` prueban que no se escribió en el clon; no prueban que el
  sujeto sea correcto ni seguro.
- No se tocó `~/platino-labs`, `~/primer`, los árboles concurrentes ni el
  snapshot de `handoff-check`.

## Reproducción

```bash
S=/tmp/custodia-acto10-evoventa-38337/repo
git clone --depth 1 --no-tags \
  https://github.com/Diamond-Dogs-Devs/evoventa-api.git "$S"
git -C "$S" rev-parse HEAD
git -C "$S" status --porcelain -uall | wc -l

cd /Users/marlene/custodia-toolkit
PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py citas \
  --auditar-markdown "$S/README.md" --raiz "$S"
PYTHONDONTWRITEBYTECODE=1 python3 -B custodia_cli.py fantasma \
  --raiz "$S" --puntero .env.template --puntero docker-compose.prod.yml \
  --puntero docker-compose.yml --puntero test --puntero src \
  --puntero src/modules/orders/orders.service.ts --json

# regla de espejo: 0 de 93
PYTHONDONTWRITEBYTECODE=1 python3 -B - "$S" <<'PY'
import sys
from pathlib import Path
S = Path(sys.argv[1])
ok = 0
src = sorted((S / "src").rglob("*.ts"))
for p in src:
    stem = p.relative_to(S / "src").with_suffix("")
    ok += any((S / "test" / f"{stem}{ext}").is_file()
              for ext in (".test.ts", ".spec.ts"))
print(f"{ok}/{len(src)}")
PY
```

## Cierre

- `custodia-audit --self-test` → `RC 0` (`8/8`); `verify_all.py --self-test` →
  `RC 0` (`24/24`).
- `verify_all.py --handoff-check` → **`RC 1`**, `2/10` desfasadas, ambas por
  escrituras ajenas: `~/investigacion-espectral-fibracion`
  (`5e038ff92c6e/0` → `e4d5df4938bd/0`) y `~/formalizacion-monotile`
  (`beb9e3a7808c/0` → `bf54bb87d129/14` en una medición y `6e737c2d6804/0` en
  la siguiente: el árbol se mueve mientras se cierra). No se tocan ni se
  repinan.
- Clon temporal borrado; `git status --short` del toolkit = 0; tag `v0.1.0` en
  `8f945fd9c5cc`; commit y push de este acto en `origin/main`.

# Dictámenes externos · índice de evidencias

Cuatro recibos de auditoría **en solo lectura** sobre repositorios ajenos, todos
del `2026-12-03`, producidos con `custodia-audit`. Cada dictamen es la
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

## Lo que este índice no dice

- No re-mide los sujetos: los conteos son los de cada dictamen, con su fecha y
  su commit.
- No ejecuta código de terceros, no instala dependencias y no corre Docker ni
  CI. Todo lo que los dictámenes afirman es lectura estática, salvo cuando dicen
  explícitamente que corrieron el gate del sujeto.
- No juzga intención ni titularidad: mide objetos, punteros, contratos y
  desfases.
- `verify_all.py --handoff-check` sigue en `RC 1` (`2/10` desfasadas por
  escrituras ajenas). Este índice no repina ese snapshot; los valores de cada
  corrida quedan en `journal/2026-12-03.md`.

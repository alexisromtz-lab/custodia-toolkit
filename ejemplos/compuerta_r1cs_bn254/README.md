# Compuerta de regresión R1CS · BN254

Los cuatro circuitos reales de `auditoria-circuitos-fp` más una cadena afín de
599 restricciones, usados como **cerco de regresión** del motor de ambigüedad
de salida. La compuerta no certifica nada nuevo: solo comprueba que un motor
externo sigue dando los mismos cinco dictámenes y que las forjas que declara
son forjas de verdad.

## Por qué existe

En la versión `98b09d3` del motor, auditar `num2bits3_vulnerable` no devolvía
un dictamen: lanzaba

```
AssertionError: la ambiguedad declarada no produjo un testigo forjado
```

y `less_than3_vulnerable` moría con `PresupuestoAgotado` de Hilbert. Un
circuito que el motor no podía decidir se leía como una caída, no como una
abstención. El hotfix hace tres cosas y esta compuerta las mide:

1. **Vía afín.** Si el residual tiene grado total `<= 1`, la ambigüedad se
   decide por espacio nulo sobre `F_p` (eliminación dispersa exacta), sin
   Gröbner ni Hilbert.
2. **Degradación honesta.** Si no cabe en presupuesto, el dictamen es
   `no_decidido` con `motivo` y RC 3. Nunca un traceback, nunca un 0 falso.
3. **Enrutado en lote.** Un `.sym` desconocido va a la vía general; solo se
   audita una salida explícita (`main.out`/`out`). `main.in` es entrada
   pública, no salida: sin salida explícita el lote degrada a
   `circuito_sin_salida_convencional`.

## Uso

```bash
cd /Users/marlene/custodia-toolkit/ejemplos/compuerta_r1cs_bn254

# texto (el motor debe ser el que lleva el hotfix; `main` de
# ~/auditoria-circuitos-fp ya no lo contiene y da 0/5)
python3 -B compuerta_r1cs_bn254.py --motor RUTA_CON_HOTFIX

# JSON canónico
python3 -B compuerta_r1cs_bn254.py --motor RUTA --json

# fixtures alternativos (se siguen exigiendo los mismos SHA-256)
python3 -B compuerta_r1cs_bn254.py --motor RUTA --fixtures OTRA_CARPETA
```

`--motor` (o `AUDITORIA_FP_RAIZ`) es obligatorio por diseño: el motor es un
frente externo y este repositorio no fija su ruta.

**RC 0** si los cinco casos coinciden; **RC 1** si un fixture cambia de byte,
si el motor devuelve un RC inesperado o si un dictamen discrepa.

## Casos

| caso | `--salida` | dictamen | RC |
|---|---|---|---|
| `num2bits3_vulnerable_bn254` | `2` | `vulnerable_forjable` | 2 |
| `num2bits3_blindado_bn254` | `2` | `seguro_unico` | 0 |
| `less_than3_vulnerable_bn254` | `1` | `vulnerable_forjable` | 2 |
| `less_than3_blindado_bn254` | `1` | `seguro_unico` | 0 |
| `cadena_afin600_bn254` | `1` | `vulnerable_forjable` | 2 |

`num2bits3` no tiene `main.out`: su único cable público es `main.in`, y la
salida observable es un bit privado. Por eso `--salida 2`; con `--salida 1` se
auditaría la entrada, que es libre por diseño y daría un falso positivo.

`cadena_afin600_bn254` es sintética (599 restricciones `x_i * 1 = x_{i+1}`)
solo para medir el escalado: la vía afín la decide sin materializar bases de
Gröbner.

## Qué no se delega al dictamen

Para cada caso forjable la compuerta vuelve a parsear el `.wtns` forjado,
evalúa las restricciones del mismo `.r1cs` y exige:

- el testigo satisface todas las restricciones;
- las variables públicas no cambian;
- el cable de salida cambia;
- un dictamen no forjable **no** escribe `.wtns`.

Si el motor miente sobre su propia forja, la compuerta falla aunque el
`clasificacion` sea el esperado.

Después recorre el lote con `--auditar-lote-r1cs` y exige que los dos
`num2bits3` —que solo publican `main.in`— degraden a `no_decidido` con RC 3 y
motivo `circuito_sin_salida_convencional`, mientras `less_than3_*` y
`cadena_afin600` se auditan de verdad. El lote debe dar `total 5`,
`certificados 1`, `vulnerables 2`, `invalidos 0` y RC 2.

## Fixtures

Quince ficheros en `fixtures/`, sellados por `FIXTURES_SHA256` dentro de la
compuerta. Un byte distinto y la compuerta aborta antes de invocar al motor:

```
FALLO fixture alterado: less_than3_blindado_bn254.wtns (... != ...)
```

## Estado medido (2026-12-09)

- hotfix `hotfix/afin-no_decidido` sobre `98b09d3`: **5/5 casos + lote, RC 0**.
- base `98b09d3`: **0/5 casos, RC 1** (dos `AssertionError`, un
  `PresupuestoAgotado` y los dos blindados sin campo `estado`).

Tiempos de pared observados en esta máquina, solo como referencia: 0,45 s
(`num2bits3_vulnerable`), 0,38 s (`num2bits3_blindado`), 0,47 s
(`less_than3_vulnerable`), 0,66 s (`less_than3_blindado`), ~1,0 s
(`cadena_afin600`). La corrida completa con el lote ronda los 30 s. La
compuerta no mide tiempo: eso sería reloj.

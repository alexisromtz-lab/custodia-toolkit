# Dictamen B2B · Cliente único

**Fecha de emisión:** 2026-12-03

**Veredicto: `NO_APTO`** (rc 1).

**Cliente:** `ace-step-ui` · commit `a1fdf91829ec` · árbol `1d4282212082` · sucias 0 · h16 `e3b0c44298fc1c14`.

Este paquete mide **un solo sujeto** y no contiene rutas, hashes ni
recibos de otros repositorios. `D` mide deriva declarativa, `A` mide
atestación Lean y `K` mide conservación algebraica.

## Aristas

| arista | instrumento | aplica | rc | críticos | no medidos | digesto |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `D` | deriva declarativa | sí | 1 | 5 | 0 | `eb7797ff8d387e75` |
| `A` | atestación Lean | — | 0 | 0 | 0 | `c912da6a301b04bf` |
| `K` | conservación algebraica | — | 0 | 0 | 0 | `669c0e2707abe672` |

- materia medida: 17
- identidad entre aristas: cierra
- críticos: 5 · no medidos: 0

## Frontera

**Sin frontera axiomática declarada.**

## Hallazgos

- D1 SIN_OBJETO · setup.sh:70 → migrate (script no declarado en package.json)
- D2 variable crítica sin declarar · GEMINI_API_KEY
- D2 variable crítica sin declarar · PYTHON_PATH
- D2 variable crítica sin declarar · WHISPER_CMD
- D2 variable crítica sin declarar · WHISPER_PATH

## Verificación independiente

El paquete se verifica sin instalar nada y sin red:

```sh
python3 verificar_recibo_autonomo.py .
python3 verificar_recibo_autonomo.py . --self-test
```

El verificador recalcula el digesto, las leyes de agregación, la
frontera y el manifiesto. El segundo comando muta cada byte de cada
fichero entregado y exige detectar el 100 % de las mutaciones.
Códigos: `0` APTO o APTO_CON_FRONTERA, `1` NO_APTO, `2` INDETERMINADO,
`3` el paquete no cierra.

## Límites

El recibo compone mediciones ya hechas: no vuelve a medir el sujeto ni
prueba que su contenido sea correcto. Certifica que lo declarado y lo
medido no se contradicen en las aristas cubiertas. El sujeto se leyó
en modo estricto de solo lectura.

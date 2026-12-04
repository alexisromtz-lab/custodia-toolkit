# Dictamen B2B · Cliente único

**Fecha de emisión:** 2026-12-03

**Veredicto: `APTO`** (rc 0).

**Cliente:** `agent-browser` · commit `6323df571ffd` · árbol `7fe2d79c7b33` · sucias 0 · h16 `e3b0c44298fc1c14`.

Este paquete mide **un solo sujeto** y no contiene rutas, hashes ni
recibos de otros repositorios. `D` mide deriva declarativa, `A` mide
atestación Lean y `K` mide conservación algebraica.

## Aristas

| arista | instrumento | aplica | rc | críticos | no medidos | digesto |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `D` | deriva declarativa | sí | 0 | 0 | 0 | `c3925a05bc30d1ae` |
| `A` | atestación Lean | — | 0 | 0 | 0 | `b0c04e2c9246fd3d` |
| `K` | conservación algebraica | — | 0 | 0 | 0 | `8e318ef137ccae24` |

- materia medida: 14
- identidad entre aristas: cierra
- críticos: 0 · no medidos: 0

## Frontera

**Sin frontera axiomática declarada.**

## Hallazgos

Sin hallazgos críticos en las aristas medidas.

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

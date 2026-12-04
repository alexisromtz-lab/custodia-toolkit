# Dictamen B2B · Cliente único

**Fecha de emisión:** 2026-12-03

**Veredicto: `APTO_CON_FRONTERA`** (rc 0).

**Cliente:** `formalizacion-monotile` · commit `b5c7718a128f` · árbol `66ec7eed91e0` · sucias 0 · h16 `e3b0c44298fc1c14`.

Este paquete mide **un solo sujeto** y no contiene rutas, hashes ni
recibos de otros repositorios. `D` mide deriva declarativa, `A` mide
atestación Lean y `K` mide conservación algebraica.

## Aristas

| arista | instrumento | aplica | rc | críticos | no medidos | digesto |
| --- | --- | --- | ---: | ---: | ---: | --- |
| `D` | deriva declarativa | sí | 0 | 0 | 0 | `1c2cee9b41b3ccd7` |
| `A` | atestación Lean | sí | 0 | 0 | 0 | `5451db08914e8a8d` |
| `K` | conservación algebraica | — | 0 | 0 | 0 | `7ba74895adb6c2bd` |

- materia medida: 57
- identidad entre aristas: cierra
- críticos: 0 · no medidos: 0

## Frontera

**Frontera axiomática declarada.** El sujeto reconoce deuda Lean
acotada y sellada por él mismo:

- axiomas extra: 1
- sello: `EVIDENCIA_P1_KERNEL.json::FormalizacionMonotile/Hat/P0.lean`
- `sorry`: 0

- `HatP0.patch_disjoint._native.native_decide.ax_1_1`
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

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
| `D` | deriva declarativa | sí | 1 | 5 | 0 | `7104ebe8b2c2be95` |
| `A` | atestación Lean | — | 0 | 0 | 0 | `cd9e3a77c0edd5c8` |
| `K` | conservación algebraica | — | 0 | 0 | 0 | `d8c5fc963ee49bcb` |

- materia medida: 17
- identidad entre aristas: cierra
- críticos: 5 · no medidos: 0

## Frontera

**Sin frontera axiomática declarada.**

## Superficie expuesta

Cada unidad es una obligación declarada por el sujeto. `sostenida` es
la parte que sus propios artefactos respaldan; `ΔG` es la distancia
entre lo declarado y lo sostenido. Cuenta como frontera el contexto
externo (D1), la lectura de entorno no declarada (D2), la tabla no
conforme (D3), el módulo o artefacto no conforme (A) y la ley no
conforme o no aplicada (K). `ΔG` mide superficie, no gravedad: un
sujeto `APTO` puede tener frontera sin tener fallos.

| arista | declarada | sostenida | ΔG |
| --- | ---: | ---: | ---: |
| D1 · referencias | 17 | 16 | 1 |
| D2 · lecturas de entorno | 25 | 20 | 5 |
| D3 · tablas de manifiesto | 0 | 0 | 0 |
| A · módulos/artefactos | 0 | 0 | 0 |
| K · leyes de conservación | 0 | 0 | 0 |

- **declarada:** 42 · **sostenida:** 36 · **brecha ΔG:** 6
- **cobertura:** 6/7 · **escala:** M
- **frontera axiomática declarada:** 0 axioma(s)
- escala: `S` < 32 unidades · `M` 32–127 · `L` ≥ 128

## Remediación

Desglose exacto de `ΔG` en cubos enteros, con una remediación por
unidad ubicada en una ruta relativa del sujeto:

| categoría | unidades |
| --- | ---: |
| `D1:SIN_OBJETO` | 1 |
| `D2:CRITICA` | 5 |

**Remediaciones ordenadas (6):**

| ubicación | regla | acción sugerida |
| --- | --- | --- |
| `server/src/routes/referenceTrack.ts:42` | `D2:CRITICA` | declarar la variable en una plantilla o documentarla |
| `server/src/routes/referenceTrack.ts:43` | `D2:CRITICA` | declarar la variable en una plantilla o documentarla |
| `server/src/services/acestep.ts:44` | `D2:CRITICA` | declarar la variable en una plantilla o documentarla |
| `server/src/services/acestep.ts:45` | `D2:CRITICA` | declarar la variable en una plantilla o documentarla |
| `setup.sh:70` | `D1:SIN_OBJETO` | crear el objetivo declarado o corregir su ruta |
| `vite.config.ts:40` | `D2:CRITICA` | declarar la variable en una plantilla o documentarla |

## Acoplamiento documentación-código

κ(A, B) = ΔG(A ∪ B) − ΔG(A) − ΔG(B), con A = `*.md` y B = resto.

- ΔG unión: 6
- ΔG documentación: 4 (3 ficheros)
- ΔG resto: 6 (208 ficheros)
- **κ = -4** · obligaciones que cruzan: 4

κ negativo significa que separar el sujeto rompe obligaciones que la
unión sí sostiene: son las referencias que cruzan la frontera. κ = 0
indica que cada parte se sostiene por separado.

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

## Integración continua

Con los scripts de este toolkit copiados en `herramientas/` (el
empaquetador y sus plantillas), el mismo paquete se puede emitir y
verificar en GitHub Actions. El SARIF anota la línea exacta de cada
divergencia declarativa y el verificador devuelve `RC 1` cuando el
sujeto es `NO_APTO`, de modo que el job falla y bloquea la carga del
catálogo:

```yaml
name: custodia
on: [push, pull_request]
jobs:
  custodia:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Emitir paquete y SARIF
        run: >
          python3 -B herramientas/empaquetar_auditoria_b2b.py
          --sujeto-unico . --salida-dir custodia
          --sarif custodia.sarif --fecha 2026-12-03
      - name: Verificar recibo
        run: python3 -B custodia/verificar_recibo_autonomo.py custodia/
      - name: Publicar SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: custodia.sarif
```

## Límites

El recibo compone mediciones ya hechas: no vuelve a medir el sujeto ni
prueba que su contenido sea correcto. Certifica que lo declarado y lo
medido no se contradicen en las aristas cubiertas. El sujeto se leyó
en modo estricto de solo lectura.

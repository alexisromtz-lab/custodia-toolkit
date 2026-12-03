# Dictamen B2B · Cartera de Custodia

**Fecha de emisión:** 2026-12-03

**Veredicto de la cartera: `NO_APTO`** (rc 1). 5 APTO · 2 NO_APTO · 1 INDETERMINADO.

Cada sujeto se mide con tres instrumentos independientes: `D` mide
deriva declarativa (scripts, entorno, anclas), `A` mide atestación Lean
y `K` mide conservación algebraica. Una arista que el sujeto no declara
se marca `—` y queda fuera de alcance: no se suspende a quien no
presentó ese examen. `NO_APTO` exige una divergencia medida;
`INDETERMINADO` es la negativa a aprobar sin medir.

**Alcance declarado.** Cartera de ocho sujetos: tres repositorios externos (ace-step-ui, agent-browser, free-claude-code), cuatro repositorios de investigación (espectral, cifrado, exact-lattice, monotile) y el repositorio de especificación protocol-core. Medición de solo lectura sobre el árbol de trabajo; los sujetos con cambios sin commitear se señalan en su ficha y su h16 fija el estado exacto medido.

## Cartera

| sujeto | commit | sucias | aristas (rc) | dictamen |
| --- | --- | ---: | --- | --- |
| `ace-step-ui` | `a1fdf91829ec` | 0 | D=1 · A=— · K=— | **NO_APTO** |
| `agent-browser` | `6323df571ffd` | 0 | D=0 · A=— · K=— | **APTO** |
| `exact-lattice-quantiles` | `b2ce6985e7a2` | 1 | D=2 · A=— · K=2 | **INDETERMINADO** |
| `formalizacion-monotile` | `79e0592909f4` | 1 | D=0 · A=1 · K=— | **NO_APTO** |
| `free-claude-code` | `e2fa4b66d944` | 0 | D=0 · A=— · K=— | **APTO** |
| `investigacion-cifrado-grados-libertad` | `768c5c5bfb5b` | 0 | D=0 · A=— · K=0 | **APTO** |
| `investigacion-espectral-fibracion` | `019cbe71611a` | 3 | D=0 · A=— · K=0 | **APTO** |
| `protocol-core` | `930259e3eb53` | 0 | D=0 · A=— · K=— | **APTO** |

## `ace-step-ui`

- raíz: `/Users/marlene/primer/ace-step-ui`
- commit `a1fdf91829ec6f7b98844f80e323529cd155dbf2` · árbol `1d4282212082f12726c19d0ec7cbca0df96900f9`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `17`
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 1 · críticos 5 · no medidos 0 · digesto `eb7797ff8d387e75`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `NO_APTO`** (rc 1)

**Hallazgos**

- D1 SIN_OBJETO · setup.sh:70 → migrate (script no declarado en package.json)
- D2 variable crítica sin declarar · GEMINI_API_KEY
- D2 variable crítica sin declarar · PYTHON_PATH
- D2 variable crítica sin declarar · WHISPER_CMD
- D2 variable crítica sin declarar · WHISPER_PATH

## `agent-browser`

- raíz: `/Users/marlene/agent-browser`
- commit `6323df571ffd17d14e60ec19fcb56cc1caf498ab` · árbol `7fe2d79c7b33424cf6de807d9aad34a168fa3eea`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `14`
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `c3925a05bc30d1ae`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## `exact-lattice-quantiles`

- raíz: `/Users/marlene/exact-lattice-quantiles`
- commit `b2ce6985e7a235400b49b36a0df7f9b0b1650d5f` · árbol `106ef506da060f305bae3837e77bfdce28ae0f44`
- sucias `1` · h16 `a83f20fbea1a9fde` · materia `97`
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 2 · críticos 0 · no medidos 7 · digesto `43ee6ea4b56ce970`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 2 · críticos 0 · no medidos 1 · digesto `37b32fa934b1b115`
- **dictamen: `INDETERMINADO`** (rc 2)

**Hallazgos**

- K NO_MEDIDO · K4 alcance · src/exact_lattice_quantiles/manifests/acta_margen_secciones_20261125.json

## `formalizacion-monotile`

- raíz: `/Users/marlene/formalizacion-monotile`
- commit `79e0592909f4543070de17a0c55e981a81a55f2b` · árbol `66ec7eed91e0c282c147e6589bf0172240d10b8a`
- sucias `1` · h16 `c0436adaf886ef0f` · materia `57`
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `781f7d642d99d287`
- **A** atestación Lean: rc 1 · críticos 1 · no medidos 0 · digesto `bc722e678ff2e520`
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `NO_APTO`** (rc 1)

**Hallazgos**

- A axioma prohibido · {'modulo': 'FormalizacionMonotile/Hat/P0.lean', 'teorema': 'HatP0.patch_disjoint', 'axiomas': ['HatP0.patch_disjoint._native.native_decide.ax_1_1'], 'motivo': 'NATIVE_DECIDE_AX'}

## `free-claude-code`

- raíz: `/Users/marlene/free-claude-code`
- commit `e2fa4b66d9449a5cd18699a24bb7e8efe790921f` · árbol `29d16328297d88923b5401f42c886bf6dce8328c`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `12`
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `1ee06f1244821272`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## `investigacion-cifrado-grados-libertad`

- raíz: `/Users/marlene/investigacion-cifrado-grados-libertad`
- commit `768c5c5bfb5b3c58474954c01366a4d5f1bb567b` · árbol `7d8903fa45a639c36eb4b532327a58f131d3cb4a`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `11`
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `921cb08078f5f8ee`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `ec008d99904e2bcf`
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## `investigacion-espectral-fibracion`

- raíz: `/Users/marlene/investigacion-espectral-fibracion`
- commit `019cbe71611a68ace8ef59df5c2ea8963d25ba8a` · árbol `4de36344a46abc8aa7f24699a1f832bb47e355d1`
- sucias `3` · h16 `1b9b8482f82a275d` · materia `177`
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `664d6c985c5f4efc`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `526d64c558bfc368`
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## `protocol-core`

- raíz: `/Users/marlene/protocol-core`
- commit `930259e3eb53aabdc7318961ad9270ff938c748f` · árbol `01345ae57373744cc862c73756d4f1317dc9e293`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `40`
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `2ab22185ca100f70`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## Composición de la cartera

- esquema `recibo-compuesto-cartera-v1` · formato `recibo-dag/1` · nodo `cartera`
- conservado: `false` · sostiene: `false` · veredicto: `divergente`
- ramas: 8 · no soportadas: 3
- digesto del recibo unificado: `ea9ad6365dabe93458f3b13ad0e2e998da49c4ea735855447f8d98e7f6714f75`
- digesto del recibo compuesto: `f57bc2b5e46db31d29b87d90af44257e1128e6576a89b0140acaef56fabcbcee`

## Verificación independiente

El paquete se verifica sin instalar nada y sin red:

```sh
python3 verificar_recibo_autonomo.py .
python3 verificar_recibo_autonomo.py . --self-test
```

El verificador recalcula todos los digestos, las leyes de agregación,
la conservación de la composición y el manifiesto. El segundo comando
muta cada byte de cada fichero entregado y exige que toda mutación sea
detectada. Códigos: `0` APTO, `1` NO_APTO, `2` INDETERMINADO, `3` el
paquete no cierra.

## Límites

El paquete compone recibos ya medidos: no vuelve a medir los sujetos ni
prueba que su contenido sea correcto. Certifica que lo declarado y lo
medido no se contradicen en las aristas cubiertas y nombra las que
quedaron fuera. Los sujetos externos se leyeron en modo estricto de
solo lectura.

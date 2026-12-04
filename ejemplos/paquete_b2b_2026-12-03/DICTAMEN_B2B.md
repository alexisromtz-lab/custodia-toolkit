# Dictamen B2B · Cartera de Custodia

**Fecha de emisión:** 2026-12-03

**Veredicto de la cartera: `NO_APTO`** (rc 1). 5 APTO · 2 NO_APTO · 1 INDETERMINADO.

Cada sujeto se mide con tres instrumentos independientes: `D` mide
deriva declarativa (scripts, entorno, anclas), `A` mide atestación Lean
y `K` mide conservación algebraica. Una arista que el sujeto no declara
se marca `—` y queda fuera de alcance: no se suspende a quien no
presentó ese examen. `NO_APTO` exige una divergencia medida;
`INDETERMINADO` es la negativa a aprobar sin medir.

## Cartera

| sujeto | commit | sucias | aristas (rc) | dictamen |
| --- | --- | ---: | --- | --- |
| `ace-step-ui` | `a1fdf91829ec` | 0 | D=1 · A=— · K=— | **NO_APTO** |
| `agent-browser` | `6323df571ffd` | 0 | D=0 · A=— · K=— | **APTO** |
| `exact-lattice-quantiles` | `bd7639dd093b` | 8 | D=2 · A=— · K=2 | **INDETERMINADO** |
| `formalizacion-monotile` | `8d36465de411` | 3 | D=0 · A=1 · K=— | **NO_APTO** |
| `free-claude-code` | `e2fa4b66d944` | 0 | D=0 · A=— · K=— | **APTO** |
| `investigacion-cifrado-grados-libertad` | `768c5c5bfb5b` | 0 | D=0 · A=— · K=0 | **APTO** |
| `investigacion-espectral-fibracion` | `019cbe71611a` | 10 | D=0 · A=— · K=0 | **APTO** |
| `protocol-core` | `59102e4a6423` | 0 | D=0 · A=— · K=— | **APTO** |

## `ace-step-ui`

- raíz: `/Users/marlene/primer/ace-step-ui`
- commit `a1fdf91829ec6f7b98844f80e323529cd155dbf2` · árbol `1d4282212082f12726c19d0ec7cbca0df96900f9`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `17`
- superficie: declarada 42 · sostenida 36 · ΔG 6 · cobertura 6/7 · escala M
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
- superficie: declarada 43 · sostenida 43 · ΔG 0 · cobertura 1/1 · escala M
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `c3925a05bc30d1ae`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## `exact-lattice-quantiles`

- raíz: `/Users/marlene/exact-lattice-quantiles`
- commit `bd7639dd093bb8766a2521392aa1d0714da59dc2` · árbol `d0f2d0bc24a74d86af9feb16890e433d47e90569`
- sucias `8` · h16 `40a6902501ba918e` · materia `97`
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- superficie: declarada 97 · sostenida 96 · ΔG 1 · cobertura 96/97 · escala M
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 2 · críticos 0 · no medidos 7 · digesto `ccc66830228dba74`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 2 · críticos 0 · no medidos 1 · digesto `abd8a8df37281be4`
- **dictamen: `INDETERMINADO`** (rc 2)

**Hallazgos**

- K NO_MEDIDO · K4 alcance · src/exact_lattice_quantiles/manifests/acta_margen_secciones_20261125.json

## `formalizacion-monotile`

- raíz: `/Users/marlene/formalizacion-monotile`
- commit `8d36465de41147ca380cbfd08fb325c539f9283f` · árbol `45e7be0f90eefb094adaec3008948cb4e89b3d6d`
- sucias `3` · h16 `e7b265a4b11b7862` · materia `59`
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- superficie: declarada 59 · sostenida 57 · ΔG 2 · cobertura 57/59 · escala M · frontera declarada 1
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `872c2cc1ffd76ec3`
- **A** atestación Lean: rc 1 · críticos 2 · no medidos 0 · digesto `b6e66ca1d1768bbb`
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `NO_APTO`** (rc 1)

**Hallazgos**

- A módulo con deriva · {'modulo': 'FormalizacionMonotile/Geometria/SeparacionZ2.lean', 'campos': ['bytes 19006->20980', 'lineas 452->497', 'sha256_16 da21f3c0d73ddb02->da92f3244818148c']}
- A artefacto con deriva · {'artefacto': 'FormalizacionMonotile/Geometria/SeparacionZ2.lean', 'campos': ['bytes 19006->20980', 'lineas 452->497', 'sha256 da21f3c0d73ddb02fb47739fed5ef7980975e51eae67092460da5022c928e85f->da92f3244818148cef932a4dae0465f00e0fe47b32bcfea69c59fb6b70296956']}

## `free-claude-code`

- raíz: `/Users/marlene/free-claude-code`
- commit `e2fa4b66d9449a5cd18699a24bb7e8efe790921f` · árbol `29d16328297d88923b5401f42c886bf6dce8328c`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `12`
- superficie: declarada 33 · sostenida 33 · ΔG 0 · cobertura 1/1 · escala M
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
- superficie: declarada 11 · sostenida 10 · ΔG 1 · cobertura 10/11 · escala S
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `921cb08078f5f8ee`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `ec008d99904e2bcf`
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## `investigacion-espectral-fibracion`

- raíz: `/Users/marlene/investigacion-espectral-fibracion`
- commit `019cbe71611a68ace8ef59df5c2ea8963d25ba8a` · árbol `4de36344a46abc8aa7f24699a1f832bb47e355d1`
- sucias `10` · h16 `2c6cb9162cc0cb26` · materia `177`
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- superficie: declarada 177 · sostenida 147 · ΔG 30 · cobertura 49/59 · escala L
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `01867e6448be369f`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `c70328c81d54f7eb`
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## `protocol-core`

- raíz: `/Users/marlene/protocol-core`
- commit `59102e4a64233546fa635d72c779c2f34266a85d` · árbol `e1ad22bfd8955f03756fbdf82c55b244cb8120ed`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `40`
- superficie: declarada 41 · sostenida 36 · ΔG 5 · cobertura 36/41 · escala M
- identidad: cierra (0 discrepancia(s))
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `6dafde6f5ce888a5`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `APTO`** (rc 0)

Sin hallazgos críticos en las aristas medidas.

## Composición de la cartera

- esquema `recibo-compuesto-cartera-v1` · formato `recibo-dag/1` · nodo `cartera`
- conservado: `false` · sostiene: `false` · veredicto: `divergente`
- ramas: 8 · no soportadas: 3
- digesto del recibo unificado: `ec2e0c48912e41c5948be6057fecf751bf985535e656237434d2f49514bcecca`
- digesto del recibo compuesto: `58b900ce6023ffd41d3438a9809083b3af9a8970b304404ae74fe1ed3a7c7c96`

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

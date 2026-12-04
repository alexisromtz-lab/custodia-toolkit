# Dictamen · Recibo Unificado de Custodia

**Veredicto global: `NO_APTO`** (rc 1). 2 APTO · 0 APTO_CON_FRONTERA · 1 NO_APTO · 1 INDETERMINADO.

Tres instrumentos independientes sobre el mismo árbol. `D` mide deriva
declarativa, `A` mide atestación Lean, `K` mide conservación algebraica.
Cada arista conserva su `rc`; el veredicto es la agregación, no un promedio.
Una arista que el sujeto no declara se marca `—` (fuera de alcance), no
como fallo: no se puede suspender a quien no presentó ese examen.

**Alcance declarado.** Foto re-emitida en el Acto 17: los cuatro sujetos se midieron en el estado que declaran sus campos commit/sucias/h16.

| sujeto | commit | sucias | aristas (rc) | dictamen |
| --- | --- | ---: | --- | --- |
| `investigacion-espectral-fibracion` | `93b613827230` | 0 | D=0 · A=— · K=0 | APTO |
| `investigacion-cifrado-grados-libertad` | `768c5c5bfb5b` | 0 | D=0 · A=— · K=0 | APTO |
| `exact-lattice-quantiles` | `bd7639dd093b` | 9 | D=2 · A=— · K=2 | INDETERMINADO |
| `formalizacion-monotile` | `8d36465de411` | 15 | D=0 · A=1 · K=— | NO_APTO |

## `investigacion-espectral-fibracion`

- raíz: `/Users/marlene/investigacion-espectral-fibracion`
- commit `93b6138272309c55a5967daba18fb9bedeae7a3b` · árbol `d512aeb4a7bc24fd144db82bc923f8a048fc5989`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `187` unidad(es) heterogénea(s)
- versionados: D=68 K=68
- superficie: declarada 187 · sostenida 156 · ΔG 31 · cobertura 156/187 · escala L
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `8955bb7d9cf73f3d`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `26557f8c7d43712d`
- **dictamen: `APTO`** (rc 0)

## `investigacion-cifrado-grados-libertad`

- raíz: `/Users/marlene/investigacion-cifrado-grados-libertad`
- commit `768c5c5bfb5b3c58474954c01366a4d5f1bb567b` · árbol `7d8903fa45a639c36eb4b532327a58f131d3cb4a`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `11` unidad(es) heterogénea(s)
- versionados: D=6 K=6
- superficie: declarada 11 · sostenida 10 · ΔG 1 · cobertura 10/11 · escala S
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `921cb08078f5f8ee`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `ec008d99904e2bcf`
- **dictamen: `APTO`** (rc 0)

## `exact-lattice-quantiles`

- raíz: `/Users/marlene/exact-lattice-quantiles`
- commit `bd7639dd093bb8766a2521392aa1d0714da59dc2` · árbol `d0f2d0bc24a74d86af9feb16890e433d47e90569`
- sucias `9` · h16 `d85ebbf1139a1d9a` · materia `97` unidad(es) heterogénea(s)
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- versionados: D=55 K=55
- superficie: declarada 97 · sostenida 96 · ΔG 1 · cobertura 96/97 · escala M
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 2 · críticos 0 · no medidos 7 · digesto `f3fb41ee809e10ee`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 2 · críticos 0 · no medidos 1 · digesto `850ec6fc0b0aa71b`
- **dictamen: `INDETERMINADO`** (rc 2)

## `formalizacion-monotile`

- raíz: `/Users/marlene/formalizacion-monotile`
- commit `8d36465de41147ca380cbfd08fb325c539f9283f` · árbol `45e7be0f90eefb094adaec3008948cb4e89b3d6d`
- sucias `15` · h16 `1a7be9487c06dcd6` · materia `59` unidad(es) heterogénea(s)
- **el sujeto tiene cambios sin commitear**: la medición es del árbol de trabajo, no del commit
- versionados: D=58 K=58
- superficie: declarada 59 · sostenida 55 · ΔG 4 · cobertura 55/59 · escala M · frontera declarada 1
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `bad91f008ae14fcd`
- **A** atestación Lean: rc 1 · críticos 4 · no medidos 0 · digesto `7be826c043b4e4b6`
- **K** conservación algebraica: fuera de alcance — el sujeto no declara certificado reconocible (espectral, acta o manifiesto)
- **dictamen: `NO_APTO`** (rc 1)

## Lectura del veredicto

`APTO` exige que las tres aristas hayan medido y que la identidad del
sujeto cierre en commit, árbol, sucias y `h16`. `NO_APTO` señala una
divergencia medida. `INDETERMINADO` es la negativa a aprobar sin medir:
alguna arista declaró algo que no pudo contrastar, o el árbol cambió
durante la medición. Este recibo no certifica corrección matemática:
certifica que lo declarado y lo medido no se contradicen en las aristas
cubiertas, y nombra las que quedaron fuera.

Digesto del recibo unificado: `731c921b91fce8ffc07f807b64f3b1bb0a62ef435b29cdeb75aca5c579ac03db`


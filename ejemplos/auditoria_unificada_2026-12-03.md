# Dictamen · Recibo Unificado de Custodia

**Veredicto global: `NO_APTO`** (rc 1). 2 APTO · 1 NO_APTO · 1 INDETERMINADO.

Tres instrumentos independientes sobre el mismo árbol. `D` mide deriva
declarativa, `A` mide atestación Lean, `K` mide conservación algebraica.
Cada arista conserva su `rc`; el veredicto es la agregación, no un promedio.
Una arista que el sujeto no declara se marca `—` (fuera de alcance), no
como fallo: no se puede suspender a quien no presentó ese examen.

**Alcance declarado.** Cuatro sujetos. `formalizacion-monotile` avanzó durante el acto de `1986fcac13b2` a `20dd009dbc93`, donde la evidencia ya cierra 32/32 pero subsiste un axioma `native_decide` en `HatP0.patch_disjoint`: de ahí el `NO_APTO` global. `exact-lattice-quantiles` queda `INDETERMINADO` porque el acta que cita no está en su propio ODB. Las aristas que un sujeto no declara se marcan `—` y no cuentan como fallo.

| sujeto | commit | sucias | aristas (rc) | dictamen |
| --- | --- | ---: | --- | --- |
| `investigacion-espectral-fibracion` | `019cbe71611a` | 0 | D=0 · A=— · K=0 | APTO |
| `investigacion-cifrado-grados-libertad` | `768c5c5bfb5b` | 0 | D=0 · A=— · K=0 | APTO |
| `exact-lattice-quantiles` | `b2ce6985e7a2` | 0 | D=2 · A=— · K=2 | INDETERMINADO |
| `formalizacion-monotile` | `20dd009dbc93` | 0 | D=0 · A=1 · K=— | NO_APTO |

## `investigacion-espectral-fibracion`

- raíz: `/Users/marlene/investigacion-espectral-fibracion`
- commit `019cbe71611a68ace8ef59df5c2ea8963d25ba8a` · árbol `4de36344a46abc8aa7f24699a1f832bb47e355d1`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `177` unidad(es) heterogénea(s)
- versionados: D=58 K=58
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `156c081987d3ae0f`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `e0e7e02717d37878`
- **dictamen: `APTO`** (rc 0)

## `investigacion-cifrado-grados-libertad`

- raíz: `/Users/marlene/investigacion-cifrado-grados-libertad`
- commit `768c5c5bfb5b3c58474954c01366a4d5f1bb567b` · árbol `7d8903fa45a639c36eb4b532327a58f131d3cb4a`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `11` unidad(es) heterogénea(s)
- versionados: D=6 K=6
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `921cb08078f5f8ee`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 0 · críticos 0 · no medidos 0 · digesto `ec008d99904e2bcf`
- **dictamen: `APTO`** (rc 0)

## `exact-lattice-quantiles`

- raíz: `/Users/marlene/exact-lattice-quantiles`
- commit `b2ce6985e7a235400b49b36a0df7f9b0b1650d5f` · árbol `106ef506da060f305bae3837e77bfdce28ae0f44`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `97` unidad(es) heterogénea(s)
- versionados: D=49 K=49
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 2 · críticos 0 · no medidos 7 · digesto `a1917460bca6de91`
- **A** atestación Lean: fuera de alcance — el sujeto no declara INDICE_PROGRESIVO.json ni EVIDENCIA_ESTADO.json
- **K** conservación algebraica: rc 2 · críticos 0 · no medidos 1 · digesto `3590e95cefd435fe`
- **dictamen: `INDETERMINADO`** (rc 2)

## `formalizacion-monotile`

- raíz: `/Users/marlene/formalizacion-monotile`
- commit `20dd009dbc932a3ee96b4deb0abab89cc1b27b75` · árbol `00eddd5366a9918817542c377c1522c91b0b5549`
- sucias `0` · h16 `e3b0c44298fc1c14` · materia `55` unidad(es) heterogénea(s)
- versionados: D=50 K=50
- identidad del sujeto: cierra (0 discrepancias)
- **D** deriva declarativa: rc 0 · críticos 0 · no medidos 0 · digesto `34f14adf029d8bb0`
- **A** atestación Lean: rc 1 · críticos 1 · no medidos 0 · digesto `f5fd87b55fe57078`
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

Digesto del recibo unificado: `30ae0d3a6c0846022512a670f53c087c388faaf1dc0952b11115bc0fab545007`


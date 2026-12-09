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
| `D` | deriva declarativa | sí | 1 | 5 | 0 | `0ee0325476edca5e` |
| `A` | atestación Lean | — | 0 | 0 | 0 | `128076b0f8ebc839` |
| `K` | conservación algebraica | — | 0 | 0 | 0 | `2e6651edc7013cad` |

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

## Acoplamiento k-ario (Möbius)

ΔG(unión) = Σ_i m_i + Σ_{i<j} κ_ij + Σ_{|S|≥3} m_S, con `m_S` el
coeficiente de Möbius de orden `|S|` sobre las clases disjuntas
`cli_ejemplos`, `documentacion`, `nucleo`, `pruebas`. Los términos de orden ≥ 3 son
sinergia: obligaciones que sólo aparecen con tres o más clases juntas.

- ΔG unión: 6
- κ total (orden ≥ 2): -4
- sinergia de orden superior (orden ≥ 3): 0
- identidad de Möbius: cierra (6 = 6)

| par | ΔG unión | ΔG a | ΔG b | κ |
| --- | ---: | ---: | ---: | ---: |
| `cli_ejemplos` · `documentacion` | 4 | 0 | 4 | 0 |
| `cli_ejemplos` · `nucleo` | 6 | 0 | 6 | 0 |
| `cli_ejemplos` · `pruebas` | 0 | 0 | 0 | 0 |
| `documentacion` · `nucleo` | 6 | 4 | 6 | -4 |
| `documentacion` · `pruebas` | 4 | 4 | 0 | 0 |
| `nucleo` · `pruebas` | 6 | 6 | 0 | 0 |

### Reparto de Shapley del déficit

`φ_i` es la contribución marginal media de la capa `i` al déficit:
lo que ΔG baja (o sube) cuando esa capa entra en la unión. Una capa
con `φ_i < 0` sostiene más de lo que declara; una con `φ_i > 0` es
donde el déficit se concentra. `Σ φ_i = ΔG(unión)` por eficiencia, y
`φ_i = Σ_{S ∋ i} m(S)/|S|` por la identidad de Möbius.

| clase | φ_i |
| --- | ---: |
| `cli_ejemplos` | 0/1 |
| `documentacion` | 2/1 |
| `nucleo` | 4/1 |
| `pruebas` | 0/1 |

- suma: 6/1 = ΔG unión (6) · cierra
- identidad de Möbius: sí

### Núcleo del juego de déficit

Un reparto es estable si ninguna coalición queda gravada por encima
del déficit que genera por sí sola: `φ(S) ≤ ΔG(S)`. El exceso
máximo mide la violación; `≤ 0` significa que `φ` está en el núcleo.

- exceso máximo: 0/1 (testigo `∅`)
- pertenece al núcleo: sí

### Submodularidad

`δ = max c(A∪B) + c(A∩B) − c(A) − c(B)`. `δ ≤ 0` equivale a
submodularidad y garantiza que el reparto de Shapley es estable;
`δ > 0` prueba que la auditoría por pares no explica el déficit.

- δ: 0 · δ₂: 0 · submodular: sí
- testigo de δ: `∅` vs `∅`
- testigo de δ₂: `∅` con `cli_ejemplos` y `documentacion`

### Nucleolo del juego de déficit

El nucleolo `ν` es el centro lexicográfico de los excesos: minimiza
primero el exceso de la coalición peor tratada, luego el de la
segunda, y así hasta quedar fijado (peeling de Maschler–Peleg).
`ε*` es el mínimo del exceso máximo; `ε* ≤ 0` equivale a núcleo no
vacío y entonces `ν` pertenece al núcleo.

- ε* (least core): 0/1
- suma: 6/1 = ΔG unión (6) · cierra
- rondas de peeling: 2

| clase | ν_i |
| --- | ---: |
| `cli_ejemplos` | 0/1 |
| `documentacion` | 2/1 |
| `nucleo` | 4/1 |
| `pruebas` | 0/1 |
- nivel 0/1: `cli_ejemplos` · `pruebas` · `cli_ejemplos+pruebas` · `documentacion+nucleo` · `cli_ejemplos+documentacion+nucleo` · `documentacion+nucleo+pruebas`
- nivel -2/1: `documentacion` · `nucleo` · `cli_ejemplos+documentacion` · `cli_ejemplos+nucleo` · `documentacion+pruebas` · `nucleo+pruebas` · `cli_ejemplos+documentacion+pruebas` · `cli_ejemplos+nucleo+pruebas`

- Kohlberg: verificado en 2 niveles de exceso
- divergencia con Shapley ‖φ−ν‖₁: 0/1 (no negativa)

### Nucleolo por Simplex exacto

El mismo nucleolo se resuelve por Simplex primal-dual exacto: la
cascada de Kohlberg congela cada nivel y el certificado dual
balanceado prueba optimalidad sin `float`.

- ε* por Simplex: 0/1
- certificado dual: balanceado · cobertura 1/2 · 2 pesos positivos
- grados de libertad: 0 (único) · pivotes 19
- verificado: sí

### Vértices del least core

`C_ε(c) = {x : x(N)=c(N), x(S)−c(S) ≤ ε}`. Todo vértice es la
intersección exacta de la eficiencia con `n−1` coaliciones propias
activas; se enumeran, se descartan los sistemas singulares y se
deduplican. Cada vértice publicado alcanza `ε*` como exceso máximo.

- método: `interseccion-hiperplanos-v1`
- ε*: 0/1 · vértices: 2
- todos eficientes: sí

| vértice | `cli_ejemplos` | `documentacion` | `nucleo` | `pruebas` |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 0/1 | 4/1 | 2/1 | 0/1 |
| 2 | 0/1 | 0/1 | 6/1 | 0/1 |

### Intervalos del núcleo

Cada coordenada se mueve entre su mínimo y su máximo sobre los
vértices exactos. El nucleolo pertenece a todos los intervalos.

| clase | mínimo | máximo | amplitud | contiene ν |
| --- | ---: | ---: | ---: | --- |
| `cli_ejemplos` | 0/1 | 0/1 | 0/1 | sí |
| `documentacion` | 0/1 | 4/1 | 4/1 | sí |
| `nucleo` | 2/1 | 6/1 | 4/1 | sí |
| `pruebas` | 0/1 | 0/1 | 0/1 | sí |

### Valor τ de Tijs

`M_i = c(N) − c(N\{i})`, `m_i = max_{S∋i}(c(S) − Σ_{j∈S\{i}} M_j)`
y `τ = m + λ(M−m)` con `λ = (c(N) − Σm)/(ΣM − Σm)`. Solo se
declara definido si τ es eficiente y `λ ∈ [0,1]`; fuera de ese
caso se publican `M`, `m` y `λ`, sin afirmar coincidencia con ν.

- definido: sí · eficiente: sí · λ: 3/4
- suma superior: 2/1 · suma inferior: 18/1

| clase | M_i | m_i | τ_i |
| --- | ---: | ---: | ---: |
| `cli_ejemplos` | 0/1 | 4/1 | 1/1 |
| `documentacion` | 0/1 | 4/1 | 1/1 |
| `nucleo` | 2/1 | 6/1 | 3/1 |
| `pruebas` | 0/1 | 4/1 | 1/1 |

### Métricas del cuerpo

Geometría afín exacta sobre los vértices. El baricentro es la media
aritmética; el centro del cuerpo, el centroide por triangulación en
la dimensión afín `d ≤ 3`. El volumen se publica en la carta
canónica y su cuadrado euclídeo es siempre racional; la raíz solo
se escribe cuando es racional.

- método: `geometria-afin-v1` · dimensión afín: 1 · carta: `(1)`
- ancho total ℓ1: 8/1 · amplitud máxima: 4/1

| clase | baricentro | centro | amplitud |
| --- | ---: | ---: | ---: |
| `cli_ejemplos` | 0/1 | 0/1 | 0/1 |
| `documentacion` | 2/1 | 2/1 | 4/1 |
| `nucleo` | 4/1 | 4/1 | 4/1 |
| `pruebas` | 0/1 | 0/1 | 0/1 |
- volumen en carta: 4/1 · cuadrado euclídeo: 32/1 · volumen euclídeo: irracional (no se publica)
- asimetría ℓ1 al nucleolo: baricentro 0/1 · centro 0/1 · relativa 0/1
- Weber: 24 marginales · ν dentro: sí · vértices dentro: 2/2


### Dividendos de Harsanyi y brecha dual

Inversión de Möbius sobre `2^N`: `Δ(T) = Σ_{R⊆T}(-1)^{|T|-|R|}c(R)`
con `c(∅)=0`. El espectro por orden separa lo aditivo (`|T|=1`),
los pares (`|T|=2`) y la sinergia de orden `≥ 3`. Un dividendo
positivo de orden alto **no** basta para romper la submodularidad:
la obstrucción exacta es la segunda diferencia
`c(R∪{i,j})+c(R)-c(R∪{i})-c(R∪{j}) > 0`. Por Weber–Derks, los `k!`
marginales caen todos en el núcleo si y solo si el juego es
submodular.

- método: `harsanyi-mobius-v1` · reconstrucción: 16 subconjuntos · cierra
- Shapley desde dividendos: cierra (0 discrepancias)
- δ de segundo orden: 0 (testigo `pruebas` · par `cli_ejemplos` · `nucleo`) · submodular: sí
- marginales en el núcleo: 24/24 · exceso máximo: 0/1 · sinergias submodulares (Δ<0, |T|≥2): 1

| orden | términos | Σ Δ | Σ |Δ| | Δ>0 | Δ<0 | máx | mín |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 4 | 10 | 10 | 2 | 0 | 6 | 0 |
| 2 | 6 | -4 | 4 | 0 | 1 | 0 | -4 |
| 3 | 4 | 0 | 0 | 0 | 0 | 0 | 0 |
| 4 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |

### Permutoedro de Shapley y conjunto de Weber

Los `k!` órdenes de las clases producen `k!` marginales eficientes
y su baricentro es exactamente `φ`. El casco convexo `W(c)` de los
marginales contiene al núcleo y coincide con él si y solo si el
juego es convexo (Weber–Ichiishi): la dirección directa y la
recíproca se miden, no se postulan.

- órdenes: 24 · marginales distintos: 2 · eficientes: sí · en el núcleo: 24/24
- baricentro = Shapley: sí · φ en el núcleo: sí · δ de segundo orden: 0/-4 · submodular: sí
- dim W: 1 · dim C: 1 · hiperplano eficiente: 3 · C ⊆ W: sí · W = C: sí


### Descensos, Gram de Weber y espectro de Bruhat

El juego de descensos pondera `v(S) = #{σ : Des(σ) ⊆ S}` sobre las
`n!` permutaciones; la inversión de Möbius devuelve las cintas de
las composiciones y el Shapley de los `n−1` jugadores es eficiente.
La fibra `des = inv` es cerrada por meet y no por join, y el Gram de
Weber `G_{T,T'}` tiene rango `2^k − 1 − k` con núcleo aditivo. El
Laplaciano de Kendall no es entero en `n=4`, el de Cayley sí lo es
por ganchos, y la resistencia efectiva cierra la identidad de
Foster `Σ_e R_e = |V| − 1`.

- órdenes: 24 · jugadores: 3 · cintas: 24 · `Var(W)`: 36/1 · fibra `des=inv`: 5 (meet: sí · join: no)
- `rango G`: 4 · núcleo aditivo: 3 · coaliciones: 7 · `dᵀGd = Var(W)`: sí
- Kendall entero: no · Cayley entero: sí · Foster: 23/1 · vértices: 24


### Un invariante, tres aritméticas: grados de libertad

El rango exacto de la matriz de rigidez `R(p)` sobre `Q(√5)`
da `dof = 3V − 6 − rango`; el síndrome de Golay sobre `F₂`
reparte los `2¹²` cosets en `2325 + 1771`; y el cono
nilpotente `T² = 0` sobre `ℤ[J]` tiene centralizador de
rango `8`.

- rigidez: True · rangos [6, 12, 12, 30, 30] · dof [0, 6, 0, 0, 24]
- Golay: 4096 palabras · peso mínimo 8 · líderes 2325 + 1771 · Leech 196560
- cono: caja 6561 · familia 625 · centralizador 8


### Conservación de grados de libertad

El Gram de Weber se descompone por nivel de coalición `|T| = r`
con diagonal `(r−1)/r`; el nivel de singletones es nulo y cada
nivel `r ≥ 2` es definido positivo de rango `C(k,r)`, de modo que
`Var > 0` si y solo si algún dividendo `d ≠ 0` es no aditivo. La
energía de Dirichlet `E = Σ (V_w(σ) − V_w(τ))²` sobre el
permutoedro anula exactamente los juegos aditivos. El balance
`N_total = N_activo + N_oculto` cierra en Golay, Maxwell, Kron
y el cono nilpotente.

- niveles (k=4): rango 11/11 · diagonal: ['0/1', '1/2', '2/3', '3/4'] · puros no nulos: sí
- Dirichlet (k=4): 24 vértices / 36 aristas · aditivo `E=0` · equivalencia `E=0 ⇔ Var=0`: sí · `v_des`: E=882/1 · Var=36/1
- Golay: 24 = 12 + 12 · Maxwell dof [0, 6, 0, 0, 24]
- Kron (total, activo, oculto): [('estrella', 3, 3, 0), ('camino', 2, 1, 1), ('rueda', 8, 6, 2)] · cono: 8 = 4 + 4 · Jacobiano 4


### Índice de Banzhaf y proyección eficiente

El índice de Banzhaf mide el poder por diferencias marginales
con la mitad del peso de Shapley: `β_i = (1/2^{k−1}) Σ_{S∌i}
[c(S∪i)−c(S)]`. Por inversión de Möbius equivale a
`Σ_{T∋i} Δ(T)/2^{|T|−1}`. No es eficiente en general; su defecto
`Δ_eff = Σ_i β_i − c(N)` solo recibe dividendos de orden `≥ 3`.
Restarlo por igual, `β̃ = β − (Δ_eff/k)·1`, es la proyección
ortogonal sobre el hiperplano eficiente.

- método: `banzhaf-mobius-v1` · dos vías coinciden: sí · eficiencia: cierra
- defecto Δ_eff: 0/1 · por orden cierra: sí · k=4 predicho: 0/1
- divergencia ℓ1 φ−β: 0/1 · φ−β̃: 0/1
- Banzhaf eficiente en el núcleo: sí · exceso máximo: 0/1 · testigo `∅`

| clase | β | β̃ | φ−β̃ |
| --- | ---: | ---: | ---: |
| `cli_ejemplos` | 0/1 | 0/1 | 0/1 |
| `documentacion` | 2/1 | 2/1 | 0/1 |
| `nucleo` | 4/1 | 4/1 | 0/1 |
| `pruebas` | 0/1 | 0/1 | 0/1 |

### Proyección euclídea sobre el least core

`π_C(y) = argmin_{x∈C} ‖x−y‖²` sobre el least core `C`, el punto
más cercano a un reparto dado en norma euclídea. El certificado es
KKT: `y − π = Σ_{S∈A} μ_S 1_S + μ_N 1` con `μ_S ≥ 0` en las
facetas activas y factibilidad primal exacta; por convexidad basta.
La desigualdad pitagórica `‖y−ν‖² = ‖y−π‖² + ‖π−ν‖² + holgura`
mide cuánto queda fuera del tramo recto hacia el nucleolo.

- método: `proyeccion-least-core-v1` · ε*: 0/1 · ν ∈ C: sí

| objetivo | π_C(y) | d²(y,C) | d²(y,ν) | holgura | μ_N | facetas |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| shapley | `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 6 |
| banzhaf_eficiente | `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1 | 0/1 | 0/1 | 0/1 | 0/1 | 6 |

Un `μ_N` negativo solo corrige la eficiencia; los `μ_S` propios
quedan no negativos. Si `π_C(y) = ν`, el reparto ya estaba en el
least core y la holgura pitagórica se anula.


### Dualidad Bondareva–Shapley y casco afín tenso

El least core primal tiene por dual las colecciones balanceadas
`λ_S ≥ 0` sobre coaliciones propias, con `Σ_S λ_S = 1` y cobertura
común `μ = Σ_{S∋i} λ_S`. La identidad exacta es
`μ·c(N) − Σ_S λ_S·c(S) = ε*`; el conjunto tenso
`E*(c) = {S : v(S) = c(S)+ε* en todo vértice}` coincide con la
unión de soportes duales óptimos. Su rango fija la dimensión:
`dim C_ε* = k − rango{1_N, 1_S : S ∈ E*}`. El margen del núcleo
es `−ε*`.

- método: `bondareva-shapley-dual-v1` · ε*: 0/1 · margen del núcleo: 0/1 (no vacío)
- colecciones óptimas: 5 · identidad: cierra · μ: 1/2, 1/3, 2/3
- coaliciones tensas: 6 · rango 3 · dimensión 1 (vértices 1) · coincide
- `E*(c)` igual al soporte dual: sí
- coaliciones tensas: `cli_ejemplos` · `pruebas` · `cli_ejemplos+pruebas` · `documentacion+nucleo` · `cli_ejemplos+documentacion+nucleo` · `documentacion+nucleo+pruebas`


### Sensibilidad dual: Danskin y cámara paramétrica

El politopo dual `Λ*(c)` es la cara convexa de las colecciones
balanceadas óptimas. Su dimensión afín se mide por el rango de
las diferencias `λ^(r) − λ^(1)` y el baricentro reparte peso
estricto sobre todo el soporte tenso. La derivada direccional de
Danskin es
`D_δc ε* = max_r (μ^(r) δc(N) − Σ_S λ_S^(r) δc(S))`; el primer
cruce de muro `t*(δc)` marca cuándo otra colección balanceada
alcanza la trayectoria lineal, de modo que dentro de la cámara
`ε*(c+tδc) = ε* + t·D_δc ε*`.

- método: `danskin-camara-v1` · colecciones óptimas: 5 · dim del politopo dual: 3 (cota True)
- baricentro: cobertura 1/2 · suma 1/1 · balanceado sí · óptimo sí · soporte máximo sí
- perturbación uniforme: `D = -1/1` · cámara: infinito
- dirección por clase `{'cli_ejemplos': '1', 'documentacion': '2', 'nucleo': '3', 'pruebas': '4'}`: `D = -10/3` · `t* = 6/5`


### Transición de cámaras y umbral del núcleo

`ε*(c+tδc)` es el máximo de rectas afines, luego es convexa y su
derivada derecha no decrece. Cada muro resuelve
`obj_b+t·s_b = v_j+(t−t_j)·D_j` con `s_b > D_j`; el salto
`D⁺ − D⁻ ≥ 0` es la curvatura positiva del envelope, y el margen
`m = −ε*` (cóncavo) salta en `D⁻ − D⁺ ≤ 0`. El umbral
`t_núcleo = inf{t ≥ 0 : ε*(c+tδc) ≤ 0}` localiza la restauración
exacta del núcleo, que puede ocurrir antes del primer muro.

- método: `camaras-envolvente-v1` · cámaras: 2 · derivadas no decrecientes: sí
- trayectoria: `t=0/1` → `ε*=0/1` · `D⁺=-10/3` · `t=6/5` → `ε*=-4/1` · `D⁺=-5/2`
- primer muro: `t = 6/5` · `D⁻ = -10/3` · `D⁺ = -5/2` · `D⁺−D⁻ = 5/6` · salto del margen `-5/6`
- umbral del núcleo: `t_núcleo = 0/1` · cámaras hasta el núcleo: 1 · ε* en el umbral: 0/1 · lado previo positivo: sí


### Reparación mínima del núcleo (Bondareva–Shapley)

El primal encarece coaliciones propias con `δc(S) ≥ 0` y
`δc(N) = 0` para que `ε*(c+δc) ≤ 0`; el dual reparte peso `θ`
sobre las colecciones balanceadas minimales propias con exceso
positivo. La dualidad fuerte es exacta y la holgura
complementaria KKT cierra en las dos direcciones.

- método: `reparacion-minima-nucleo-v1` · pesos `w_S=|S|` · colecciones activas: 0
- `ε*` original: `0/1` · necesita reparación: no · `ε*` reparado: `0/1`
- coste mínimo: `0/1` · valor dual: `0/1` · identidad: cierra
- soporte (0): ∅
- dual activo (0): ∅
- KKT primal: sí · KKT dual: sí
- rayo por clase: `t_núcleo = 0/1` · `W_clase = 160/1` · coste del rayo `0/1` · ahorro `0/1` (no negativo)


### Reparación canónica de energía mínima (L2)

Sobre la cara `F*` de soluciones óptimas del LP anterior se
minimiza `E₂(δc) = Σ_S w_S δc(S)²`, estrictamente convexa: el
minimizador `δc†` es único aunque `F*` tenga dimensión positiva.
El certificado KKT cuadrático es exacto, con multiplicadores
`θ ≥ 0` sobre las colecciones activas y `ν ≥ 0` sobre las
coordenadas nulas, y `α` libre sobre la igualdad de coste.

- método: `reparacion-canonica-l2-v1` · pesos `w_S=|S|` · dimensión de la cara: `0` · única en L1: sí
- `ε*` reparado canónico: `0/1` · núcleo: restaurado · dimensión del núcleo reparado: `1`
- energía L2: `0/1` → `0/1` · reducción: `0/1` (no negativa)
- `δc†` soporte (0): ∅ · `α = 0/1`
- dual cuadrático (0): ∅
- coordenadas con `ν > 0`: ∅
- KKT cuadrático: sí · complementariedad: sí · primal factible: sí · dimensión primal = dual: sí


### Núcleo restaurado y distancia ℓ2 de Shapley

Sobre `c̃ = c + δc†` se recalcula `φ(c̃)`, se proyecta
`x† = π_{C₀(c̃)}(φ(c̃))` sobre el núcleo y se mide la distancia
al nucleolo. La descomposición de proyección
`‖φ−ν‖² = ‖φ−x†‖² + ‖x†−ν‖² + h` exige `h ≥ 0`; la igualdad
pitagórica clásica solo se da cuando `h = 0`.

- método: `nucleo-restaurado-canonico-v1` · `ε*` reparado: `0/1` · dimensión de `C₀`: `1`
- `φ(c̃)`: `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1
- `x† = π_C₀(φ)`: `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1
- `ν(c̃)`: `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1
- `d(φ,ν) = 0` · cuadrado `0/1` · `d²(φ,x†) = 0/1` · `d²(x†,ν) = 0/1`
- holgura `h = 0/1` · descompone: sí · `h ≥ 0`: sí · igualdad: sí
- `φ ∈ C₀`: sí · `x† = φ`: sí · `x† = ν`: sí · holgura mínima de `φ`: `0/1`
- soporte KKT (0): ∅ · `μ_N = 0/1` · primal: sí · dual: sí


### Margen inscrito de Chebyshev del núcleo

Sobre `c̃ = c + δc†` se resuelve el programa exacto
`ρ* = max_x min_{S⊊N} (c̃(S) − x(S))` con `x(N) = c̃(N)`.
Teorema medido: `ρ* = −ε*(c̃)`, porque para todo `x` eficiente
`min_S (c̃(S) − x(S)) = −max_S (x(S) − c̃(S))`; el conjunto de
centros de Chebyshev es exactamente el least core. La dimensión
real de `C₀` se mide a nivel cero: `ρ* > 0` si y solo si
`dim C₀ = k−1` (interior relativo no vacío); `ρ* = 0` cubre toda
cara propia, no solo el punto rígido.

- método: `margen-chebyshev-nucleo-v1` · `ρ* = 0/1` · `ε*(c̃) = 0/1` · `dim C₀ = 1` · `dim C_{ε*} = 1` · interior estricto: no
- centro `x^Cheb` (2 vértices en `C₀`, 2 en `C_{ε*}`): `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1 · holgura del centro: `0/1`
- `x†` con holgura `0/1` · brecha de estabilidad `ρ* − h(x†) = 0/1` (no negativa) · `x†` es centro: sí
- certificado dual: cobertura `β = 1/2` · pesos: cli_ejemplos=1/2 · documentacion+nucleo+pruebas=1/2 · identidad `ρ* = Ση c̃(S) − β c̃(N)`: sí
- dirección `d = Aᵀ(AAᵀ)⁻¹e_S*` ante la coalición crítica `cli_ejemplos` (en soporte: no): `cli_ejemplos` 0/1 · `documentacion` 0/1 · `nucleo` 0/1 · `pruebas` 0/1 · `Σd = 0`: sí


### Interior relativo del núcleo y radio intrínseco

Sobre `c̃ = c + δc†` se aíslan las coaliciones rígidas
`S_rig = {S : min_{v∈C₀} v(S) = c̃(S)}`: las que fijan igualdad en
todo el núcleo. Por las igualdades implícitas,
`aff(C₀) = {x : x(N)=c̃(N), x(S)=c̃(S) ∀S∈S_rig}` y
`dim C₀ = k − rango{e_N} ∪ {e_S : S∈S_rig}`. Sobre esa cara se
resuelve `ρ*_int = max_x min_{S∉S_rig} (c̃(S) − x(S))`, el radio
inscrito que sí distingue una cara degenerada de un vértice.

- método: `interior-relativo-nucleo-v1` · forma: cara degenerada · `dim C₀ = 1` · rango rígido `3` (identidad: sí)
- coaliciones rígidas (6): cli_ejemplos · pruebas · cli_ejemplos+pruebas · documentacion+nucleo · cli_ejemplos+documentacion+nucleo · documentacion+nucleo+pruebas · `ρ* = 0/1` · `ρ*_int = 2/1` · brecha intrínseca `2/1`
- centro intrínseco `x^Cheb,int`: `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1 · holgura mínima `2/1` · `ρ*_int > 0 ⇔ dim C₀ ≥ 1`: sí
- certificado dual: `α = -1/2` · `β` rígidos: cli_ejemplos=1/2 · pruebas=1/2 · cli_ejemplos+pruebas=0/1 · documentacion+nucleo=0/1 · cli_ejemplos+documentacion+nucleo=0/1 · documentacion+nucleo+pruebas=0/1 · `λ` no rígidos: documentacion=1/2 · nucleo=1/2 · cli_ejemplos+documentacion=0/1 · cli_ejemplos+nucleo=0/1 · documentacion+pruebas=0/1 · nucleo+pruebas=0/1 · cli_ejemplos+documentacion+pruebas=0/1 · cli_ejemplos+nucleo+pruebas=0/1 · `Σλ = 1/1` · identidad `ρ*_int = αc̃(N) + Σβc̃(S) + Σλc̃(S)`: sí


### Politopo extremo del núcleo y diámetro cuadrático

Sobre `c̃ = c + δc†` se enumera `V(c̃) = Ext(C₀(c̃))` resolviendo
en `Fraction` los subsistemas de rango `k` (eficiencia y `k−1`
desigualdades activas), filtrando factibilidad y deduplicando.
Se mide el baricentro `x^Bar = (1/m)Σv`, el diámetro cuadrático
`D₂² = max_{u,v∈V}‖u−v‖₂²` y la distancia `‖x^Bar−φ(c̃)‖₂²`.

- método: `politopo-extremo-nucleo-v1` · `m = 2` vértices extremos · `dim C₀ = 1` · cota de Carathéodory–Minkowski `m ≥ dim+1 = 2`: sí
- baricentro `x^Bar`: `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1 · `φ(c̃)`: `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1
- diámetro `D₂² = 32/1` (par `v^{0}, v^{1}`) · `‖x^Bar−φ‖₂² = 0/1` (`‖·‖₂ = 0`)
- `m = k!` (permutaedro completo): no · `x^Bar = φ(c̃)`: no · `D₂²>0 ⇔ m≥2 ⇔ dim C₀≥1 ⇔ ρ*_int>0`: sí
- vértices factibles: sí · extremos verificados (rango `k` activo): sí · baricentro factible: sí · distintos: sí


### Regateo, Kalai–Smorodinsky y centros del núcleo

De los vértices extremos `V(c̃)` se toman el punto de desacuerdo
`d_i = min_v v_i`, el utópico `u_i = max_v v_i` y el rango
`Δ_i = u_i − d_i`. La solución proporcional de Kalai–Smorodinsky
`x^KS = d + τ*Δ` elige `τ* = (c̃(N) − Σd_i)/ΣΔ_i`, la fracción
del segmento que agota la eficiencia. Se publica si `x^KS` sigue
en el núcleo con la coalición testigo si no, y la dispersión del
baricentro frente al diámetro.

- caja `[d,u]`: `d = `cli_ejemplos` 0/1 · `documentacion` 0/1 · `nucleo` 2/1 · `pruebas` 0/1` · `u = `cli_ejemplos` 0/1 · `documentacion` 4/1 · `nucleo` 6/1 · `pruebas` 0/1` · `Δ = `cli_ejemplos` 0/1 · `documentacion` 4/1 · `nucleo` 4/1 · `pruebas` 0/1` · `ΣΔ = 8/1`
- `τ* = 1/2` · `x^KS = `cli_ejemplos` 0/1 · `documentacion` 2/1 · `nucleo` 4/1 · `pruebas` 0/1` · eficiente: sí · en caja: sí · en núcleo: sí
- `E₂²(x^Bar) = 8/1` en la banda `D₂²/4 ≤ E₂² ≤ D₂²` (`[8/1, 32/1]`): sí · cota de caja `ΣΔ_i² = 32/1 ≥ D₂²`: sí
- distancias cuadráticas: `‖x^Bar−x†‖² = 0/1` · `‖x^Bar−x^Cheb,int‖² = 0/1` · `‖x^KS−x†‖² = 0/1` · `m = k!`: no


### Equidad, holgura coalicional y corte de caja

La asignación igualitaria `x^Egal = π_{C₀}((c̃(N)/k)·1)` es la
proyección euclídea exacta del reparto igualitario sobre el
núcleo, resuelta por conjunto activo y KKT (`μ_S ≥ 0`). Se mide
la holgura coalicional `s(x) = min_S (c̃(S) − x(S))` de los cinco
centros canónicos y se certifica si la caja `B = [d,u]` cortada
por la eficiencia agota el núcleo: para `k ≤ 3` el corte es
exacto por el teorema de la caja; para `k = 4` se publica el
testigo cuando falla.

- `x^Egal = `cli_ejemplos` 0/1 · `documentacion` 3/1 · `nucleo` 3/1 · `pruebas` 0/1` · reparto igualitario `c̃(N)/k`: 5 centros en núcleo · `Var(x^Egal) = 9/4` · `‖x^Egal−(c̃(N)/k)·1‖² = 9/1`
- KKT de la proyección: soporte `cli_ejemplospruebas` · primal factible: sí · dual factible: sí
- holgura mínima por centro: `proyeccion` 0/1 · `chebyshev_intrinseco` 0/1 · `baricentro` 0/1 · `kalai_smorodinsky` 0/1 · `igualitario` 0/1 · centro de máxima holgura `proyeccion` con `0/1`
- Lorenz: `x^Egal` maximal: sí · dominadores estrictos: ∅
- caja `[d,u]`: `d = 0/1 · 0/1 · 2/1 · 0/1` · `u = 0/1 · 4/1 · 6/1 · 0/1` · vértices de caja: `2` · fuera del núcleo: `0` · testigo: ∅ · corte exacto: sí · cota teórica `k ≤ 3`: sí


### Régimen del least core, radio de estabilidad y grados de libertad

El signo de `ε*` clasifica el juego en tres regímenes:
`ε* < 0` interior no vacío (`dim C₀ = k−1`), `ε* = 0` frontera
crítica (`C₀ = C_ε*`) y `ε* > 0` obstrucción balanceada
(`C₀ = ∅`, certificada por el dual de Bondareva–Shapley). El
radio `r = −ε*` es exacto: desplazar uniformemente las
coaliciones propias cambia `ε*` en la misma cantidad, de modo
que el núcleo se vacía justo en `t = −ε*`. Los grados de
libertad `dof_critico` y `dof_nucleo` miden la dimensión del
least core y del núcleo; la cota de Lipschitz–Bondareva acota
la sensibilidad de `ε*` frente a perturbaciones de `c`.

- régimen `FRONTERA_CRITICA` · `ε* = 0/1` · radio `r = 0/1` (`NULO`) · margen del núcleo `0/1`
- testigo primal `x^Bar = `cli_ejemplos` None · `documentacion` None · `nucleo` None · `pruebas` None` · exceso máximo `0/1` · eficiente: sí · en núcleo: sí · tensas: `cli_ejemplos+pruebas+cli_ejemplospruebas+documentacionnucleo+cli_ejemplosdocumentacionnucleo+documentacionnucleopruebas`
- grados de libertad: hiperplano `3` · crítico `1` · núcleo `1` · contracción `0` · dim de vértices coincide: sí
- certificado dual: `5` colecciones · soporte `cli_ejemplos+pruebas+cli_ejemplospruebas+documentacionnucleo+cli_ejemplosdocumentacionnucleo+documentacionnucleopruebas` · identidad primal‑dual: sí · obstrucción activa: no
- cota `|ε*(c+d)−ε*(c)| ≤ 7/4·‖d‖∞` con `μ_max = 3/4` · leyes estructurales: todas


### Núcleo de Schmeidler, cascada de Kohlberg y triangulación con Shapley

El nucleolo `η` es el mínimo lexicográfico del vector de
excesos; la cascada fija en cada etapa el nivel de exceso del
least core restringido y congela las coaliciones apretadas.
Kohlberg certifica cada etapa con una colección balanceada de
pesos `λ_S > 0`. La triangulación mide cuánto se separan `η`,
`x^Egal` y el valor de Shapley `φ`: cuando `φ` sale del núcleo
mientras `η` lo preserva, la lectura queda en
`divergencia_shapley`.

- `η = `cli_ejemplos` None · `documentacion` None · `nucleo` None · `pruebas` None` · `φ = `cli_ejemplos` None · `documentacion` None · `nucleo` None · `pruebas` None` · `x^Egal = `cli_ejemplos` None · `documentacion` None · `nucleo` None · `pruebas` None` · `ε* = 0/1`
- perfil lexicográfico `θ(η) = (0/1, 0/1, 0/1, 0/1, 0/1, 0/1, -2/1, -2/1, -2/1, -2/1, -2/1, -2/1, -2/1, -2/1)` · residuo `0` · rango fijado `4` · único: sí
- pertenencia a `C₀`: `η` sí · `x^Egal` sí · `φ` sí · divergencia Shapley: no
- `shapley_en_nucleo = true` · `exceso_max_shapley = 0/1`
- distancias: `‖η−x^Egal‖₁ = 2/1` · `‖η−x^Egal‖∞ = 1/1` · `‖η−φ‖₁ = 0/1` · `‖η−φ‖∞ = 0/1`
- `r=1` nivel `0/1` · balanceada: sí · pesos `cli_ejemplos:1/2+documentacionnucleopruebas:1/2`
- `r=2` nivel `-2/1` · balanceada: sí · pesos `cli_ejemplos:1/2+documentacionnucleopruebas:1/2`


κ negativo en un par cuenta obligaciones que cruzan esa frontera;
κ = 0 indica que las dos partes se sostienen por separado. El término
de tercer orden mide lo que ningún par explica por sí solo.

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

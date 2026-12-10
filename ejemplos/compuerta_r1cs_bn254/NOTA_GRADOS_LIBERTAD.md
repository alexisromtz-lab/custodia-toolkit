# Grados de libertad en un R1CS: dos nociones y un teorema de lectura

Nota teórica que acompaña a `compuerta_r1cs_bn254.py`. Fija el vocabulario que
la compuerta mide y separa lo demostrado de lo conjetural. Toda la aritmética
citada es sobre `F_p` con `p` el primo de BN254 y se apoya en los cinco
dictámenes reproducibles del directorio `fixtures/`.

## 1. El objeto

Un R1CS fija un sistema de restricciones `C(w) = 0` sobre `w ∈ F_p^n`. El
`.sym` declara una partición de los cables en públicos `y` y privados `x`. El
motor audita un cable concreto `s = w[pos]` —la *señal auditada*, que puede
ser público o privado— y trabaja en la fibra

```
X_y = { x : C(x, y) = 0 }        (y fijo, el del .wtns acompañante)
```

con la proyección de lectura `π : X_y → F_p`, `π(x) = s(x)`.

Dos preguntas distintas, que la literatura suele mezclar:

1. **Grados de libertad internos:** `dim X_y`.
2. **Grados de libertad observables:** `dim π(X_y)` y, sobre todo, el número
   de valores racionales `|π(X_y)(F_p)|`.

La desigualdad que gobierna todo es `dim π(X_y) ≤ dim X_y`. El motor vende la
segunda, no la primera: un cable libre que no mueve la señal auditada no
rompe nada.

## 2. Vía afín: el teorema de lectura

Si el sistema residual tiene grado total `≤ 1`, `X_y` es un subespacio afín:
`X_y = x₀ + K` con `K = ker A` y `d = dim K = k − rango A`. Entonces:

- `π(X_y) = { s(x₀) + t·(e·v) : v ∈ K, t ∈ F_p }`, donde `e` es el funcional
  de la señal auditada.
- Si `e ∉ rowspace(A)` existe `v ∈ K` con `e·v ≠ 0`; la lectura es
  **sobreyectiva** y hay exactamente `p` valores de salida, con `p^{d−1}`
  testigos por valor.
- Si `e ∈ rowspace(A)` la lectura es constante: la señal queda determinada por
  los públicos y por las restricciones, aunque queden `d > 0` grados de
  libertad internos.

Esto no es una heurística: es álgebra lineal sobre `F_p`, y por eso la vía
afín no necesita Gröbner ni Hilbert. La forja del motor es exactamente un paso
`x₀ + t·v` con `e·v ≠ 0` (`testigo_forjado`, función `afin.py:205`), y por eso
`vulnerable_forjable` en esta vía siempre viene con testigo construido y
verificado contra el `.r1cs`.

Consecuencia útil para el mensaje externo: en la vía afín, «señal no
determinada» y «existen al menos dos testigos válidos con los mismos públicos»
son **equivalentes**. Fuera de la vía afín, no.

### Medición (dictámenes de la compuerta)

| caso | vía | cables | restricciones | `dim X_y` | rango Jacobiano | `dof` SNF | dictamen | RC |
|---|---|---|---|---|---|---|---|---|
| `num2bits3_vulnerable_bn254` | afín | 5 | 1 | 2 | 1 | 2 (1×3, saturada) | `vulnerable_forjable` | 2 |
| `num2bits3_blindado_bn254` | algebraico | 5 | 4 | 0 | 3 | 0 (4×3) | `seguro_unico` | 0 |
| `less_than3_vulnerable_bn254` | afín | 8 | 2 | 3 | 2 | 3 (2×5, saturada) | `vulnerable_forjable` | 2 |
| `less_than3_blindado_bn254` | algebraico | 8 | 6 | 0 | 5 | 0 (6×5) | `seguro_unico` | 0 |
| `cadena_afin600_bn254` | afín | 601 | 599 | 1 | 599 | sin perfil (matriz 599×600 > 250 000) | `vulnerable_forjable` | 2 |

`dim X_y = k − rango`, con `k` el número de cables no públicos. Hay dos
límites distintos y conviene no confundirlos: la matriz densa del Jacobiano
solo se materializa hasta `250 000` entradas (`LIMITE_MATRIZ_DENSA`), y la SNF
entera solo se calcula hasta `40 000` (`LIMITE_ENTRADAS_SNF`). La cadena de
`599` restricciones choca con el primero: `599 × 600 = 359 400`, de modo que
no hay ni matriz ni perfil, y el dictamen se sostiene sin ese metadato.

## 3. Vía algebraica: eliminación, no dimensión

Con grado `≥ 2` el motor elimina las variables internas y obtiene un polinomio
univariado `m_out` en la señal auditada (`ideal_eliminacion`). El veredicto es
el número de raíces en `F_p`:

- `m_out` con una raíz → `seguro_unico` (la señal está determinada).
- `m_out` con dos o más raíces → `vulnerable_forjable`.
- `m_out` nulo (lectura libre) → `p` valores → `vulnerable_forjable`.
- presupuesto agotado o método no concluyente → `no_decidido` con motivo.

Aquí está la trampa que los correos no deben repetir: **`seguro_unico` es
unicidad de la señal auditada, no unicidad del testigo**. Un circuito puede
tener `dim X_y > 0` y lectura constante —libertad interna invisible— y el motor
lo clasifica `seguro_unico` con razón: dos testigos con los mismos públicos no
cambian la señal.

La `dimension_krull` de la vía algebraica viene de Hilbert y es **metadato**:
se calcula después de la eliminación, con `s_tope = 12`, y su ausencia no
cambia el veredicto.

## 4. La SNF es geometría entera, no veredicto

`perfil_snf` levanta el Jacobiano con representantes centrados en
`(-p/2, p/2]` y calcula la forma normal de Smith entera:

- `factores_invariantes`: la estructura del retículo imagen.
- `rango_entero`: rango sobre `Z` del levantamiento.
- `saturado`: todos los factores `≤ 1`.
- `indice_latticola`: producto de los factores.
- `torsion`: factores `> 1`.

Tres cautelas honestas:

1. Es un invariante del **levantamiento** elegido, no del sistema sobre `F_p`.
2. `rango_entero` puede diferir del rango módulo `p`; por eso la SNF nunca
   decide.
3. `torsion ≠ ∅` dice que el sistema entero es más rígido que el modular: la
   forja existe sobre `F_p` pero puede no tener representante entero pequeño.
   Eso es información de tamaño, no de sonoridad.

En los cuatro casos con matriz materializada la SNF salió saturada, índice
`1`, sin torsión. En la cadena de `599` restricciones el metadato falta por
completo —ni siquiera hay perfil— y el veredicto sigue en pie: es la prueba de
que la SNF es información añadida, no la base del dictamen.

## 5. Presupuesto: la partición es de (circuito, partición, presupuesto)

`no_decidido` no es una propiedad del circuito: es una propiedad del par
(circuito, partición pública) **medido con un presupuesto**. La compuerta lo
trata como resultado de primera clase, con `motivo` y RC 3, porque un motor que
adivina es peor que uno que se abstiene. Formalmente:

```
D(C, y, B) ∈ {seguro_unico, vulnerable_forjable, no_decidido}
```

y la monotonía útil es unilateral: ampliar `B` solo puede convertir
`no_decidido` en uno de los otros dos, nunca al revés.

## 6. Programa: del grado de libertad a la geometría

Hipótesis falsables, en orden de coste:

- **H1 (lectura observable).** En la vía afín, `|π(X_y)| = p` siempre que
  `e ∉ rowspace(A)`, y `= 1` en caso contrario. *Prueba:* muestrear pasos del
  núcleo y comprobar que la señal auditada recorre `F_p`; ya está cubierto por
  los casos 1, 3 y 5 de la tabla.
- **H2 (libertad invisible).** Existen circuitos con `dim X_y > 0` y
  `seguro_unico`; construirlos es trivial: dos restricciones que fijan la
  señal y una variable que no aparece en ninguna. *Predicción:* el motor los
  clasifica `seguro_unico` y la SNF muestra `dof > 0` con lectura saturada. Es
  el contraejemplo que obliga a hablar de *grados de libertad observables*.
- **H3 (torsión y tamaño).** Si la SNF del Jacobiano tiene torsión `g > 1`,
  toda forja modular tiene un representante entero de altura `≥ p/g` en alguna
  coordenada. *Prueba:* cadena escalada `a·x_{i+1} = b·x_i` con `gcd(a,b) > 1`
  sobre `Z`, comparando la SNF con el tamaño del testigo forjado.
- **H4 (simetría discreta).** Para residuales no lineales, el grupo de
  automorfismos de la fibra que fija los públicos es finito; si actúa moviendo
  la señal auditada, hay forja construible por órbita sin eliminación. Un
  candidato natural son los gadgets con dos bits de igual peso, donde el
  intercambio deja el sistema invariante.

La conexión geométrica con el resto del corpus no necesita misticismo: la
fibra afín es un **espacio principal homogéneo** bajo `K` (un torsor), el
cociente por `K` es un punto, y la lectura es un invariante exactamente cuando
`e` se anula sobre `K`. La clase vendible es, literalmente, **una lectura que
rompe una simetría interna**. Eso conecta con lo ya construido en el corpus:
los politopos altamente simétricos (permutoedro, zonotopo) y las celdas de
Voronoi de un retículo son las herramientas para contar testigos en una caja
—`#X_y ∩ caja = puntos de retículo en un zonotopo`—, y la SNF da el retículo.

Lo que **no** se afirma: que exista una ley geométrica universal de sonoridad;
que la dimensión baste para decidir; que la torsión implique inseguridad; ni
ninguna relación entre estas estructuras y tradiciones simbólicas. La
«geometría» aquí es teoría de grupos, retículos y politopos, y cada afirmación
de arriba es refutable con un cálculo exacto.

## 7. Frontera del método

- La partición pública es la del `.sym` inspeccionado. Cambiarla cambia el
  veredicto; el recibo lo declara.
- No cubre ceremonia de setup, binding fuera del circuito, ni rutas de
  ejecución ajenas al `.r1cs`.
- `seguro_unico` no dice «protocolo seguro»; dice «esta señal está determinada
  por estos públicos en este sistema».
- `no_decidido` no es una grieta: es una abstención con motivo.

# Álgebra de Custodia Determinista — Módulo II

## Morfismo olvidadizo magma → monoide, acumulador Merkle sublineal y observabilidad multi-vista

Continuación autocontenida de *«Álgebra de Custodia Determinista»* (Módulo I). El Módulo I queda
intacto: sus seis digestos se citan, no se tocan.

| artefacto del Módulo I | sha256 (16) |
|---|---|
| `verificador_algebra_custodia.py` | `0246afb7ec9e56c4` |
| `reconciliar_orcid_zenodo_26.py` | `6fe8fc409e195c94` |
| `PREPRINT_ALGEBRA_CUSTODIA_DETERMINISTA_ES.md` | `1538952e258d974e` |
| `EVIDENCIA_ALGEBRA_CUSTODIA.json` | `121cc220a89cdc1b` |
| `CENSO_ORCID_ZENODO_26.json` | `b6d176db8e776b1c` |
| `CENSO_ORCID_ZENODO_26.md` | `74218ff51c03219b` |

Artefactos del Módulo II:

| artefacto | líneas | bytes | sha256 (16) |
|---|---|---|---|
| `verificador_algebra_custodia_m2.py` | 596 | 18 913 | `fd38b0a26007f014` |
| `auditor_multivista_m2.py` | 272 | 9 673 | `4aa954b76daadb29` |
| `EVIDENCIA_ALGEBRA_CUSTODIA_M2.json` | 123 | 2 842 | `3e3514039df92319` |
| `AUDITORIA_CENSO_M2.json` | 385 | 13 294 | `c0077e7f700df9e9` |

---

## §1. Convenciones

Igual que en el Módulo I, y por las mismas razones.

**κ (canonización).** `κ: M → M₀` normaliza Unicode a NFC, colapsa espacios, ordena claves de mapa
y reordena listas *salvo* las marcadas con `Secuencia`, cuyo orden es significativo. La marca existe
porque el Módulo I demostró que reordenar una lista de pasos destruye el sujeto.

**H (digesto).** SHA-256 con **prefijo de longitud de 8 bytes big-endian** en cada parte:

```
H(p₁, …, pₙ) = SHA256( ‖ᵢ len(pᵢ)₈ ‖ pᵢ )
```

El prefijo de longitud elimina la ambigüedad de empalme: `H("ab","c") ≠ H("a","bc")`. Sin él, la
composición de recibos sería falsificable por desplazamiento de frontera.

**Separación de dominio (sólo C7.M2.2).** `0x00 ‖ dato` para hojas, `0x01 ‖ izq ‖ der` para nodos
internos. Impide que un nodo interno se presente como hoja (segundo preimagen trivial).

**Tres anillos de exigencia.** Sin `float` y sin reloj de pared en ningún certificado JSON; toda
cifra citada aquí viaja con el comando que la produce (§8).

---

## §2. Teorema C7.M2.1 — morfismo olvidadizo y recibo dual

### 2.1 El defecto que cierra

El Módulo I descubrió que la fórmula que la especificación proponía para componer recibos,

```
d(r_ac) = H( d(r_ab) ‖ d(r_bc) ‖ κ(meta_ac) )
```

**no es asociativa**: congela el digesto interno antes de mezclar la metadata externa, de modo que
el árbol de agrupación queda horneado en el resultado. La fila `C7.2.a2` del Módulo I lo prueba con
un contraejemplo de dos digestos distintos para el mismo recibo A→D.

Aquí se formaliza la tensión en lugar de esconderla.

### 2.2 Definiciones

Sea `𝔐` el conjunto de árboles binarios ordenados con hojas en una secuencia de recibos elementales.

```
𝔐 ∋ Hoja(r)                 d_tree(Hoja(r))       = H(κ(r))
𝔐 ∋ Nodo(t₁, t₂)            d_tree(Nodo(t₁,t₂))   = H( d_tree(t₁), d_tree(t₂), {"op":"*"} )
```

La operación `⋆` es `Nodo(·,·)`. El par `(𝔐, ⋆)` es un **magma libre no asociativo**: el número de
elementos sobre `k` hojas dadas es el número de Catalan `C_{k-1}`.

```
𝔖 ∋ secuencia plana de k recibos
d_seq(t) = H( κ(r₁), …, κ(r_k) )    con (r₁,…,r_k) = Φ(t)
```

`Φ: 𝔐 → 𝔖` es el **morfismo olvidadizo** que olvida la forma del árbol y conserva el orden de las
hojas. `(𝔖, ·)` es un monoide asociativo (la concatenación).

Nótese que `{"op":"*"}` es **constante**: no codifica el punto de corte. Si codificara el corte,
`d_tree` distinguiría árboles por construcción y el teorema sería trivial. La distinción debe venir
de la estructura, no de la metadata.

### 2.3 Enunciado

> **C7.M2.1.** Sea `k ≥ 2` y una secuencia de `k` hojas distintas.
> **(a)** `|{d_tree(t) : t ∈ 𝔐, |t| = k}| = C_{k-1}` — sin colisiones.
> **(b)** `|{d_seq(t) : t ∈ 𝔐, |t| = k}| = 1` — `Φ` colapsa las `C_{k-1}` parentizaciones a un único digesto.
> **(c)** El recibo dual `Δ(t) = (d_tree(t), d_seq(t))` separa reordenamientos de estado de re-agrupaciones de ejecución.

### 2.4 Demostración

**(a)** Por inducción sobre `k`. La enumeración `arboles` genera exactamente las `C_{k-1}`
parentizaciones (recurrencia de Catalan sobre el punto de corte). Dos árboles distintos difieren en
al menos un nodo interior, y como `H` recibe el prefijo de longitud y `{"op":"*"}` es constante, sus
entradas a `H` difieren en el orden o en el anidamiento de las partes. Colisión exigiría colisión de
SHA-256. ∎

**(b)** `Φ` sólo depende de la tupla ordenada de hojas. Todas las parentizaciones de la misma tupla
producen la misma tupla; luego el argumento de `H` es idéntico y `d_seq` es constante. ∎

**(c)** Sea `σ` una permutación no trivial de las hojas. Entonces `Φ(t) ≠ Φ(σt)` como tuplas, y
`d_seq` cambia (medido: 24/24 permutaciones de `k=4` dan 24 digestos distintos). En cambio si
`t, t'` son dos parentizaciones de la **misma** tupla, `d_seq(t) = d_seq(t')` y `d_tree(t) ≠ d_tree(t')`.
`Δ` es por tanto inyectiva en la dirección de la forma y en la dirección del orden. ∎

### 2.5 Lectura operativa

`Δ` responde dos preguntas distintas con dos componentes distintas:

- *¿se reordenó la ejecución?* → lo dice `d_seq`. Un cambio de `d_seq` es siempre un cambio de sujeto.
- *¿se re-agrupó el mismo trabajo?* → lo dice `d_tree` con `d_seq` intacto. Es una diferencia de
  **topología de auditoría**, no de estado.

Un verificador que sólo guarde uno de los dos componentes pierde una de las dos preguntas. Esta es
la razón algebraica por la que el recibo dual no es redundante.

### 2.6 Medición

```
C7.M2.1.a1   OK   d_tree distintos   k=3:2/2  k=4:5/5  k=5:14/14
C7.M2.1.a2   OK   d_seq distintos    k=3:1/C2=2  k=4:1/C3=5  k=5:1/C4=14
C7.M2.1.a3   OK   reagrupar d_tree=5 d_seq=1 · reordenar d_seq distinto=True
C7.M2.1.a4   OK   permutaciones k=4: 24/24 d_seq distintos
```

---

## §3. Teorema C7.M2.2 — acumulador Merkle y localización en ⌈log₂k⌉+1 sondas

### 3.1 Construcción

Árbol binario canónico sobre `k = 2^n` hojas, con separación de dominio. `nivel[s][j]` cubre las
hojas `[j·2ˢ, (j+1)·2ˢ)`, de modo que la raíz de un rango diádico es una **consulta O(1)** a la
estructura guardada.

### 3.2 Enunciado

> **C7.M2.2.** **(a)** Toda prueba de inclusión tiene longitud exactamente `⌈log₂ k⌉` hashes y es
> invariante bajo entorno nulo. **(b)** Un byte adulterado en la posición `i` se localiza en
> `⌈log₂ k⌉ + 1` **sondeos de rango**, con cero falsos positivos en todos los índices.

### 3.3 Demostración

**(a)** La ruta de una hoja a la raíz tiene un hermano por nivel; hay `log₂ k` niveles de nodos
internos. La verificación recompone la raíz desde la hoja con `log₂ k` hashes de nodo. La
invariante bajo `env -i` es consecuencia de que la construcción sólo depende de los datos y de
constantes literales: no hay locale, ni zona horaria, ni `PYTHONHASHSEED` en el camino. Medido por
subproceso con `env={}`. ∎

**(b)** En cada iteración se sondea la mitad izquierda del rango vivo: se recalcula su raíz desde
los datos y se compara con la raíz guardada. Si difieren, la corrupción está en la mitad izquierda;
si coinciden, está en la derecha. El rango se parte en dos: `k → k/2 → … → 1`, esto es `log₂ k`
iteraciones, más la comparación final de la hoja única: `⌈log₂ k⌉ + 1`.

*Cero falsos positivos:* el descenso sólo puede elegir la mitad que contiene la hoja corrupta,
porque la otra mitad es idéntica a su raíz guardada — si no lo fuera, la comparación habría fallado
allí. La inducción sobre el tamaño del rango da unicidad del índice devuelto. ∎

### 3.4 Nota de honestidad — qué es sublineal y qué no

La cifra `⌈log₂ k⌉ + 1` cuenta **sondeos de rango**, no hashes. Recalcular la raíz de un rango de
tamaño `r` cuesta `Θ(r)` hashes, y la suma geométrica `k/2 + k/4 + …` es `Θ(k)`.

**Cota inferior.** Cualquier auditor que no confíe en los datos debe leerlos: `Ω(k)` trabajo de
lectura. Ningún esquema con una raíz de confianza baja de ahí.

Lo que se gana es **estructura de consulta**: `k` comparaciones lineales hoja a hoja se convierten
en `⌈log₂ k⌉ + 1` consultas de rango, cada una decidible contra una raíz guardada. Para `k = 256`
son 9 sondas frente a 256 comparaciones. Esa es la cifra que se publica, y se publica con esta nota
al lado para que ningún lector futuro la lea como «O(log k) trabajo». Un claim que se estrecha en
la letra pequeña es un claim que envejece mal.

### 3.5 Medición

```
C7.M2.2.a1   OK   longitud de prueba   k=8:3/3  k=16:4/4  k=64:6/6  k=256:8/8
C7.M2.2.a2   OK   raíz bajo env -i     k=8:igual  k=64:igual
C7.M2.2.b1   OK   localización exacta  k=8:0 falsos  k=16:0  k=64:0  k=256:0   (344 índices)
C7.M2.2.b2   OK   sondas de rango      k=8:4/4  k=16:5/5  k=64:7/7  k=256:9/9  (vs k lineales)
```

---

## §4. Teorema C7.M2.3 — álgebra de observabilidad multi-vista

### 4.1 El defecto que cierra

En el Módulo I, un lector que consultaba **una sola** proyección (`/api/records/<id>`, vocabulario
heredado pre-SPDX) declaró «15 licencias rotas». Las 15 eran correctas. Su segunda proyección
(`zenodo.org/records/<id>`, `metadata.rights[].id` ya en SPDX) lo desmintió.

El corpus ya tenía la regla (`A0.12 · ESTADO DEL OBSERVADOR ≠ ESTADO DEL SUJETO`), pero **no tenía
el mecanismo**. Aquí el mecanismo es un invariante del dato, no una disciplina del lector.

### 4.2 Definiciones

Objeto `X` con `m_req` proyecciones obligatorias `{π₁, …, π_m}` y una normalización semántica `ν` entre
vocabularios. Predicado relacional `P` evaluado sobre `V_obs ⊆ {π₁, …, π_m}`.

```
ev(P, V_obs) =
    "NO_MEDIDO"            si |V_obs| < m_req  y  se etiqueta NO_MEDIDO
    ("VISTA_INCOMPLETA",2) si |V_obs| < m_req  y  se fuerza veredicto
    decidir(P, ν(π_obs))   si |V_obs| ≥ m_req
```

En las dos vistas del censo:

| vista | campo | vocabulario |
|---|---|---|
| `π_api` | `zenodo.licencia_id` | heredado, pre-SPDX (`mit-license`, `apache2.0`, `apgl-v3`) |
| `π_página` | `licencia.resuelto_a` | SPDX ya normalizado (`mit`, `apache-2.0`, `agpl-3.0-only`) |

`ν` es el mapa de alias medido en el Módulo I: `mit-license ↦ mit`, `apache2.0 ↦ apache-2.0`,
`apgl-v3 ↦ agpl-3.0-only`, identidad en el resto.

### 4.3 Enunciado

> **C7.M2.3.** **(a)** Todo predicado sobre `|V_obs| < m_req` es epistémicamente incompleto: o emite
> `NO_MEDIDO`, o aborta con RC 2 `VISTA_INCOMPLETA`. **(b)** Con `|V_obs| = 2` y
> `ν(π_api(X)) = π_página(X)`, el predicado separa exactamente equivalencia de vocabulario
> (`HEREDADA_EQUIVALENTE`, 0 defectos) de divergencia real (`ROTURA_REAL`).

### 4.4 Demostración

**(a)** Con una sola proyección, `P` no distingue «el objeto cambió» de «el vocabulario del
observador cambió»: ambos producen la misma observación. La fibra de la observación es
estrictamente mayor que la fibra del predicado. Ningún decisor determinista puede ser correcto en
todo punto de la fibra; luego el veredicto definitivo es epistémicamente injustificado y el único
veredicto honesto es `NO_MEDIDO`. Forzarlo es error de contrato: se declara `RC 2`. ∎

**(b)** Si `ν(π_api) = π_página`, las dos proyecciones son el mismo objeto en dos vocabularios: la
divergencia aparente es del observador. Si `ν(π_api) ≠ π_página`, ninguna normalización las
reconcilia y la divergencia es del objeto. Los dos casos son mutuamente excluyentes y exhaustivos
sobre `V_obs = 2`. ∎

### 4.5 Medición

```
C7.M2.3.a1   OK   1 vista: forzada=VISTA_INCOMPLETA/2 · etiquetada=NO_MEDIDO
C7.M2.3.a2   OK   mit-license->mit HEREDADA_EQUIVALENTE · apgl-v3->agpl-3.0-only HEREDADA_EQUIVALENTE
C7.M2.3.a3   OK   apache2.0 vs agpl-3.0-only -> ROTURA_REAL/1
C7.M2.3.a4   OK   1 vista: 3/3 ciegas · 2 vistas: 0/3 roturas
```

La fila `a4` es la que **reproduce el defecto del Módulo I** sobre datos sintéticos: con una sola
vista, las tres familias heredadas se leen como ciegas; con dos, ninguna se lee como rota.

---

## §5. Tabla de mutaciones disjuntas

Cada mutación inyecta un defecto aislado por teorema. La columna `aislada` exige que **todas** las
filas rojas pertenezcan al teorema mutado, y que el conjunto no sea vacío.

| mutación | defecto inyectado | filas rojas | teorema | aislada | RC |
|---|---|---|---|---|---|
| `M2_1` | `d_seq` recuerda la forma del árbol (rompe el olvido) | `C7.M2.1.a2`, `C7.M2.1.a3` | C7.M2.1 | sí | 1 |
| `M2_2` | `localizar` devuelve `i+1` y una sonda de más | `C7.M2.2.b1`, `C7.M2.2.b2` | C7.M2.2 | sí | 1 |
| `M2_3` | una sola vista emite veredicto definitivo | `C7.M2.3.a1`, `C7.M2.3.a4` | C7.M2.3 | sí | 1 |

Los seis identificadores rojos son **mutuamente disjuntos**, y cada par cae dentro de un solo
teorema. Ninguna mutación toca las filas de los otros dos teoremas: los tres teoremas son
independientemente falsables.

---

## §6. Determinismo

```
corridas = 2
identicas = true
huella = 2ae584cc020906952d5da58c1b274c75df22ba42d73e338b4ca20591e9f59281
```

Dos corridas consecutivas de `python3 -B verificador_algebra_custodia_m2.py --self-test` producen
salidas idénticas **byte a byte** (verificado con `cmp`; sha256 del stdout `04be438c1a0f89e6` en
ambas). No hay `float`, no hay reloj: el certificado declara `sin_float: true` y `sin_reloj: true`,
y `--verificar-certificado` recompone la huella y la compara.

`sin_reloj` **no es una afirmación del autor: es una medición del propio instrumento.** El campo se
calcula leyendo el fuente del módulo (`__file__`) y buscando los tokens de reloj; si apareciera
cualquiera de ellos, el campo sería `false` y el certificado quedaría rojo sin que nadie lo
editara. La sonda construye sus tokens por concatenación (`"perf_" + "counter"`) precisamente para
no encontrarse a sí misma en la lista: un guardián que se mide a sí mismo se auto-aprueba siempre.
Falsador de la sonda — debe dar `True` sobre fuente limpia y `False` sobre fuente con reloj:

```bash
python3 -c "
tok=('perf_'+'counter','mono'+'tonic','time.'+'time','date'+'time','import '+'time')
f=lambda t: not any(k in t for k in tok)
print(f('x=1'), f('time.'+'perf_'+'counter()'))"   # -> True False
```

---

## §7. Auditor multi-vista sobre el censo real

`auditor_multivista_m2.py` no abre red. Re-mide el snapshot local del Módulo I con `ν` y exige
`vistas_consultadas` como campo obligatorio de cada registro.

```
fuente = CENSO_ORCID_ZENODO_26.json
huella_filas = 998e83b3094682d0
obras = 26 · medidas = 26 · con_orcid = 26 · vistas_minimas = 2
directas = 11 · heredadas_equivalentes = 15 · roturas_reales = 0 · no_medidos = 0
conformidad = CONFORME (n = 0) · RC 0
```

Los tres rechazos que el instrumento ejerce sobre sí mismo:

| caso | resultado | RC |
|---|---|---|
| certificado conforme | `CONFORME` | 0 |
| registro con `vistas_consultadas = 1` y veredicto | `VISTA_UNICA_PROHIBIDA` | 1 |
| registro sin el campo `vistas_consultadas` | `CAMPO_OBLIGATORIO_AUSENTE` | 1 |

El segundo se probó **sobre la evidencia real** (`AUDITORIA_CENSO_M2.json` con un registro degradado
a una vista) y devolvió RC 1. `A0.12` deja de depender de que el lector se acuerde: el dato que no
declara sus vistas no puede emitir veredicto.

---

## §8. Comandos exactos de reproducción

Cada digesto citado en este documento se reproduce con:

```bash
cd ~/investigacion-custodia-determinista

# 12/12 y RC 0
python3 -B verificador_algebra_custodia_m2.py --self-test

# determinismo byte a byte
python3 -B verificador_algebra_custodia_m2.py --self-test > /tmp/a.txt
python3 -B verificador_algebra_custodia_m2.py --self-test > /tmp/b.txt
cmp -s /tmp/a.txt /tmp/b.txt && echo IDENTICAS
shasum -a 256 /tmp/a.txt        # 04be438c1a0f89e6...

# tres mutaciones disjuntas, RC 1 cada una
for m in M2_1 M2_2 M2_3; do python3 -B verificador_algebra_custodia_m2.py --mutacion $m; echo "RC=$?"; done

# certificado y su re-verificación
python3 -B verificador_algebra_custodia_m2.py --certificado EVIDENCIA_ALGEBRA_CUSTODIA_M2.json
python3 -B verificador_algebra_custodia_m2.py --verificar-certificado EVIDENCIA_ALGEBRA_CUSTODIA_M2.json

# auditor
python3 -B auditor_multivista_m2.py --self-test
python3 -B auditor_multivista_m2.py --auditar --escribir AUDITORIA_CENSO_M2.json
python3 -B auditor_multivista_m2.py --certificado AUDITORIA_CENSO_M2.json

# digestos de los artefactos
shasum -a 256 *.py *.json | awk '{print substr($1,1,16)"  "$2}'
```

---

## §9. Falsadores vivos

| id | claim | se falsa si |
|---|---|---|
| F-M2.1 | las `C_{k-1}` parentizaciones dan `C_{k-1}` digestos distintos | aparece una colisión en `k ∈ {3,4,5}` |
| F-M2.2 | `Φ` colapsa a un solo `d_seq` | cualquier `k` devuelve más de un `d_seq` |
| F-M2.3 | la prueba de inclusión mide `⌈log₂k⌉` | `k = 2ⁿ` devuelve otra longitud |
| F-M2.4 | la localización no tiene falsos positivos | un índice mal localizado en 344 pruebas |
| F-M2.5 | las sondas son `⌈log₂k⌉+1` | cualquier `k` da otro número |
| F-M2.6 | una vista no puede emitir veredicto | `evaluar([x], forzar=True)` no da RC 2 |
| F-M2.7 | el censo tiene 0 roturas reales | aparece un `ROTURA_REAL` en las 26 obras |

---

## §10. Hipótesis de avance, pendientes y salida hacia afuera

### 10.1 Hipótesis (falsable)

> **H-M2-1.** El valor comercial del corpus no está en el verificador sino en el **invariante que
> hace barato auditar sin confiar**: el recibo dual (§2) y el invariante `vistas_consultadas` (§4).
> Un comprador que hoy paga auditoría manual de cadena de custodia no compra «una prueba más»;
> compra **no tener que recordar qué miró**. Probabilidad de avance: alta, porque el instrumento ya
> existe y el coste marginal de aplicarlo es una línea de YAML o un comando.

Se falsa así: si al ofrecer el recibo dual a un tercero éste pide «sólo el digesto final», entonces
`d_tree` es ruido para el comprador y el producto se reduce a `d_seq` + pruebas Merkle. Esa
respuesta, medida una vez, decide si el Módulo II es producto o es paper.

> **H-M2-2.** La localización en `⌈log₂k⌉+1` sondas vale en cuanto `k > 64`. Por debajo, el ahorro
> frente a la comparación lineal es de segundos y el comprador no lo percibe. El segmento que lo
> percibe es el monorepo con > 100 PRs: es ahí donde la sonda se traduce en minutos de runner.

Se falsa así: si un cliente con `k ≈ 200` no mide una caída de tiempo de auditoría al adoptar el
descenso por rangos, la hipótesis es falsa para ese segmento.

### 10.2 Lo que queda pendiente (medido, no supuesto)

| pendiente | por qué no se cierra aquí | quién lo cierra |
|---|---|---|
| `Ω(k)` de trabajo de lectura en C7.M2.2 | es una cota inferior, no un defecto; exige un esquema con raíz firmada y hojas confiables | Módulo III, si el segmento lo pide |
| `ν` como mapa local, no servido | el mapa de alias de Zenodo es server-side y puede cambiar sin aviso | un lector con `--alias-url` y sello de fecha |
| las 26 obras con `vistas_consultadas` derivado | el snapshot del Módulo I no traía el campo; aquí se deriva de dos artefactos presentes | re-medir el censo con el campo nativo |
| legitimidad de `PUT` con id heredado | requiere escritura; prohibido por `A0.11` | cuando se acuñe el DOI |

### 10.3 Cómo se aplica hacia afuera

Tres puertas, en orden de coste creciente y de riesgo creciente:

1. **Lectura.** El auditor corre sobre un snapshot y no abre red. Cualquiera puede re-medir su propio
   censo de obras sin llaves ni permisos. Es la puerta que se puede abrir hoy sin gastar nada.
2. **Depósito.** El recibo dual y la prueba Merkle son lo que un repositorio institucional pide para
   aceptar una cadena de custodia: `d_seq` para el estado, `d_tree` para la topología, la prueba para
   verificar una hoja sin la cadena entera.
3. **Contrato.** El invariante `vistas_consultadas` es exportable como cláusula: «ningún veredicto
   sobre una sola proyección». Es la parte que sobrevive al software, porque es una regla sobre
   datos, no sobre código.

### 10.4 Dónde hay probabilidad de avanzar

Los números de esta tabla son **priors declarados, no medidos**: se publican con su `cota_error`
para que la próxima sesión los pueda refutar en vez de heredarlos. `P(avance)` es la probabilidad
de que el candidato produzca **un invariante nuevo y medible**, no de que sea interesante.

| candidato | invariante que añade | `P(avance)` | `cota_error` | coste | la medición que lo mata |
|---|---|---|---|---|---|
| `vistas_consultadas` **nativo** en el censo (§7) | el campo deja de derivarse de dos artefactos y pasa a ser dato propio | 0,85 | ±0,05 | una re-medición `GET` de las 26 obras | si al re-medir resulta derivable de las dos vistas presentes en el 100 % de las filas: no añade información, sólo disciplina |
| tercera carta `π_ORCID` en el atlas (§4) | una proyección más sobre el mismo objeto, con `ν` propio (vocabulario ORCID vs. SPDX) | 0,75 | ±0,10 | ~30 líneas y un `GET` por obra | si las 26 filas devuelven el mismo recuento de equivalencias: la carta no discrimina |
| `--alias-url` con sello de fecha para `ν` | `ν` deja de ser mapa local y pasa a ser referencia fechada | 0,60 | ±0,15 | ~40 líneas | si el vocabulario público no expone ids que resuelvan los alias medidos: el mapa local era la única fuente |
| recibo dual como artefacto de depósito (§2) | ninguno nuevo; pone a prueba si `d_tree` es señal o ruido | 0,50 | ±0,25 | una respuesta de un tercero | no lo decide ningún instrumento de esta pista: lo decide que alguien pida «sólo el digesto final» |
| raíz firmada para acotar `Ω(k)` (Módulo III) | verificación sublineal real, con hojas confiables | 0,35 | ±0,20 | esquema nuevo, no una extensión | si el conjunto de hojas verificables no se distingue de «confío en el archivo entero»: no hay subconjunto que acotar |

**Regla de parada.** Un candidato con `P < 0,40` no abre frente mientras alguno con `P ≥ 0,75`
siga sin cerrar. El corpus no gana nada con cinco frentes a medio medir; gana con un invariante
cerrado que los demás puedan citar.

**Predicción pre-registrada (P-M2-1).** En la próxima corrida del auditor con la tercera carta
`π_ORCID`, sobre las mismas 26 filas de `CENSO_ORCID_ZENODO_26.json`:

- `HEREDADA_EQUIVALENTE ≥ 15` — las quince no pueden dejar de serlo, porque `ν` no cambia;
- `ROTURA_REAL = 0` — ninguna de las 26 obras presenta hoy divergencia real;
- el recuento de equivalencias crece **como máximo en 11**, que son las filas hoy clasificadas
  como directas: una carta nueva sólo puede añadir equivalencias sobre ellas.

*Terreno:* las 26 filas del snapshot, huella de filas `998e83b3094682d0`. *`cota_error`:* ±1 fila,
por registros con licencia ausente cuyo `NO_MEDIDO` puede desplazar una fila de un cubo a otro.
*Se falsa* si `ROTURA_REAL > 0`, o si el crecimiento excede 11, o si `HEREDADA_EQUIVALENTE < 15`.

---

## Apéndice A — por qué esto es geometría y no retórica

Las tres piezas son la misma operación vista en tres espacios:

- **C7.M2.1** es un **cociente**: `𝔐 / ker(Φ) ≅ 𝔖`. El morfismo olvidadizo no pierde información,
  la **reubica**: lo que se olvida del árbol reaparece como `d_tree`.
- **C7.M2.2** es una **métrica**: la distancia entre el dato y su raíz guardada se recorre en
  `log₂` pasos porque el árbol es binario. El espacio de estados de la corrupción se parte en dos a
  cada paso.
- **C7.M2.3** es un **atlas**: dos cartas `π_api`, `π_página` sobre el mismo objeto y una función de
  transición `ν`. `HEREDADA_EQUIVALENTE` es compatibilidad de cartas; `ROTURA_REAL` es que el atlas
  no cubre el objeto con una sola carta.

El orden prevalece porque cada pieza es un invariante que sobrevive a la siguiente: el cociente no
depende de la métrica, y la métrica no depende del atlas. Eso es lo que permite extender el trabajo
sin reescribirlo.

---

*Módulo II cerrado. Doce filas verdes, tres mutaciones disjuntas, determinismo byte a byte, censo de
26 obras sin roturas reales y `A0.12` cerrado por invariante en lugar de por disciplina.*

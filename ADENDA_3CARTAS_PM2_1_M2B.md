# Adenda Módulo II-b — tercera carta `π_ORCID`, campo nativo `vistas_consultadas` y adjudicación de `P-M2-1`

**Sujeto:** las 26 obras del snapshot `CENSO_ORCID_ZENODO_26.json` (huella de filas `998e83b3094682d0`),
ORCID `0009-0001-9116-075X`, medidas por `GET` públicos de solo lectura el **1-dic-2026**.
**Instrumento:** `reconciliar_nativo_3cartas_m2b.py` (stdlib pura, 0 dependencias).
**Certificado:** `CENSO_NATIVO_3CARTAS_M2B.json` (`huella_filas = 17068f5f21e73cd9`).
**Perímetro:** los 11 artefactos de los Módulos I y II quedan intactos, verificados uno a uno en §8.
Esta adenda **no modifica** ninguno; los cita.

---

## 1. Contrato de la corrida

Lo que hace verificable la adenda no son sus cifras, es que el instrumento no pueda decir otra cosa.

| condición | cómo se cumple | evidencia |
|---|---|---|
| `--self-test` sin sockets | transporte **inyectado** (`TRANSPORTE`) + contador `REALES`; el banco corre sobre fixtures y afirma `sockets_abiertos=0` | `sockets_abiertos=0` en la salida |
| determinismo bit a bit | dos corridas consecutivas comparadas con `cmp` | `cmp` limpio · sha256 de la salida `ecba29433a8e4672…` |
| guardianes auto-falsables | `sin_reloj` y `sin_float` construyen sus agujas por concatenación (`"perf_" + "counter"`) y se prueban contra fuente limpia e inyectada | `C1.d` verde: `reloj=True/False · float=True/False` |
| mutaciones aisladas, sin escritura | tres mutantes, cada uno debe encender **sólo** sus filas; se compara la huella del certificado antes/después | tabla §2 |
| sin reloj ni `float` en el certificado | `grep` sobre la fuente y guardián en `--self-test` | 0 coincidencias |

**Tabla de mutaciones** (RC 1 = encendió sus filas y sólo las suyas · RC 0 = banco mudo, defecto ·
RC 2 = la rojez se fugó a otro candidato):

| mutación | defecto inyectado | filas rojas | `aislada` | RC |
|---|---|---|---|---|
| `M2B_1` | el conteo nativo vuelve a leerse del **derivado** en vez de contarse por respuesta `200` | `C1.a`, `C1.b` | `True` | 1 |
| `M2B_2` | `ν` se anula: `HEREDADA_EQUIVALENTE` colapsa a `ROTURA_REAL` | `C2.a`, `C2.b` | `True` | 1 |
| `M2B_3` | la tercera carta no se consulta: identidad y crecimiento quedan en `NO_MEDIDO` | `C2.c`, `C2.d`, `C2.e` | `True` | 1 |

Los conjuntos rojos son **disjuntos dos a dos**: `{C1.a,C1.b}` ∩ `{C2.a,C2.b}` = ∅ ∩ `{C2.c,C2.d,C2.e}` = ∅.
Ninguna mutación escribe en disco (`huella` del certificado idéntica antes y después).

> **Nota de instrumento.** La primera versión de `M2B_1` comparaba «presencia de claves en las cartas
> vivas» contra «respuesta de las cartas vivas»: dos lecturas del mismo dato, mutación muda. Se
> corrigió devolviendo el **valor derivado**, que es exactamente lo que el candidato 1 sustituye.
> Una mutación que no cambia la medición no es una mutación. Y la comprobación de «no escribió»
> era `os.path.exists(...)`, que da falso positivo tras cualquier corrida viva previa; ahora compara
> la huella. Ambos defectos quedan registrados aquí porque ninguno de los dos lo habría visto un
> lector.

---

## 2. Candidato 1 (`P = 0,85`) — `vistas_consultadas` nativo

**Falsador pre-registrado:** «si al re-medir resulta derivable de las dos vistas presentes en el
100 % de las filas, no añade información».

**Resultado medido:**

| magnitud | valor |
|---|---|
| obras medidas | 26 |
| `vistas_licencia_nativas = 2` | **26 / 26** |
| `vistas_cartas_nativas = 3` | **26 / 26** |
| `divergencia_conteos` (nativo vs derivado) | **0** |
| filas con `provenance = CAMPO_COPIADO` | **11** |

**Veredicto: `APORTA`.** El falsador **no** dispara, pero por una razón que conviene leer despacio,
porque un lector apresurado leería `divergencia = 0` como «redundante».

- **El valor coincide.** Las 26 filas dan `2`, igual que el campo derivado por `auditor_multivista_m2.py`.
  Si el candidato fuera sólo un número, no habría nada aquí.
- **La procedencia no coincide.** En las **11** filas con `derivado_veredicto = VIGENTE`, el derivado
  obtuvo su «segunda vista» de `resuelto_a = licencia_id`: **una copia del primer campo**, sin haber
  pedido la página. Eso es un `CAMPO_COPIADO`, y un campo copiado no es una segunda vista.
- Lo que el candidato añade no es un dígito distinto, es que el dígito **deje de poder justificarse
  con una copia**. `vistas_consultadas` deja de ser un contador de claves presentes en un diccionario
  y pasa a ser el registro de cuántas peticiones respondieron `200` en el instante de la medición.

**Predicción `PRED-M2B-1` — `CONFIRMADA`** (`cota_error = 0,25`): se predijo `divergencia_conteos = 0`
con el mecanismo «la página publica el bloque `rights` para todo registro»; medido 0.

*Lo que el candidato NO prueba:* que el valor nativo sea **más correcto** que el derivado. En 26/26
coinciden. Prueba que el derivado **no estaba midiendo lo que decía medir** en 11 filas, que es otra
cosa y es la que importa: el defecto estaba en la justificación, no en el número.

---

## 3. Candidato 2 (`P = 0,75`) y adjudicación de `P-M2-1`

**Regla registrada en §10.4 del Módulo II:** `HEREDADA_EQUIVALENTE ≥ 15` · `ROTURA_REAL = 0` ·
crecimiento de equivalencias `≤ 11`.

| magnitud | umbral | medido | |
|---|---|---|---|
| `HEREDADA_EQUIVALENTE` | ≥ 15 | **15** | cumple |
| `ROTURA_REAL` | = 0 | **0** | cumple |
| `NO_MEDIDO` (licencia) | — | **0** | — |
| `DIRECTA_SPDX` | — | **11** | — |
| crecimiento estricto (`DIRECTA_SPDX` con identidad corroborada) | ≤ 11 | **9** | cumple |
| crecimiento con nivel de DOI (`… + IDENTIDAD_NIVEL_CONCEPTO`) | ≤ 11 | **11** | cumple |
| obras con ORCID en `creators` | — | **26 / 26** | — |

**Veredicto: `P-M2-1 CONFIRMADA`.** Los tres términos se cumplen con los conteos exactos.

**La tercera carta sí discrimina**, que era el falsador del candidato («si las 26 filas devuelven el
mismo recuento de equivalencias, la carta no discrimina»): `π_ORCID` separa **18** identidades
corroboradas al nivel de versión, **8** al nivel de concepto y **0** discrepancias reales — tres cubos
distintos sobre 26 filas, no un cubo único. Y las `fuente_orcid` medidas son todas `DataCite`, con
tipos `software`, `preprint`, `report`, `other`: la carta tiene contenido propio.

Las 15 heredadas se resuelven con el mapa fechado `ν` (`mit-license → mit`, `apache2.0 → apache-2.0`,
`apgl-v3 → agpl-3.0-only`), **sin ninguna consulta a `zenodo.org/api/vocabularies/licenses/`**: el
normalizador `--alias-url` con sello de fecha `2026-12-01` quedó cableado y su falsador (que el
vocabulario público no resuelva un alias medido) **no disparó**, pero tampoco se ejercitó en vivo
— ver §9.

---

## 4. Hallazgo no pre-registrado: la identidad tiene **niveles**, no roturas

Etiquetado `POST_HOC`. No estaba en la predicción y por tanto **no cuenta como confirmación**; cuenta
como medición nueva.

La primera clasificación de identidad tenía dos veredictos y arrojó `8 IDENTIDAD_DISCREPANTE` sobre 26.
Ese número, leído solo, habría mandado a corregir **8 registros correctos**. Al abrir las 8 filas:

**En 8 de 8, el `self` de `π_ORCID` es exactamente el `conceptdoi` de la versión que declara `π_API`**
— es decir, las dos cartas nombran **el mismo depósito** y discrepan sólo en **qué nivel de DOI
llaman `self`**. Es el mismo fenómeno que el atlas de licencias ya resuelve con `ν`, aplicado al
vocabulario de identidad: `HEREDADA_EQUIVALENTE` para DOIs.

La relación del lado del concepto se midió con tres sondas reproducibles (§8) y se parte en dos:

| sub-patrón | filas | qué es |
|---|---|---|
| `π_ORCID.conceptdoi == π_API.doi` — **inversión perfecta** | 5 | ORCID llama `self` al concepto y ancla el concepto a la versión; Zenodo, al revés |
| `π_ORCID.conceptdoi` resuelve a **otra versión del mismo concepto** | 3 | `24549370`, `24506009`, `23507586`: cada uno devuelve `conceptdoi` = el `conceptdoi` de `π_API` |
| **rotura real de identidad** | **0** | — |

Las tres sondas, medidas (§8, comando exacto):

```
24549370 : doi=10.5281/zenodo.24549370 concept=10.5281/zenodo.24547119
24506009 : doi=10.5281/zenodo.24506009 concept=10.5281/zenodo.24506008
23507586 : doi=10.5281/zenodo.23507586 concept=10.5281/zenodo.23507585
```

Cada `concept` devuelto es el `conceptdoi` de la fila correspondiente. **No hay ninguna obra cuyo
`self` de ORCID apunte a un objeto distinto.**

**Consecuencia para el corpus:** un lector que compare DOIs con `==` sobre el campo `self` **inventará
roturas de identidad** en un tercio del censo. La lección del `CAMPO_COPIADO` y la de
`IDENTIDAD_NIVEL_CONCEPTO` son la misma: *un campo con el nombre correcto en el nivel equivocado es
indistinguible de un error, y el instrumento que no declara el nivel lo va a leer como error.*
Por eso `clasificar_identidad` emite **tres** veredictos y no dos, y por eso el certificado publica
`identidad_corroborada`, `identidad_nivel_concepto` e `identidad_discrepante` por separado.

---

## 5. Predicciones: una confirmada, una refutada

| id | cota | claim pre-registrado | medido | veredicto |
|---|---|---|---|---|
| `PRED-M2B-1` | ±0,25 | `divergencia_conteos = 0` | 0 | **CONFIRMADA** |
| `PRED-M2B-2` | ±0,20 | `heredada = 15 · rotura = 0 · crecimiento = 11` | 15 · 0 · **9** | **REFUTADA** |

**Por qué la refutación vale más que la confirmación.** Se predijo `crecimiento = 11` razonando que
la carta nueva «sólo puede añadir equivalencias sobre las 11 directas» — es decir, se predijo el
**techo** y se escribió como si fuera el **valor**. Medido: 9. Las 2 filas que faltan son
`234471396` / `24511463` y `230721649` / `23507847`, las dos `DIRECTA_SPDX` cuya identidad resulta ser
de nivel concepto. La predicción confundió *cuántas filas podían* ganar equivalencia con *cuántas
iban a* ganarla. El techo era correcto; el valor no.

**El techo, con la clasificación refinada, es exactamente 11** (`crecimiento_con_nivel = 11`). Es
decir: la predicción no estaba mal por el mecanismo, estaba mal por leer una cota como un punto. Se
deja `REFUTADA` y **no se reescribe** a la luz del dato: una predicción que se corrige después de
medir ya no es una predicción. Lo que se publica es la corrección del *instrumento* (§4) y la
refutación de la *predicción*, que son dos actos distintos.

---

## 6. Las 26 obras bajo las tres cartas

`vistas` = `vistas_licencia_nativas` (las 2 vistas que el derivado contaba) · `cartas` =
`vistas_cartas_nativas` (cobertura de la corrida, 3) · `derivado` = valor de `AUDITORIA_CENSO_M2.json`.

| # | `put_code` | `record_id` | vistas | cartas | licencia | `resuelto_a` | identidad | derivado |
|---|---|---|---|---|---|---|---|---|
| 1 | 234651293 | 24548464 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 2 | 234638952 | 24601553 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 3 | 234637272 | 24546808 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_CORROBORADA | 2 |
| 4 | 234777311 | 24574978 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_CORROBORADA | 2 |
| 5 | 234777682 | 24575076 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 6 | 234777625 | 24575071 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 7 | 234777688 | 24575087 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 8 | 234764456 | 24572593 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 9 | 234764556 | 24547853 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_CORROBORADA | 2 |
| 10 | 234471396 | 24511463 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 11 | 233646499 | 24293666 | 2 | 3 | HEREDADA_EQUIVALENTE | `apache-2.0` | IDENTIDAD_CORROBORADA | 2 |
| 12 | 232231140 | 23955654 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 13 | 231778326 | 23790085 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 14 | 231091693 | 23605955 | 2 | 3 | HEREDADA_EQUIVALENTE | `apache-2.0` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 15 | 231322105 | 23526184 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 16 | 230721649 | 23507847 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_NIVEL_CONCEPTO | 2 |
| 17 | 230733551 | 23512293 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 18 | 230735736 | 23513541 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 19 | 230720911 | 23506724 | 2 | 3 | HEREDADA_EQUIVALENTE | `apache-2.0` | IDENTIDAD_CORROBORADA | 2 |
| 20 | 231322100 | 23507563 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_CORROBORADA | 2 |
| 21 | 231322096 | 23363121 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 22 | 231322086 | 23329941 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_CORROBORADA | 2 |
| 23 | 231322090 | 23329943 | 2 | 3 | HEREDADA_EQUIVALENTE | `mit` | IDENTIDAD_CORROBORADA | 2 |
| 24 | 231322077 | 23289363 | 2 | 3 | DIRECTA_SPDX | `cc-by-4.0` | IDENTIDAD_CORROBORADA | 2 |
| 25 | 231322051 | 23288831 | 2 | 3 | HEREDADA_EQUIVALENTE | `agpl-3.0-only` | IDENTIDAD_CORROBORADA | 2 |
| 26 | 231322676 | 22801167 | 2 | 3 | DIRECTA_SPDX | `cc-by-nc-nd-4.0` | IDENTIDAD_CORROBORADA | 2 |

Reparto: **15** heredadas (11 `mit`, 3 `apache-2.0`, 1 `agpl-3.0-only`) · **11** directas
(10 `cc-by-4.0`, 1 `cc-by-nc-nd-4.0`) · **0** roturas · **0** `NO_MEDIDO`.
Identidad: **18** corroboradas · **8** nivel concepto · **0** discrepantes.

---

## 7. Actualización de la tabla §10.4 y estado de la regla de parada

La regla de parada de §10.4 dice: *un candidato con `P < 0,40` no abre frente mientras alguno con
`P ≥ 0,75` siga sin cerrar.* Los dos candidatos con `P ≥ 0,75` **acaban de cerrarse**, así que la
regla cambia de estado y hay que decir en qué estado queda, no sólo citarla.

| candidato | `P` antes | estado | `P` después | por qué |
|---|---|---|---|---|
| `vistas_consultadas` nativo | 0,85 | **CERRADO** | — | medido `APORTA`: 26/26 sin divergencia de conteo **y** 11 filas con `CAMPO_COPIADO` |
| tercera carta `π_ORCID` | 0,75 | **CERRADO** | — | `P-M2-1 CONFIRMADA`; tres cubos sobre 26 filas, no un cubo único |
| `--alias-url` con sello de fecha | 0,60 | **abierto, el primero** | 0,60 | cableado y con fecha `2026-12-01`, **no ejercitado** contra `zenodo.org/api/vocabularies/licenses/` (§9) |
| recibo dual como artefacto de depósito | 0,50 | abierto | 0,50 | sin medir |
| raíz firmada para acotar `Ω(k)` (Módulo III) | 0,35 | **sigue cerrado** | 0,35 | ver abajo |

**Sobre el Módulo III.** Literalmente, la regla ya no lo bloquea: no queda ningún candidato
`P ≥ 0,75` abierto. Se mantiene cerrado por dos razones que sí son medidas y una que es de criterio:

1. **Sigue siendo el mínimo de la tabla** (`0,35` < `0,60` y `0,50`), y su falsador declarado —«si el
   conjunto de hojas verificables no se distingue de “confío en el archivo entero”, no hay subconjunto
   que acotar»— **no se ha ejercitado ni una vez**. Un candidato cuyo falsador nunca se ha tocado no
   está cerrado ni abierto: está sin empezar.
2. **Es esquema nuevo, no extensión.** Los dos cerrados hoy fueron extensiones del mismo instrumento
   (una carta más, un campo contado en el sitio correcto). III exige un régimen de confianza que este
   corpus no tiene medido.
3. **Criterio:** el corpus gana con un invariante cerrado que los demás puedan citar. Hoy ganó dos.

**El siguiente frente es `--alias-url` (`P = 0,60`)**, y su falsador ya está escrito: *si el
vocabulario público no expone ids que resuelvan los alias medidos, el mapa local era la única fuente.*
La medición es barata —15 alias, un `GET` cada uno— y su resultado decide si `ν` es mapa local o
referencia fechada, que es exactamente lo que el Módulo II dejó como supuesto.

**Regla de parada, reformulada con lo aprendido:** el bloqueo por `P ≥ 0,75` era un bloqueo por
*prior*. Ya no hay priors de ese tamaño en la tabla; queda un candidato con falsador sin tocar. La
condición honesta para abrir un frente nuevo no es que su `P` sea alto, es que **su falsador sea
barato de ejercitar**. `--alias-url` lo es; III no.

---

## 8. Digestos y comandos reproducibles

Todo digesto citado aquí se reproduce con `shasum -a 256 <archivo>` desde
`/Users/marlene/investigacion-custodia-determinista/`.

**Artefactos de esta adenda**

```
shasum -a 256 reconciliar_nativo_3cartas_m2b.py CENSO_NATIVO_3CARTAS_M2B.json
```

El digesto de **esta adenda** no puede publicarse aquí: un archivo no puede contener su propio
sha256. Se publica en el bloque de cierre del turno, no en su cuerpo.

| archivo | sha256 |
|---|---|
| `reconciliar_nativo_3cartas_m2b.py` | `801bda70a5d735c9…` |
| `CENSO_NATIVO_3CARTAS_M2B.json` | `4d9f4c2caf611460…` |

**Módulo I — sellados, verificados intactos en esta corrida (6/6)**

```
shasum -a 256 verificador_algebra_custodia.py reconciliar_orcid_zenodo_26.py \
  PREPRINT_ALGEBRA_CUSTODIA_DETERMINISTA_ES.md EVIDENCIA_ALGEBRA_CUSTODIA.json \
  CENSO_ORCID_ZENODO_26.json CENSO_ORCID_ZENODO_26.md
```

| archivo | sha256 |
|---|---|
| `verificador_algebra_custodia.py` | `0246afb7ec9e56c4…` |
| `reconciliar_orcid_zenodo_26.py` | `6fe8fc409e195c94…` |
| `PREPRINT_ALGEBRA_CUSTODIA_DETERMINISTA_ES.md` | `1538952e258d974e…` |
| `EVIDENCIA_ALGEBRA_CUSTODIA.json` | `121cc220a89cdc1b…` |
| `CENSO_ORCID_ZENODO_26.json` | `b6d176db8e776b1c…` |
| `CENSO_ORCID_ZENODO_26.md` | `74218ff51c03219b…` |

**Módulo II — sellados, verificados intactos en esta corrida (5/5)**

```
shasum -a 256 verificador_algebra_custodia_m2.py auditor_multivista_m2.py \
  EVIDENCIA_ALGEBRA_CUSTODIA_M2.json AUDITORIA_CENSO_M2.json PREPRINT_ALGEBRA_CUSTODIA_M2_ES.md
```

| archivo | sha256 |
|---|---|
| `verificador_algebra_custodia_m2.py` | `fd38b0a26007f014…` |
| `auditor_multivista_m2.py` | `4aa954b76daadb29…` |
| `EVIDENCIA_ALGEBRA_CUSTODIA_M2.json` | `3e3514039df92319…` |
| `AUDITORIA_CENSO_M2.json` | `c0077e7f700df9e9…` |
| `PREPRINT_ALGEBRA_CUSTODIA_M2_ES.md` | `361a58868ab1d89e…` |

**Comandos de la corrida**

```
# banco, determinismo y aislamiento de mutantes (0 sockets)
PYTHONDONTWRITEBYTECODE=1 python3 -B reconciliar_nativo_3cartas_m2b.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B reconciliar_nativo_3cartas_m2b.py --mutacion M2B_1
PYTHONDONTWRITEBYTECODE=1 python3 -B reconciliar_nativo_3cartas_m2b.py --mutacion M2B_2
PYTHONDONTWRITEBYTECODE=1 python3 -B reconciliar_nativo_3cartas_m2b.py --mutacion M2B_3

# corrida viva (sólo GET públicos de solo lectura) y verificación
PYTHONDONTWRITEBYTECODE=1 python3 -B reconciliar_nativo_3cartas_m2b.py --ejecutar
PYTHONDONTWRITEBYTECODE=1 python3 -B reconciliar_nativo_3cartas_m2b.py --verificar-certificado
```

**Las tres sondas del §4** (una por fila, `GET` de solo lectura):

```
for r in 24549370 24506009 23507586; do
  curl -s --max-time 20 "https://zenodo.org/api/records/$r" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("doi"), d.get("conceptdoi"))'
done
```

Salida medida: `10.5281/zenodo.24549370 10.5281/zenodo.24547119` ·
`10.5281/zenodo.24506009 10.5281/zenodo.24506008` · `10.5281/zenodo.23507586 10.5281/zenodo.23507585`.

---

## 9. Lo que esta adenda **no** mide

Se escribe porque el corpus cobra más caro un cero implícito que un hueco declarado.

- **`--alias-url` no se ejercitó contra `zenodo.org/api/vocabularies/licenses/`.** El normalizador
  quedó cableado con sello `2026-12-01` y las 15 heredadas se resuelven con él, pero la corrida viva
  no hizo esos 15 `GET` de vocabulario. El candidato `P = 0,60` sigue **abierto**: lo que aquí se
  mide es que `ν` funciona, no que el vocabulario público lo respalde.
- **`fuente_orcid = DataCite` en 26/26** es lo que devuelve la carta. **No** se ha medido si DataCite
  copia desde Zenodo o al revés: la dirección de la dependencia es `NO_MEDIDO`, y por eso la carta
  vale como corroboración y no como fuente independiente.
- **La causa de la inversión concepto/versión en las 8 filas es `NO_MEDIDO`.** Se midió el patrón
  (8/8 `self` = `conceptdoi` de `π_API`) y las 3 excepciones del lado del concepto; no se midió *por
  qué* ORCID lo registró así. Se nombra el hueco en vez de rellenarlo con una explicación.
- **`vistas_consultadas` nativo no se ha medido fuera de este snapshot.** Las 26 obras son una
  población, no un universo; el censo de terceros no se toca.
- **Ningún `POST`/`PUT`.** Las **78** peticiones registradas en el certificado (26 obras × 3 cartas,
  `http = {api, pagina, orcid}` por fila) son `GET` de solo lectura contra `zenodo.org` y
  `pub.orcid.org`; cero escrituras externas, cero credenciales.

---

## 10. Cierre

Los dos candidatos que el Módulo II dejó abiertos quedan **cerrados con medición**, no con argumento:
el campo nativo aporta por procedencia aunque su valor coincida en 26/26, y la tercera carta
discrimina en tres cubos sobre las mismas 26 filas. La predicción `P-M2-1` se **confirma**; la
predicción propia `PRED-M2B-2` se **refuta** y se deja refutada.

El hallazgo que no se buscaba —la identidad tiene nivel de concepto y nivel de versión, con **0**
roturas reales donde la primera etiqueta decía 8— es el que más cambia el corpus: no porque añada un
teorema, sino porque añade un **veredicto que faltaba**, y un veredicto que falta se convierte en
trabajo inventado para el siguiente lector.

El perímetro queda intacto: 11/11 artefactos sellados con su digesto, los cuatro árboles congelados,
cero archivos ajenos tocados.

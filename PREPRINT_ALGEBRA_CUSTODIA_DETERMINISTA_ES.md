# Álgebra de recibos de custodia determinista

### Canonización, composición y aislamiento de entropía — con banco de falsación ejecutable

**Autor:** José Alexis Román Martínez · ORCID [`0009-0001-9116-075X`](https://orcid.org/0009-0001-9116-075X)
**Versión:** 1.0 · 2-dic-2026
**Licencia:** CC-BY-4.0 (texto) · AGPL-3.0-only (código de `protocol-core`)
**Evidencia:** `EVIDENCIA_ALGEBRA_CUSTODIA.json` · `CENSO_ORCID_ZENODO_26.json`
**Banco:** `verificador_algebra_custodia.py` (stdlib pura, 0 dependencias)
**Estado:** tres teoremas, 12 filas, 3 mutaciones aisladas, determinismo bit a bit

---

## 0. Qué afirma este trabajo y qué no

Una cadena de custodia se puede vender como promesa o como teorema. Este documento
elige lo segundo: cada afirmación estructural viene con una fila ejecutable que la
falsea y con una mutación que, al inyectar el defecto correspondiente, enrojece
**sólo** las filas de su propio teorema.

Lo que **no** se afirma: que el esquema sea criptográficamente seguro frente a un
adversario con capacidad de colisión sobre `SHA-256`; que la cota de localización sea
`O(log k)` en el sentido asintótico de teoría de la complejidad (es exacta y su
número de sondas es `⌈log₂ k⌉`, medido, no estimado); ni que las etiquetas de licencia
de Zenodo se puedan corregir por API — eso queda `NO_MEDIDO` (§7.4).

---

## 1. Convenciones

Sea `Σ*` el conjunto de cadenas finitas sobre bytes. Fijamos `H := SHA-256`, escrita
en hexadecimal minúscula, `H : Σ* → {0,1}^256`.

**1.1 (Espacio de presentaciones).** Llamamos `𝓜` al conjunto de *presentaciones
brutas*: documentos JSON con claves desordenadas, texto sin normalizar, espacios
redundantes y listas cuyo orden no es significativo. `𝓜` es lo que un humano, una
librería de serialización o un cliente HTTP distinto producen para *el mismo* hecho.

**1.2 (Canonización).** `κ : 𝓜 → 𝓜₀ ⊂ 𝓜` es el operador que (i) normaliza el texto a
NFC, (ii) colapsa espacios redundantes, (iii) ordena claves lexicográficamente por su
forma NFC, y (iv) ordena las listas declaradas como no significativas, preservando el
orden de las declaradas como secuencia.

**1.3 (Relación de equivalencia).** `m₁ ~_κ m₂ ⟺ κ(m₁) = κ(m₂)`. La clase
`[m₀]_κ = {m ∈ 𝓜 : κ(m) = κ(m₀)}` es la **fibra** de `m₀`. Su cardinal es lo que mide
la calidad de `κ`.

**1.4 (Digestos).** `digesto_canónico(m) := H(κ(m))` y `digesto_bruto(m) := H(m)`.
La distinción no es cosmética: son dos funciones con dominios de cociente distintos.

---

## 2. Teorema C7.1 — homomorfismo de canonización y cociente de equivalencia

> **C7.1.** `H ∘ κ` factoriza por la relación `~_κ`: es constante en cada fibra. `H`
> no lo hace: sobre la misma fibra su imagen tiene cardinal `> 1`. Además `H ∘ κ` es
> inyectiva sobre presentaciones canónicas distintas.

**Demostración.** Si `m₁ ~_κ m₂` entonces `κ(m₁) = κ(m₂)` por 1.3, y como `H` es una
función, `H(κ(m₁)) = H(κ(m₂))`. Luego `H ∘ κ` desciende al cociente `𝓜/~_κ`, es decir
`H ∘ κ = (H|_{𝓜₀}) ∘ κ̄` con `κ̄ : 𝓜/~_κ → 𝓜₀` biyectiva por construcción. Para el
segundo aserto basta un testigo: dos presentaciones que difieran sólo en el orden de
una clave producen cadenas de bytes distintas y, aplicándoles `H` directamente,
digestos distintos; no hay colisión, hay **dispersión cardinal**, que es el modo de
fallo real. La inyectividad sobre `𝓜₀` se apoya en `SHA-256`; el banco la mide sobre
24 presentaciones distintas, no la demuestra —ver §2.1, límite declarado—. ∎

### 2.1 Medición (`C7.1.a`–`C7.1.d`)

La fibra del testigo se genera exhaustivamente: 6 permutaciones del objeto × 4
variantes de normalización (NFC/NFD × espacios simples/triples) × 3 órdenes de lista
no significativa = **72 presentaciones** de la misma tarjeta de custodia.

| fila | qué mide | medido | lectura |
|---|---|---|---|
| `C7.1.a` | `|{H(κ(m)) : m ∈ [m₀]_κ}|` | **1** sobre 72 | `κ` colapsa la fibra |
| `C7.1.b` | `|{H(m) : m ∈ [m₀]_κ}|` | **48** sobre 72 | `H` desnuda no factoriza |
| `C7.1.c` | presentaciones canónicas distintas | **24 → 24** digestos | sin colisión observada |
| `C7.1.d` | idempotencia | `κ(κ(m)) = κ(m)` | `κ` es proyección |

El número `48` —y no `72`— es informativo: hay colisiones de bytes entre presentaciones
distintas (las que sólo difieren en la normalización Unicode colapsan a la misma
cadena de bytes si el codificador ya emite NFC). Es decir, `H` **pierde** información
de presentación por dos vías a la vez, lo que refuerza el argumento: la fibra no es
una curiosidad de orden de claves.

**Falsador (`M7_1`).** Se sustituye `κ` por la identidad. `C7.1.a` pasa de 1 a **48** y
`C7.1.d` enrojece; `C7.2` y `C7.3` quedan intactos. RC 1, aislamiento OK.

---

## 3. Teorema C7.2 — semigrupo asociativo de composición de recibos

### 3.1 El defecto de la recurrencia por pares

La formulación ingenua de un recibo compuesto es

```
d(r_ac) = H( d(r_ab) ‖ d(r_bc) ‖ κ(meta_ac) )                                    (★)
```

y **no es asociativa**. Contraejemplo medido (fila `C7.2.a2`): sobre la cadena
`A → B → C → D`,

```
((r_ab ∘ r_bc) ∘ r_cd)  →  digesto d₁
( r_ab ∘ (r_bc ∘ r_cd)) →  digesto d₂        d₁ ≠ d₂
```

La causa es estructural, no un bug: en `(★)` el digesto interior ya está **congelado**
antes de que el metadato exterior entre en el hash, así que el árbol de agrupación
queda grabado en el resultado. Con `(★)` la composición es un **magma libre**, no un
semigrupo, y un recibo compuesto no podría re-derivarse de otra manera que repitiendo
exactamente el mismo árbol.

### 3.2 La definición correcta: secuencia plana de eslabones

Un recibo `r_ab` se representa por su **secuencia de eslabones**

```
r = ⟨ ℓ₁, …, ℓ_k ⟩,   ℓ_j = κ( (de_j, a_j, meta_j) )
```

y el digesto se define sobre la secuencia plana, no sobre pares anidados:

```
d(r)      = H( ℓ₁ ‖ ℓ₂ ‖ … ‖ ℓ_k )                                              (★★)
prefijo(r, j) = H( ℓ₁ ‖ … ‖ ℓ_j )
```

> **C7.2.** Con `(★★)`: (a) la composición es asociativa; (b) es estrictamente no
> conmutativa cuando el origen y el destino difieren; (c) la adulteración de un byte
> en el paso `i` se localiza en el índice exacto `i` sin falsos positivos en `[1, i-1]`.

**Demostración (a).** Concatenar es asociativa en `Σ*`: si
`r_ab = ⟨ℓ₁..ℓ_p⟩`, `r_bc = ⟨ℓ_{p+1}..ℓ_q⟩`, `r_cd = ⟨ℓ_{q+1}..ℓ_n⟩`, entonces ambos
paréntesis producen la **misma** secuencia `⟨ℓ₁..ℓ_n⟩` y por tanto el mismo `H(·)`.
La operación `∘` es la concatenación de secuencias y hereda su asociatividad. ∎

**Demostración (b).** `r_ab ∘ r_bc` concatena `⟨ℓ₁..ℓ_q⟩`; `r_cb ∘ r_ba` concatena los
eslabones en orden inverso. Si `A ≠ C`, al menos un eslabón difiere en su campo
`de`/`a`, y por C7.1 las secuencias canónicas difieren; `H` sobre secuencias distintas
da digestos distintos con probabilidad abrumadora. Medido en `C7.2.b`: rojo. ∎

**Demostración (c).** Sea `r` correcto y `r'` el adulterado en el paso `i`. Para
`j < i` el prefijo no contiene el byte alterado, luego `prefijo(r, j) = prefijo(r', j)`.
Para `j ≥ i` el prefijo sí lo contiene, y como `SHA-256` es sensible a la entrada,
`prefijo(r, j) ≠ prefijo(r', j)`. La función

```
φ(j) = 1[ prefijo(r, j) ≠ prefijo(r', j) ]
```

es por tanto una **función escalón**: vale 0 para `j < i` y 1 para `j ≥ i`. La
búsqueda binaria sobre un predicado monótono devuelve el mínimo `j` con `φ(j) = 1`, que
es `i` exactamente, en `⌈log₂ k⌉` sondas. No hay aproximación ni ventana de
incertidumbre: el índice es exacto. ∎

### 3.3 Medición

| fila | qué mide | medido |
|---|---|---|
| `C7.2.a` | asociatividad por secuencia plana | k=3 OK · k=16 OK · k=64 OK |
| `C7.2.a2` | la recurrencia `(★)` | **2 digestos distintos** para el mismo recibo `A→D` |
| `C7.2.b` | no conmutatividad | `r_ab ∘ r_bc ≠ r_cb ∘ r_ba` |
| `C7.2.c` | localización exacta | k=8 → paso **5** en 3 sondas · k=16 → paso **3** en 4 · k=64 → paso **41** en 6 · **0 falsos positivos** en `[1, i-1]` |
| `C7.2.d` | composición inválida | `A→B` con `C→D` levanta `TypeError` |

Las sondas coinciden con `⌈log₂ k⌉` en los tres casos (3, 4, 6). La fila `C7.2.a2` es
la más valiosa del banco: **documenta un error de la especificación original** en vez
de esconderlo.

**Falsador (`M7_2`).** Se rompe la monotonía de `φ` (se busca el primer índice cuya
*ventana* de 2 eslabones difiera). `C7.2.c` reporta `k=8 i=5: localizado en 4 con 0
falsos positivos` — es decir, se detecta el defecto **y** se demuestra que el índice
devuelto es incorrecto. `C7.1` y `C7.3` quedan intactos. RC 1, aislamiento OK.

---

## 4. Teorema C7.3 — invariancia bajo entorno nulo

Sea `F(I, E)` un constructor determinista con entrada explícita `I` y estado ambiental
`E` (`LC_ALL`, `TZ`, `PYTHONHASHSEED`, orden de inserción no canónico).

> **C7.3.** Existe `E₀ = ∅` tal que `Var_E(F(I, E₀)) = 0` para todo `I`. Y existe un
> constructor que **no** es invariante: sobre un entorno hostil `E_c` de cardinal 6 su
> salida se dispersa en 6 clases.

Ambos asertos se miden con **programas reales**, no con modelos: dos fragmentos de
código Python ejecutados en subproceso con `python3 -I -S -c` y un diccionario `env`
pasado explícitamente. `env={}` es un entorno genuinamente vacío, no uno heredado.

- `_CODIGO_PURO` ordena, formatea y serializa con claves ordenadas y sin consultar el
  entorno.
- `_CODIGO_FUGA` interpola `strftime` con la zona local, `locale` implícito y un `set`
  cuyo orden depende de `PYTHONHASHSEED`.

| fila | qué mide | medido |
|---|---|---|
| `C7.3.a` | dispersión de `F_puro` | **1** clase en `E₀` · **1** clase en `E_c` (6 entornos hostiles) |
| `C7.3.b` | `F_ambiente` sobre `E₀` | **1** clase — el entorno nulo no deja entrar entropía |
| `C7.3.c` | `F_ambiente` sobre `E_c` | **6** clases sobre 6 entornos — la deriva se mide, no se supone |

El aserto (c) es el que da valor comercial al teorema: **`F_ambiente` demuestra que la
deriva es medible**. Un corpus que sólo probara (b) tendría un test que pasa siempre y
no distingue un constructor limpio de uno sucio.

**Falsador (`M7_3`).** Se hace que `_CODIGO_PURO` consulte `TZ`. `C7.3.a` pasa a
`dispersión 1 en E0 · 6 en E_c`; `C7.1` y `C7.2` quedan intactos. RC 1.

---

## 5. Tabla de mutaciones disjuntas

Cada mutación inyecta un defecto aislado y debe enrojecer **sólo** su teorema.

| mutación | defecto inyectado | filas que enrojecen | filas intactas | RC |
|---|---|---|---|---|
| `M7_1` | `κ := id` | `C7.1.a`, `C7.1.d` | 10 | 1 |
| `M7_2` | monotonía de `φ` rota | `C7.2.c` | 11 | 1 |
| `M7_3` | `F_puro` consulta `TZ` | `C7.3.a` | 11 | 1 |
| `VISTA_UNICA`¹ | el reconciliador deja de leer la página | 4 filas de licencia | resto | 1 |

¹ Mutación del §7, aplicada al lector de censo y no al banco algebraico. Se lista
aparte porque su sujeto es distinto: el banco mide teoremas, el reconciliador mide
registros externos.

El aislamiento es lo que hace que este banco sea un instrumento y no una colección de
tests: si `M7_2` enrojeciera también `C7.1`, el banco estaría midiendo un acoplamiento
inexistente en la teoría.

---

## 6. Determinismo del banco

Dos corridas consecutivas de `--self-test` producen salidas **idénticas byte a byte**,
verificadas con `cmp` sobre la captura completa de `stdout`:

```
huella interna    d45e83d1ff556156
sha256 salida     a8a685e858c508aac2f52e8999b6bcaf95f83ed80c12c80664e54c7cf1c88d43
```

Esto importa porque `C7.3` sólo tiene sentido si el instrumento que lo mide es él mismo
invariante bajo entorno. Un banco que se dispersara entre corridas no podría
distinguir la deriva del sujeto de la deriva del observador.

---

## 7. Censo ORCID ↔ Zenodo de 26 obras

### 7.1 Resultado

| medida | valor |
|---|---|
| obras en ORCID `0009-0001-9116-075X` | 26 |
| registros Zenodo medidos | 26 |
| con el iD en `creators[].orcid` | **26** |
| sin el iD | 0 |
| licencias con id vigente en el vocabulario | 11 |
| licencias con id heredado | 15 |
| licencias **rotas** | **0** |
| no medidos | 0 |
| conceptos con varias versiones | 0 |

### 7.2 El hallazgo: dos APIs, dos representaciones

La primera corrida del lector reportó **15 licencias rotas**. Era falso. La causa es
que Zenodo expone la licencia dos veces con vocabularios distintos:

- `GET /api/records/<id>` → `metadata.license.id` con el vocabulario **pre-SPDX**
  (`mit-license`, `apache2.0`, `apgl-v3`).
- `GET /api/vocabularies/licenses/<ese-id>` → **404**, porque el vocabulario vigente
  tiene **444** ids y ninguno de esos tres está entre ellos.
- `GET https://zenodo.org/records/<id>` (la página pública) → embeber
  `metadata.rights[].id` ya normalizado a **SPDX** (`mit`, `apache-2.0`,
  `agpl-3.0-only`).

El mapeo es del servidor y total:

| `metadata.license.id` | resuelve a (SPDX) | registros |
|---|---|---|
| `mit-license` | `mit` | 11 |
| `apache2.0` | `apache-2.0` | 3 |
| `apgl-v3` | `agpl-3.0-only` | 1 |

Que `apgl-v3` sea un *typo* del servidor (no `agpl-`) y que aun así resuelva es la
prueba de que el alias vive en el servidor y no en el registro: no hay nada que
corregir en los 26 metadatos.

### 7.3 El defecto era mío, no del registro

Al preparar el depósito de `protocol-core` v0.3.2 se eligió `agpl-3.0-or-later` porque
era el id que el vocabulario respondía con 200. Es un error de razonamiento: el
vocabulario dice **qué etiquetas existen**, no **qué licencia se concedió**.

Tres fuentes independientes dicen `-only`:

1. `protocol-core/CITATION.cff:52` → `license: AGPL-3.0-only`.
2. `protocol-core/CITATION.cff:9` → reparto por ruta (`src/protocol/*.py`, `tests/*.py`)
   bajo esa licencia.
3. El registro Zenodo `23288831` («Protocolo de Custodia Determinista y Reserva de
   Ranuras — protocol-core 0.1.0») resuelve a `agpl-3.0-only`.

Publicar bajo `-or-later` habría concedido **más** de lo que el repositorio declara. El
despachador quedó corregido a `agpl-3.0-only` y su banco ampliado: revertir a
`-or-later` produce 2 fallos. Ésta es la lección operativa del §7.2 aplicada a nosotros
mismos — leer una sola vista no sólo hace parecer rotos 15 registros correctos, también
hace parecer correcta una licencia equivocada.

### 7.4 Lo que queda `NO_MEDIDO`

- Si un `PUT` de metadatos que reenvíe un id heredado sería rechazado por Zenodo.
  Requiere una escritura; no se hizo.
- Si existen obras del autor fuera de ORCID o de Zenodo. El universo declarado es
  «las 26 obras públicas del ORCID»; nada se afirma sobre las demás.

---

## 8. Reproducción exacta

```bash
cd ~/investigacion-custodia-determinista

# Banco algebraico: 12/12, determinismo, certificado
python3 verificador_algebra_custodia.py --self-test            # RC 0
python3 verificador_algebra_custodia.py --self-test --mutacion M7_1   # RC 1, sólo C7.1
python3 verificador_algebra_custodia.py --self-test --mutacion M7_2   # RC 1, sólo C7.2
python3 verificador_algebra_custodia.py --self-test --mutacion M7_3   # RC 1, sólo C7.3
python3 verificador_algebra_custodia.py --certificado EVIDENCIA_ALGEBRA_CUSTODIA.json

# Reconciliador: stub local primero, red después
python3 reconciliar_orcid_zenodo_26.py --self-test                       # RC 0, cero red
python3 reconciliar_orcid_zenodo_26.py --self-test --mutacion VISTA_UNICA  # RC 1, 4 fallos
python3 reconciliar_orcid_zenodo_26.py --ejecutar                        # RC 0, 26 obras
```

---

## 9. Falsadores vivos

Cada afirmación de este documento tiene una condición de muerte declarada:

| afirmación | muere si |
|---|---|
| C7.1 `H∘κ` es constante en la fibra | aparece un `m` con `κ(m)=κ(m₀)` y digesto distinto (imposible salvo colisión de `H`) o un `m` con `κ(m)≠κ(m₀)` en su propia fibra (bug de `κ`) |
| C7.1.c sin colisión | dos presentaciones canónicas distintas dan el mismo digesto |
| C7.2.a asociatividad | una cadena de longitud arbitraria da dos digestos según el paréntesis |
| C7.2.c localización exacta | un solo falso positivo en `[1, i-1]`, o un índice devuelto distinto de `i` |
| C7.3.`a` invariancia | una corrida de `F_puro` en `env={}` difiere de otra |
| §7.2 alias total | un registro con id heredado que la página **no** resuelva |

La fila `C7.2.a2` no es una debilidad del banco: es el banco haciendo su trabajo sobre
la especificación que lo encargó.

---

## Apéndice A — por qué esto vale comercialmente

El argumento de venta de una cadena de custodia no es «guardamos hashes». Es:

1. **Reproducibilidad demostrada** (C7.3): el recibo no cambia si cambia la máquina, el
   locale o la zona horaria. Es la propiedad que un auditor pregunta primero.
2. **Composición con álgebra** (C7.2): dos recibos de dos proveedores se pueden unir y
   el resultado se verifica sin reabrir ninguno de los dos.
3. **Localización exacta del daño** (C7.2.c): ante una adulteración, el índice del paso
   afectado sale en `⌈log₂ k⌉` sondas. No se re-audita la cadena entera.
4. **Canonización probada** (C7.1): el mismo hecho presentado por dos clientes distintos
   produce un solo digesto, y el banco mide cuántas presentaciones colapsa (72 → 1).

Estas cuatro propiedades son verificables por el cliente con el banco incluido, sin
confiar en nuestra palabra. Esa es la diferencia entre un informe y un certificado.

# Auditoría de `formalizacion-monotile` · solo lectura · 2026-12-03

Sujeto: `/Users/marlene/formalizacion-monotile`, HEAD `beb9e3a7808c`, árbol limpio.
Modo: **solo lectura**. No se ejecutó `lake build` (habría escrito `.lake/`); la única
ejecución fue la importación de los módulos del propio frente con `python3 -B` y
`PYTHONDONTWRITEBYTECODE=1`, que no deja `__pycache__`.

## Sello de perímetro (`ΔA = 0`)

| objeto | antes | después |
|---|---|---|
| `formalizacion-monotile` | `beb9e3a7808c` · 0 sucias · `e3b0c44298fc1c14` | idéntico |
| `platino-labs` | `b8c71ef76f57` · 25 sucias · `0ee325420600be08` | idéntico |
| `__pycache__`/`.pyc` en el sujeto | 0 | 0 |

## 1. `EVIDENCIA_ESTADO.json`: 24/24 artefactos

El frente publica `bytes`, `lineas` y `sha256` de cada artefacto. Se recomputaron los tres
campos sobre el fichero real:

```
artefactos=24  ok=24  mismatch=0  ausente=0
```

| grupo | ficheros | resultado |
|---|---|---|
| `FormalizacionMonotile/Hat/*.lean` | 9 | 9/9 `bytes`, `lineas` y `sha256` exactos |
| `scripts/*.py` | 15 | 15/15 exactos |

Muestra (los 3 mayores): `P1_Podado.lean` 376 154 B · 13 303 líneas · `5e2bf5b298314550…`;
`P1_Kernel.lean` 93 620 B · 4 539 líneas · `6b91e63de308fbaf…`; `P0.lean` 39 572 B ·
1 462 líneas · `6f57850c60c56605…`. Los 24 digests completos coinciden, no solo el prefijo.

## 2. Hashes cruzados en las demás evidencias: 8/8

Se extrajeron todos los `hex64` de los otros `EVIDENCIA_*.json` (excluyendo el estado):

```
hex64_unicos=8  resueltos_a_fichero=8  sin_resolver=0
```

Cada uno resuelve por contenido a un fichero del árbol (`P0.lean`, `P1_Kernel.lean`,
`P1_Reescala.lean`, `P2_Sustitucion.lean`, `certificado_p1.py`, `generar_p0_hat.py`,
`generar_p2_sustitucion.py`, `hat.py`). Ningún hash huérfano.

## 3. Afirmaciones del `README.md`, recomputadas

Se reconstruyó el parche con `hat.base_metatiles()` + `hat.construct_patch()` y se aplicó el
verificador del propio frente (`generar_p0_hat.verificar`), sin escribir:

```
tiles            : 77
vertices/tile    : [13]
pares con caja solapada: 253
cruces propios   : 0 []
anidamientos     : 0 []
suma |area2|     : 533.471649  (77 * A_hat/4 = 533.471649)
quirotomia       : directas=67 reflejadas=10
verificar_ok True
```

| afirmación del README | medición | |
|---|---|---|
| 77 sombreros | 77 | ✅ |
| 13 vértices por sombrero | conjunto `{13}` | ✅ |
| 253 pares con caja solapada de 2 926 | `253`; `C(77,2) = 2 926` | ✅ |
| ningún cruce propio ni anidamiento | `0` y `0` | ✅ |
| 67 directos + 10 reflejados | `67` + `10` | ✅ |
| suma de áreas `533.471649` | `308√3 = 533.471648731…` | ✅ (redondeo correcto) |
| «sin `sorry`» | 6 apariciones, **todas en comentarios** («sin `sorry`»); 0 en código | ✅ |
| `native_decide` solo en P0 | 1 uso real en `P0.lean:1451`; los otros 10 son comentarios | ✅ |

La suma de áreas se comprobó en aritmética exacta: `Σ|area2| = 308√3 = 77·A_hat/4`, con
`A_hat = 16√3`. No se usó coma flotante para decidir; el decimal solo se usó para contrastar
el redondeo impreso.

## 4. Álgebra de P2, exacta (`int` y `Fraction`)

A partir de `M`, `h0`, `v0` y `w` publicados en `EVIDENCIA_P1_P2.json`:

| identidad | resultado |
|---|---|
| `M2 = M·M` | ✅ |
| `χ_M(λ) = λ⁴ − 7λ³ + 0λ² + 7λ − 1` | ✅ coincide con `chi_M_ascendente = [-1,7,0,-7,1]` |
| factorización `χ_M = (λ²−1)(λ²−7λ+1)` | ✅ |
| Cayley–Hamilton `χ_M(M) = 0` | ✅ |
| autovector de Perron en `Z[√5]`: `2Mw = (7+3√5)w` (`λ = φ⁴`) | ✅ |
| `hats_k` para `k=0..10`: `v0 · (Mᵏ h0)` | ✅ la lista publicada, entera, término a término |

Los diez conteos verificados: `77, 562, 3 869, 26 551, 182 000, 1 247 479, 8 550 365,
58 605 106, 401 685 389, 2 753 192 647, 18 870 663 152`.

## Lo que este acto NO mide

- **No re-ejecutó Lean.** Un `lake build` habría escrito `.lake/` y roto el modo solo lectura;
  además el frente declara 34–63 s wall. La verificación del kernel sigue siendo la publicada
  (`rc_limpio_ambos`, `rc_limpio_los_tres`), no re-medida aquí.
- **No re-midió tiempos** (7 s Python, 32 s módulo P1, etc.): son afirmaciones de corrida, no
  de estado.
- **El 253 se recomputó con los predicados del propio frente**, no con un motor geométrico
  independiente. Mide consistencia evidencia↔código↔datos, no una segunda opinión geométrica.

## Veredicto

`24/24` artefactos con `bytes`, `lineas` y `sha256` exactos; `8/8` hashes cruzados resueltos;
las 7 afirmaciones numéricas/estructurales del README se sostienen; las 6 identidades
algebraicas de P2 se sostienen en aritmética exacta. No hay contradicción entre lo publicado y
lo medido. `ΔA = 0` en el sujeto y en `platino-labs`.

La deuda real de este frente no es de evidencia: es que su build de Lean no se puede verificar
sin escribir, así que queda **`NO_MEDIDO` en este acto**, no verde.

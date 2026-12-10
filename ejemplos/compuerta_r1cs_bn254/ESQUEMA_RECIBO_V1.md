# Esquema del dictamen por caso · v1

Documento normativo del artefacto que se entrega: el dictamen de un caso de la
compuerta y su verificador autónomo. Fija la serialización, el sello, las 29
claves y el límite exacto de lo que el verificador prueba. Todo lo que sigue
está medido sobre `27eb3ab` y los cinco JSON de `dictamenes/`.

## 1. Dos artefactos que no se confunden

| artefacto | qué es | sello |
|---|---|---|
| `dictamenes/<caso>.json` | veredicto de **un caso** de la compuerta: 29 claves, `16 252` B los cinco juntos | SHA-256 de los bytes del fichero |
| `RECIBO_CIRCUITO_FP.json` | recibo completo del motor, esquema `auditoria-circuitos-fp/recibo-v217` | campo `sha256` sobre el cuerpo canónico sin esa clave |

El dictamen por caso **no** lleva campo `sha256`: su sello es el hash del
fichero tal como se escribe. El recibo del motor sí lo lleva, y su regla es
`sha256_canonico(cuerpo)` con `cuerpo = {k: v for k, v in recibo.items() if k != "sha256"}`.

## 2. Serialización canónica

Regla única, idéntica en el motor (`src/auditoria_fp/recibo.py:99-100` en
`27eb3ab`) y en `verificar_dictamen.py`:

```python
json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
```

codificado en UTF-8 y escrito con `newline="\n"`. Consecuencias que el
verificador comprueba byte a byte:

- sangría de dos espacios, sin tabuladores;
- claves ordenadas por punto de código, en todos los niveles;
- UTF-8 sin escapes `\uXXXX` (`ensure_ascii=False`);
- exactamente un `\n` final, sin `\r`;
- enteros en decimal, sin notación científica y sin coma flotante.

El SHA-256 se calcula sobre esos bytes, no sobre una reserialización
alternativa. Los cinco dictámenes medidos cumplen la regla (`5/5`).

## 3. Las 29 claves

Tipo `int` = entero exacto; `bool` = booleano JSON; `null` permitido donde se
dice. Ni una clave más, ni una menos.

| clave | tipo | invariante comprobado |
|---|---|---|
| `ambiguedad_de_salida` | bool | `true` si y solo si la señal auditada admite más de un valor |
| `asignaciones_publicas` | lista de pares `[cable, valor]` | cubre exactamente `{0} ∪ variables_publicas` |
| `clasificacion` | `vulnerable_forjable` · `seguro_unico` · `no_decidido` | base del mapa de RC |
| `dimension_krull` | int ≥ 0 | dimensión de la fibra `X_y`; no decide por sí sola |
| `estado` | `decidido` · `no_decidido` | `decidido` en las dos clases limpias |
| `estructura_snf` | objeto o `null` | `null` solo si el perfil denso se omite |
| `forjado_reparsea` | bool | el `.wtns` construido vuelve a parsear |
| `forjado_satisface_r1cs` | bool | el `.wtns` construido satisface el `.r1cs` |
| `jacobiano_rango` | int ≥ 0 | rango del jacobiano en la solución |
| `m_out_univariado` | lista de `int` en `F_p` | raíces de la eliminación; vacía en la vía afín |
| `metodo` | string no vacío | rutina del motor que emitió el dictamen |
| `motivo` | string o `null` | obligatorio y no vacío en `no_decidido` |
| `multiplicidad` | int | multiplicidad de la solución particular |
| `n_constraints` | int ≥ 1 | restricciones del `.r1cs` |
| `n_wires` | int ≥ 1 | cables del `.r1cs` |
| `nombre_salida` | string | señal auditada, tal como la nombra el `.sym` |
| `num_testigos_forjados` | int ≥ 0 | `0` en `seguro_unico`, `≥ 1` en `vulnerable_forjable` |
| `num_valores_salida` | int en `[1, p]` | `1` si determinada; `p` si forjable en todo `F_p` |
| `p` | int | `21888242871839275222246405745257275088548364400416034343698204186575808495617` |
| `r1cs_sha256` | 64 hex | hash del `.r1cs` inspeccionado |
| `restantes` | lista de `int` | cables no públicos ni constantes |
| `seguro` | bool | `true` en `seguro_unico` |
| `testigo_forjado` | lista de `n_wires` `int` en `F_p`, o `null` | adjunto en `vulnerable_forjable` |
| `testigo_original_valido` | bool | el testigo de partida satisfacía el sistema |
| `valores_salida` | lista de 1 `int`, o `null` | no nula solo si `num_valores_salida == 1` |
| `var_salida` | int en `[0, n_wires)` | índice del cable auditado |
| `variables_publicas` | lista de `int` | `1 + |públicas| + |restantes| == n_wires` |
| `via` | `afin` · `algebraico` | vía que decidió |
| `wtns_forjado_sha256` | 64 hex, o `null` | hash del `.wtns` construido |

Invariantes de `estructura_snf` cuando no es `null`:
`columnas − rango_entero == dof_continuos`, `rango_entero ≤ min(filas, columnas)`,
`len(factores_invariantes) == rango_entero`, `indice_latticola ≥ 1`,
`filas × columnas ≤ 250000` (si se supera, el perfil se omite y no se escribe).

## 4. Mapa de códigos

| dictamen | RC | significado operativo |
|---|---|---|
| `seguro_unico` | `0` | la señal toma un único valor sobre `F_p` con los públicos fijados |
| `vulnerable_forjable` | `2` | dos testigos válidos, mismos públicos, valores distintos de la señal |
| `no_decidido` | `3` | la eliminación no cerró la fibra dentro del presupuesto; `motivo` obligatorio |

En lote, la prioridad es `inválido > vulnerable_forjable > no_decidido > seguro_unico`:
un solo caso forjable tiñe el lote de RC 2 aunque otros dos se abstengan.

## 5. Sellos medidos

| fichero | bytes | SHA-256 |
|---|---|---|
| `num2bits3_vulnerable_bn254.json` | 1 467 | `bf9e2555e3fd75ffdcb8afce4198f20e60ad082ee959262d9ef827b6b0de2986` |
| `num2bits3_blindado_bn254.json` | 1 260 | `2d82a1ba157886469ffea06a952e88424914e92bab3ed0093ca79ffc599a6b5f` |
| `less_than3_vulnerable_bn254.json` | 1 544 | `f2549ee13ab0af60872e8dfde6b8b81d6474a148661c3babf57c0e15cc86ecf9` |
| `less_than3_blindado_bn254.json` | 1 401 | `b3ca55b110726ea5882e35357707f4a2321b42c64680f25dc7bece86bf27791f` |
| `cadena_afin600_bn254.json` | 10 580 | `8841934952ccab92df0a32d72bb043f95e76cd51d7813b8ba9c84d31c4e35178` |

## 6. Reproducción por un tercero

```sh
python3 -B verificar_dictamen.py --self-test
# RC 0 · dictamenes 5/5 · claves 29 · canonico 5/5 · sellos 5/5 · fugas 0 · rc 5/5
#        · v1 pendiente: clave esquema

python3 -B verificar_dictamen.py dictamenes/num2bits3_vulnerable_bn254.json
# FORMA OK · sha256 bf9e2555… · vulnerable_forjable · sello del corpus
```

Sin dependencias, sin red, sin reloj. El modo con rutas acepta cualquier
dictamen del esquema; si el nombre no está en el corpus, imprime
`sin sello fijado` y recuerda que la forma no prueba el veredicto.

## 7. Qué prueba y qué no

**Prueba.** Que el fichero es exactamente el que se midió (bytes y SHA-256),
que declara las 29 claves del esquema, que sus campos son coherentes entre sí
y que la tabla de regresión coincide: clase, vía, dimensión, rango jacobiano,
`dof`, cables, restricciones, señal auditada e índice.

**No prueba.** Que el veredicto sea cierto. Eso exige reejecutar el motor
sobre el `.r1cs` del commit citado en el correo. Un dictamen sin sello fijado
puede tener forma válida y contenido falso: el verificador lo dice en voz alta
en vez de aprobarlo.

Controles negativos medidos, sobre copias fuera del repositorio:

| mutación | resultado |
|---|---|
| serialización compacta (sin `indent` ni `\n` final) | `RC 1`: «no es JSON canonico byte a byte» |
| `clasificacion` cambiada a `seguro_unico` conservando testigos | `RC 1`: 6 invariantes en conflicto |
| `dimension_krull` 0 → 1 en copia con otro nombre | `FORMA OK · sin sello fijado`, con aviso explícito |

La tercera fila es el límite declarado, no un fallo: sin sello del corpus, la
dimensión es un dato que el verificador no puede recomputar.

## 8. Delta hacia v1 definitiva

Los cinco dictámenes medidos **no** declaran versión de esquema. v1 añade una
sola clave, `"esquema": "compuerta-r1cs-bn254/dictamen-v1"`, y con ella el
conjunto pasa a 30. No se reescriben los artefactos medidos: se emiten con la
clave nueva en la siguiente corrida y se conservan los cinco actuales como
fixtures históricos, con sus sellos intactos.

Reglas de evolución:

1. Añadir una clave sube el conteo y rompe el self-test hasta actualizar
   `CLAVES`, la tabla de este documento y los sellos. Es el objetivo.
2. Ningún campo se rellena con un valor recordado: se copia del artefacto de
   esa corrida.
3. Ningún porcentaje sin denominador; ningún tiempo de pared dentro del
   recibo; ninguna ruta absoluta, ni del emisor ni del sujeto.

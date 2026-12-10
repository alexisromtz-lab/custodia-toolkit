# Protocolo del experimento de 12 circuitos

Protocolo pre-registrado. Los umbrales se fijan antes de mirar los resultados;
si se cambian después, el experimento se declara nulo. Mide la hipótesis de que
el punto ciego está en la **partición real del verificador** y en la
**relevancia**, no en la decisión algebraica.

## 1. Hipótesis y variables

- **H.** En circuitos reales, la clase vendible es una señal **relevante** que
  no queda determinada por las señales que el verificador liga a `IC`.
- **Variable independiente.** Partición pública: la del `.sym`/encabezado
  `.r1cs` frente a la del verificador (`len(IC) == nPublic + 1`).
- **Variables medidas.** Señales totales, clases de equivalencia afín,
  relevantes, determinadas, forjables, no decididas, latencia y desajustes.

## 2. Universo y selección (12 = 4 + 4 + 4)

1. **4 base de `iden3/circomlib`:** `Num2Bits`, `LessThan`, `Mux1` y
   `Poseidon` o `BabyAdd`. Compilación `< 5 s`.
2. **4 con desajuste deliberado o histórico** entre `.sym` y
   `verification_key.json`: (a) una salida pública que el verificador no liga,
   (b) orden de `input[]` permutado en el wrapper, (c) subconjunto de `IC`,
   (d) superconjunto con señal constante. El desajuste se documenta antes de
   medir.
3. **4 de producción** ya compilados o compilables en `< 5 s`: componentes de
   `semaphore`, `tornado-core` o `maci`. Se fija commit y comando de
   compilación.

Criterio de exclusión: circuito que no compile en `< 5 s`, `.sym` sin
partición declarada o `verification_key.json` ausente sin `verifier.sol`.
Ninguna exclusión se hace después de ver el dictamen.

## 3. Extracción de la partición real

Para cada circuito:

1. Leer `nPubOut` y `nPubIn` del encabezado `.r1cs`; contrastar con el `.sym`.
2. Leer `IC` del `verification_key.json` o del `verifier.sol`.
3. Exigir `len(IC) == nPublic + 1`; si no, el artefacto es inválido y se
   registra como tal, sin auditarlo.
4. Comparar el conjunto y el orden de las señales públicas del `.sym` con los
   índices que el wrapper pasa a `input[]`.
5. Clasificar el desajuste: `ninguno`, `conteo`, `orden`, `subconjunto`,
   `superconjunto` o `permutacion_wrapper`.

La fibra se condiciona **solo** por las señales ligadas a `IC`. Las señales que
el `.sym` declara públicas pero el verificador no liga pasan a ser variables
libres de la fibra, no condiciones.

## 4. Mapa en dos fases

**Fase A · núcleo afín global.** Con los públicos de `IC` fijados, resolver el
sistema residual afín sobre `F_p` (eliminación dispersa exacta) y obtener una
base del núcleo. Para cada señal `s`, calcular si su funcional `e_s` se anula
sobre el núcleo:

- si `e_s` no se anula y el residual es afín, `s` es **forjable** en una sola
  pasada, con testigo `x_0 + t·v` y `e_s(v) ≠ 0`;
- si el residual no es afín, `s` queda como **candidata** y pasa a fase B;
- si `e_s` se anula, `s` es **determinada** por los públicos de `IC` (o
  `no_decidida` si la eliminación no cerró).

**Fase B · presupuesto residual.** Repartir `< 45 s` entre las candidatas con
dependencia no lineal activa y relevancia alta. Cada señal consume un
presupuesto declarado; al agotarse, `no_decidida` con `motivo`. Nunca se
convierte una abstención en un veredicto limpio.

**Clases de equivalencia.** Si `w_a − w_b` es constante en todas las soluciones
(`e_a − e_b` se anula sobre el núcleo y la diferencia en la solución particular
es la misma), `a` y `b` comparten dictamen. Se audita un representante por
clase y se expande el resultado. Esto elimina los alias lineales de `circom
-O1/-O2` sin perder cobertura.

## 5. Relevancia

Se etiqueta cada clase como relevante si cumple al menos una:

1. es salida declarada de `main`;
2. está ligada a `IC` del verificador;
3. es testigo privado que entra en una restricción no lineal o alimenta un
   compromiso o un nulificador.

El resto se reporta como **libertad interna**: metadato, no hallazgo. Una señal
no determinada pero irrelevante no cuenta para el umbral del `30 %`.

## 6. Medición y regla de decisión

| medición | umbral |
|---|---|
| circuitos con `≥ 1` señal relevante no determinada | `≥ 4/12` (`≥ 30 %`) |
| falsos positivos al reparsear testigos | `0/12` |
| reproducción externa del recibo | `< 10 min`, byte a byte |
| latencia por circuito | `< 60 s` |
| desajustes reales `.sym` vs verificador | `≥ 1`, no cosmético |

**Falso positivo** es: el motor declara forjable y el `.wtns` forjado, al
reparsearlo, no satisface el `.r1cs`, o cambia una señal ligada a `IC`, o no
cambia la señal auditada.

**Regla.** Si se cumplen los cinco umbrales, se construye
`--mapa-determinacion` sobre el esquema v1. Si falla uno, se documenta el límite
y se pivota: el valor pasa al verificador gratuito y al negocio de corrección +
reverificación, no al mapa.

## 7. Registro por circuito

Un JSON por circuito, con aritmética exacta y sin reloj dentro del recibo:

```
{
  "repo": "...", "commit": "...",
  "r1cs_sha256": "...", "sym_sha256": "...", "vk_sha256": "...",
  "n_public_sym": 0, "n_public_ic": 0, "mismatch": "ninguno|conteo|orden|...",
  "n_signals": 0, "n_clases": 0, "n_relevantes": 0,
  "determinadas": 0, "forjables": 0, "no_decididas": 0,
  "receipt_sha256": "..."
}
```

La latencia se mide fuera del recibo, con un arnés externo, en milisegundos
enteros, y se anota en el cuaderno de laboratorio. No forma parte del sello.

## 8. Ruido operativo que hay que controlar

- **Flags de compilación.** Fijar `circom` y flags; `-O1/-O2` cambian alias y
  nombres de señales.
- **Alias lineales.** Resolver por clases de equivalencia, no por nombre.
- **Cables constantes.** Excluirlos de la cobertura y declararlo.
- **Señales duplicadas.** Mismo cable con dos nombres: una sola clase.
- **Orden de públicos.** Un mismo conjunto en otro orden es un desajuste
  distinto de un subconjunto; no se confunden.
- **Versión del motor.** Fijar commit y comando exacto; un worktree temporal no
  es una ruta de producción.

## 9. Límites del experimento

- No cubre ceremonia de setup, bindings de host ni lógica de protocolo.
- No mide explotabilidad ni impacto económico.
- `no_decidido` es un resultado de primera clase, no un fallo del experimento.
- El corpus es pequeño (`12`): los porcentajes se publican como `k/12`, no como
  una tasa universal.
- Los cuatro casos con desajuste deliberado no son hallazgos reales; se marcan
  como control y no cuentan para el umbral de relevancia.

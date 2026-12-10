# Lista de control antes de disparar el primer lote

Los correos no se envían desde aquí: se redactan y se dejan listos. Esta
lista es la compuerta humana entre un dictamen reproducible y una bandeja de
entrada ajena. Si un punto falla, el correo no sale.

## 1. Elegibilidad del caso

- [ ] El dictamen es `vulnerable_forjable` **con testigo verificado**
      (`forjado_reparsea = true` y `forjado_satisface_r1cs = true`).
- [ ] Nunca se envía un correo frío sobre `no_decidido`. La abstención es un
      resultado interno, no una noticia.
- [ ] `seguro_unico` tampoco se envía como reporte: no hay nada que reportar.
- [ ] El `.r1cs` y el `.wtns` citados son los del commit declarado, no una
      copia posterior.

## 2. Coherencia del recibo

- [ ] El `r1cs_sha256` del correo coincide byte a byte con el del dictamen
      JSON para ese mismo fichero.
- [ ] El `wtns_forjado_sha256` citado es el del testigo que se construyó en
      esa corrida, no el de la corrida anterior.
- [ ] El `RECIBO_SHA256` corresponde al JSON canónico de ese commit; se
      recomputa antes de pegar, nunca se recuerda de memoria.
- [ ] `RECIBO_SHA256` es el SHA-256 del **fichero de dictamen por caso** (29
      claves), no el del `RECIBO_CIRCUITO_FP.json` del motor. Se copia de la
      salida de `verificar_dictamen.py`, que lo imprime junto al nombre.
- [ ] `python3 -B verificar_dictamen.py --self-test` da `RC 0` antes de pegar
      cualquier hash en un correo.
- [ ] El correo declara la **partición pública** usada y si la señal auditada
      es pública o privada.

## 3. Alcance y lenguaje

- [ ] Correo 1 sin precio, sin la palabra «vulnerability» y sin lenguaje de
      alarma comercial.
- [ ] Correo 1 no afirma unicidad de testigo: solo determinación de la señal
      auditada.
- [ ] Se declara lo que **no** se afirma: explotabilidad, setup, bindings
      fuera del circuito, impacto a nivel de protocolo.
- [ ] Ninguna ruta absoluta local, ningún nombre de fichero de secretos, ningún
      adjunto con datos de terceros.

## 4. Canal

- [ ] Si el repositorio tiene `SECURITY.md`, `security.txt` o un programa de
      divulgación, se usa **ese** canal, no el correo genérico.
- [ ] Si no hay canal, se prefiere un aviso privado del proveedor (por
      ejemplo, un security advisory privado) a un correo sin contexto.
- [ ] No se publica nada del hallazgo antes de que el destinatario responda o
      venza su plazo de divulgación.

## 5. Cadencia y bitácora

- [ ] Entre 8 y 12 correos diarios como máximo, desde el dominio propio.
- [ ] Cada envío deja una fila en `BITACORA_ENVIOS.csv` (append-only) con
      commit, hashes y dictamen, para no duplicar entre sesiones.
- [ ] El día 4 se manda el correo 2 solo si no hubo respuesta; el día 9 el
      correo 3 una única vez y sin adjuntos.

## 6. Datos medidos disponibles (para rellenar los corchetes)

Solo estos cinco casos están medidos y con forja verificada donde procede.
`cadena_afin600` es sintética: no tiene destinatario externo, sirve de
control.

| caso | `.r1cs` SHA-256 | `.wtns` SHA-256 | dictamen | RC |
|---|---|---|---|---|
| `num2bits3_vulnerable_bn254` | `75ab2d389fd3c5cc2b1f9d025d4231056b8f6404bf9c2123e0e113557d24445f` | `aca61d8a02e97d6964fba9f2d3c05baf4dcea04c232f147617c8bfdc668afaa9` | `vulnerable_forjable` | 2 |
| `num2bits3_blindado_bn254` | `26b217229769b11be075551e383b241045368d98bf7d1f2297faf279ae316f84` | `aca61d8a02e97d6964fba9f2d3c05baf4dcea04c232f147617c8bfdc668afaa9` | `seguro_unico` | 0 |
| `less_than3_vulnerable_bn254` | `1865490acd855566b2f16e4452420d9f6db56df29d5056a7121690db77c3cab1` | `621f259f201b1817f60f339c88a321a4b8616921ae58e2d78a21197a97f450d3` | `vulnerable_forjable` | 2 |
| `less_than3_blindado_bn254` | `2f65597eb144867ba9b1608f6fa7cb760a1879619c8332a01ae03b83f1d134c9` | `621f259f201b1817f60f339c88a321a4b8616921ae58e2d78a21197a97f450d3` | `seguro_unico` | 0 |
| `cadena_afin600_bn254` | `b3152d11b583a3645db75330e82c25f2e3b6650cd9fd502e59e333e2120a8b00` | `74326dc6cd4eaff36fd2738faae7168d78e93647ec79f291f433c56c1b646e9d` | `vulnerable_forjable` | 2 |

Testigos forjados ya medidos (se regeneran con `--forjar-wtns`):

| caso | `.wtns` forjado SHA-256 | señal |
|---|---|---|
| `num2bits3_vulnerable_bn254` | `c955a1c71eb3f39ac9d1b3b7095d53506fdf9bd5855a7fd4404ab77e893774bd` | cable 2 (`bits[0]`): `0 → p−2` |
| `less_than3_vulnerable_bn254` | `7f4bef6b7075fdbb0f8c3396951663c65d61bd0e9367870219ee72cf86a8fe02` | cable 1: `1 → 0` |
| `cadena_afin600_bn254` | `0f55ec64d7cc2bd7dbf8f386c157eaa011bf8eb0cdd35131a275b8a2504f9ca4` | cable 1: `5 → 1` |

Los tres correos van en inglés y con corchetes sin rellenar a propósito: un
corchete vacío se detecta, un dato inventado no.

## 7. Dictámenes sellados y verificables

Los cinco dictámenes viven en `../dictamenes/` y se comprueban sin red, sin
reloj y sin dependencias:

```sh
python3 -B ../verificar_dictamen.py --self-test
# RC 0 · dictamenes 5/5 · claves 29 · canonico 5/5 · sellos 5/5 · fugas 0 · rc 5/5
#        · v1 pendiente: clave esquema
```

| fichero de dictamen | SHA-256 (= `RECIBO_SHA256`) |
|---|---|
| `num2bits3_vulnerable_bn254.json` | `bf9e2555e3fd75ffdcb8afce4198f20e60ad082ee959262d9ef827b6b0de2986` |
| `num2bits3_blindado_bn254.json` | `2d82a1ba157886469ffea06a952e88424914e92bab3ed0093ca79ffc599a6b5f` |
| `less_than3_vulnerable_bn254.json` | `f2549ee13ab0af60872e8dfde6b8b81d6474a148661c3babf57c0e15cc86ecf9` |
| `less_than3_blindado_bn254.json` | `b3ca55b110726ea5882e35357707f4a2321b42c64680f25dc7bece86bf27791f` |
| `cadena_afin600_bn254.json` | `8841934952ccab92df0a32d72bb043f95e76cd51d7813b8ba9c84d31c4e35178` |

El verificador prueba forma y sello; no prueba el veredicto. Para eso hace
falta reejecutar el motor sobre el `.r1cs` del commit citado. El esquema
completo, clave por clave, está en `../ESQUEMA_RECIBO_V1.md`.

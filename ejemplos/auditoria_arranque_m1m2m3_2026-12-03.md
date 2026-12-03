# Auditoría de recepción · cadena algebraica M1 → M2 → M3

Sujeto: los tres verificadores sellados de custodia determinista y sus certificados.
Modo: **solo lectura**. Cero red, cero `float` en los instrumentos auditados, cero
escrituras dentro del repositorio. El único artefacto intermedio (certificado M1
regenerado) se emitió a un directorio temporal fuera del árbol y se eliminó al cierre.

Ejecución con `PYTHONDONTWRITEBYTECODE=1 python3 -B` en todas las invocaciones.

## Medición

| Fila | Comando | RC | Lo que MIDIÓ |
|---|---|---|---|
| M1.a | `verificador_algebra_custodia.py --self-test` | `0` | banco C7.1–C7.3 verde |
| M1.b | `--certificado <TMP>/m1.json` y comparación JSON con `EVIDENCIA_ALGEBRA_CUSTODIA.json` | `0` | `IDENTICO = True`: el certificado sellado es **reproducible** |
| M2.a | `verificador_algebra_custodia_m2.py --self-test` | `0` | banco M2 verde |
| M2.b | `--verificar-certificado EVIDENCIA_ALGEBRA_CUSTODIA_M2.json` | `0` | `CERTIFICADO VERIFICADO · filas=12 · huella=2ae584cc02090695` |
| M3.a | `verificador_algebra_nivel_m3.py --self-test` | `0` | 9 filas OK · raíz `b4620fd68bff7e8633f205d2fb0585a496ab348f6344475395f74a4bff8c05b8` |
| M3.b | `--verificar-certificado` | `1` | `SIN CERTIFICADO: …/EVIDENCIA_ALGEBRA_NIVEL_M3.json` |

## Sello cruzado (verificación independiente del `--self-test`)

Se importó el módulo M3 y se contrastaron sus propias declaraciones contra el disco,
sin confiar en su banco de pruebas:

- `SELLADOS` declara **14** artefactos con SHA-256 completo: **0 discrepancias**.
- `DOMINIO_T3` (15) es **el mismo conjunto** que las 15 `hojas` de `MANIFEST_TOOLKIT.json`.
- La raíz que M3 recompone coincide con `raiz_merkle_esperada` del manifiesto:
  `b4620fd68bff7e86…`. Dos declaraciones independientes (manifiesto y verificador M3)
  coinciden sobre el mismo conjunto de 15 hojas: el sello está **doblemente atado**.

## Hipótesis falsada

Se entró con la hipótesis: *"M3 está sellado como hoja pero no es verificable → deuda"*.
**El sujeto la refutó.** El propio instrumento documenta la exclusión en su código:

> "La raiz Merkle no puede cubrir sus propias salidas: si el certificado entra en el
> dominio, escribirlo cambia su propia entrada y la raiz deja de ser reproducible entre
> corridas. Dominio cerrado: 14 sellados + el instrumento."

`DOMINIO_T3 = list(SELLADOS) + ["verificador_algebra_nivel_m3.py"]`. Un certificado que
son sus propios bytes dentro de su propio Merkle no tiene punto fijo. La ausencia del
certificado **no es un olvido: es la condición de reproducibilidad de la raíz**. La fila
M3.b con `RC 1` mide correctamente un hueco que debe existir.

## Hallazgo residual (el único que sobrevive)

`NUEVOS` declara 3 artefactos propios del Módulo III; la distribución trae 1:

| Declarado | En la distribución |
|---|---|
| `verificador_algebra_nivel_m3.py` | `PRESENTE` |
| `EVIDENCIA_ALGEBRA_NIVEL_M3.json` | `AUSENTE` |
| `PREPRINT_ALGEBRA_NIVEL_PROCEDENCIA_M3_ES.md` | `AUSENTE` |

Consecuencia medida: un tercero puede auditar M1 y M2 sin escribir nada, pero para ver
el certificado de M3 **debe ejecutar `--ejecutar`**, que escribe. El módulo es
verificable *en primera persona* (su `--self-test` da `RC 0`) pero no *en tercera
persona* sin generar estado. El preprint M3, que sería la vía de lectura sin ejecución,
no viaja en el paquete.

## Veredicto

`M1 → M2` **VERDE reproducible** (certificado sellado idéntico al regenerado; 12 filas
verificadas). `M3` **instrumento íntegro, certificado no citable**: la exclusión es
correcta por punto fijo, y lo que falta es el **texto** que haga citable el módulo sin
ejecutarlo. Deuda nombrada, no parcheada: fabricar el certificado o añadirlo a `hojas`
rompería la raíz `b4620fd…` y los 24/24 digestos.

# custodia-toolkit — 8 CLIs autónomas + el fixture de la raíz Merkle

Copia de solo lectura de herramientas certificadas en los diez frentes de investigación. Aquí no
se investiga: se **verifica** y se empaqueta. Los frentes de origen no se escriben (`ΔA = 0`).

## Arranque

    cd ~/custodia-toolkit
    PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --self-test      # RC 0
    PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --handoff-check  # RC 0 si el handoff está al día

`--self-test` imprime `digestos 24/24 · autonomia 8/8 · hojas 15 · raiz b4620fd68bff7e86…`:
compara el sha256 de los 24 archivos declarados y ejecuta el `--self-test` propio de cada CLI
**dentro de este directorio**, que es la única prueba de autonomía real (sin imports hermanos).

`--handoff-check` lee `~/investigacion-indice-global/HANDOFF_ANTIGRAVITY.md` y contrasta cada fila
contra `git rev-parse --short=12` y `git status --porcelain`. `RC 1` nombra la fila que envejeció:
un handoff es fotografía, no contrato; se re-mide, no se cita.

## Las 8 CLIs

| archivo | frente | entrada principal |
|---|---|---|
| `motor_nivel_procedencia_portable.py` | P7 | `--recomputar-raiz` · `--verificar-230720911` · `--re-medir-dominio D` · `--mutacion M1\|M2\|M3` |
| `auditor_citas_merkle.py` | P9 | `--auditar-markdown RUTA` · `--tabla` · `--resolucion` |
| `auditor_deficit_grafo.py` | P6 | `--auditar-json RUTA` |
| `oraculo_capacidad_2d.py` | P5 | `--empacar-2d` · `--decidir` · `--semantica {dominancia,exacta}` |
| `auditor_capacidad_2d_m5.py` | P5 | `--catalogo F` · `--objetivo F` · `--semantica` |
| `medir_fantasma.py` | P4 | `--raiz RUTA` · `--puntero N` · `--json` |
| `censo_de_censos.py` | P4 | `--censo F` · `--json` |
| `auditor_relacional_frontera.py` | P8 | `--catalogo F` · `--pares F` · `--json` |

Todas: `int`/`Fraction`, cero `float`, cero red, cero reloj en certificados. `--self-test` propio
en las ocho; `--mutacion` devuelve `RC 1` y **no** escribe el certificado.

## Qué es cada archivo

- `MANIFEST_TOOLKIT.json` — 9 herramientas + 15 hojas, con `sha256` y origen. Es el contrato.
- Las 15 hojas son el fixture del motor: sin ellas `--recomputar-raiz` es `NO_MEDIDO`. El atlas
  declara su `sha256`; el motor recompone `b4620fd68bff7e86…` y comprueba que coincide.
- `journal/AAAA-MM-DD.md` — quién tocó qué: `fecha | agente | archivo | h16_antes | h16_despues | commit`.
- `verify_all.py` — el único ejecutable de este repositorio.

## Aislamiento

- Prohibido escribir en `~/investigacion-*`, `~/invariantes-topologicos-grafos`,
  `~/formalizacion-monotile`, `~/lanzamiento-corpus/` y `/Users/marlene/platino-labs`.
- En `platino-labs` rige `tools/gate_pre_escritura.sh TARGET BLOB_PRE HUELLA LINEAS_PRE` antes de
  cualquier edición; este repositorio nunca escribe ahí.
- Un cambio aquí se registra en `journal/` y obliga a re-ejecutar `--self-test`.

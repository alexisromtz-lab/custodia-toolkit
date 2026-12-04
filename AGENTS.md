# custodia-toolkit — reglas del repositorio

Toolkit determinista de custodia: aquí no se investiga, se verifica. `stdlib` pura,
cero red, cero `float`, cero reloj. El `AGENTS.md` global sigue aplicando; este lo concreta.

## Verificación (comandos exactos)

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --self-test
# RC 0 · guarda_ast 0/0 · digestos 24/24 · autonomia 8/8 · hojas 15 · raiz b4620fd68bff7e86

PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --handoff-check
# RC 0 · 10/10 frentes de ~/investigacion-indice-global/HANDOFF_ANTIGRAVITY.md

custodia-audit --self-test
# RC 0 · subcomandos 8/8

PYTHONDONTWRITEBYTECODE=1 python3 -B ejemplos/empaquetar_auditoria_b2b.py --self-test
# RC 0 · 69/69 casos
```

- `python3 -B` ya impide `.pyc`; el prefijo `PYTHONDONTWRITEBYTECODE=1` es redundante pero se conserva en CI.
- Contar bytes de un self-test solo en `stdout`: `cmd 2>/dev/null | wc -c`. El veredicto viaja por `stderr`.
- `--handoff-check` mide repos externos. Si un frente ajeno está sucio o avanzó, devuelve RC 1:
  es **BLOQUEO EXTERNO**, no deuda de este repo. No se repina desde aquí.

## Perímetros (`ΔA = 0`, solo lectura)

- `/Users/marlene/platino-labs`: `b8c71ef7`, 25 sucias. Jamás escribir. Cualquier escritura allí
  exige `tools/gate_pre_escritura.sh TARGET BLOB_PRE HUELLA LINEAS_PRE`.
- `/Users/marlene/plan-ingresos-30d/`: 11/11 hashes en `MANIFIESTO.sha256`. Solo lectura.
- Los demás frentes del corpus son los que declara `HANDOFF_ANTIGRAVITY.md`: solo lectura
  salvo instrucción explícita del usuario.

## Contrato de cierre

1. Registrar `h16` antes/después en `journal/AAAA-MM-DD.md`, una fila por archivo.
   Receta: `git ls-files`, excluyendo `.gitignore`, `.gitattributes` y `journal/`; por ruta
   `ruta\0sha256(contenido)\n`, ordenado por ruta; `sha256` del conjunto, primeros 16 hex.
   Se excluye `journal/` porque la bitácora se escribe después de medir el sello.
2. Self-tests de arriba en RC 0. Si `--handoff-check` falla por un frente externo en
   movimiento, se documenta el bloqueo y **no** se edita el handoff.
3. `__pycache__` y `*.pyc` en cero; `git status --short` limpio; commit.
4. Orden en frentes: verificador → cierre → índice → lector.

## Prohibido

- `float`, `decimal`, `datetime`/`time`, red no autorizada, `POST`/`PUT` externos.
- Rutas absolutas locales en artefactos B2B. `empaquetar_auditoria_b2b.py` las detecta
  (hogar y ruta absoluta del sujeto) y debe abortar: `0` fugas.
- Editar archivos sellados por `MANIFEST_TOOLKIT.json` sin recalcular el manifiesto
  (rompe los 24/24 digestos).
- Activar formateadores automáticos sobre archivos sellados: reescriben bytes y rompen el sello.
- `--mutacion` para "probar" el verificador: devuelve RC 1 y no escribe certificados.

---
description: Cierre determinista de custodia-toolkit; falla en voz alta ante cualquier RC != 0 o residuo
---

Estado del árbol al invocar el cierre:

!`git status --short`

Identidad:

!`git rev-parse --short=12 HEAD`

Ejecuta el cierre en este orden y **detente al primer `RC != 0`**:

1. `PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --self-test`
2. `custodia-audit --self-test`
3. `PYTHONDONTWRITEBYTECODE=1 python3 -B ejemplos/empaquetar_auditoria_b2b.py --self-test`
4. `PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --handoff-check`
   - Si falla, transcribe las líneas `DESFASADO` y marca **BLOQUEO EXTERNO**.
   - No edites `HANDOFF_ANTIGRAVITY.md` ni repines un frente en movimiento.
5. `find . -name __pycache__ -o -name '*.pyc'` debe imprimir vacío. Si no, bórralo y repite el paso 1.
6. Calcula el `h16` del árbol rastreado antes/después con la receta de `AGENTS.md` y añade
   una fila por archivo a `journal/AAAA-MM-DD.md`.
7. `git status --short` final: vacío, o solo lo que se va a commitear.

No declares éxito si algún `RC != 0`. Muestra la línea de veredicto exacta de cada check y
di explícitamente qué queda bloqueado y por qué.

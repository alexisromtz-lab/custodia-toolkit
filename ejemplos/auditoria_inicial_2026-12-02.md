# Auditoría inicial en solo lectura — 2026-12-02

Primera medición real de `custodia-toolkit` (`v0.1.0`) sobre sujetos vivos con `ΔA = 0`
(cero escrituras fuera de `/Users/marlene/custodia-toolkit`, cero red, cero `float`).

## 1. `custodia-fantasma` sobre `/Users/marlene/platino-labs` (`tools/`)

- **Sujeto:** `/Users/marlene/platino-labs` @ `b8c71ef7` (`25` sucias ajenas, `h16=0ee325420600be08`).
- **Comando reproducible:**
```bash
custodia-fantasma --raiz /Users/marlene/platino-labs \
  --puntero tools/gate_pre_escritura.sh --puntero tools/capacidad_invendible.py \
  --puntero tools/resolver_punteros.py --puntero tools/verificar_cierre_turno.py \
  --puntero tools/front_matter.py --puntero tools/pin_de_commit.py \
  --puntero tools/cadencia_del_banco.py --puntero tools/procesar_targets_ast_lote.py \
  --puntero tools/lector_ambitos_10.py --json
```
- **Resultado (`RC 2`):** `INTERIOR 5 · RESUCITABLE 3 · AJENO 0 · SIN_OBJETO 1`.

| Puntero | Estrato | Detalle medido |
|---|---|---|
| `tools/gate_pre_escritura.sh` | `INTERIOR` | vivo en árbol de trabajo |
| `tools/capacidad_invendible.py` | `INTERIOR` | vivo en árbol de trabajo |
| `tools/resolver_punteros.py` | `INTERIOR` | vivo en árbol de trabajo |
| `tools/verificar_cierre_turno.py` | `INTERIOR` | vivo en árbol de trabajo |
| `tools/procesar_targets_ast_lote.py` | `INTERIOR` | borrado en historial pero vivo hoy |
| `tools/front_matter.py` | `RESUCITABLE` | commit `86ace10d2cab…` |
| `tools/pin_de_commit.py` | `RESUCITABLE` | commit `86ace10d2cab…` |
| `tools/cadencia_del_banco.py` | `RESUCITABLE` | commit `562aaef6d1f0…` |
| `tools/lector_ambitos_10.py` | `SIN_OBJETO` | ausente en árbol e historia (`s1_estatico.py`) |

## 2. `custodia-capacidad` sobre Studio City (`estudios-worker/seed.sql`)

- **Sujeto:** `/Users/marlene/primer.worktrees/agenda-horizonte-20261129` @ `9ffe16a6` (`0` sucias), archivo `estudios-worker/seed.sql`.
- **Extracción (en bloques de 15 min × cupo de plazas, `cupo > 0`):**
  - `Narada Yoga` (`e_narada`): Vinyasa Flow `(4,15)` (60 min, 15 plazas) y Yin Yoga `(5,20)` (75 min, 20 plazas). Las clases online con `cupo=0` quedan fuera del cono positivo.
  - `Padel Labs` (`e_padel_demo`): Clase `(4,8)` (60 min, 8 plazas) y Torneo `(8,16) = 2×(4,8)`.
- **Comandos reproducibles:**
```bash
custodia-capacidad --catalogo "4,15;5,20" --apery
custodia-capacidad --catalogo "4,15;5,20" --objetivo "12,45" --semantica exacta
custodia-capacidad --catalogo "4,15;5,20" --objetivo "12,50" --semantica dominancia
custodia-capacidad --catalogo "4,15;5,20" --objetivo "12,50" --semantica exacta
custodia-capacidad --catalogo "4,8;4,15;5,20" --apery
custodia-capacidad --catalogo "4,8;4,15;5,20" --objetivo "13,44" --semantica exacta
```
- **Hallazgos medidos:**
  - **Narada solo (`4,15;5,20`):** en tiempo `m=4`, Frobenius `F=11` (2 h 45 m imposible de cubrir exacto), `6` brechas (`w=[0,5,10,15]`); en cupo `acotado=false` (`gcd(15,20)=5`); en 2D `D=5`, `H=1`, **`prohibidas=4`**.
  - **Divergencia real dominancia vs exacta (Narada, ventana 3 h = 12 bloques):**
    - `(12,45)` → `exacta`: `cabe=true`, testigo `[[3,[4,15]]]` (`RC 0`).
    - `(12,50)` → `dominancia`: `cabe=true` (`RC 0`) vs `exacta`: `cabe=false`, `SIN_DESCOMPOSICION` (`RC 2`).
    - `(11,40)` (frontera `F=11`) → `exacta`: `cabe=false`, `SIN_DESCOMPOSICION` (`RC 2`).
  - **Catálogo combinado (`4,8;4,15;5,20`):** al incorporar `cupo=8` de pádel, `gcd(8,15,20)=1` acota el cupo (`F=57`, `brechas=29`) y el retículo 2D pasa de `4` a **`0` clases prohibidas** (`D=28, H=28, g3=1`). Aun así, `(13,43)` es `cabe=true` en exacta (`[[1,[4,8]],[1,[4,15]],[1,[5,20]]]`), mientras `(13,44)` diverge: `cabe=true` en dominancia (`RC 0`) y `cabe=false` en exacta (`RC 2`).

## 3. Acreditación de inmutabilidad (`ΔA = 0`)

- `/Users/marlene/platino-labs`: `b8c71ef7`, `25` sucias, `h16=0ee325420600be08` (intacto).
- `/Users/marlene/investigacion-indice-global`: `85674be`, `0` sucias.
- `/Users/marlene/primer.worktrees/agenda-horizonte-20261129`: `9ffe16a6`, `0` sucias.
- 10 repositorios de investigación: `verify_all.py --handoff-check` → `ALINEADO 10/10`.

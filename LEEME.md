# custodia-toolkit — 8 CLIs autónomas + despachador `custodia-audit`

Paquete Python estándar (`stdlib` pura, 0 dependencias externas, Python >= 3.9) con copia sellada
de 8 herramientas certificadas y el fixture de 15 hojas de la raíz Merkle `b4620fd68bff7e86…`.
Aquí no se investiga: se **verifica**, se audita en solo lectura y se distribuye (`ΔA = 0`).

## Instalación y uso con `uvx` / `uv`

```bash
# Ejecución directa sin instalar (desde GitHub o copia local)
uvx --from git+https://github.com/alexisromtz-lab/custodia-toolkit custodia-audit --self-test
uvx --from /Users/marlene/custodia-toolkit custodia-audit --version
uvx --from /Users/marlene/custodia-toolkit custodia-capacidad --catalogo "4,15;5,20" --apery

# Instalación permanente en PATH (uv o pipx)
uv tool install /Users/marlene/custodia-toolkit
```

Verificación desde el repositorio fuente:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --self-test      # RC 0 · digestos 24/24
PYTHONDONTWRITEBYTECODE=1 python3 -B verify_all.py --handoff-check  # RC 0 · 10/10 frentes
```

## Los 9 comandos CLI

| Comando CLI | Subcomando | Módulo sellado | Entrada principal |
|---|---|---|---|
| `custodia-audit` | — | `custodia_cli.py` | `--version` · `--self-test` · `--list` · `<subcmd>` |
| `custodia-procedencia` | `procedencia` | `motor_nivel_procedencia_portable.py` | `--recomputar-raiz` · `--mutacion M1\|M2\|M3` |
| `custodia-citas` | `citas` | `auditor_citas_merkle.py` | `--auditar-markdown RUTA` · `--tabla` |
| `custodia-deficit` | `deficit` | `auditor_deficit_grafo.py` | `--auditar-json RUTA` |
| `custodia-capacidad` | `capacidad` | `auditor_capacidad_2d_m5.py` | `--catalogo C` · `--apery` · `--objetivo H,W` |
| `custodia-oraculo` | `oraculo` | `oraculo_capacidad_2d.py` | `--empacar-2d H W C` · `--decidir H W C` |
| `custodia-fantasma` | `fantasma` | `medir_fantasma.py` | `--raiz DIR` · `--puntero R` · `--json` |
| `custodia-censos` | `censos` | `censo_de_censos.py` | `--censo F` · `--json` |
| `custodia-relacional` | `relacional` | `auditor_relacional_frontera.py` | `--catalogo C` · `--eps E` · `--json` |

Todas usan aritmética exacta (`int`/`Fraction`/`math.gcd`), cero `float`, cero reloj y cero red.

## Contrato y estructura

- `MANIFEST_TOOLKIT.json` — sella SHA-256 de las 9 `herramientas` y 15 `hojas` (bytes intactos).
- `verify_all.py` — verifica guarda AST, 24/24 digestos, 8/8 `--self-test` y el handoff vivo.
- `journal/AAAA-MM-DD.md` — bitácora obligatoria (`fecha | agente | archivo | h16_antes | h16_despues | commit`).
- `ejemplos/` — reportes reproducibles de auditoría en solo lectura sobre sujetos vivos.

## Las 9 reglas no negociables

1. `ΔA = 0` sobre `/Users/marlene/platino-labs` (`b8c71ef7`, 25 sucias ajenas, `h16=0ee325420600be08`): el conteo no basta, el `h16` decide.
2. En `platino-labs`, toda escritura requiere `bash tools/gate_pre_escritura.sh TARGET BLOB_PRE HUELLA LINEAS_PRE`; este repositorio jamás escribe ahí.
3. Aritmética exacta (`int`/`Fraction`/`math.isqrt`): cero `float`, cero `decimal`, cero redondeo y cero tokens de reloj en certificados.
4. Cero red no autorizada (único `GET` legítimo ya acreditado: `pub.orcid.org` en P7); prohibido `POST`/`PUT` externo.
5. Abrir sesión en el índice con `estado_global.py --l0` y confirmar `--quietud --espera 15` antes de tocar cualquier frente (`RC 2` = esperar).
6. `--mutacion` jamás escribe certificados: devuelve `RC 1` y deja el disco idéntico.
7. Contar bytes de `--self-test` solo en `stdout` (`cmd 2>/dev/null | wc -c`), nunca `2>&1`; el veredicto viaja por `stderr`.
8. Orden de cierre en frentes: verificador → cierre → índice → lector; sin archivos huérfanos fuera de convención.
9. `verificar_cierre_turno.py --exigir-bloque --archivo <f>`: flag explícito, cabecera sin `##`, ítems `- LABEL — texto` sin línea vacía intermedia.

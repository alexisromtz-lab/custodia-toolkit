# Censo ORCID ↔ Zenodo

ORCID `0009-0001-9116-075X` · 26 obras publicas.

| medida | valor |
|---|---|
| obras en ORCID | 26 |
| registros Zenodo medidos | 26 |
| con iD en `creators[].orcid` | 26 |
| sin iD en `creators[].orcid` | 0 |
| licencias con id vigente | 11 |
| licencias con id heredado (resuelven) | 15 |
| licencias rotas | 0 |
| no medidos | 0 |
| conceptos con varias versiones | 0 |

## Ids heredados (fuera del vocabulario, resueltos por la pagina)

| `metadata.license.id` | resuelve a | registros |
|---|---|---|
| `apache2.0` | `apache-2.0` | 3 |
| `apgl-v3` | `agpl-3.0-only` | 1 |
| `mit-license` | `mit` | 11 |

No son roturas: son ids de la era pre-SPDX. `GET /api/vocabularies/licenses/<id>`
les da 404 porque el vocabulario vigente ya no los lista, pero la pagina del
registro los resuelve. Un re-deposito NO debe reenviarlos: manda el id de la
columna derecha.

## Las 26 obras, una por fila

| DOI | version | publicado | ORCID en creators | license.id | SPDX | veredicto |
|---|---|---|---|---|---|---|
| `10.5281/zenodo.24548464` | 1.0 | 2026-11-26 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.24547119` | v0.29.0 | 2026-11-27 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24546808` | 0.1.2 | 2026-11-26 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24574978` | 1.5.0 | 2026-11-27 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24575075` | 1.5.0 | 2026-11-27 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24575070` | 0.5.0 | 2026-11-27 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24575086` | 0.5.0 | 2026-11-27 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24572592` | 0.2.7 | 2026-11-26 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24547853` | 0.2.7 | 2026-11-26 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.24506008` | 1.5 | 2026-11-24 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.24293666` | v0.1.0 | 2026-11-16 | si | `apache2.0` | `apache-2.0` | HEREDADO |
| `10.5281/zenodo.23955654` | 0.1.0 | 2026-11-04 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23790085` | caso-estudio-ariastate-20261029 | 2026-10-30 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23605799` | v1.0.3 | 2026-10-23 | si | `apache2.0` | `apache-2.0` | HEREDADO |
| `10.5281/zenodo.23526184` | 1.0.3 | 2026-10-21 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23507585` | 1.8 | 2026-10-20 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23512293` |  | 2026-10-20 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23513541` |  | 2026-10-20 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23506724` | v0.1.2 | 2026-10-20 | si | `apache2.0` | `apache-2.0` | HEREDADO |
| `10.5281/zenodo.23507563` | v1.3.0 | 2026-10-20 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.23363121` | 0.1.0 | 2026-10-14 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23329941` | 0.1.0 | 2026-10-13 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.23329943` | 0.1.0 | 2026-10-13 | si | `mit-license` | `mit` | HEREDADO |
| `10.5281/zenodo.23289363` |  | 2026-10-10 | si | `cc-by-4.0` | `cc-by-4.0` | VIGENTE |
| `10.5281/zenodo.23288831` | v0.1.1 | 2026-10-10 | si | `apgl-v3` | `agpl-3.0-only` | HEREDADO |
| `10.5281/zenodo.22801167` | 1.0 | 2026-09-16 | si | `cc-by-nc-nd-4.0` | `cc-by-nc-nd-4.0` | VIGENTE |

# Estrategia de monetización · determinación de señal R1CS

Documento interno. No es un contrato ni una promesa de resultado: fija la
tesis, el orden de construcción y las reglas de precio y lenguaje. Todo lo
medible se mide; lo que no, se declara como hipótesis.

## 0. Tesis

El producto no es un escáner ni un dictamen aislado: es un **mapa de
determinación reproducible** de todas las señales de un circuito, condicionado
por la partición que el verificador on-chain realmente liga (`IC`), con un
recibo que un tercero reproduce byte a byte.

La excelencia se mide, no se declara: `0` falsos positivos, `100 %`
reproducible, `< 60 s` por circuito y abstención siempre con motivo.

## 1. Qué se vende

Tres capas, en orden de construcción:

1. **Recibo (confianza).** JSON canónico y `verificar_dictamen.py` sin
   dependencias (ya existe: `5/5` dictámenes sellados, `29` claves, `RC 0`).
   Si un ingeniero ajeno no obtiene el mismo SHA-256, no hay producto.
2. **Mapa (cobertura).** Todas las señales del `.sym`, no un cable elegido a
   mano. Cada señal con `determinada`, `forjable` o `no_decidida`.
3. **Relevancia (valor).** Qué señales consume el protocolo: las ligadas a
   `IC`, las salidas de `main`, los testigos que entran en restricciones no
   lineales o alimentan compromisos y nulificadores. Una libertad interna que
   nada lee no se vende.

## 2. Foso

El hotfix del motor no es el foso: cualquiera puede reproducirlo. El foso es:

- el **extractor de partición real**: `.sym` y encabezado `.r1cs` contra
  `verification_key.json` / `verifier.sol` (`len(IC) == nPublic + 1`, orden de
  `input[]`, permutaciones del wrapper);
- el **verificador independiente** y el esquema canónico del recibo;
- el **corpus de regresión** con resultados negativos publicados;
- la **marca de precisión** (`0` falsos positivos).

Orden: verificador → corpus → extractor `IC` → outbound. Vender antes de tener
el recibo reproducible quema el canal.

## 3. Oferta

| escalón | qué incluye | precio | propósito |
|---|---|---|---|
| Recibo gratuito | 1 circuito, 1 partición, mapa + recibo + verificador, 48 h | `0` | prueba de competencia |
| Mapa de proyecto | hasta N circuitos, partición `IC`, relevancia, guía de corrección y reverificación | fijo por lote (horas × tarifa), nunca `%` de TVL | ingreso base |
| Puerta de release | recibo por release o commit, corpus privado, SLA | retainer mensual | recurrencia |
| Licencia | verificador + corpus autoalojado | anual | foso |
| Taller | leer un recibo e integrarlo en CI | por sesión | autoridad |

Reglas de precio:

- Nunca en el primer contacto.
- Precio fijo por lote, no por hallazgo; sin `success fee`; sin porcentaje de
  TVL.
- La reverificación tras la corrección va incluida.
- Sin descuento por urgencia: la urgencia es del cliente, no del método.

## 4. Embudo

- **Corpus público** de circuitos open source → nota de método y tabla de
  resultados, incluidos los negativos → inbound.
- **Outbound** de `8-12` correos/día, cada uno con el mapa medido de *su*
  commit; canal `SECURITY.md` o aviso privado primero.
- **Adjunto**: par de testigos, recibo y verificador. Nunca datos de terceros
  ni rutas locales.
- **Divulgación**: privada primero; `90` días o acuerdo; nada público antes de
  la corrección o del consentimiento.

## 5. KPIs

| KPI | objetivo |
|---|---|
| Reproducibilidad externa | `100 %`, `< 10 min`, byte a byte |
| Falsos positivos | `0` sobre el corpus |
| Latencia | `< 60 s` por circuito |
| Cobertura | todas las señales del `.sym` |
| Relevancia | declarada por señal, no inferida |
| Respuesta outbound | medida, no prometida |
| Conversión gratuito → pago | medida por lote |

## 6. Plan de 90 días

- **D1-D14.** Esquema v1 (clave `esquema`), verificador publicado y extractor
  `IC`. Extender la compuerta de regresión al mapa completo.
- **D15-D30.** Corpus de `12` circuitos. Medir los cinco umbrales del
  protocolo. Publicar método y resultados, incluidos los límites.
- **D31-D45.** Tres recibos gratuitos a design partners. Ajustar vocabulario y
  flujo con sus ingenieros.
- **D46-D90.** Mapas pagados y retainer. Outbound con mapa medido. Medir
  conversión y coste por recibo.

## 7. Riesgos

- **Legal.** «Auditoría» y «certificación» pueden tener significado regulado.
  Usar «revisión de determinación» y alcance escrito; nunca «garantía de
  seguridad».
- **Ético.** No publicar hallazgos vivos; no nombrar un proyecto antes de
  corregir o consentir.
- **Marca.** Un solo falso positivo destruye la propuesta. El umbral es `0`.
- **Técnico.** El motor parcheado vive en un `worktree` temporal del repo
  ajeno, en la rama `hotfix/afin-no_decidido` (`27eb3ab`, base `98b09d3`).
  Mientras esa rama no se taguee o se publique, la ruta de producción depende
  de un objeto que el dueño del repo puede podar; el tagueo exige su
  autorización. Los cinco dictámenes y su verificador sí están sellados en
  este repo, así que la evidencia sobrevive aunque el `worktree` no.
- **Mercado.** Los equipos ZK son pequeños y técnicos. El recibo vende; el
  correo solo abre la puerta.

## 8. Qué no hacer

- Más cadenas sintéticas para impresionar.
- Más Hilbert para parecer profundo.
- Correos genéricos o con precio.
- Llamar «vulnerabilidad» a una señal no determinada.
- Prometer seguridad del protocolo, del setup o de los bindings de host.

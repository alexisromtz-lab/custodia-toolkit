# Vocabulario limpio · determinación de señal

Regla madre: **describir lo medido, no insinuar lo que no se ha medido.** El
motor decide determinación de una señal bajo una partición; no decide
explotabilidad, impacto de protocolo ni seguridad del sistema.

## 1. Prohibido / en su lugar

| no usar | por qué | usar |
|---|---|---|
| «vulnerability», «vulnerable» | sugiere explotabilidad y dispara alarma | «signal not determined», «señal no determinada» |
| «exploit», «attack», «hack» | afirma una cadena de ataque no medida | «constructed witness», «testigo construido» |
| «break», «romper» | exagera el alcance | «the signal is not bound», «la señal no queda ligada» |
| «insecure», «inseguro» | juicio global sobre el sistema | «not determined under partition P» |
| «certified», «certificación» | implica autoridad regulada | «reproducible receipt», «recibo reproducible» |
| «guarantee», «garantía» | promesa jurídica | «scope», «alcance»; «measured on this commit» |
| «AI-powered», «scanner» | desplaza la atención al artefacto | «deterministic checker», «verificador determinista» |
| «critical», «urgent» | presión comercial | fecha, commit, hash y nada más |
| «military-grade», «quantum-safe» | reclamo no medido | omitir |
| precio en el primer correo | convierte el reporte en pitch | ofrecer el recibo gratuito |

## 2. Frases canónicas

**Español · hallazgo**

> Bajo la partición pública `P` y el commit `C`, la señal `X` no queda
> determinada: se construyeron y reverificaron dos testigos válidos con los
> mismos públicos y valores distintos de `X`. Se adjuntan el par de testigos y
> el recibo reproducible. El alcance es el `.r1cs` inspeccionado; no se afirma
> explotabilidad ni impacto de protocolo.

**Español · determinada**

> Bajo la partición `P` y el commit `C`, la señal `X` toma un único valor sobre
> `F_p`. Esto es determinación de la señal, no unicidad del testigo: otras
> variables privadas pueden quedar libres sin cambiarla.

**Español · abstención**

> El método no cerró la fibra dentro de su presupuesto para la señal `X`; el
> recibo registra `no_decidido` con el motivo `M`. No se redondea a un
> veredicto limpio.

**English · finding**

> Under public partition `P` at commit `C`, signal `X` is not determined: two
> valid witnesses with identical public signals and different values of `X`
> were constructed and re-verified against the `.r1cs`. The witness pair and
> the reproducible receipt are attached. Scope is the inspected constraint
> file; no exploitability or protocol impact is claimed.

**English · determined**

> Under public partition `P` at commit `C`, signal `X` takes a single value
> over `F_p`. This is signal determinacy, not witness uniqueness: other private
> variables may remain free without changing it.

**English · abstention**

> The elimination did not close the fiber within its budget for signal `X`;
> the receipt records `no_decidido` with reason `M`. It is never rounded to a
> clean verdict.

## 3. Reglas numéricas

- Cero `float` en cualquier cifra publicada: enteros, racionales o `F_p`.
- Un porcentaje sin denominador no se publica; se publica `k/n`.
- Un tiempo de pared es referencia de laboratorio, nunca parte del recibo.
- Un hash se copia del artefacto de esa corrida; no se recuerda ni se recicla.
- `p` se cita completo la primera vez; después, `p` a secas.
- Los sellos se declaran con fichero y bytes, no con «está firmado».

## 4. Estructura de correo (máximo tres párrafos)

1. **Hecho medido.** Repo, commit, circuito, señal, partición, resultado y
   hash. Una frase.
2. **Significado y frontera.** Determinación, no explotabilidad. Qué no cubre.
3. **Oferta sin precio.** Recibo y verificador gratuitos; canal de respuesta.

Prohibido: asunto con signos de alarma, adjuntos sorpresa, más de una pregunta
por correo, segundas partes sin respuesta, precio antes del día 30.

## 5. Divulgación

- Canal `SECURITY.md`, `security.txt` o aviso privado del proveedor.
- Ventana de `90` días o la que acuerde el destinatario.
- Nada público antes de corrección o consentimiento.
- Si el destinatario no responde, no se escala a publicar: se archiva y se
  registra en la bitácora.

## 6. Relevancia: cómo se nombra

No se dice «señal libre» ni «bit sin restringir» sin más. Se dice:

- **señal ligada a `IC`**: el verificador la fija; si no queda determinada, es
  la clase vendible;
- **salida de `main`**: relevante aunque no esté en `IC`, si el protocolo la
  consume;
- **testigo privado en restricción no lineal**: relevante si alimenta un
  compromiso o un nulificador;
- **libertad interna**: `dof > 0` sin efecto sobre una señal relevante; se
  reporta como metadato, no como hallazgo.

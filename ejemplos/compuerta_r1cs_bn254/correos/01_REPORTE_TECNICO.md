# Correo 1 · reporte técnico de la propiedad medida (día 1)

Reglas de este correo: sin precio, sin la palabra «vulnerability», sin pitch.
Solo la propiedad medida, la partición usada, el alcance y los sellos.

---

**Subject:** Signal determinacy check on [REPO] at [COMMIT]

Hi [NAME],

I ran a deterministic, exact-arithmetic check (integer and `F_p` only, no
floating point, no network) on the constraint system of [REPO] at commit
[COMMIT], using [ARCHIVO_CIRCUITO] in iden3 R1CS binary format over the BN254
scalar field, with the public signals fixed to the values recorded in the
accompanying witness.

Audited signal: [SENAL] ([PUBLICA|PRIVADA] in this system's `.sym` partition).

Result: **[DETERMINADA | NO_DETERMINADA_DOS_TESTIGOS | NO_DECIDIDA]**

What that means, precisely:

- **NO_DETERMINADA_DOS_TESTIGOS** — the system admits at least two valid
  witness assignments with identical public signals and two different values
  of [SENAL]. Both assignments were constructed, re-parsed and verified
  against the `.r1cs`; the check does not rely on a heuristic timeout.
- **DETERMINADA** — across the solution set for those public signals, [SENAL]
  takes exactly one value over `F_p`. This is determinacy of that signal, not
  uniqueness of the witness: other private variables may remain free without
  changing it.
- **NO_DECIDIDA** — the algebraic elimination exhausted its step budget before
  closing the fiber. It is reported as such with an explicit reason, never
  guessed and never rounded to a clean verdict.

Boundary — what this does **not** claim: it does not assess exploitability,
trusted-setup ceremonies, host-side bindings, or any execution path outside
the inspected constraint file; and if the audited signal is private, its
relevance depends on how the protocol consumes it.

Artifacts (SHA-256): `.r1cs` `[R1CS_SHA256]`; witness pair
`[WTNS_SHA256]`; canonical JSON receipt `[RECIBO_SHA256]`. Everything was
produced locally with deterministic arithmetic and can be re-run byte for
byte.

If it is useful, I can send the canonical JSON receipt and the standalone
witness pair so your team reproduces the check independently.

Best,
Alexis Román
Platino Labs · arquitectocuantico.com

# Correo 2 · seguimiento con la taxonomía honesta de dictámenes (día 4)

Se envía solo si no hubo respuesta al correo 1 y el dictamen sigue siendo
`vulnerable_forjable` con testigo verificado. No repite el resultado: explica
cómo se decide y por qué el motor se abstiene cuando no puede.

---

**Subject:** Re: Signal determinacy check on [REPO] at [COMMIT]

Hi [NAME],

A short follow-up with the exact three-way partition the checker emits, since
it is the part that makes a determinacy claim auditable:

- `seguro_unico` — the audited signal takes a single value over `F_p` for the
  declared public signals (RC 0). This is signal determinacy; the witness need
  not be unique.
- `vulnerable_forjable` — two distinct witness assignments with the same
  public signals and different values of the audited signal were explicitly
  constructed and verified against the `.r1cs` (RC 2). No dimension argument
  is used as a substitute for a witness.
- `no_decidido` — the elimination did not close the fiber within its budget
  (RC 3), with the reason recorded in the receipt.

Two design choices behind that partition may matter to your engineers:

1. **Affine residuals are decided exactly.** When the residual system is of
   total degree ≤ 1, the solution set is an affine subspace and the audited
   signal is determined if and only if its functional lies in the row space of
   the constraint matrix. Two witnesses then come from an explicit step along
   the kernel — the forgery is constructed, not searched.
2. **Budget exhaustion degrades, it does not guess.** A budget exit becomes
   `no_decidido` with RC 3 instead of a traceback or a false clean verdict.

The whole behaviour is pinned by a five-case regression gate (four real
circuits over BN254 plus a 599-constraint synthetic chain) with fifteen
fixtures sealed by SHA-256; running it against the base commit gives 0/5,
against the fixed engine 5/5.

Happy to send the self-contained JSON receipt and reproduction script for
[ARCHIVO_CIRCUITO] if that helps your protocol or security engineers.

Best,
Alexis Román
Platino Labs

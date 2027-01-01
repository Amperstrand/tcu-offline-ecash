# Security model — what the prototype proves, and what it does not

Scope of Amperstrand/amperstrand-ops#793. Every statement below names the case that checks it
(`python3 -m tcu_ecash.qual`; see `docs/ACCEPTANCE.md` for verdicts). Synthetic keys only, a
simulator TPM (swtpm 0.10.2), a local Cashu mint with a fake Lightning backend. **No physical TPM
was involved; nothing here is a hardware security claim.**

## Actors

| actor | assumed |
|---|---|
| Receiver | offline (cannot reach the mint); holds the signing public key of a trust policy, the enrollment records of devices it accepts, cached mint keys, and a durable ledger of what it has seen. May be restored from a backup/snapshot (see L5). |
| Payer wallet runtime | the approved software (exact build). It implements "sending deletes" correctly and refuses to run when disk and TPM disagree. It is *trusted because of its measurements*, not because it is benign. |
| Payer disk | untrusted: can be rolled back, snapshotted, copied. |
| TPM | holds the AK, a monotonic counter and an append-only hash chain; does not leak the AK; is not reset or replaced without the wallet noticing. A **platform/owner authority can clear it or redefine NV indexes** — that is inside the trusted boundary and every such event fails closed. |
| Hypervisor / host of a vTPM | **not trusted and not defended against** (L5): a complete snapshot restores everything consistently. |
| Mint | honest, online later; the only authority on what is spent. |

## Guarantees (what is solved, within the assumptions)

- **G1 — Mint signature, offline.** A pre-v3 proof is accepted only if its NUT-12 DLEQ verifies against
  cached keys. Missing DLEQ (v3 / other types) is rejected, never guessed. `VEC-08`, `OFF-03`.
- **G2 — Transaction-bound evidence.** Quote and both NV certifications are signed by the enrolled AK
  and share one qualifying data that commits to `D`, the transcript, the counter and the state. Any
  tampering with digest, recipient, amount, keyset, mint, unit, proofs or qualifying data is rejected.
  `TPM-01`…`TPM-08`.
- **G3 — No replay, no cross-transaction NV evidence.** Reusing evidence, mixing a quote of one
  transaction with NV evidence of another, or presenting an older counter is rejected.
  `TPM-05`, `TPM-08`.
- **G4 — TPM-enforced monotonicity.** The counter only increments by one and refuses writes; the
  state index only extends, only under the approved PCR policy, so software with different
  measurements cannot advance or rewrite it. `TPM-03`, `TPM-07`.
- **G5 — Disk rollback does not authorise a fresh transaction.** With the TPM unchanged, a rolled-back
  wallet opens in quarantine and refuses to pay. A stale copy with a *prepared* transaction for a slot
  the TPM has already filled is quarantined as an ambiguous commit. `WAL-03`, `WAL-05`.
- **G6 — Sending deletes, crash-safely.** At every persistence, TPM, transmission and acknowledgment
  boundary, a proof is never both spent and available; only the stored, byte-identical envelope is ever
  retransmitted; a payment that was interrupted before its envelope was stored is lost, not restored.
  `WAL-02` (12 boundaries), `WAL-01`.
- **G7 — Single writer.** An exclusive file lock and a mutex: concurrent spending requests result in
  exactly one transaction; each proof is spent at most once. `WAL-06`.
- **G8 — Lifecycle fails closed.** TPM2_Clear, a replaced TPM, a deleted or recreated counter all put
  the wallet in quarantine; a policy that expired, was downgraded or is unsigned stops attestation and
  stops acceptance. `WAL-07`, `TPM-06`, `RCV-02`.
- **G9 — Receiver states and limits.** `pending` only with valid evidence within `mx`, the per-payment
  cap and the pending cap; otherwise `unconfirmed` or `rejected`. Duplicate secrets, seen secrets,
  missing or non-uniform evidence never count. A receipt replay is idempotent. `RCV-01`, `RCV-02`, `OFF-02`.
- **G10 — End to end with a real mint and a real network boundary.** Payer and receiver, each in an
  unprivileged network namespace where the mint answers `Network is unreachable`, complete a payment
  on evidence; after "reconnection" the receiver swaps the proofs at Nutshell 0.22.1 exactly once and
  the mint refuses the second redemption. `OFF-01`.

## Non-guarantees (explicit)

- **L1 — Not proof of unspentness.** Evidence says "the enrolled wallet committed a new transaction".
  Whether *these secrets* were paid before is known only to the receiver's own seen-ledger and to the
  mint. A payer that bypasses its wallet can attest a re-spend of old proofs; the receiver that paid
  for them before rejects them by the seen-ledger, a fresh receiver may accept them as pending, and the
  mint refuses the second swap — the loss is the receiver's. This is why the draft says *pending*.
  `WAL-03` shows all three outcomes.
- **L2 — Runtime compromise after boot is not addressed.** PCR values speak about the boot chain; once
  running, the approved runtime is trusted by assumption.
- **L3 — Receiver anchor.** The chain is verified from the receiver's own last-seen state. Links before
  the anchor are irrelevant (and are ignored); a device with a longer history than `WINDOW` payments
  since that anchor cannot reach the anchor and is refused ("insufficient links").
- **L4 — Fixed PolicyNV operand.** A static `authPolicy` cannot encode a per-transaction expected counter.
- **L5 — The snapshot counterexample (expected).** Restoring swtpm state + payer disk + receiver ledger
  together produces a world in which the payer is consistent (counter 1, balance restored, no
  quarantine) and the restored receiver accepts the same proof a second time. A receiver *outside* the
  snapshot rejects it; the mint settles once. `SNAP-01`. Consequence: vTPM assurance is "trusted host
  only"; a hostile hypervisor is out of scope by construction.
- **L6 — Simulator, not hardware.** swtpm deviations were observed (NV name includes `WRITTEN`; NV bytes
  survive undefine/define). Hardware behaviour must be measured before any claim.
- **L7 — No measured boot really happened.** PCR 7/11 are extended with a digest of a runtime id.
- **L8 — Not real Lightning.** The mint's FakeWallet backend marks invoices paid; this is not
  bitcoind/cln regtest settlement.
- **L9 — Not integrated in QEMU/OVMF yet.** All TPM results are direct-socket (HostSwtpm).
- **L10 — Cost.** One payment = one counter increment + one NV extend + one quote + two NV certifications
  (three NIST counter increments in total), and the evidence is attached per proof (~2.5 KB each): a
  16 KB envelope for a three-proof payment. A single `att` per payload, or a digest per proof, is the
  obvious optimisation.
- **L11 — Owner/platform authority.** It can clear the TPM or redefine indexes; the design only
  guarantees this is *noticed*, never that it is prevented.

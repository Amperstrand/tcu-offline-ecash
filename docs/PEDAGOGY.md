# Pedagogy — offline ecash, attestation, and what a TPM can and cannot add

## 1. The problem in one paragraph

Cashu tokens are bearer signals: whoever holds the secret can spend them. To accept one you must
know two things — *the mint signed it* and *nobody spent it before*. The first you can check alone
(blind-signature verification). The second normally needs the mint. Two devices with no network — a
phone and a laptop in a basement, a router and a phone during an outage — cannot settle, so the
receiver must take a risk: "I will count this payment before the mint has confirmed it." The
NUT-XX draft (cashubtc/nuts#507, open) calls that state **pending** and allows the receiver to
hold only a limited amount on evidence alone.

## 2. The three ways, in order of strength

| way | receiver | payer | what it gives |
|---|---|---|---|
| **Settle** | online | any | final: swap before counting |
| **Lock** | offline | online | cryptographic: only the named receiver can spend |
| **Attest** | offline | offline | *evidence about the payer's wallet app and device* |

"Lock" is the elegant answer but needs the payer to reach the mint. The interesting case is both
offline, and that is where the draft adds an `att` option to a payment request: "send me evidence,
not just tokens".

## 3. What attestation is, in plain terms

An attestation is a signed statement made by a security chip, about something the chip saw. Three
ingredients:

1. **A key the chip protects** (an *attestation key*). Its public half is known to the verifier in
   advance — that is *enrollment*. A signature from it says "the chip was here", nothing more.
2. **A statement about software**: measurements. On PC platforms the firmware hashes each boot stage
   into Platform Configuration Registers (PCRs) before running it. A TPM2 **quote** signs the current
   PCR values together with a caller-supplied *qualifying data* (a nonce). The verifier compares the
   PCR values with a reference: "this is the approved boot chain and the approved wallet runtime".
3. **A statement about this transaction**: the qualifying data. If the payer puts the draft's digest
   `D` (which commits to the receiver's one-time key and to exactly the proofs paid) into the quote,
   the attestation is *fresh* and *transaction-bound* — it cannot be replayed onto another payment.

Phones do this with `android-rkp` (Android Key Attestation, keys provisioned remotely by Google) and
`apple-appattest` (Apple's App Attest): "a genuine device, this app, signed `D`". Computers have a
TPM2 on nearly every modern machine and a standard quote — and nothing in the draft uses it yet.

## 4. Why a quote alone is not enough

A quote says *which software is running*. It says nothing about *what that software did before*.
A wallet that restores last night's backup holds coins it already paid away. Its attestation is
perfectly valid: same device, same approved app, fresh `D` for the new payment. The receiver has no
way to see that this app already paid these tokens. The draft's answer is a requirement on the
wallet ("sending deletes", no export, no restore) — a promise, enforced only by trust in the app.

A TPM can turn that promise into something checkable: **state the wallet cannot rewind**.

## 5. Adding state: counter, chain, ledger

Three ideas, each building on the previous one:

**A counter the TPM owns.** The wallet must tick the TPM's counter before it may send a payment, and
the quote includes the counter's value. A receiver that saw counter 12 before will not accept 12
again. *Why that is not enough:* a counter is a number. Nothing ties "13" to *this* payment — and a
receiver that has never seen the device accepts any number. That is the brief's "a counter equality
check alone is insufficient".

**A hash chain the TPM computes.** Alongside the counter, an NV index of type `EXTEND`: the TPM itself
computes `S_i = SHA256(S_(i-1) ‖ th_i)` where `th_i` is the transaction's hash. This is a ledger
inside the chip: append-only, ordered, and the wallet cannot choose `S_i` — it can only append. Now
the receiver can recompute: "starting from the state I saw last time (counter 12, state `S12`), and
the links you give me for 13 and 14, I get your current state — it checks out." A wallet that rolled
its disk back *does not have the links for 13* — they were deleted with the spent proofs — so it
cannot bridge the gap. It can fabricate one, and then the recomputation fails.

**The receiver's ledger.** This is the piece that makes the other two meaningful: the receiver
remembers, per device, the last counter, state and TPM clock it saw, and every secret it ever
counted. It is the anchor. Without an anchor, the receiver can still verify a *whole* history from
genesis if the device is new enough — a nice property for a first meeting — but it cannot tell a
rolled-back wallet from a fresh one, because there is nothing to compare against. There is no global
offline ledger; that impossibility is fundamental, not an engineering gap.

## 6. The wallet's side: delete first, then send

The draft's rule is the heart of it: *"A payer MUST remove the proofs from its wallet, durably, before
the envelope leaves the device."* The prototype's state machine makes each step durable in order:

```
SELECT → CONSUMED (proofs removed, fsync) → COMMITTED (TPM +1, chain +1, attested, fsync)
       → ENVELOPED (sealed once, stored, fsync) → SENT → ACKED
```

If anything goes wrong after CONSUMED, the coins are **lost, never restored**: "loss acceptable,
duplicate value not." A crash test injects a failure at every boundary and checks the one invariant
that matters — a proof is never both spent and available — and the second one: whatever is
retransmitted is byte-for-byte the envelope that was sealed, so a timeout cannot mint a second
payment. When disk and TPM disagree and no in-flight transaction explains why, the wallet refuses to
work at all (*quarantine*).

## 7. The receiver's side: pending, not paid

A payment with valid evidence is **pending**: the receiver may count it, but only within limits
(here: the request's `mx`, 1023 sat per payment, 5000 sat pending in total — the draft's numbers),
and it is **never spendable offline again**: only the mint's swap makes it final. A receiver that
crashes after recording a payment answers a replayed envelope with the same receipt and does not
count it twice.

## 8. Where phones and computers stand today

**Android** has the most complete consumer story: hardware-backed Key Attestation with remotely
provisioned roots, a published revocation list, `rootOfTrust` with verified-boot state, and patch
levels. The draft's `android-rkp` format is built on it, and bitchat-android#1268 (open) implements
it behind a debug policy. Its stated limitation: it proves the boot chain at start, not the OS
afterwards; it has no state, so "the app deletes what it sends" remains a policy requirement.

**iOS** has App Attest: an attestation over an enrollment digest and per-payment assertions over
`D`. It proves a genuine Apple device running the named app; it says nothing about the OS (a
jailbreak is not excluded), and the assertion counter is not tracked. bitchat#3115 (open)
implements it.

**Computers (TPM2)** — what this repository studies. Nearly every PC shipped since ~2016 has a
TPM2; measured boot (firmware → bootloader → kernel → UKI) lands in PCRs 7 and 11 on UEFI
Secure Boot systems; `tpm2_quote` is a one-liner. What is *missing* relative to phones:

- no consumer **remote-provisioning attestation service**: EK certificates exist but there is no
  equivalent of Google's or Apple's signed status list; enrollment is a local or organisational act;
- no app identity in the hardware: a PCR says "this kernel and UKI", it does not say "this wallet
  program" unless the program is part of the measured image;
- desktop wallets can export, restore and sync by design — the draft's wallet requirements are a
  product decision, not a platform feature;
- on a VM the TPM is a vTPM the hypervisor can snapshot: the state guarantees vanish with a
  snapshot restore (`SNAP-01`), which is why the result is "trusted host only".

What TPM2 *adds* that the phone formats do not: **monotonic state in hardware**, which is exactly the
piece the draft's "sending deletes" rule lacks.

## 9. What is solved here, in one list

Offline verification of real Nutshell 0.22.1 proofs with NUT-12 DLEQ; a transaction-bound TPM2 quote
plus NV certification verified with zero network; a hardware-owned counter and TPM-computed hash
chain; a ledger-anchored chain check; a crash-safe, single-writer wallet that deletes before sending
and fails closed; a receiver that classifies pending/unconfirmed/rejected with caps; an end-to-end
run with a real mint behind a real network boundary; and an explicit, reproducible demonstration of
the snapshot limitation.

## 10. What is still open (research questions)

1. **Anchoring without a global ledger.** Mint-signed "device checkpoints", cross-receiver sharing of
   device anchors when online, or bounded `WINDOW` with receipts — what is the cheapest anchor that
   still catches a rollback before the mint can?
2. **A per-transaction PolicyNV.** The operand is hashed into the policy digest; `PolicyAuthorize`
   or an alternating index pair might make "state may only be written when counter == c+1" a real
   TPM-enforced rule instead of a verification-time pairing.
3. **Measurement lifecycle.** `PolicyPCR` pins the PCR values at provisioning; a firmware update
   forces re-enrollment (which resets the chain). PolicyOR / PolicyAuthorize over an update authority
   is the standard answer and was not built here.
4. **One attestation per payload.** The draft puts `att` on each proof; 16 KB for three proofs is
   too expensive for a QR code or Bluetooth. A payload-level `att` or a Merkle commit over proofs
   would need a draft change.
5. **Hardware confirmation.** swtpm deviates from the spec in at least two observable ways; all of
   this must be repeated on a real TPM (discrete or firmware) before any security statement.
6. **QEMU/OVMF integration** with a real measured boot (PCR 7 Secure Boot, PCR 11 UKI) instead of a
   simulated extension — uefi-spike's harness already provides the rig.
7. **A secure-element / JavaCard backend** for devices without a TPM2 — see
   `JAVACARD-BACKEND-PROPOSAL.md`.
8. **Payer UX of "loss acceptable".** A payment lost in a crash is gone by design; wallets need a
   way to tell the user and to bound the loss per attempt.

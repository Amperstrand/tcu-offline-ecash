# `tcu-tpm2-exp-v1` — an experimental TPM2 evidence format for the NUT-XX `att` option

**Status: experimental, unregistered, not approved upstream.** A local identifier for a research
prototype (Amperstrand/amperstrand-ops#793). It follows the NUT-XX draft's rule that a format
*MUST state* its identifier, the members it adds, how it commits to `D`, the checks a receiver
makes, and what valid evidence proves and does not prove. Draft text pinned at
cashubtc/nuts#507 head `ec13e281f6556a5733af3d0df995d33574ca4422` (MIT).

It is a third way next to the draft's two formats. `android-rkp` asks Android's remote-provisioned
key attestation for a certificate over `D`; `apple-appattest` asks App Attest for an assertion over
`D`. Both say "an approved app on an approved device produced this payment". Neither says anything
about *state*: nothing stops the same app from paying the same proofs twice (after a backup restore,
say). That is the gap this format exists to study: a TPM2 holds the wallet's transaction state in
a counter and a hash chain the wallet itself cannot rewind, and attests to both together with the
payment.

## Identifier

`f: "tcu-tpm2-exp-v1"`. A format whose evidence, binding or checks change takes a new identifier.

## Members the format adds to the payload's `att` object

Binary members are standard base64. One `att` object is attached to every proof of a payload
(the draft puts `att` on the proof); all must be identical.

| member | content |
|---|---|
| `f`, `v` | `"tcu-tpm2-exp-v1"`, `1` |
| `dev` | device id: `SHA256(AK qualified name)[:16]` hex |
| `pol` | id of the signed trust policy the payer ran under |
| `T` | base64 of the canonical transaction transcript (JSON, sorted keys, no whitespace) |
| `chain` | `{from, links[]}`: the last transaction hashes, `from` = counter of the first link |
| `q` | `TPM2_Quote`: attestation `m`, signature `s`, and `p` = the PCR values `{index: hex}` |
| `nc` | two `TPM2_NV_Certify` attestations (`m`, `s`): the counter index and the state index |

Size on swtpm 0.10.2 with an ECC P-256 AK: quote 145+72, counter 149+72, state 173+72 = **683 bytes**
of TPM attestation, plus transcript and PCR map — about 2.5 KB of JSON per `att`.

## How it commits to `D`

`D = SHA256("cashu-att-pay-v1" || k || SHA256(secret_1) || … )` is the draft's digest: it commits to the
receiver's one-time key and to exactly the proofs paid, in payload order.

```
th        = SHA256("tcu-tpm2-exp-v1/transcript" || canonical(T))
extraData = SHA256("tcu-tpm2-exp-v1/attest" || dev || pol || D || th || counter_be64 || state)
```

`T` binds the mint URL, unit, `k`, `D`, every proof's `(amount, keyset id, C, Y)`, the policy id,
the device id and a transaction nonce. All **three** TPM attestations carry the same `extraData`
as qualifying data, so they are bound to this one transaction and to each other: NV evidence from
another transaction has different qualifying data and is rejected.

## TPM state the evidence reports

| NV index | type | attributes | meaning |
|---|---|---|---|
| `0x1500016` | `TPM2_NT_COUNTER` (8 bytes) | `OWNERWRITE\|OWNERREAD\|COUNTER` = `0x20012` | generation counter. The TPM itself only ever adds 1 (`TPM2_NV_Increment`); a plain write is refused. Provisioning consumes value 1. |
| `0x1500017` | `TPM2_NT_EXTEND` (32 bytes) | `POLICYWRITE\|OWNERREAD\|EXTEND` = `0x20048`, authPolicy = `PolicyPCR(sha256:0..7,11)` + `PolicyNV(counter ≠ 0)` | append-only state commitment. On a digest-sized index `TPM2_NV_Extend` computes `S_i = SHA256(S_(i-1) ‖ data)` inside the TPM: an ordered hash chain. `S_1 = SHA256(0‥0 ‖ genesis)`. |

The AK is a P-256 key created under the EK, made persistent at `0x81010001`, never exported; only its
public part and names are enrolled. PCRs `sha256:0,1,2,3,4,5,6,7,11` are the measurement reference
(firmware, Secure Boot state, UKI). In this prototype the "measured boot" is simulated by extending
PCR 7 and 11 with a digest of the runtime id.

## Checks the receiver MUST make (all offline)

1. `att.f` was offered; `att.v` is supported; `att.pol` is the current policy id (no downgrade).
2. `dev` is enrolled and not revoked; the policy is signed, unexpired and of the enforced version.
3. The quote and both NV certifications are `TPM_GENERATED`, parse exactly, and verify under the
   enrolled AK public key; all three name the enrolled **qualified** signer; all three carry one
   `extraData`; `safe = 1`; same reset/restart counts; the certifications do not predate the quote.
4. The PCR values hash to the quote's PCR digest, cover the policy's selection, and equal the
   enrolled reference (boot state and software identity).
5. The certified NV names are the enrolled index templates'; sizes are 8 and 32.
6. The transcript is canonical, binds this payload (`k`, `D`, proofs, mint, unit, policy, device),
   and `extraData` equals the recomputation with the **certified** counter and state values.
7. Monotonicity against the receiver's own ledger: `counter` is ahead of the last value seen for
   this device; the chain links after the ledger's anchor reproduce the certified state; the TPM
   clock advanced (Keylime's clock rules). Without a ledger, the chain must start at genesis.

Recommended policy values used here: status list n/a (policy expiry 1 h in tests), `WINDOW = 16`
chain links carried, per-payment cap 1023 sat, pending cap 5000 sat (the draft's numbers).

## What valid evidence proves — and does not

**Proves** (to a receiver that keeps its ledger): the payment was produced by a wallet holding the
enrolled AK, on a platform whose boot measurements equal the enrolled reference at quote time,
after committing exactly one more transaction to a counter and a hash chain that the TPM maintains
and the wallet cannot rewind; and this is the first time this receiver sees that counter value.

**Does not prove**: that the proofs are unspent at the mint; that the OS was not compromised after
boot; that the secrets cannot be re-derived (the wallet must be built never to do that); anything
about payments the device made to *other* receivers; anything if the receiver's own ledger is
restored from a snapshot together with the payer (see SECURITY-MODEL.md); anything on a TPM the
host controls (swtpm, hypervisor vTPM with snapshot).

## Behaviours of the tools this was pinned on

Recorded so that the next implementation does not re-learn them (tpm2-tools 5.8, swtpm 0.10.2):

- `tpm2_certify` with a stray positional argument prints its man page and exits **0**. Use
  `tpm2_nvcertify <index> -C <ak> -c o -q <hex> --attestation … -o …`, and check that the files exist.
- NV certify attestation type is `0x8014`; `TPMS_NV_CERTIFY_INFO` is `{indexName, offset u16,
  nvSize u16, digest[nvSize]}` — no attributes field and a *bare* digest.
- Attestations name the signer by **qualified** name (object name under its EK parent), not the plain name.
- PolicyNV hashes its operand into the policy digest: a fixed `authPolicy` cannot say "counter == c+1"
  for every transaction. Here it is a fixed gate (`counter ≠ 0`); the per-transaction pairing is proven by
  the shared qualifying data. In this build `ge`/`>=` produced the **EQ** policy digest.
- A policy session with no flags is a **trial** session (digest only); `--policy-session` makes a real
  one. Naming the hierarchy (`-C o`) next to a policy-session auth makes the tool bind the session to
  the owner (empty authPolicy) and the TPM answers `AUTH_UNAVAILABLE`.
- `PolicyPCR` hashes the **live** PCR values: an index policy is pinned to the measurements at
  provisioning time. A firmware update fails closed until explicit re-enrollment.
- `TPM2_NT` values live in bits 4–7: `COUNTER` is nibble `0x1` (attribute word `0x10`), `EXTEND`
  nibble `0x4` (`0x40`). `TPMA_NV_OWNERREAD` is `0x00020000`. Read the constants, do not recall them.
- A counter index must be written once before any policy may read it (`TPM2_RC_UNINITIALIZED`).
- Transient context files did not survive between tool invocations on this host: the AK and EK are
  evicted to persistent handles (the pattern of uefi-spike `tests/test_host_swtpm.py`).
- swtpm returns the NV name with `TPMA_NV_WRITTEN` set once the index has been written (hardware
  computes names with it clear). The verifier accepts the enrolled template name or that variant and
  records which it saw.
- In swtpm the owner may undefine a written NV index, and the stored bytes survive
  undefine + define at the same handle. The wallet quarantines either way; to be confirmed on hardware.
- swtpm's unix sockets must stay under the 108-byte `AF_UNIX` path limit.

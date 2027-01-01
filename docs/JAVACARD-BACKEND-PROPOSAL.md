# A small architecture proposal: a JavaCard backend for `tcu-tpm2-exp-v1`

Status: proposal only (Amperstrand/amperstrand-ops#793 asks for the backend interface, "no CAP
work now"). Existing assets: `Amperstrand/specter-javacard` (`SecureApplet`, `MemoryCard`,
`SingleUseKey`), the virtual PCSC seam in ops `javacard_sim/`. It is not a Cashu purse today.

## Why a card

Phones without RKP-class attestation, routers, micro-controller wallets and cheap USB tokens have no
TPM2 but often have a Secure Element or a smartcard. The evidence format needs only five operations
from the hardware; everything else in this repository is host code that already exists.

## The interface (what `TpmDevice` does today, expressed for a card)

| operation | TPM2 today | card backend |
|---|---|---|
| `provision()` | EK + AK (P-256), persistent; two NV indexes | applet install: generate an **attestation key pair** in `KeyBuilder` with `ALG_EC_FP` on the card; the public key is certified once by the issuer (a GlobalPlatform `CERT` or an issuer signature stored in the applet). Enrollment record = card pubkey + issuer chain + applet version. |
| `counter_increment()` / `counter()` | `TPM2_NT_COUNTER` NV index | a monotonically increasing counter in transactionally updated EEPROM (`javacardx.framework.util` / `Util.makeTransient` is **not** durable — use a committed `short`/`short` pair with an update-before-acknowledge write order). A card has no atomic +1 across power loss, so store `c` and `c+1` in two records and recover the larger on reset. |
| `state_extend(link32)` | `TPM2_NV_Extend` on a digest-sized index | `MessageDigest.ALG_SHA_256` over `S ‖ link`, committed with the counter in one transaction (`JCSystem.beginTransaction` / `commitTransaction`), so counter and chain advance together or not at all. |
| `quote(extraData)` → `m`,`s` | `TPM2_Quote` (magic, PCRs, clock, qualifiedSigner) | a CBOR/COSE structure signed by the attestation key: `{version, applet AID+version, issuer id, extraData, counter, state, card monotonic counter (if the card exposes one)}`. There are no PCRs; the "measurement" is the **applet identity** (AID + version, attested by the issuer) plus whatever verified-boot evidence the host adds. |
| `nv_certify(index, extraData)` | `TPM2_NV_Certify` ×2 | folded into the single signed structure above (counter and state are inside the quote). The verifier's checks 1–3 become "one COSE signature over one structure that names applet, counter, state and extraData". |

## What changes in the verifier

`evidence.verify_evidence` already separates *signature + identity* from *PCR reference* from *NV
name/value* from *chain and ledger*. A card format — call it `tcu-javacard-exp-v1`, a **new
identifier**, never a redefinition — would replace the first three blocks:

- signature: ECDSA-P256 / Ed25519 via COSE_Sign1 over the canonical structure;
- identity: issuer chain to a pinned root (revocation by serial list, like the draft's status list);
- "measurements": applet AID + version string equals the policy's; no PCR block;
- state: `counter` and `state` taken from the signed structure; chain and ledger logic **unchanged**.

The transcript, `D`, the extraData construction, the chain function, the wallet state machine, the
receiver ledger and the seen-secrets check are backend-independent and would be reused as they are.

## What the card cannot give

- No boot measurements: it cannot say the *host* runs the approved wallet. It can only say "the
  approved applet signed this transaction". The host-side runtime remains trusted by policy — the
  same trust the draft already places in an Android app.
- Snapshots are not a card problem (a card is not snapshotted by a hypervisor) — an advantage.
- A card is small: keep the journal on the host, only `S`, `c` and the key on the card.

## Smallest useful next step (not done here)

1. In the existing virtual card (`javacard_sim/`, remote PCSC), add an applet with exactly the five
   operations above and a 32-byte `state` + 16-bit counter in transactional storage.
2. Write `tcu_ecash/tpm/javacard_device.py` implementing the same `TpmDevice` surface over PCSC.
3. Run the existing wallet and receiver cases unchanged against it (they only need the device
   interface and an enrollment record), with PCR checks replaced by applet-version checks.

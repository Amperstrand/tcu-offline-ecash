# tcu-offline-ecash — attested, fully offline Cashu payments with a TPM2

An executable research prototype for **Amperstrand/amperstrand-ops#793 (TCU-OFFLINE-ECASH-05)**.
Two devices that cannot reach the Cashu mint exchange a payment anyway; the payer attaches
**TPM2 evidence** that its wallet committed the transaction to a counter and an append-only hash
chain the wallet itself cannot rewind; the receiver verifies it with **no network**, counts the
payment as *pending*, and swaps it at the mint exactly once when it is back online.

The evidence format, **`tcu-tpm2-exp-v1`**, is an **experimental, unregistered local identifier**
for the `att` option of the open NUT-XX draft (cashubtc/nuts#507). It is not a standard, it is not
approved upstream, and this repository does not claim otherwise. Nothing here is production,
readiness, or hardware-security evidence.

## The result in one table

| | |
|---|---|
| real mint | cashubtc/nutshell **0.22.1** (via the Amperstrand fork), FakeWallet backend — *not* Lightning regtest |
| real network boundary | payer and receiver run as separate processes inside `unshare -Urn`; both record `Network is unreachable` for the mint |
| offline acceptance | receiver answers `pending` on TPM evidence + NUT-12 DLEQ alone (`OFF-01`) |
| after reconnection | receiver swaps at the mint: `settled`; a second redemption is refused by the mint (`OFF-01`) |
| evidence size | 683 bytes of TPM attestation (quote 217 + NV certify 221 + 245) + transcript, ≈2.5 KB JSON per proof |
| crash safety | 12 injected crash boundaries: a proof is never both spent and available; only the byte-identical envelope is retransmitted (`WAL-02`) |
| rollback | disk rollback with the TPM unchanged → wallet quarantines, refuses to transact (`WAL-03`); whole-snapshot restore → resistance is void, shown explicitly (`SNAP-01`) |
| qualification | 29 cases, see `evidence/results/<utc>/qualification.json` and `docs/ACCEPTANCE.md` |

## Run it

```sh
# 1. the mint (loopback only; ~1 min the first time)
tmux new -d -s mint scripts/mint-up.sh
# 2. the whole qualification: zero model calls, no network except the loopback mint
scripts/run.sh
```

Needs `python3` with `cryptography`, `swtpm`, `tpm2-tools` 5.8, `unshare` (user namespaces), `uv`.
A missing capability makes the dependent cases **BLOCKED** with the reason, never silently green.
Recorded on: swtpm 0.10.2, tpm2-tools 5.8, Python 3.14.10, cryptography 50.0.2.

## The idea in sixty seconds

Cashu tokens are bearer signals: to accept one you must know the mint signed it — you can check
that alone — and that nobody spent it before, which normally needs the mint. Two offline devices
cannot settle, so the receiver must hold a *pending* payment on evidence. Phones can produce
evidence (Android RKP, Apple App Attest): "an approved app on an approved device signed this
payment". Computers have a TPM2 on almost every machine and nobody uses it for this yet.

A TPM quote alone says *which software is running*, not *what it did*. So the prototype makes the
wallet tick a TPM-owned **counter** and append to a TPM-computed **hash chain** before every
payment, and puts the payment's digest, the counter and the chain head into the quote's qualifying
data. The receiver keeps a **ledger** of the last counter and chain head it saw per device; a
rolled-back wallet no longer holds the chain links that bridge to its current state, so it cannot
produce valid evidence. The wallet deletes proofs durably *before* anything leaves the device;
a payment interrupted mid-way is lost, never restored. `docs/PEDAGOGY.md` explains all of it,
including why a counter alone is not enough and why there is no global offline ledger.

## What it proves — and does not

**Proves (on a simulator, within the stated assumptions):** offline verification of real proofs
with NUT-12 DLEQ; transaction-bound TPM2 quote + NV certification verified with zero network;
TPM-enforced monotonic counter and append-only chain; ledger-anchored chain verification; a
crash-safe single-writer wallet that deletes before sending and fails closed on disk/TPM
disagreement, TPM clear, replacement or counter recreation; receiver states, caps and replay
handling; end-to-end with a real mint behind a real network boundary.

**Does not prove:** that the proofs are unspent (only the mint and the receiver's own seen-ledger
know); anything about the OS after boot; anything against a hypervisor that snapshots the vTPM with
the disk; anything about physical hardware (swtpm is a simulator with observed deviations); real
Lightning settlement (FakeWallet); measured boot (PCR 7/11 are extended with a digest of a runtime
id, not by firmware). The full model with its eleven explicit limitations is
`docs/SECURITY-MODEL.md`.

## Layout

```
tcu_ecash/
  secp.py nip44.py nutxx.py cashu.py    spec-derived crypto: secp256k1, NUT-00 h2c, legacy NUT-12 DLEQ,
                                        NIP-44 v2, NUT-XX digest/envelope, Nutshell v1 client
  tpm/attest_parser.py host_swtpm.py    vendored verbatim from Amperstrand/uefi-spike @ a22a530 (MIT here)
  tpm/attest_ext.py device.py           NV_Certify parsing; the TPM device: AK, NV counter, EXTEND chain,
                                        PolicyPCR+PolicyNV gate, quote + certify with shared qualifying data
  evidence.py                           the tcu-tpm2-exp-v1 format and its offline verifier
  policy.py verifier.py wallet.py       signed trust policy, the receiver (ledger), the payer state machine
  cli.py qual.py                        the executable CLI and the zero-token qualification runner
tests/                                  VEC TPM WAL RCV OFF SNAP cases + fixtures (official vectors)
docs/                                   PROTOCOL, SECURITY-MODEL, PEDAGOGY, ACCEPTANCE, UPSTREAM-STATE,
                                        JAVACARD-BACKEND-PROPOSAL
scripts/                                mint-up.sh, run.sh, the exact mint dependency freeze
evidence/results/                       machine-readable qualification records (sanitized: no secrets)
```

## Not done here — the next concrete step

1. **QEMU/OVMF/swtpm integration** (not run): boot uefi-spike's UKI guest with `swtpm socket` +
   OVMF so PCR 7 (Secure Boot) and PCR 11 (UKI) come from a real measured boot, and run `payer-send`
   inside the guest. `TpmDevice` already speaks only `tpm2-*` commands, so only the transport changes.
   Rig: uefi-spike `harness/qemu_backend.py`, `attest_uki_test.py`, `robot/suites/attest`.
2. **A physical TPM** run of the same suite (the swtpm deviations in `docs/PROTOCOL` must be
   measured on hardware).
3. **One attestation per payload** instead of per proof (a draft question), and a per-transaction
   PolicyNV (an open research question in `docs/PEDAGOGY.md`).

## Provenance, licenses, upstream

MIT (see `LICENSE`). `tcu_ecash/tpm/attest_parser.py` and `host_swtpm.py` are Amperstrand's own
uefi-spike harness, vendored verbatim. The NUT-XX draft's test vectors and the NIP-44 vectors are
committed as fixtures under their MIT terms. The Cashu algorithms were re-implemented in pure
Python from the specification texts and verified against the reference mint's output; no
application code was copied.

**Amperstrand does not push to or communicate with upstream projects; it forks and dogfoods on
its own forks and branches.** Every upstream interaction in this lane was a read. The reference
mint is installed from `Amperstrand/nutshell`. `docs/UPSTREAM-STATE.md` lists what was read, from
where, under which license.

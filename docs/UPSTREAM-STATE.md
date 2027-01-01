# Upstream state as observed on 2027-01-01

All of this is public information read through the GitHub API during the session.

**Policy (owner): Amperstrand does not push to, comment on, or otherwise communicate with upstream
projects. It forks and dogfoods on its own forks and branches.** In this lane every upstream
interaction was a read: specification text, test vectors, PR metadata. Nothing was submitted,
no upstream file or branch was written. The reference mint is reproduced from the Amperstrand fork
`Amperstrand/nutshell`, pinned to release commit `3ab0137b…` (0.22.1); the recorded run used a venv
built from that same commit under upstream's tag. The fork's `main` carries its own commits and was
left as it is (not force-synced).

## NUT-XX — "Attested offline payments"

| item | state |
|---|---|
| cashubtc/nuts#507 | **OPEN**, not merged. Head `ec13e281f6556a5733af3d0df995d33574ca4422`, +360 lines (`xx.md` 283, `tests/xx-tests.md` 77), last updated 2026-12-30. `xx.md` is not on `main`. |
| what it defines | an `att` option for the NUT-18 payment request (`k`, `f`, `exp`, `mx`); the digest `D = SHA256("cashu-att-pay-v1" ‖ k ‖ SHA256(secret_i)…)`; proofs with a per-proof `att` member; a NIP-44 v2 envelope `{id?, E, c}` sealed to the x-coordinate of `k`; receiver states `settled / pending / unconfirmed / rejected`; wallet requirements ("sending deletes", no export/restore, release builds only); two formats: `android-rkp`, `apple-appattest`; NUT-26 TLV encoding. |
| what it does not define | any state or anti-rollback; any TPM format; a pending protocol between wallets. |
| this repository's relation | reads its pinned test vectors (`tests/fixtures/nutxx-tests.md`, digest, envelope, TLV — all pass: `VEC-05`…`VEC-07`); implements its mechanics (`tcu_ecash/nutxx.py`); adds an **unregistered, experimental** third format `tcu-tpm2-exp-v1`. |

## Reference implementations (open, stacked)

| PR | state at 2027-01-01 |
|---|---|
| permissionlesstech/bitchat-android#1267 "Cashu wallet and nearby payments" | OPEN, head `37087438c582`, +6258 |
| permissionlesstech/bitchat-android#1268 "Fully offline payments (NUT-XX)" | OPEN, head `3d55d9c84603`, +9766, stacked on #1267; reference files `docs/cashu-attestation.md`, `CashuAttestation.kt`, `CashuDleq.kt`, `CashuPayments.kt`, `cashu-attestation-v3.json` |
| permissionlesstech/bitchat#3114 (iOS) | OPEN, head `e27639998d07`, +6366 |
| permissionlesstech/bitchat#3115 (iOS) "Fully offline payments (NUT-XX)" | OPEN, head `cbf61dcb2603`, +9433 |

Android relies on RKP, locked boot and an approved app; cached revocation data must be ≤ 7 days old;
policy caps 1023 sat per payment and 5000 sat pending — the numbers this prototype reuses.

## Licenses (reviewed before any reuse)

| project | license | what was reused here |
|---|---|---|
| cashubtc/nuts | MIT | specification text and the committed test vectors (`tests/fixtures/nutxx-tests.md`) |
| cashubtc/nutshell | MIT | the running mint, via the fork `Amperstrand/nutshell` at release commit `3ab0137b` (0.22.1); algorithms were re-implemented in pure Python from the NUT texts and verified against the mint's output (`OFF-03`), not copied |
| paulmillr/nip44 (vectors) / nostr-protocol/nips | MIT / CC0 | `tests/fixtures/nip44.vectors.json`, sha256 `269ed0f6…25040` |
| permissionlesstech/bitchat-android | MIT | not copied; read for the shape of the reference policy |
| permissionlesstech/bitchat (iOS) | Unlicense | not copied |
| Amperstrand/uefi-spike | Amperstrand's own, MIT-licensed here | `tcu_ecash/tpm/attest_parser.py` and `host_swtpm.py` vendored verbatim at `a22a5307065d9f8ec117821702fb94a6bef4ac9f` |

## Cashu mint used

`cashubtc/nutshell` **0.22.1** (latest stable, released 2026-11-03). Note for anyone reproducing:
its published dependency pins cannot be installed from PyPI as published (`breez-sdk-spark>=0.21.0,<0.22.0`
is no longer served), so a plain `pip install cashu` silently resolves to 0.20.x, whose HTTP routes,
key-amount encoding and blinded-message encoding all differ from 0.22.1. `scripts/mint-up.sh`
installs 0.22.1 from the release tag with `--no-deps` plus every other dependency.

## Platform attestation, in one table

| | Android (RKP) | Apple (App Attest) | PC (TPM2, this repo) |
|---|---|---|---|
| key provisioning | remote, Google roots | Apple | EK certificate; **no consumer remote-provisioning service** |
| speaks about boot | yes (`rootOfTrust`, locked, verified boot key) | no | yes (PCRs 7/11 with Secure Boot + UKI) — **simulated here** |
| speaks about the app | yes (package + signing cert) | yes (App ID) | only if the wallet is inside the measured image |
| revocation | published status list | Apple | organisational (policy list) |
| **monotonic state in hardware** | no | assertion counter, not tracked | **yes** (NV counter + EXTEND chain) |
| snapshot risk | n/a | n/a | vTPM: yes (`SNAP-01`); bare metal: no |
| in NUT-XX today | yes (`android-rkp`) | yes (`apple-appattest`) | **no** — `tcu-tpm2-exp-v1` is a local experiment |

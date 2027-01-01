# Acceptance — Amperstrand/amperstrand-ops#793 mapped to cases

Record `evidence/results/20270101T145159Z/qualification.json` · generated 2027-01-01T14:52:48Z · head `c91740f4c64f` (dirty tree) · mint Nutshell/0.22.1

Verdicts: **PASS** the positive control held and its paired negative controls were rejected · **FAIL** an assertion failed or a negative control was accepted · **BLOCKED** a needed capability is missing (reason recorded) · **NOT_RUN** not attempted (reason and cheapest continuation recorded). Every row below is produced by `python3 -m tcu_ecash.qual`; nothing is asserted by hand.

| criterion (from the work package) | cases | verdict |
|---|---|---|
| trusted enrollment, allowed measured release, exact transaction-bound quote and NV certify | TPM-01 | **PASS** |
| reject wrong AK / wrong NV name; unsigned or forged attestations | TPM-02, TPM-07 | **PASS** |
| reject cross-transaction NV evidence and attestation replay | TPM-05 | **PASS** |
| reject wrong PCR / boot state / software identity | TPM-03 | **PASS** |
| reject tampered payload, digest, DLEQ | TPM-04, VEC-08, OFF-03 | **PASS** |
| reject amount / keyset / mint / unit substitution | TPM-04, OFF-03 | **PASS** |
| reject unknown format, expired / downgraded / unsigned policy, revoked device, wrong receiver | TPM-06, RCV-02, OFF-02 | **PASS** |
| one pending payment with BOTH participants unable to reach the mint; one settlement after reconnection | OFF-01 | **PASS** |
| second redemption, duplicate secrets, amount over mx, pending cap; pending proofs never re-spendable offline | OFF-01, RCV-01, RCV-02 | **PASS** |
| concurrent spending requests | WAL-06 | **PASS** |
| fault at every persistence / TPM / transmission / acknowledgment boundary | WAL-02 | **PASS** |
| disk restore with unchanged TPM | WAL-03 | **PASS** |
| conflicting prepared state at equal counter | WAL-05 | **PASS** |
| TPM clear / replacement, counter recreation, stale policy | WAL-07, RCV-02, TPM-06 | **PASS** |
| identical-ciphertext retransmission only; missing / ambiguous state locked | WAL-02, WAL-05 | **PASS** |
| receiver crash and receipt replay | WAL-01, OFF-02 | **PASS** |
| whole snapshot restore defeats vTPM rollback assurance (explicit demonstration on synthetic fixtures) | SNAP-01 | **PASS** |
| specification-derived vectors: NIP-44 v2 official set, NUT-XX draft digest / envelope / TLV | VEC-01, VEC-02, VEC-03, VEC-05, VEC-06, VEC-07 | **PASS** |
| QEMU/OVMF/swtpm integrated qualification | NOTRUN-01 | **NOT_RUN** |
| real Bitcoin/CLN regtest funding | NOTRUN-02 | **NOT_RUN** |
| TPM event log verification | NOTRUN-03 | **NOT_RUN** |
| PRTA / Lightning Playground adapter | NOTRUN-04 | **NOT_RUN** |
| physical TPM run | NOTRUN-05 | **NOT_RUN** |

## Every case

| AC | title | verdict | detail |
|---|---|---|---|
| TPM-01 | positive control: enrolled AK, approved measurements, transaction-bound quote + NV certify verify offline | **PASS** | {'attest_bytes': 683, 'counter': 2, 'nv_names': {'counter': 'written-flag', 'state': 'written-flag'}, 'second_counter': 3} |
| TPM-02 | negative: wrong AK (other enrolled device), forged and cross-device attestations are rejected | **PASS** | {'controls': 5} |
| TPM-03 | negative: wrong PCR measurements / software identity; other software cannot even commit TPM state | **PASS** | {'controls': 3} |
| TPM-04 | negative: tampered payment digest, recipient, amount, keyset, mint, unit and proofs are rejected | **PASS** | {'controls': 10} |
| TPM-05 | negative: attestation replay and cross-transaction NV evidence are rejected | **PASS** | {'controls': 4} |
| TPM-06 | negative: unenrolled device, revoked device, stale/downgraded policy, unsigned policy are rejected | **PASS** | {'controls': 6} |
| TPM-07 | TPM-enforced: counter is +1 only and refuses writes; NV indexes must be the enrolled ones | **PASS** | {'counter': 2} |
| TPM-08 | negative: broken hash chain after the anchor (disk rollback, conflicting prepared state, forged links) is rejected | **PASS** | {'controls': 3} |
| OFF-01 | positive: payment accepted while payer AND receiver cannot reach the real mint; settled exactly once after reconnection | **PASS** | {'amount': 21, 'balance_after': 42, 'envelope_bytes': 16560, 'mint': 'http://127.0.0.1:3338', 'mint_probe_offline': {'payer': 'URLError: <urlopen error [Errno 101] Net', 'receiver': 'URLError: <urlopen error [Errno 101] Net'}, 'mi |
| OFF-02 | negative (offline): tampered envelope, wrong receiver, replayed receipt, amount over mx, unknown format | **PASS** | {'format_not_offered': 'WalletError: the request does not offer a format this wallet can produ', 'over_mx': 'WalletError: amount 32 exceeds mx 10', 'receipt_replay': 'pending', 'tampered_envelope': ['rejected', 'envelope does not  |
| OFF-03 | negative (online): proofs the real mint signed but with a broken NUT-12 DLEQ or foreign keyset are rejected offline | **PASS** | {'c_tamper': 'mint signature / NUT-12 DLEQ does not ve', 'dleq_tamper': 'mint signature / NUT-12 DLEQ does not verify again', 'foreign_keyset': 'proof keyset is not in the cached keysets', 'honest': 4, 'no_dleq_v3': 'crypto: no NU |
| WAL-01 | positive: pay consumes proofs durably, commits TPM counter+chain, seals one envelope; receiver accepts; receipt replay is idempotent | **PASS** | {'balance_after': 42, 'balance_before': 63, 'gen': 2, 'result': 'pending'} |
| WAL-02 | crash at every persistence, TPM, transmission and acknowledgment boundary: no proof is ever both spent and available, only the identical envelope is retransmitted, disk and TPM stay paired | **PASS** | {'boundaries': 12, 'detail': [{'after': 'NOT_STARTED', 'at': 'before_consumed_write', 'balance': 21}, {'after': 'LOST', 'at': 'after_consumed_write', 'balance': 5}, {'after': 'LOST', 'at': 'before_tpm_increment', 'balance': 5}, {' |
| WAL-03 | disk rollback with unchanged TPM: the wallet quarantines and refuses to transact; a direct bypass is caught by the seen-ledger or the chain | **PASS** | {'fresh_receiver': 'no ledger for this device and the chain does not start at genesis (una', 'quarantine': 'disk/TPM mismatch with no in-flight transaction to explain it: TPM counter 3 vs disk 2 (', 'seen_ledger': 'a secret occurs |
| WAL-05 | conflicting prepared states at the same counter: only one can commit; the other fails closed | **PASS** | {'conflicting_prepared': 'in-flight transaction CONSUMED but TPM counter is 2 (disk 1): ambiguous commit', 'counter': 2, 'stale_copy': 'disk rollback, snapshot restore, TPM reset or replacement)'} |
| WAL-06 | concurrent spending requests: single writer (file lock + mutex), each proof spent at most once | **PASS** | {'refused': 'a transaction is in flight (ENVELOPED); settle or retransmit', 'succeeded': 1} |
| WAL-07 | TPM clear, TPM replacement and counter recreation fail closed in the wallet | **PASS** | {'counter_recreation': 'quarantined (recreated counter reads 3, disk 2; swtpm retains NV bytes across undefine/define)', 'replacement': 'quarantined (no enrolled NV indexes)', 'tpm_clear': 'quarantined: TPM does not hold the enrol |
| RCV-01 | receiver: no evidence -> unconfirmed; duplicate secret in one payload -> rejected; damaged evidence -> unconfirmed | **PASS** | {'duplicate_proof': 'rejected: a secret occurs twice or was received before', 'no_evidence': 'unconfirmed'} |
| RCV-02 | receiver: pending-balance cap and per-payment cap hold; settled entries free the cap; stale policy offers no format and unconfirms evidence | **PASS** | {'pending_cap': 20, 'per_payment_cap': 16, 'stale_policy': 'evidence rejected: receiver policy is stale: policy pol-test-1 expired at 179881'} |
| SNAP-01 | whole-snapshot restore (swtpm state + wallet disk + receiver ledger): rollback resistance is void inside the snapshot, holds outside it, and the mint settles only once | **PASS** | {'balance_after_double_spend': 'receiver lost 16 sat; payer spent the same proof twice', 'mint': 'settled once; second swap refused', 'receiver_inside_snapshot': 'pending', 'receiver_outside_snapshot': 'a secret occurs twice or wa |
| VEC-01 | NIP-44 vectors file is the one the NIP publishes (sha256) | **PASS** | {'sha256': '269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040'} |
| VEC-02 | NIP-44 v2 agrees with every official valid vector (keys, padding, encrypt/decrypt, long messages) | **PASS** | {'vectors_checked': 104} |
| VEC-03 | NIP-44 v2 rejects every official invalid vector (bad version, base64, MAC, padding, length, keys) | **PASS** | {'rejected': 21} |
| VEC-04 | secp256k1 arithmetic agrees with the `cryptography` library (generator mul, ECDH) | **PASS** | {'checks': 8} |
| VEC-05 | NUT-XX draft digest D vectors (order-sensitive) and the payment's D | **PASS** | {'vectors': 3} |
| VEC-06 | NUT-XX draft payment envelope vector: fixed nonce NIP-44 ciphertext and round trip | **PASS** | {'payload_bytes': 479} |
| VEC-07 | NUT-26 `att` option TLV encoding matches the draft's vector | **PASS** | {'bytes': 93} |
| VEC-08 | legacy NUT-12 DLEQ: honest proof verifies; every single-field tamper fails | **PASS** | {'honest': 3, 'tampered_rejected': 7} |
| VEC-08n | synthetic mint and receiver agree on spend: a proof the receiver accepts is spent exactly once | **PASS** | {'ok': True} |
| NOTRUN-01 | QEMU/OVMF/swtpm integrated qualification (real measured boot: PCR 7 Secure Boot, PCR 11 UKI) | **NOT_RUN** | direct HostSwtpm only; OVMF_CODE.4m.fd, QEMU 11.1.3 and uefi-spike's qemu_backend/attest_uki rig exist on the host, but a guest boot + in-guest CLI run did not fit the window. Continuation: boot the uefi-spike UKI guest with `swtp |
| NOTRUN-02 | real local Bitcoin/CLN regtest funding of the mint | **NOT_RUN** | the mint ran with Nutshell's FakeWallet backend; that is not Lightning settlement. Continuation: point a Nutshell mint at an existing lightning-playground regtest rig (bitcoind is installed on the host). |
| NOTRUN-03 | TPM event log verification against the reference measurements | **NOT_RUN** | PCR values are compared with the enrolled reference; the TCG event log is not parsed or replayed. Continuation: reuse uefi-spike harness/eventlog.py alongside the quote. |
| NOTRUN-04 | PRTA networking / Lightning Playground adapter | **NOT_RUN** | not needed: the isolation evidence comes from an unprivileged network namespace; no new infrastructure was built. |
| NOTRUN-05 | physical TPM run (discrete or firmware) | **NOT_RUN** | constraint of the work package (no physical TPM operations). swtpm 0.10.2 deviations are listed in docs/PROTOCOL-tcu-tpm2-exp-v1.md and must be measured on hardware before any security statement. |

## NOT_RUN rows in full

- **NOTRUN-01** QEMU/OVMF/swtpm integrated qualification (real measured boot: PCR 7 Secure Boot, PCR 11 UKI) — direct HostSwtpm only; OVMF_CODE.4m.fd, QEMU 11.1.3 and uefi-spike's qemu_backend/attest_uki rig exist on the host, but a guest boot + in-guest CLI run did not fit the window. Continuation: boot the uefi-spike UKI guest with `swtpm socket`, run `python3 -m tcu_ecash.cli payer-send` inside it; TpmDevice uses only tpm2-* commands.
- **NOTRUN-02** real local Bitcoin/CLN regtest funding of the mint — the mint ran with Nutshell's FakeWallet backend; that is not Lightning settlement. Continuation: point a Nutshell mint at an existing lightning-playground regtest rig (bitcoind is installed on the host).
- **NOTRUN-03** TPM event log verification against the reference measurements — PCR values are compared with the enrolled reference; the TCG event log is not parsed or replayed. Continuation: reuse uefi-spike harness/eventlog.py alongside the quote.
- **NOTRUN-04** PRTA networking / Lightning Playground adapter — not needed: the isolation evidence comes from an unprivileged network namespace; no new infrastructure was built.
- **NOTRUN-05** physical TPM run (discrete or firmware) — constraint of the work package (no physical TPM operations). swtpm 0.10.2 deviations are listed in docs/PROTOCOL-tcu-tpm2-exp-v1.md and must be measured on hardware before any security statement.

## Environment

- tools: {"cryptography": "50.0.2", "python": "3.14.10", "qemu": null, "swtpm": "TPM emulator version 0.10.2, Copyright (c) 2014-2022 IBM Corp. and others", "tpm2": "tool=\"tpm2\" version=\"5.8\" tctis=\"libtss2-tctildr\" tcti-default=tcti-device", "unshare": "unshare from util-linux 2.42.4"}
- mint: http://127.0.0.1:3338 · Nutshell/0.22.1
- capabilities: {"mint": null, "netns": null, "swtpm": null}


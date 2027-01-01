#!/usr/bin/env python3
"""Generate docs/ACCEPTANCE.md from a qualification record: every criterion of
Amperstrand/amperstrand-ops#793 mapped to the cases that check it."""
import json
import sys
from pathlib import Path

CRITERIA = [
    ("trusted enrollment, allowed measured release, exact transaction-bound quote and NV certify", ["TPM-01"]),
    ("reject wrong AK / wrong NV name; unsigned or forged attestations", ["TPM-02", "TPM-07"]),
    ("reject cross-transaction NV evidence and attestation replay", ["TPM-05"]),
    ("reject wrong PCR / boot state / software identity", ["TPM-03"]),
    ("reject tampered payload, digest, DLEQ", ["TPM-04", "VEC-08", "OFF-03"]),
    ("reject amount / keyset / mint / unit substitution", ["TPM-04", "OFF-03"]),
    ("reject unknown format, expired / downgraded / unsigned policy, revoked device, wrong receiver", ["TPM-06", "RCV-02", "OFF-02"]),
    ("one pending payment with BOTH participants unable to reach the mint; one settlement after reconnection", ["OFF-01"]),
    ("second redemption, duplicate secrets, amount over mx, pending cap; pending proofs never re-spendable offline", ["OFF-01", "RCV-01", "RCV-02"]),
    ("concurrent spending requests", ["WAL-06"]),
    ("fault at every persistence / TPM / transmission / acknowledgment boundary", ["WAL-02"]),
    ("disk restore with unchanged TPM", ["WAL-03"]),
    ("conflicting prepared state at equal counter", ["WAL-05"]),
    ("TPM clear / replacement, counter recreation, stale policy", ["WAL-07", "RCV-02", "TPM-06"]),
    ("identical-ciphertext retransmission only; missing / ambiguous state locked", ["WAL-02", "WAL-05"]),
    ("receiver crash and receipt replay", ["WAL-01", "OFF-02"]),
    ("whole snapshot restore defeats vTPM rollback assurance (explicit demonstration on synthetic fixtures)", ["SNAP-01"]),
    ("specification-derived vectors: NIP-44 v2 official set, NUT-XX draft digest / envelope / TLV", ["VEC-01", "VEC-02", "VEC-03", "VEC-05", "VEC-06", "VEC-07"]),
    ("QEMU/OVMF/swtpm integrated qualification", ["NOTRUN-01"]),
    ("real Bitcoin/CLN regtest funding", ["NOTRUN-02"]),
    ("TPM event log verification", ["NOTRUN-03"]),
    ("PRTA / Lightning Playground adapter", ["NOTRUN-04"]),
    ("physical TPM run", ["NOTRUN-05"]),
]


def main(record_path):
    rec = json.loads(Path(record_path).read_text())
    by = {r["ac"]: r for r in rec["cases"]}
    out = ["# Acceptance — Amperstrand/amperstrand-ops#793 mapped to cases", "",
           f"Record `{Path(record_path).resolve().relative_to(Path(__file__).resolve().parent.parent)}` · generated {rec["generated_at"]} · "
           f"head `{(rec['git']['head'] or 'n/a')[:12]}`{' (dirty tree)' if rec['git']['dirty'] else ''} · mint {rec['mint']['version']}", "",
           "Verdicts: **PASS** the positive control held and its paired negative controls were rejected · **FAIL** an assertion failed or a "
           "negative control was accepted · **BLOCKED** a needed capability is missing (reason recorded) · **NOT_RUN** not attempted (reason and "
           "cheapest continuation recorded). Every row below is produced by `python3 -m tcu_ecash.qual`; nothing is asserted by hand.", "",
           "| criterion (from the work package) | cases | verdict |", "|---|---|---|"]
    for text, acs in CRITERIA:
        vs = [by.get(a, {}).get("verdict", "MISSING") for a in acs]
        overall = "FAIL" if "FAIL" in vs or "MISSING" in vs else ("NOT_RUN" if "NOT_RUN" in vs and "PASS" not in vs else ("BLOCKED" if "BLOCKED" in vs and "PASS" not in vs else "PASS"))
        out.append(f"| {text} | {', '.join(acs)} | **{overall}** |")
    out += ["", "## Every case", "", "| AC | title | verdict | detail |", "|---|---|---|---|"]
    for r in rec["cases"]:
        d = str(r["detail"]).replace("|", "\\|").replace("\n", " ")[:230]
        out.append(f"| {r['ac']} | {r['title']} | **{r['verdict']}** | {d} |")
    out += ["", "## NOT_RUN rows in full", ""]
    for r in rec["cases"]:
        if r["verdict"] == "NOT_RUN":
            out.append(f"- **{r['ac']}** {r['title']} — {r['detail']}")
    out += ["", "## Environment", "",
            f"- tools: {json.dumps(rec['tools'], sort_keys=True)}",
            f"- mint: {rec['mint']['url']} · {rec['mint']['version']}", f"- capabilities: {json.dumps(rec['capabilities'], sort_keys=True)}"]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    print(main(sys.argv[1]))

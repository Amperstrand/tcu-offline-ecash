"""End to end with the REAL Cashu mint (cashubtc/nutshell 0.22.1, FakeWallet
backend = NOT real Lightning settlement) behind a real network boundary:
payer and receiver run as separate processes inside an unprivileged network
namespace (`unshare -Urn`) that has no route to the mint, and each one probes
the mint and records the failure. Settlement runs afterwards, reachable.

The mint must already be running at TCU_MINT_URL (scripts/mint-up.sh)."""
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

from tcu_ecash import cashu
from tcu_ecash.qual import MINT_URL, case

from helpers import APPROVED, scratch

REPO = Path(__file__).resolve().parent.parent
CLI = [sys.executable, "-m", "tcu_ecash.cli"]
NETNS = ["unshare", "-Urn"]


def run(argv, netns=False, timeout=150):
    r = subprocess.run((NETNS if netns else []) + argv, cwd=REPO, capture_output=True, text=True, timeout=timeout,
                       env=dict(os.environ, PYTHONPATH=str(REPO)))
    try:
        out = json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        out = {"raw": r.stdout[-300:], "err": r.stderr[-300:]}
    out["rc"] = r.returncode
    return out


def payer(root):
    return ["--wallet", str(root / "wallet"), "--tpm-dir", str(root / "tpm"), "--runtime-id", APPROVED.decode(),
            "--dev", str(root / "dev.json"), "--policy", str(root / "pol.json"), "--policy-key", str(root / "key.json")]


def recvr(root, name="recv"):
    return ["--recv", str(root / name), "--policy", str(root / "pol.json"), "--policy-key", str(root / "key.json")]


def write(path, obj):
    Path(path).write_text(json.dumps(obj))


@case("OFF-01", "positive: payment accepted while payer AND receiver cannot reach the real mint; settled exactly once after reconnection",
      needs=["swtpm", "mint", "netns"], pairs=["OFF-02", "OFF-03"])
def test_offline_payment_and_settlement():
    root = scratch("offline")
    o = run(CLI + ["enroll", "--tpm-dir", str(root / "tpm"), "--runtime-id", APPROVED.decode(), "--out", str(root / "dev.json")])
    assert o["rc"] == 0, o
    o = run(CLI + ["policy-make", "--enroll", str(root / "dev.json"), "--mint", MINT_URL, "--out", str(root / "pol.json"),
                   "--signer", str(root / "key.json")])
    assert o["rc"] == 0 and MINT_URL in o["mints"], o
    req = run(CLI + ["receiver-request", *recvr(root), "--mint", MINT_URL, "--amount", "21", "--mx", "100", "--out", str(root / "req.json")])
    assert req["rc"] == 0 and req["formats"] == ["tcu-tpm2-exp-v1"], req
    top = run(CLI + ["payer-topup", *payer(root), "--mint", MINT_URL, "--amount", "63"])
    assert top["rc"] == 0 and top["balance"] == 63, top                      # ONLINE: real Nutshell mint, NUT-12 DLEQ on every proof
    assert top["proofs"] == [32, 16, 8, 4, 2, 1], top                        # NUT-XX "notes for wallets": exact denominations

    # ---- OFFLINE: no route to the mint from inside the namespace -------------------
    addr = subprocess.run(NETNS + ["ip", "-br", "addr"], capture_output=True, text=True).stdout.strip()
    route = subprocess.run(NETNS + ["ip", "route"], capture_output=True, text=True).stdout.strip()
    send = run(CLI + ["payer-send", *payer(root), "--request", str(root / "req.json"), "--outdir", str(root / "out"),
                      "--probe", MINT_URL], netns=True)
    assert send["rc"] == 0, send
    assert send["probe"]["reachable"] is False and send["phase"] in ("ENVELOPED", "SENT"), send
    assert send["balance"] == 42 and send["gen"] == 2, send
    write(root / "tampered.json", json.loads((root / "out" / "envelope.json").read_text()))
    rcv = run(CLI + ["receiver-receive", *recvr(root), "--req-id", req["req_id"], "--envelope", str(root / "out" / "envelope.json"),
                     "--probe", MINT_URL], netns=True)
    assert rcv["rc"] == 0 and rcv["result"]["s"] == "pending", rcv
    assert rcv["probe"]["reachable"] is False, rcv
    write(root / "result.json", rcv["result"])
    ack = run(CLI + ["payer-ack", *payer(root), "--tx", str(root / "out" / "tx.json"), "--result", str(root / "result.json")], netns=True)
    assert ack["rc"] == 0 and ack["balance"] == 42 and ack["result"]["s"] == "pending", ack

    # ---- ONLINE again: the receiver swaps the pending proofs at the mint, once -----
    st = run(CLI + ["receiver-settle", *recvr(root), "--mint", MINT_URL])
    assert st["rc"] == 0 and st["settlement"][0]["state"] == "settled" and st["probe"]["reachable"], st
    again = run(CLI + ["receiver-settle", *recvr(root), "--mint", MINT_URL])
    assert again["settlement"] == [], again                                   # nothing left to swap
    ledger = json.loads((root / "recv" / "ledger.json").read_text())
    client = cashu.MintClient(MINT_URL)
    states = client.proof_states(ledger["pending"][0]["proofs"])
    assert set(states.values()) == {"SPENT"}, states
    try:
        ks = next(k for k in client.keys().values() if k["active"])
        client.swap(ledger["pending"][0]["proofs"], [cashu.blind("again", 16, ks["id"])[0], cashu.blind("again2", 4, ks["id"])[0], cashu.blind("again3", 1, ks["id"])[0]])
        raise AssertionError("the real mint accepted a second redemption")
    except cashu.MintError as e:
        assert e.status in (400, 409), e
        second = f"mint refused ({e.status})"
    return {"mint": MINT_URL, "mint_probe_offline": {"payer": send["probe"]["error"][:40], "receiver": rcv["probe"]["error"][:40]},
            "netns_addr": addr.replace("\n", "; "), "netns_route": route or "(no route)",
            "amount": 21, "balance_after": ack["balance"], "envelope_bytes": send["envelope_bytes"],
            "offline_result": rcv["result"]["s"], "settlement": st["settlement"][0]["state"],
            "mint_states_after": sorted(set(states.values())), "second_redemption": second}


@case("OFF-02", "negative (offline): tampered envelope, wrong receiver, replayed receipt, amount over mx, unknown format", needs=["swtpm", "mint", "netns"])
def test_offline_negatives():
    root = scratch("offline-neg")
    run(CLI + ["enroll", "--tpm-dir", str(root / "tpm"), "--runtime-id", APPROVED.decode(), "--out", str(root / "dev.json")])
    run(CLI + ["policy-make", "--enroll", str(root / "dev.json"), "--mint", MINT_URL, "--out", str(root / "pol.json"), "--signer", str(root / "key.json")])
    req = run(CLI + ["receiver-request", *recvr(root), "--mint", MINT_URL, "--amount", "21", "--mx", "100", "--out", str(root / "req.json")])
    run(CLI + ["payer-topup", *payer(root), "--mint", MINT_URL, "--amount", "63"])
    send = run(CLI + ["payer-send", *payer(root), "--request", str(root / "req.json"), "--outdir", str(root / "out")], netns=True)
    assert send["rc"] == 0, send
    env = json.loads((root / "out" / "envelope.json").read_text())
    out = {}
    bad = copy.deepcopy(env)
    bad["c"] = bad["c"][:-6] + ("A" * 6 if not bad["c"].endswith("A" * 6) else "B" * 6)
    write(root / "bad.json", bad)
    r = run(CLI + ["receiver-receive", *recvr(root), "--req-id", req["req_id"], "--envelope", str(root / "bad.json")], netns=True)
    out["tampered_envelope"] = (r["result"]["s"], r["result"]["r"][:44])
    req2 = run(CLI + ["receiver-request", *recvr(root), "--mint", MINT_URL, "--amount", "21", "--mx", "100", "--out", str(root / "req2.json")])
    r = run(CLI + ["receiver-receive", *recvr(root), "--req-id", req2["req_id"], "--envelope", str(root / "out" / "envelope.json")], netns=True)
    out["wrong_receiver_key"] = (r["result"]["s"], r["result"]["r"][:44])
    r = run(CLI + ["receiver-receive", *recvr(root), "--req-id", req["req_id"], "--envelope", str(root / "out" / "envelope.json")], netns=True)
    assert r["result"]["s"] == "pending", r                          # the garbled first attempt did not burn the challenge
    again = run(CLI + ["receiver-receive", *recvr(root), "--req-id", req["req_id"], "--envelope", str(root / "out" / "envelope.json")], netns=True)
    out["receipt_replay"] = again["result"]["s"] if again["result"] == r["result"] else "DIFFERENT"
    ledger = json.loads((root / "recv" / "ledger.json").read_text())
    assert len(ledger["pending"]) == 1 and len(ledger["secrets"]) == 3
    write(root / "res.json", r["result"])
    a = run(CLI + ["payer-ack", *payer(root), "--tx", str(root / "out" / "tx.json"), "--result", str(root / "res.json")], netns=True)
    assert a["rc"] == 0 and a["balance"] == 42, a
    req3 = run(CLI + ["receiver-request", *recvr(root), "--mint", MINT_URL, "--amount", "32", "--mx", "10", "--out", str(root / "req3.json")])
    s3 = run(CLI + ["payer-send", *payer(root), "--request", str(root / "req3.json"), "--outdir", str(root / "out3")], netns=True)
    out["over_mx"] = s3.get("error", "")[:70]
    assert s3["rc"] != 0 and "exceeds mx" in s3["error"], s3
    req4 = run(CLI + ["receiver-request", *recvr(root), "--mint", MINT_URL, "--amount", "4", "--out", str(root / "req4.json")])
    write(root / "req4.json", dict(json.loads((root / "req4.json").read_text()), att=dict(json.loads((root / "req4.json").read_text())["att"], f=["android-rkp"])))
    s4 = run(CLI + ["payer-send", *payer(root), "--request", str(root / "req4.json"), "--outdir", str(root / "out4")], netns=True)
    out["format_not_offered"] = s4.get("error", "")[:70]
    assert s4["rc"] != 0 and "does not offer" in s4["error"], s4
    return out


@case("OFF-03", "negative (online): proofs the real mint signed but with a broken NUT-12 DLEQ or foreign keyset are rejected offline",
      needs=["mint"])
def test_real_mint_tamper():
    from tcu_ecash import cashu, secp
    client = cashu.MintClient(MINT_URL)
    proofs, ks = cashu.mint_online(client, 15)                # 8+4+2+1 from Nutshell 0.22.1
    keysets = client.keys()
    ok = [cashu.check_proof(p, keysets, MINT_URL, "sat")[0] for p in proofs]
    assert all(ok), "honest Nutshell proofs failed offline verification"
    p = proofs[0]
    bad = dict(p, dleq=dict(p["dleq"], e=format((int(p["dleq"]["e"], 16) + 1) % secp.N, "064x")))
    r1 = cashu.check_proof(bad, keysets, MINT_URL, "sat")[1]
    bad = dict(p, dleq=None)
    r2 = cashu.check_proof(bad, keysets, MINT_URL, "sat")[1]
    bad = dict(p, id="00" * 32)
    r3 = cashu.check_proof(bad, keysets, MINT_URL, "sat")[1]
    bad = dict(p, C=secp.uncompressed(secp.add(secp.from_hex(p["C"]), secp.G)).hex())
    r4 = cashu.check_proof(bad, keysets, MINT_URL, "sat")[1]
    assert "does not verify" in r1 and "not supported" in r2 and "not in the cached" in r3 and "does not verify" in r4
    return {"honest": len(proofs), "dleq_tamper": r1[:50], "no_dleq_v3": r2[:60], "foreign_keyset": r3[:44], "c_tamper": r4[:40]}

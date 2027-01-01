"""Executable prototype CLI. Each participant is its own process; the payer
and receiver phases run with NO network path to the mint (see scripts and
tests/test_offline.py: `unshare -Urn`).

  python3 -m tcu_ecash.cli enroll            --tpm-dir D --runtime-id ID --out enrollment.json
  python3 -m tcu_ecash.cli policy-make        --enroll dev.json --mint URL --out pol.json --signer key.json
  python3 -m tcu_ecash.cli payer-topup        --wallet W --tpm-dir D ... --mint URL --amount N
  python3 -m tcu_ecash.cli payer-send         --wallet W --tpm-dir D ... --request req.json --outdir O
  python3 -m tcu_ecash.cli payer-ack          --wallet W --tpm-dir D ... --tx tx.json --result result.json
  python3 -m tcu_ecash.cli receiver-request   --recv R ... --mint URL --amount A --out req.json
  python3 -m tcu_ecash.cli receiver-receive   --recv R ... --req-id ID --envelope env.json [--probe URL]
  python3 -m tcu_ecash.cli receiver-settle    --recv R ... --mint URL

Every command prints one JSON object. No secret or private key is ever printed.
"""
import argparse
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

from . import cashu, policy
from .tpm.device import TpmDevice
from .tpm.host_swtpm import HostSwtpm


def _load(path):
    return json.loads(Path(path).read_text())


def _dump(path, obj):
    path = Path(path)
    if path.parent and str(path.parent):
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, sort_keys=True, indent=1))


def _emit(obj):
    print(json.dumps(obj, sort_keys=True))


def probe_mint(url, timeout=2.0):
    """Evidence of (un)reachability from THIS process's network namespace."""
    try:
        with urllib.request.urlopen(url + "/v1/info", timeout=timeout) as r:
            return {"reachable": True, "version": json.loads(r.read()).get("version")}
    except Exception as e:  # noqa: BLE001
        return {"reachable": False, "error": f"{type(e).__name__}: {str(e)[:80]}"}


def payer_common(a):
    dev_doc = _load(a.dev)
    dev_rec = dev_doc.get("device", dev_doc)        # enroll writes {enrollment, device}
    tpm_dir = Path(a.tpm_dir)
    tpm_dir.mkdir(parents=True, exist_ok=True)
    ctx = HostSwtpm(root=str(tpm_dir.parent), state_dir=str(tpm_dir))
    tpm_ctx = ctx.__enter__()
    d = TpmDevice(tpm_ctx)
    d.boot_measure(a.runtime_id.encode())            # the (simulated) measured boot of the approved runtime
    from .wallet import Wallet
    w = Wallet(a.wallet, d, dev_rec, _load(a.policy), _load(a.policy_key)["public"], a.runtime_id.encode())
    return ctx, d, w


def cmd_enroll(a):
    """Provision a fresh device in the (persistent) swtpm state dir and write
    its enrollment record. `--enrolled dev.json` re-uses an existing record."""
    tpm_dir = Path(a.tpm_dir)
    tpm_dir.mkdir(parents=True, exist_ok=True)
    with HostSwtpm(root=str(tpm_dir.parent), state_dir=str(tpm_dir)) as t:
        d = TpmDevice(t)
        d.boot_measure(a.runtime_id.encode())
        if a.enrolled:
            rec = _load(a.enrolled)["device"]
        else:
            rec = policy.device_record(d.provision(), d.pcrs())
    _dump(a.out, {"enrollment": None if a.enrolled else d.enrollment(), "device": rec})
    _emit({"enrolled": rec["dev"], "ak_name": rec["ak_name"][:20] + "..", "out": a.out})
    return 0


def cmd_policy_make(a):
    key = policy.new_key()
    signer = {"public": policy.key_public_b64(key), "private": key.private_bytes_raw().hex()}
    devices, mints = [], []
    for e in a.enroll:
        devices.append(_load(e)["device"])
    for url in a.mint:
        ks = cashu.MintClient(url).keys()
        mints.append(policy.mint_entry(url, {k: cashu.keyset_to_public(v) for k, v in ks.items()}))
    now = time.time()
    pol = policy.example_policy(a.id, now + a.expires_in, devices, mints, now)
    _dump(a.out, policy.sign(pol, key))
    _dump(a.signer, signer)
    _emit({"policy": pol["id"], "devices": [d["dev"] for d in devices], "mints": [m["url"] for m in mints], "expires_in": a.expires_in})
    return 0


def cmd_payer_topup(a):
    ctx, d, w = payer_common(a)
    try:
        denominations = w.top_up(cashu.MintClient(a.mint), a.amount)
        _emit({"topup": a.amount, "proofs": denominations, "balance": w.balance, "gen": w.state["gen"]})
    finally:
        w.close()
        ctx.__exit__(None, None, None)
    return 0


def cmd_payer_send(a):
    ctx, d, w = payer_common(a)
    try:
        if a.resume and w.state["pending"]:
            tx_id = w.state["pending"]["tx_id"]          # identical retransmission of a sealed envelope
        else:
            tx_id = w.pay(_load(a.request))
        env = w.envelope(tx_id)
        out = Path(a.outdir)
        _dump(out / "envelope.json", env)
        _dump(out / "tx.json", {"tx_id": tx_id, "req_id": w.state["pending"]["req_id"]})
        _emit({"tx_id": tx_id, "amount": w.state["pending"]["amount"], "phase": w.state["pending"]["phase"],
               "gen": w.state["gen"], "balance": w.balance, "envelope_bytes": len(json.dumps(env)),
               "quarantine": w.state["quarantine"], "probe": probe_mint(a.probe) if a.probe else None})
    finally:
        w.close()
        ctx.__exit__(None, None, None)
    return 0


def cmd_payer_ack(a):
    ctx, d, w = payer_common(a)
    try:
        tx_id = _load(a.tx)["tx_id"]
        if w.state["pending"] and w.state["pending"]["tx_id"] == tx_id:
            res = w.ack(tx_id, _load(a.result))
        else:
            res = (w.state["history"][-1] if w.state["history"] else {}).get("result")
        _emit({"tx_id": tx_id, "result": res, "balance": w.balance, "gen": w.state["gen"], "quarantine": w.state["quarantine"]})
    finally:
        w.close()
        ctx.__exit__(None, None, None)
    return 0


def receiver(a):
    from .verifier import Receiver
    return Receiver(a.recv, _load(a.policy), _load(a.policy_key)["public"])


def cmd_receiver_request(a):
    rec = receiver(a)
    req_id, req = rec.create_request(a.amount, [a.mint], mx=a.mx)
    _dump(a.out, req)
    _emit({"req_id": req_id, "amount": a.amount, "mx": a.mx, "formats": req["att"]["f"], "policy_stale": rec.policy_staleness()})
    return 0


def cmd_receiver_receive(a):
    rec = receiver(a)
    res = rec.receive(a.req_id, _load(a.envelope))
    _emit({"result": res, "pending": len(rec.ledger["pending"]), "probe": probe_mint(a.probe) if a.probe else None,
           "devices_seen": {d: v["counter"] for d, v in rec.ledger["devices"].items()}})
    return 0


def cmd_receiver_settle(a):
    rec = receiver(a)
    out = rec.settle(cashu.MintClient(a.mint))
    _emit({"settlement": out, "probe": probe_mint(a.mint)})
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tcu_ecash.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def payer(p, wallet=True):
        p.add_argument("--wallet", required=wallet)
        p.add_argument("--tpm-dir", required=True)
        p.add_argument("--runtime-id", required=True)
        p.add_argument("--dev", required=True, help="enrollment JSON (device record)")
        p.add_argument("--policy", required=True)
        p.add_argument("--policy-key", required=True)

    p = sub.add_parser("enroll"); p.add_argument("--tpm-dir", required=True); p.add_argument("--runtime-id", required=True); p.add_argument("--out", required=True); p.add_argument("--enrolled", action="store_true"); p.set_defaults(fn=cmd_enroll)
    p = sub.add_parser("policy-make"); p.add_argument("--enroll", action="append", required=True); p.add_argument("--mint", action="append", required=True); p.add_argument("--out", required=True); p.add_argument("--signer", required=True); p.add_argument("--id", default="pol-tcu-ecash-1"); p.add_argument("--expires-in", type=float, default=3600); p.set_defaults(fn=cmd_policy_make)
    p = sub.add_parser("payer-topup"); payer(p); p.add_argument("--mint", required=True); p.add_argument("--amount", type=int, required=True); p.set_defaults(fn=cmd_payer_topup)
    p = sub.add_parser("payer-send"); payer(p); p.add_argument("--request", required=True); p.add_argument("--outdir", required=True); p.add_argument("--resume", action="store_true"); p.add_argument("--probe", default=None); p.set_defaults(fn=cmd_payer_send)
    p = sub.add_parser("payer-ack"); payer(p); p.add_argument("--tx", required=True); p.add_argument("--result", required=True); p.set_defaults(fn=cmd_payer_ack)

    def recvr(p):
        p.add_argument("--recv", required=True); p.add_argument("--policy", required=True); p.add_argument("--policy-key", required=True)
    p = sub.add_parser("receiver-request"); recvr(p); p.add_argument("--mint", required=True); p.add_argument("--amount", type=int, required=True); p.add_argument("--mx", type=int, default=None); p.add_argument("--out", required=True); p.set_defaults(fn=cmd_receiver_request)
    p = sub.add_parser("receiver-receive"); recvr(p); p.add_argument("--req-id", required=True); p.add_argument("--envelope", required=True); p.add_argument("--probe", default=None); p.set_defaults(fn=cmd_receiver_receive)
    p = sub.add_parser("receiver-settle"); recvr(p); p.add_argument("--mint", required=True); p.set_defaults(fn=cmd_receiver_settle)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except Exception as e:  # noqa: BLE001
        _emit({"error": f"{type(e).__name__}: {str(e)[:300]}"})
        return 1


if __name__ == "__main__":
    sys.exit(main())

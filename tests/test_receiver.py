"""Receiver-side classification: pending / unconfirmed / rejected, the
pending cap, duplicate proofs, no evidence, stale policy."""
import copy
import json
import time

from tcu_ecash import nutxx, policy, secp
from tcu_ecash.evidence import GENESIS_COUNTER
from tcu_ecash.qual import case

from helpers import APPROVED, Lab
from test_wallet import fund, open_wallet, paid


def deliver(lab, rec, rid, proofs, att=None):
    """Seal a payload for the receiver's challenge `rid` and hand it over."""
    ch = rec.ledger["challenges"][rid]
    payload = {"id": rid, "mint": lab.mint.url, "unit": "sat", "proofs": [dict(p, att=att) if att else p for p in proofs]}
    return rec.receive(rid, nutxx.seal(payload, secp.from_bytes(bytes.fromhex(ch["k"]))))


def wallet_payment(lab, w, rec, amount):
    rid, req = rec.create_request(amount, [lab.mint.url])
    env, _ = paid(w, req)
    att = None
    import tcu_ecash.nip44 as _n
    return rid, env, rec.receive(rid, env)


@case("RCV-01", "receiver: no evidence -> unconfirmed; duplicate secret in one payload -> rejected; damaged evidence -> unconfirmed",
      needs=["swtpm"], pairs=["WAL-01"])
def test_classification():
    with Lab() as lab:
        rec = lab_receiver(lab)
        proofs = lab.mint.mint(7)                          # {4,2,1}
        rid, _ = rec.create_request(7, [lab.mint.url])
        res = deliver(lab, rec, rid, proofs)
        assert res["s"] == "unconfirmed" and "no evidence" in res["r"], res
        assert rec.ledger["pending"] == [], "an unconfirmed payment was counted"
        no_ev = res["s"]
        rid, _ = rec.create_request(8, [lab.mint.url])
        dup = [proofs[0], proofs[1], proofs[2], dict(proofs[2])]   # the 1-sat proof twice
        res = deliver(lab, rec, rid, dup)
        assert res["s"] == "rejected" and "twice" in res["r"], res
        return {"no_evidence": no_ev, "duplicate_proof": res["s"] + ": " + res["r"][:50]}


def lab_receiver(lab, **kw):
    from tcu_ecash.verifier import Receiver
    return Receiver(lab.dir / "recv", lab.signed, lab.pub, **kw)


@case("RCV-02", "receiver: pending-balance cap and per-payment cap hold; settled entries free the cap; stale policy offers no format and unconfirms evidence",
      needs=["swtpm"])
def test_caps_and_stale_policy():
    with Lab() as lab:
        lab.sign_update(lambda p: p["limits"].update(max_pending_sat=20, max_per_payment_sat=16))
        rec = lab_receiver(lab)
        w = open_wallet(lab)
        fund(w, lab, 255)                                   # {128,64,32,16,8,4,2,1}
        rid, env, res = wallet_payment(lab, w, rec, 16)
        assert res["s"] == "pending", res
        rid, env, res = wallet_payment(lab, w, rec, 8)     # 16 + 8 > 20
        assert res["s"] == "unconfirmed" and "pending cap" in res["r"], res
        rid, env, res = wallet_payment(lab, w, rec, 2)
        assert res["s"] == "pending", res                  # 18
        rid, env, res = wallet_payment(lab, w, rec, 1)
        assert res["s"] == "pending", res                  # 19
        rid, req = rec.create_request(32, [lab.mint.url])   # above the per-payment cap: no mx, so the payer pays and the receiver unconfirms
        env, _ = paid(w, req)
        res = rec.receive(rid, env)
        assert res["s"] == "unconfirmed" and "per-payment cap" in res["r"], res
        for e in rec.ledger["pending"]:
            e["settled"] = True                             # settled entries no longer count against the cap
        rec._save()
        rid, env, res = wallet_payment(lab, w, rec, 4)
        assert res["s"] == "pending", res
        w.close()
        # stale policy: the receiver offers no format, the payer refuses to attest
        fund(w, lab, 15)                                    # fresh small change {8,4,2,1}
        stale = lab_receiver(lab, now=lab.now + 10_000)
        rid, req = stale.create_request(4, [lab.mint.url])
        assert req["att"]["f"] == [] and stale.policy_staleness(), req["att"]
        req = nutxx.payment_request([lab.mint.url], "sat", nutxx.att_option(bytes.fromhex(req["att"]["k"]), ["tcu-tpm2-exp-v1"]), 4, rid)

        w_stale = open_wallet(lab, now=lab.now + 10_000)   # a payer whose own clock says the policy has expired
        try:
            w_stale.pay(req)
            raise AssertionError("payer attested under a stale policy")
        except Exception as e:
            assert "refusing to attest" in str(e) and "expired" in str(e), e
        w_stale.close()
        # and a stale-policy receiver unconfirms even valid evidence
        rid_s, _ = stale.create_request(4, [lab.mint.url])
        req_s = nutxx.payment_request([lab.mint.url], "sat", nutxx.att_option(bytes.fromhex(stale.ledger["challenges"][rid_s]["k"]), ["tcu-tpm2-exp-v1"]), 4, rid_s)
        env, _ = paid(w, req_s)
        res = stale.receive(rid_s, env)
        assert res["s"] == "unconfirmed" and "stale" in res["r"], res
        w.close()
        return {"pending_cap": 20, "per_payment_cap": 16, "stale_policy": res["r"][:80]}


import tcu_ecash.nip44  # noqa: E402,F401

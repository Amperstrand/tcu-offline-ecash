"""Payer wallet: crash-safe single-writer state machine bound to the TPM.
Every case runs against a direct swtpm (uefi-spike HostSwtpm).
Synthetic-mint denominations are powers of two: mint(31) = {16,8,4,2,1}."""
import copy
import json
import threading

from tcu_ecash import evidence, nutxx, secp
from tcu_ecash.evidence import GENESIS_COUNTER
from tcu_ecash.qual import case
from tcu_ecash.tpm.device import TpmDevice
from tcu_ecash.tpm.host_swtpm import HostSwtpm
from tcu_ecash.verifier import Receiver
from tcu_ecash.wallet import HOOKS, CrashSimulated, Quarantined, Wallet, WalletError

from helpers import APPROVED, Lab
from test_evidence import _rejects


def fund(w, lab, amount):
    for p in lab.mint.mint(amount):
        w.state["proofs"][p["Y"]] = p
    w._save()


def request(lab, amount, mx=None):
    k_priv, k = nutxx.new_receiver_key()
    return nutxx.payment_request([lab.mint.url], "sat", nutxx.att_option(k, ["tcu-tpm2-exp-v1"], mx), amount, None)


def open_wallet(lab, **kw):
    return Wallet(lab.dir / "wallet", lab.d, lab.dev, lab.signed, lab.pub, APPROVED, **kw)


def ok_ack(rid, env):
    return {"s": "pending"}


@case("WAL-01", "positive: pay consumes proofs durably, commits TPM counter+chain, seals one envelope; receiver accepts; receipt replay is idempotent",
      needs=["swtpm"], pairs=["WAL-02", "WAL-03", "WAL-05", "WAL-06", "WAL-07"])
def test_happy_path():
    with Lab() as lab:
        w = open_wallet(lab)
        fund(w, lab, 63)                                    # {32,16,8,4,2,1}
        before = w.balance
        rec = Receiver(lab.dir / "receiver", lab.signed, lab.pub)
        req_id, req = rec.create_request(21, [lab.mint.url], mx=100)
        tx_id = w.pay(req)
        tx = w.state["pending"]
        assert tx["phase"] == "ENVELOPED" and w.balance == before - 21
        assert all(pid not in w.state["proofs"] for pid in tx["proofs"]), "a consumed proof is still available"
        assert w.state["gen"] == lab.d.counter() == GENESIS_COUNTER + 1
        assert w.state["state"] == lab.d.state_read().hex()
        env = w.envelope(tx_id)
        res = rec.receive(req_id, env)
        assert res["s"] == "pending", res
        assert rec.receive(req_id, env) == res and len(rec.ledger["pending"]) == 1, "receipt replay changed the ledger"
        w.ack(tx_id, res)
        assert w.state["pending"] is None and len(w.state["history"]) == 1
        assert w.balance == before - 21, "balance changed on ACK"
        return {"balance_before": before, "balance_after": w.balance, "gen": w.state["gen"], "result": res["s"]}


def _crash_case(hook):
    with Lab() as lab:
        w = open_wallet(lab)
        fund(w, lab, 21)                                    # {16,4,1}
        ids_before = set(w.state["proofs"])
        w.crash_at = {hook}
        env_before = None
        try:
            tx_id = w.pay(request(lab, 16))
            env_before = w.envelope(tx_id)
            w.send(tx_id, ok_ack)
            raise AssertionError(f"crash hook {hook} never fired")
        except CrashSimulated as e:
            assert str(e) == hook
        w.close()                                            # process death: the OS releases the writer lock
        w2 = open_wallet(lab)
        assert w2.state["quarantine"] is None, f"{hook}: {w2.state['quarantine']}"
        assert w2.state["gen"] == lab.d.counter() and w2.state["state"] == lab.d.state_read().hex(), f"{hook}: disk/TPM diverged"
        tx = w2.state["pending"]
        if hook == "before_consumed_write":
            assert tx is None and not w2.state["lost"] and set(w2.state["proofs"]) == ids_before, "nothing had happened yet"
            phase = "NOT_STARTED"
        elif tx is None:
            assert w2.state["lost"], f"{hook}: neither in flight nor recorded as lost"
            phase = "LOST"
        else:
            assert set(tx["proofs"]).isdisjoint(w2.state["proofs"]), f"{hook}: a consumed proof is available again"
            if tx["phase"] in ("ENVELOPED", "SENT"):
                e1, e2 = w2.envelope(tx["tx_id"]), w2.envelope(tx["tx_id"])
                assert e1 == e2 == json.loads(tx["env"]), f"{hook}: envelope changed after crash"
                assert env_before is None or env_before == e1, f"{hook}: envelope differs from the pre-crash envelope"
                sent = []
                assert w2.send(tx["tx_id"], lambda rid, env: sent.append(nutxx.canonical(env)) or ok_ack(rid, env))["s"] == "pending"
                assert sent and sent[0] == tx["env"].encode(), f"{hook}: retransmission was not the stored envelope"
                phase = "RETRANSMITTED"
            else:
                raise AssertionError(f"{hook}: unexpected phase {tx['phase']}")
        gone = ids_before - set(w2.state["proofs"])
        if phase != "NOT_STARTED":
            assert gone, f"{hook}: the selected proof came back"
        assert w2.balance == sum(p["amount"] for p in w2.state["proofs"].values())
        return {"at": hook, "after": phase, "balance": w2.balance}


@case("WAL-02", "crash at every persistence, TPM, transmission and acknowledgment boundary: no proof is ever both spent and available, "
                "only the identical envelope is retransmitted, disk and TPM stay paired", needs=["swtpm"])
def test_crash_at_every_boundary():
    out = [_crash_case(hook) for hook in HOOKS]
    return {"boundaries": len(out), "outcomes": sorted({o["after"] for o in out}), "detail": out}


def paid(w, req):
    """pay -> envelope -> ack. Returns (envelope, proof ids spent)."""
    tx_id = w.pay(req)
    env = w.envelope(tx_id)
    ids = list(w.state["pending"]["proofs"])
    w.ack(tx_id, {"s": "pending"})
    return env, ids


def receiver_request(rec, lab, amount, mx=None):
    return rec.create_request(amount, [lab.mint.url], mx=mx)


@case("WAL-03", "disk rollback with unchanged TPM: the wallet quarantines and refuses to transact; a direct bypass is caught by the seen-ledger or the chain",
      needs=["swtpm"])
def test_disk_rollback():
    with Lab() as lab:
        w = open_wallet(lab)
        fund(w, lab, 31)                                    # {16,8,4,2,1}
        rec = Receiver(lab.dir / "receiver", lab.signed, lab.pub)
        rid_a, req_a = receiver_request(rec, lab, 5)
        env_a, _ = paid(w, req_a)                           # 4+1
        assert rec.receive(rid_a, env_a)["s"] == "pending"
        ledger_at_a = copy.deepcopy(rec.ledger["devices"][lab.dev["dev"]])
        snapshot = json.loads(w.path.read_text())           # attacker's snapshot after tx A (gen 2)
        rid_b, req_b = receiver_request(rec, lab, 24)
        env_b, spent_in_b = paid(w, req_b)                  # 16+8
        assert rec.receive(rid_b, env_b)["s"] == "pending"
        assert set(spent_in_b) <= set(snapshot["proofs"]), "snapshot must predate tx B"
        w.close()
        w.path.write_text(json.dumps(snapshot))             # disk rolled back; TPM unchanged (counter 3)
        w2 = open_wallet(lab)
        assert w2.state["quarantine"] and "disk rollback" in w2.state["quarantine"]["reason"], w2.recovered
        try:
            w2.pay(request(lab, 4))
            raise AssertionError("a rolled-back wallet produced a fresh transaction")
        except Quarantined:
            pass
        # bypass: software that ignores the wallet and attests directly with the rolled-back journal
        evil = [snapshot["proofs"][y] for y in spent_in_b]
        amount = sum(p["amount"] for p in evil)
        _, k_c = nutxx.new_receiver_key()
        D = nutxx.digest_D(k_c, [p["secret"] for p in evil])
        T = evidence.transcript(lab.dev["dev"], lab.pol["id"], lab.mint.url, "sat", k_c.hex(), D, evil, b"\x0e" * 16)
        att = lab.evidence_for(T, 3, ["00" * 32, evidence.tx_hash(T).hex()])   # it lacks th_B: a placeholder for slot 3
        ledger = rec.ledger["devices"][lab.dev["dev"]]
        assert ledger["counter"] == 3
        # the TPM truthfully reports a NEW commit (it is one), chained from this receiver's anchor ...
        assert lab.verify(att, k_c, D, evil, ledger=ledger)["counter"] == 4
        # ... so the same secrets are stopped by the seen-ledger, and a fresh receiver sees a broken genesis chain
        rid_c, req_c = receiver_request(rec, lab, amount)
        k_c_point = secp.from_bytes(bytes.fromhex(rec.ledger["challenges"][rid_c]["k"]))
        e = nutxx.seal({"id": rid_c, "mint": lab.mint.url, "unit": "sat", "proofs": evil}, k_c_point)   # bypass software re-seals the stolen proofs
        res = rec.receive(rid_c, e)
        assert res["s"] == "rejected" and "received before" in res["r"], res
        fresh = _rejects(lambda: lab.verify(att, k_c, D, evil), "unanchored")
        # a receiver that saw this device at counter 2 (tx A only) detects the fabricated slot 3:
        # this receiver's ledger was exactly there before tx B arrived
        led2 = dict(ledger_at_a)
        th_a, th_evil = snapshot["history"][-1]["th"], evidence.tx_hash(T).hex()
        forged = copy.deepcopy(att)
        forged["chain"] = {"from": 2, "links": [th_a, "11" * 32, th_evil]}
        _rejects(lambda: lab.verify(forged, k_c, D, evil, ledger=led2), "does not chain")
        _rejects(lambda: lab.verify(att, k_c, D, evil, ledger=led2), "does not chain")   # and the honest "I don't know slot 3" window
        for entry in rec.ledger["pending"]:                # the receiver settles tx A and tx B at the mint ...
            assert lab.mint.spend(entry["proofs"])
        assert lab.mint.spend(evil) is False, "mint accepted a double spend"   # ... and the re-spent proofs are refused
        return {"quarantine": w2.state["quarantine"]["reason"][:88], "tpm_counter": lab.d.counter(),
                "seen_ledger": res["r"], "fresh_receiver": fresh[:70]}


@case("WAL-05", "conflicting prepared states at the same counter: only one can commit; the other fails closed", needs=["swtpm"])
def test_conflicting_prepared():
    with Lab() as lab:
        w = open_wallet(lab)
        fund(w, lab, 31)
        base = json.loads(w.path.read_text())
        w.close()
        prepared = {}
        for name in ("x", "y"):
            d = lab.dir / f"wallet-{name}"
            d.mkdir()
            (d / "wallet.json").write_text(json.dumps(base))
            wx = Wallet(d, lab.d, lab.dev, lab.signed, lab.pub, APPROVED)
            wx.crash_at = {"before_tpm_increment"}
            try:
                wx.pay(request(lab, 5 if name == "x" else 6))   # different transcripts, the same counter slot
                raise AssertionError("no crash")
            except CrashSimulated:
                pass
            prepared[name] = (wx.state["pending"]["th"], wx.close())
        # X resumes first and takes the slot
        x2 = Wallet(lab.dir / "wallet-x", lab.d, lab.dev, lab.signed, lab.pub, APPROVED)
        assert x2.state["gen"] == 2 and x2.state["lost"] and x2.state["quarantine"] is None
        # Y resumes: its prepared state claims the same slot with a different link
        y2 = Wallet(lab.dir / "wallet-y", lab.d, lab.dev, lab.signed, lab.pub, APPROVED)
        assert y2.state["quarantine"] and "ambiguous" in y2.state["quarantine"]["reason"], y2.recovered
        try:
            y2.pay(request(lab, 1))
            raise AssertionError("the conflicting prepared state produced a transaction")
        except Quarantined:
            pass
        z = lab.dir / "wallet-z"                              # a stale copy without an in-flight transaction
        z.mkdir()
        (z / "wallet.json").write_text(json.dumps(base))
        wz = Wallet(z, lab.d, lab.dev, lab.signed, lab.pub, APPROVED)
        assert wz.state["quarantine"] and "disk rollback" in wz.state["quarantine"]["reason"]
        return {"counter": lab.d.counter(), "conflicting_prepared": y2.state["quarantine"]["reason"][:96],
                "stale_copy": wz.state["quarantine"]["reason"][-58:]}


@case("WAL-06", "concurrent spending requests: single writer (file lock + mutex), each proof spent at most once", needs=["swtpm"])
def test_concurrency():
    with Lab() as lab:
        w = open_wallet(lab)
        fund(w, lab, 21)                                    # {16,4,1}
        try:
            open_wallet(lab)
            raise AssertionError("a second writer opened the wallet")
        except WalletError as e:
            assert "another writer" in str(e)
        results, errs = [], []

        def worker():
            try:
                results.append(w.pay(request(lab, 16)))
            except WalletError as e:
                errs.append(str(e)[:60])
        ts = [threading.Thread(target=worker) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert len(results) == 1 and len(errs) == 3, (results, errs)
        spent = set(w.state["pending"]["proofs"])
        assert len(spent) == 1 and spent.isdisjoint(w.state["proofs"]) and w.state["gen"] == lab.d.counter()
        return {"succeeded": len(results), "refused": errs[0]}


@case("WAL-07", "TPM clear, TPM replacement and counter recreation fail closed in the wallet", needs=["swtpm"])
def test_tpm_lifecycle():
    out = {}
    with Lab() as lab:
        w = open_wallet(lab)
        fund(w, lab, 14)                                    # {8,4,2}
        w.pay(request(lab, 6))
        w.close()
        lab.d.run("nvundefine", "0x1500016", "-C", "o")     # (a) the counter index is deleted (owner authority)
        w_missing = open_wallet(lab)
        assert w_missing.state["quarantine"] and "enrolled indexes" in w_missing.state["quarantine"]["reason"], w_missing.recovered
        w_missing.close()
        lab.d.run("nvdefine", "0x1500016", "-C", "o", "-s", "8", "-a", "0x20012")   # recreated with the enrolled template
        lab.d.counter_increment()
        recreated = lab.d.counter()
        w2 = open_wallet(lab)
        assert w2.state["quarantine"] and f"TPM counter {recreated} vs disk 2" in w2.state["quarantine"]["reason"], w2.state["quarantine"]
        # hardware is expected to restart the counter at 1 (behind the disk); swtpm 0.10.2 retains the
        # old bytes and the increment lands AHEAD of the disk. Either way nothing in flight explains it.
        out["counter_recreation"] = f"quarantined (recreated counter reads {recreated}, disk 2; swtpm retains NV bytes across undefine/define)"
        w2.close()
        lab.d.run("clear", "-c", "p")                       # (b) TPM2_Clear
        w3 = open_wallet(lab)
        assert w3.state["quarantine"], w3.recovered
        out["tpm_clear"] = "quarantined: " + w3.state["quarantine"]["reason"][:70]
        w3.close()
        lab.ctx.__exit__(None, None, None)                  # (c) replacement: a brand-new TPM behind the same disk
        lab.ctx = HostSwtpm(root=lab.dir)
        lab.tpm_ctx = lab.ctx.__enter__()
        lab.d = TpmDevice(lab.tpm_ctx)
        w4 = Wallet(lab.dir / "wallet", lab.d, lab.dev, lab.signed, lab.pub, APPROVED)
        assert w4.state["quarantine"] and "enrolled indexes" in w4.state["quarantine"]["reason"], w4.state["quarantine"]
        w4.close()
        out["replacement"] = "quarantined (no enrolled NV indexes)"
        return out

"""The explicit trust-boundary counterexample: restoring a complete snapshot
(swtpm state + payer disk + receiver ledger) defeats rollback resistance for
every party that is restored with it. A verifier OUTSIDE the snapshot still
rejects; the mint still settles once -- the restored receiver bears the loss.
This is why the evidence is 'trusted-host only' and not a hardware guarantee."""
import copy
import json
import os
import shutil
import time

from tcu_ecash import nutxx
from tcu_ecash.evidence import GENESIS_COUNTER
from tcu_ecash.qual import case
from tcu_ecash.tpm.device import TpmDevice
from tcu_ecash.tpm.host_swtpm import HostSwtpm
from tcu_ecash.verifier import Receiver
from tcu_ecash.wallet import Wallet

from helpers import APPROVED, Lab, scratch


class World:
    """Payer (wallet + its own swtpm) and receiver (ledger) under one directory,
    with their own enrollment and signed policy (the Lab is the authority)."""

    def __init__(self, root, lab):
        self.root, self.lab = root, lab
        self.ctx, self.d = None, None

    def start(self, provision=False):
        (self.root / "tpm").mkdir(parents=True, exist_ok=True)
        self.ctx = HostSwtpm(root=str(self.root.parent), state_dir=str(self.root / "tpm"))
        self.d = TpmDevice(self.ctx.__enter__())
        self.d.boot_measure(APPROVED)
        if provision:
            from tcu_ecash import policy
            self.dev = policy.device_record(self.d.provision(), self.d.pcrs())
            pol = policy.example_policy("pol-world", self.lab.now + 3600, [self.dev],
                                        [policy.mint_entry(self.lab.mint.url, self.lab.mint.public_keysets())], self.lab.now)
            self.signed, self.pub = policy.sign(pol, self.lab.key), self.lab.pub

    def stop(self):
        if self.ctx:
            pid = self.ctx.pid
            self.ctx.__exit__(None, None, None)
            for _ in range(100):                           # swtpm writes its state on SIGTERM: wait for it
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.05)
            self.ctx = None

    def wallet(self, **kw):
        return Wallet(self.root / "wallet", self.d, self.dev, self.signed, self.pub, APPROVED, **kw)

    def receiver(self):
        return Receiver(self.root / "recv", self.signed, self.pub)

    def pay_to(self, rec, amount, mx=None):
        rid, req = rec.create_request(amount, [self.lab.mint.url], mx=mx)
        w = self.wallet()
        tx = w.pay(req)
        env = w.envelope(tx)
        w.ack(tx, {"s": "pending"})
        w.close()
        return rid, env, rec.receive(rid, env)


def snapshot(world, snap):
    """Copy everything while the (v)TPM is stopped: a hypervisor-level snapshot."""
    world.stop()
    (snap).mkdir(exist_ok=True)
    for name in ("tpm", "wallet", "recv"):
        shutil.copytree(world.root / name, snap / name)
    world.start()


def restore(world, snap, parts):
    world.stop()
    for name in parts:
        shutil.rmtree(world.root / name)
        shutil.copytree(snap / name, world.root / name)
    world.start()


@case("SNAP-01", "whole-snapshot restore (swtpm state + wallet disk + receiver ledger): rollback resistance is void inside the snapshot, "
                 "holds outside it, and the mint settles only once", needs=["swtpm"], pairs=["WAL-03"])
def test_snapshot_restore():
    with Lab() as lab:                                     # the enrollment authority + the synthetic mint (its own swtpm is unused)
        world = World(scratch("world"), lab)
        world.start(provision=True)
        w = world.wallet()
        for p in lab.mint.mint(21):                        # {16,4,1}
            w.state["proofs"][p["Y"]] = p
        w._save()
        w.close()
        snap = scratch("snap")
        rec = world.receiver()
        snapshot(world, snap)                              # << hypervisor snapshot BEFORE any payment (counter 1)
        rid_a, env_a, res_a = world.pay_to(rec, 16)
        assert res_a["s"] == "pending"

        # (a) attacker rolls payer disk + vTPM back to the snapshot; the receiver stays live
        restore(world, snap, ("tpm", "wallet"))
        w2 = world.wallet()
        assert w2.state["gen"] == GENESIS_COUNTER and w2.balance == 21 and w2.state["quarantine"] is None, "restored payer is internally consistent"
        w2.close()
        rid_b, env_b, res_b = world.pay_to(rec, 16)
        assert env_b["c"] != env_a["c"] and res_b["s"] == "rejected", res_b   # the live receiver's ledger says: seen, and not ahead
        outside = res_b["r"]
        # what the evidence alone would have said to a receiver that keeps its ledger
        att_b = json.loads(json.dumps(__import__("tcu_ecash.nip44", fromlist=["x"]) and {})) if False else None

        # (b) the receiver is restored with the snapshot too (same VM / same backup):
        #     payer disk, vTPM and receiver ledger all go back together
        restore(world, snap, ("tpm", "wallet", "recv"))
        rec2 = world.receiver()
        assert rec2.ledger["pending"] == [] and rec2.ledger["secrets"] == [], "restored receiver forgot everything"
        rid_c, env_c, res_c = world.pay_to(rec2, 16)
        assert res_c["s"] == "pending", res_c              # << ACCEPTED: the same proof was paid twice
        assert lab.mint.spend(rec.ledger["pending"][0]["proofs"]), "tx A no longer in the live receiver's ledger"
        assert lab.mint.spend(rec2.ledger["pending"][0]["proofs"]) is False, "mint accepted the double spend"
        w3 = world.wallet()
        assert w3.balance == 5
        w3.close()
        world.stop()
        return {"restored_payer_consistent": "counter 1, balance 21, no quarantine", "receiver_outside_snapshot": outside[:70],
                "receiver_inside_snapshot": res_c["s"], "mint": "settled once; second swap refused",
                "balance_after_double_spend": "receiver lost 16 sat; payer spent the same proof twice"}

"""The offline receiver: challenge ledger, evidence verification, pending
ledger, settlement. `receive()` has no network path at all: it is a pure
function of the envelope, the signed policy and the on-disk ledger."""
import hashlib
import json
import os
import secrets
import time
from pathlib import Path

from . import cashu, evidence, nutxx, policy, secp
from .evidence import FMT, Rejected, verify_evidence
from .tpm.device import parse_pcrread  # noqa: F401  (re-exported for tests)


def _atomic_write(path: Path, data: bytes):
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Receiver:
    def __init__(self, state_dir, signed_policy: dict, signer_pub_b64: str, now=None):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "ledger.json"
        self.policy = policy.open_signed(signed_policy, signer_pub_b64)
        self.now = now if callable(now) else (lambda t=now: t if t is not None else time.time())
        self.ledger = (json.loads(self.path.read_text()) if self.path.exists() else
                       {"challenges": {}, "secrets": [], "devices": {}, "pending": [], "results": {}})

    # ---- persistence: the ledger is durable BEFORE any answer leaves ---------
    def _save(self):
        _atomic_write(self.path, json.dumps(self.ledger, sort_keys=True).encode())

    def policy_staleness(self):
        return policy.staleness(self.policy, self.now())

    # ---- request -----------------------------------------------------------
    def create_request(self, amount, mints, mx=None, exp=None, formats=(FMT,), ttl=120):
        """One-time challenge key k. The private key lives only until the
        payment is processed (or the lifetime ends)."""
        if self.policy_staleness():
            formats = ()                      # a receiver with a stale policy offers no format
        k_priv, k = nutxx.new_receiver_key()
        req_id = secrets.token_hex(4)
        self.ledger["challenges"][req_id] = {
            "k": k.hex(), "k_priv": format(k_priv, "064x"), "amount": amount, "mints": list(mints),
            "mx": mx, "created": self.now(), "ttl": ttl, "used": False}
        self._save()
        return req_id, nutxx.payment_request(mints, "sat", nutxx.att_option(k, formats, mx, exp), amount, req_id)

    # ---- receive (offline) ------------------------------------------------
    def receive(self, req_id: str, envelope: dict) -> dict:
        ch = self.ledger["challenges"].get(req_id)
        if ch is None:
            return nutxx.result("rejected", "unknown request", req_id)
        env_sha = hashlib.sha256(nutxx.canonical(envelope)).hexdigest()
        prev = self.ledger["results"].get(req_id)
        if prev:
            # receipt replay / receiver crash after the answer was durably recorded:
            # answer the same, never count twice
            return prev["result"] if prev["envelope_sha256"] == env_sha else nutxx.result("rejected", "request already used", req_id)
        if ch["used"]:
            return nutxx.result("rejected", "request already used", req_id)
        if self.now() - ch["created"] > ch["ttl"]:
            ch["k_priv"], ch["used"] = None, True
            self._save()
            return nutxx.result("rejected", "challenge expired; private key of k deleted", req_id)
        try:
            payload = nutxx.open_envelope(envelope, int(ch["k_priv"], 16))
        except ValueError as e:
            # Nothing decrypted, so nothing was "processed": the one-time key stays
            # live for the identical valid envelope. (A decrypted-but-invalid payment
            # does consume the challenge: the draft says to delete k after processing.)
            return nutxx.result("rejected", f"envelope does not open: {e}", req_id)
        if payload.get("id") not in (None, req_id):
            return self._finish(req_id, env_sha, "rejected", "envelope names a different request")
        proofs = payload.get("proofs")
        if not isinstance(proofs, list) or not proofs:
            return self._finish(req_id, env_sha, "rejected", "payload carries no proofs")
        mint = payload.get("mint") or ch["mints"][0]
        if mint not in ch["mints"]:
            return self._finish(req_id, env_sha, "rejected", "payment names a mint the request did not")
        keysets = policy.keysets_for_mints(self.policy, [mint])
        k = bytes.fromhex(ch["k"])
        D = nutxx.digest_D(k, [p.get("secret", "") if isinstance(p, dict) else "" for p in proofs])
        ys, amount = [], 0
        for p in proofs:
            ok, why, info = cashu.check_proof(p, keysets, mint, "sat")
            if not ok:
                return self._finish(req_id, env_sha, "rejected", why)
            ys.append(info["Y"])
            amount += info["amount"]
        if len(set(ys)) != len(ys) or any(y in self.ledger["secrets"] for y in ys):
            return self._finish(req_id, env_sha, "rejected", "a secret occurs twice or was received before")
        atts = [p.get("att") for p in proofs]
        if not atts[0] or any(a != atts[0] for a in atts):
            return self._finish(req_id, env_sha, "unconfirmed", "no evidence, or evidence differs across proofs")
        if self.policy_staleness():
            return self._finish(req_id, env_sha, "unconfirmed", f"evidence rejected: receiver policy is stale: {self.policy_staleness()}")
        dev = atts[0].get("dev")
        try:
            facts = verify_evidence(atts[0], dev_rec=next((d for d in self.policy["devices"] if d["dev"] == dev), None),
                                    policy=self.policy, k_hex=ch["k"], D=D, proofs=proofs, mint=mint, unit="sat",
                                    ledger=self.ledger["devices"].get(dev), formats_offered=atts and [FMT])
        except Rejected as e:
            return self._finish(req_id, env_sha, "unconfirmed", f"evidence rejected: {e}")
        lim = self.policy.get("limits", {})
        if ch.get("mx") is not None and amount > ch["mx"]:
            return self._finish(req_id, env_sha, "unconfirmed", f"amount {amount} exceeds mx {ch['mx']}")
        if amount > lim.get("max_per_payment_sat", amount):
            return self._finish(req_id, env_sha, "unconfirmed", f"amount {amount} exceeds the policy's per-payment cap")
        held = sum(x["amount"] for x in self.ledger["pending"] if not x.get("settled"))
        if held + amount > lim.get("max_pending_sat", held + amount):
            return self._finish(req_id, env_sha, "unconfirmed", f"pending {held}+{amount} would exceed the pending cap")
        # pending: counted, not spendable offline again, swapped at the mint when online
        self.ledger["pending"].append({"req_id": req_id, "dev": dev, "amount": amount, "Ys": ys,
                                       "proofs": [{k2: v for k2, v in p.items() if k2 != "att"} for p in proofs],
                                       "mint": mint, "counter": facts["counter"], "settled": False})
        self.ledger["devices"][dev] = {"counter": facts["counter"], "state": facts["state"], "clock": facts["clock"],
                                       "reset_count": facts["reset_count"], "restart_count": facts["restart_count"]}
        self.ledger["secrets"].extend(ys)
        ch["k_priv"], ch["used"] = None, True
        return self._finish(req_id, env_sha, "pending",
                            None if facts["anchored"] else "pending (unanchored chain)", facts)

    def _finish(self, req_id, env_sha, state, reason, facts=None):
        res = nutxx.result(state, reason, req_id)
        self.ledger["results"][req_id] = {"result": res, "envelope_sha256": env_sha, "at": self.now(),
                                          "facts": facts}
        ch = self.ledger["challenges"].get(req_id)
        if ch:
            ch["k_priv"], ch["used"] = None, True
        self._save()
        return res

    # ---- settlement (online) ----------------------------------------------
    def settle(self, client: cashu.MintClient, keysets=None) -> list:
        """Swap every pending proof set at the mint, exactly once. Only the
        mint's answer makes a payment final."""
        out = []
        keysets = keysets or client.keys()
        for entry in self.ledger["pending"]:
            if entry["settled"]:
                continue
            ks = next(k for k in keysets.values() if k["active"] and k["unit"] == "sat")
            outs = []
            for d in cashu.split_amount(entry["amount"], ks):
                outs.append(cashu.blind(cashu.new_secret(), d, ks["id"])[0])
            try:
                client.swap(entry["proofs"], outs)
                entry["settled"] = True
                out.append({"req_id": entry["req_id"], "state": "settled", "amount": entry["amount"]})
            except cashu.MintError as e:
                states = client.proof_states(entry["proofs"])
                spent = all(s == "SPENT" for s in states.values())
                entry["settled"] = spent
                out.append({"req_id": entry["req_id"], "state": "already-spent" if spent else f"mint refused: {e.status}",
                            "amount": entry["amount"], "mint_states": sorted(set(states.values()))})
        self._save()
        return out

"""The payer's wallet: a crash-safe single-writer transaction state machine
whose state is bound to the TPM's monotonic counter and append-only chain.

    SELECT ──> CONSUMED ──> COMMITTED ──> ENVELOPED ──> SENT ──> ACKED
     (pick      durably       TPM +1 &       sealed        envelope     result
      proofs)   removed       chain +1,      envelope      leaves       journaled,
                from balance  attested       in outbox     device       envelope
                                                             (fsync)       discarded

Rules (NUT-XX "Sending deletes" + Amperstrand/amperstrand-ops#793):
  * CONSUMED is the point of no return: the proofs are removed from the
    balance and the in-flight transaction is on disk (fsync) BEFORE anything
    external can observe the payment. They are never returned to the balance.
  * The envelope is sealed ONCE and stored; only that identical object is ever
    retransmitted. A payment whose envelope never left, or got no answer, is
    lost. Loss is acceptable; duplicate value is not.
  * The wallet refuses to transact when disk and TPM disagree and no in-flight
    transaction explains the difference (disk rollback, snapshot restore, TPM
    reset/replacement): QUARANTINE, fail closed.
  * One writer: an exclusive file lock plus an in-process mutex.
"""
import fcntl
import hashlib
import json
import os
import secrets
import threading
import time
from pathlib import Path

from . import cashu, evidence, nutxx, policy, secp
from .evidence import FMT, GENESIS_COUNTER, GENESIS_STATE, WINDOW, Rejected, verify_evidence
from .tpm.device import TpmDevice, TpmError

PHASES = ("CONSUMED", "COMMITTED", "ENVELOPED", "SENT", "ACKED")
HOOKS = ("before_consumed_write", "after_consumed_write", "before_tpm_increment", "after_tpm_increment",
         "after_evidence", "before_committed_write", "after_committed_write", "before_envelope_write",
         "after_envelope_write", "before_send", "after_send", "before_ack_write")


class WalletError(Exception):
    pass


class Quarantined(WalletError):
    pass


class CrashSimulated(Exception):
    """Test injection: the process 'dies' here. Everything written before this
    point is durable (fsync'd); nothing after it happened."""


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


def proof_id(p: dict) -> str:
    return p.get("Y") or secp.y_of(p["secret"]).hex()


class Wallet:
    def __init__(self, state_dir, tpm: TpmDevice, dev_rec: dict, signed_policy: dict, signer_pub_b64: str,
                 runtime_id: bytes, now=None, crash_at=(), lock=True):
        self.dir = Path(state_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "wallet.json"
        self.tpm, self.dev_rec, self.runtime_id = tpm, dev_rec, runtime_id
        self.policy = policy.open_signed(signed_policy, signer_pub_b64)
        self.pol = self.policy["id"]
        self.dev = dev_rec["dev"]
        self.now = now if callable(now) else (lambda t=now: t if t is not None else time.time())
        self.crash_at = set(crash_at)
        self._mu = threading.RLock()
        self._lock_fd = None
        self.state = {"v": 1, "dev": self.dev, "gen": GENESIS_COUNTER, "state": GENESIS_STATE.hex(),
                      "proofs": {}, "journal": {}, "pending": None, "lost": [], "history": [], "quarantine": None}
        if lock:
            self._lock_fd = os.open(self.dir / "wallet.lock", os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(self._lock_fd)
                self._lock_fd = None
                raise WalletError("another writer holds this wallet") from None
        if self.path.exists():
            self.state = json.loads(self.path.read_text())
        self.recovered = []
        self._recover()

    def close(self):
        if self._lock_fd is not None:
            fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            os.close(self._lock_fd)
            self._lock_fd = None

    # ---- plumbing --------------------------------------------------------
    def hook(self, name):
        if name in self.crash_at:
            self.crash_at.discard(name)
            raise CrashSimulated(name)

    def _save(self):
        _atomic_write(self.path, json.dumps(self.state, sort_keys=True).encode())

    def _quarantine(self, reason):
        self.state["quarantine"] = {"reason": reason, "at": self.now()}
        self._save()
        self.recovered.append(f"QUARANTINE: {reason}")

    def _require_ok(self):
        if self.state["quarantine"]:
            raise Quarantined(self.state["quarantine"]["reason"])

    @property
    def balance(self) -> int:
        return sum(p["amount"] for p in self.state["proofs"].values())

    # ---- recovery: disk and TPM must agree, or fail closed -----------------
    def _recover(self):
        s = self.state
        try:
            c_tpm, s_tpm = self.tpm.counter(), self.tpm.state_read()
        except TpmError as e:
            return self._quarantine(f"TPM does not hold the enrolled indexes (replacement or TPM2_Clear): {e}")
        tx = s["pending"]
        if tx is not None and tx["phase"] == "CONSUMED":
            th = bytes.fromhex(tx["th"])
            if c_tpm == s["gen"] and s_tpm.hex() == s["state"]:
                # crashed before the TPM commit: finish it so disk and TPM stay
                # paired; nothing ever left the device, so the payment is lost
                self.tpm.counter_increment()
                self.tpm.state_extend(th)
                self._advance(th)
                self.recovered.append("resumed: TPM commit completed for an in-flight transaction; payment LOST (nothing was sent)")
                tx["phase"] = "LOST"
            elif c_tpm == s["gen"] + 1 and s_tpm.hex() == evidence.chain_step(bytes.fromhex(s["state"]), th).hex():
                self._advance(th)
                self.recovered.append("resumed: TPM commit had landed, disk had not; payment LOST")
                tx["phase"] = "LOST"
            else:
                return self._quarantine(f"in-flight transaction CONSUMED but TPM counter is {c_tpm} (disk {s['gen']}): ambiguous commit")
            s["lost"].append({"tx_id": tx["tx_id"], "th": tx["th"], "amount": tx["amount"]})
            s["pending"] = None
        elif tx is not None and tx["phase"] == "COMMITTED":
            s["lost"].append({"tx_id": tx["tx_id"], "th": tx["th"], "amount": tx["amount"]})
            s["pending"] = None
            self.recovered.append("resumed: evidence was produced but no envelope was ever stored; payment LOST")
        elif tx is not None:
            self.recovered.append(f"resumed: transaction {tx['phase'].lower()} with its sealed envelope; only identical retransmission is possible")
        c_tpm, s_tpm = self.tpm.counter(), self.tpm.state_read()   # re-read: a resume may have committed
        if c_tpm != s["gen"] or s_tpm.hex() != s["state"]:
            return self._quarantine(
                f"disk/TPM mismatch with no in-flight transaction to explain it: TPM counter {c_tpm} vs disk {s['gen']} "
                f"(disk rollback, snapshot restore, TPM reset or replacement)")
        self._save()

    def _advance(self, th: bytes):
        s = self.state
        s["gen"] += 1
        s["state"] = self.tpm.state_read().hex()
        s["journal"][str(s["gen"])] = th.hex()
        for c in sorted(int(x) for x in s["journal"])[:-(WINDOW + 2)]:
            del s["journal"][str(c)]

    # ---- paying ------------------------------------------------------------
    def _links(self, counter: int):
        """Window of chain links ending just before `counter`."""
        frm = max(GENESIS_COUNTER + 1, counter - WINDOW)
        return frm, [self.state["journal"][str(c)] for c in range(frm, counter)]

    def pay(self, request: dict, amount: int = None) -> str:
        """Select proofs, durably consume them, commit to the TPM, seal the
        envelope. Returns the tx_id; nothing has left the device yet."""
        with self._mu:
            self._require_ok()
            if self.state["pending"] is not None:
                raise WalletError(f"a transaction is in flight ({self.state['pending']['phase']}); settle or retransmit it first")
            stale = policy.staleness(self.policy, self.now())
            if stale:
                raise WalletError(f"refusing to attest: {stale}")
            att = request.get("att")
            if not att or FMT not in att.get("f", []):
                raise WalletError("the request does not offer a format this wallet can produce")
            if "exp" in att and att["exp"] < self.now():
                raise WalletError("request `exp` has passed (payer MUST NOT pay)")
            amount = amount if amount is not None else request.get("a")
            if not isinstance(amount, int) or amount <= 0:
                raise WalletError("request names no amount")
            if att.get("mx") is not None and amount > att["mx"]:
                raise WalletError(f"amount {amount} exceeds mx {att['mx']}")
            selected = self._select(amount)
            mint = request["m"][0]
            k = bytes.fromhex(att["k"])
            D = nutxx.digest_D(k, [p["secret"] for p in selected])
            T = evidence.transcript(self.dev, self.pol, mint, "sat", att["k"], D, selected, secrets.token_bytes(16))
            th = evidence.tx_hash(T)
            ids = [proof_id(p) for p in selected]
            tx = {"tx_id": secrets.token_hex(6), "phase": "CONSUMED", "T": T, "th": th.hex(), "proofs": ids,
                  "amount": amount, "req_id": request.get("id"), "target_gen": self.state["gen"] + 1, "env": None, "result": None}
            self.hook("before_consumed_write")
            for i in ids:                                   # durably consumed: gone from the balance
                del self.state["proofs"][i]
            self.state["pending"] = tx
            self._save()
            self.hook("after_consumed_write")
            self.hook("before_tpm_increment")
            frm, links = self._links(tx["target_gen"])
            att_ev = evidence.produce(self.tpm, self.dev, self.pol, T, frm, links + [th.hex()])
            self.hook("after_tpm_increment")
            # never release evidence we would not accept ourselves
            self_check = verify_evidence(att_ev, dev_rec=self.dev_rec, policy=self.policy, k_hex=att["k"], D=D,
                                         proofs=selected, mint=mint, unit="sat", formats_offered=[FMT],
                                         ledger={"counter": self.state["gen"], "state": self.state["state"],
                                                 "clock": 0, "reset_count": 0, "restart_count": 0})
            self.hook("after_evidence")
            self._advance(th)
            tx.update(phase="COMMITTED", att=att_ev, gen=self.state["gen"], self_check=self_check["nv_names"])
            self.hook("before_committed_write")
            self._save()
            self.hook("after_committed_write")
            payload = {"id": request.get("id"), "mint": mint, "unit": "sat",
                       "proofs": [dict(p, att=att_ev) for p in selected]}
            env = nutxx.seal(payload, secp.from_bytes(k))
            tx.update(phase="ENVELOPED", env=nutxx.canonical(env).decode())   # the ONLY object ever retransmitted
            self.hook("before_envelope_write")
            self._save()
            self.hook("after_envelope_write")
            return tx["tx_id"]

    def _select(self, amount: int):
        chosen, rest = [], amount
        for p in sorted(self.state["proofs"].values(), key=lambda p: -p["amount"]):
            if p["amount"] <= rest:
                chosen.append(p)
                rest -= p["amount"]
        if rest:
            raise WalletError(f"insufficient exact denominations for {amount} (have {self.balance})")
        return chosen

    # ---- sending: identical retransmission only ---------------------------
    def envelope(self, tx_id: str) -> dict:
        tx = self._tx(tx_id)
        if tx["phase"] not in ("ENVELOPED", "SENT"):
            raise WalletError("no sealed envelope for this transaction")
        tx["phase"] = "SENT"
        self._save()
        return json.loads(tx["env"])

    def send(self, tx_id: str, transport) -> dict:
        """transport(req_id, envelope) -> result dict. The envelope is the
        stored bytes, byte for byte, whatever happens."""
        with self._mu:
            env = self.envelope(tx_id)
            self.hook("before_send")
            res = transport(self._tx(tx_id)["req_id"], env)
            self.hook("after_send")
            return self.ack(tx_id, res)

    def ack(self, tx_id: str, res: dict):
        """Any answer -- pending, unconfirmed, rejected, settled -- ends the
        transaction: the proofs stay consumed, the envelope is discarded."""
        with self._mu:
            tx = self._tx(tx_id)
            self.hook("before_ack_write")
            tx["result"] = res
            tx["phase"] = "ACKED"
            self.state["history"].append({k: tx[k] for k in ("tx_id", "th", "amount", "gen", "result", "req_id")})
            self.state["pending"] = None
            self._save()
            return res

    def _tx(self, tx_id):
        tx = self.state["pending"]
        if tx is None or tx["tx_id"] != tx_id:
            raise WalletError("no such in-flight transaction")
        return tx

    # ---- top-up (online) ----------------------------------------------------
    def top_up(self, client: cashu.MintClient, amount: int):
        with self._mu:
            self._require_ok()
            if self.state["pending"] is not None:
                raise WalletError("transaction in flight")
            proofs, _ = cashu.mint_online(client, amount)
            for p in proofs:
                self.state["proofs"][proof_id(p)] = p
            self._save()
            return [p["amount"] for p in proofs]

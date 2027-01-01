"""Shared fixtures for the swtpm-backed cases. Every test gets its own swtpm
state directory under the runner's scratch root; nothing touches /dev/tpm."""
import copy
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tcu_ecash import evidence, policy, synthetic  # noqa: E402
from tcu_ecash.tpm.device import TpmDevice  # noqa: E402
from tcu_ecash.tpm.host_swtpm import HostSwtpm  # noqa: E402

ROOT = Path(os.environ.get("TCU_SCRATCH") or os.path.expanduser("~/.cache/tcu-offline-ecash/tests"))
ROOT.mkdir(parents=True, exist_ok=True)
APPROVED = b"approved-wallet-runtime-v1"
_seq = [0]


def scratch(prefix):
    """Short names on purpose: swtpm's unix sockets must stay under the
    108-byte AF_UNIX limit (uefi-spike LESSONS: state lives under a short path)."""
    import secrets as _s
    _seq[0] += 1
    p = ROOT / f"{prefix[:3]}{_seq[0]:02d}{_s.token_hex(2)}"     # short AND unique across runs
    p.mkdir(parents=True, exist_ok=True)
    return p


class Lab:
    """One swtpm, one approved boot, one enrolled device, one signed policy,
    and a synthetic mint. `with Lab() as lab:`."""

    def __init__(self, runtime_id=APPROVED, state_dir=None, policy_kwargs=None, unanchored=False, expires_in=3600):
        self.dir = scratch("lab")
        self.tpm_dir = state_dir
        self.ctx = None
        self.runtime_id = runtime_id
        self.now = time.time()
        self.policy_kwargs = policy_kwargs or {}
        self.expires_in = expires_in
        self.unanchored = unanchored

    def __enter__(self):
        self.ctx = HostSwtpm(root=self.dir, state_dir=self.tpm_dir)
        self.tpm_ctx = self.ctx.__enter__()
        self.d = TpmDevice(self.tpm_ctx)
        self.d.boot_measure(self.runtime_id)
        self.enr = self.d.provision()
        self.mint = synthetic.SyntheticMint()
        self.key = policy.new_key()
        self.pub = policy.key_public_b64(self.key)
        self.dev = policy.device_record(self.enr, self.d.pcrs())
        pol = policy.example_policy("pol-test-1", self.now + self.expires_in, [self.dev],
                                    [policy.mint_entry(self.mint.url, self.mint.public_keysets())], self.now)
        pol["formats"][0]["allow_unanchored"] = self.unanchored
        pol.update(self.policy_kwargs)
        self.signed = policy.sign(pol, self.key)
        self.pol = pol
        self.pristine = copy.deepcopy(pol)
        return self

    def __exit__(self, *exc):
        self.ctx.__exit__(*exc)
        return False

    def other_device(self):
        """A second enrollment under the same policy authority (different AK)."""
        d2_dir = self.dir / "other"
        d2_dir.mkdir(exist_ok=True)
        with HostSwtpm(root=self.dir, state_dir=d2_dir) as t2:
            d2 = TpmDevice(t2)
            d2.boot_measure(self.runtime_id)
            enr2 = d2.provision()
            return enr2, policy.device_record(enr2, d2.pcrs())

    def sign_update(self, mutate):
        """Re-sign a variant of the ORIGINAL policy (variants do not stack)."""
        pol = copy.deepcopy(self.pristine)
        mutate(pol)
        self.signed = policy.sign(pol, self.key)
        self.pol = pol
        return self.signed

    def pay_material(self, amount, k=None):
        """Proofs + a receiver challenge + the derived transcript for a payment."""
        from tcu_ecash import nutxx
        k_priv, k = nutxx.new_receiver_key()
        proofs = self.mint.mint(amount)
        D = nutxx.digest_D(k, [p["secret"] for p in proofs])
        return k, D, proofs

    def evidence_for(self, T, frm, links):
        return evidence.produce(self.d, self.dev["dev"], self.pol["id"], T, frm, links)

    def verify(self, att, k, D, proofs, ledger=None, signed=None, dev_rec="policy"):
        from tcu_ecash.evidence import Rejected, verify_evidence
        pol = (signed or self.signed)["policy"]
        if dev_rec == "policy":      # as the receiver does it: the record exists only if the policy lists the device
            dev_rec = next((d for d in pol["devices"] if d["dev"] == att.get("dev")), None)
        return verify_evidence(att, dev_rec=dev_rec, policy=pol, k_hex=k.hex(), D=D,
                               proofs=proofs, mint=self.mint.url, unit="sat", ledger=ledger, formats_offered=[evidence.FMT])


def genesis_links():
    return evidence.GENESIS_COUNTER + 1


def write_json(path, obj):
    Path(path).write_text(json.dumps(obj, sort_keys=True))

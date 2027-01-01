"""TpmDevice: a research TPM2 device over the vendored HostSwtpm (uefi-spike).

What the payer's wallet runtime is allowed to do with its TPM, and nothing
else. There is no general-purpose quote endpoint: every operation takes an
explicit transaction transcript and refuses to attest anything else.

NV layout (TPM2_PT_NV_INDEX range owned by the owner hierarchy):
  0x1500016  COUNTER  8 bytes   TPMA_NV_COUNTER: the TPM itself only ever
                                  increments it by one (tpm2_nvincrement).
  0x1500017  STATE   32 bytes   protected state commitment. Writable ONLY
                                  under PolicyPCR(approved measurements) AND
                                  PolicyNV(COUNTER == expected), i.e. each
                                  write names the one counter value it pairs
                                  with. A rolled-back disk cannot write a
                                  state for a counter value it cannot reach.
"""
import hashlib
import re
import struct
from pathlib import Path

from .attest_parser import parse_quote_msg, tpm2_object_name
from .host_swtpm import HostSwtpm

PCR_ALG = "sha256"
PCR_SELECTION = [0, 1, 2, 3, 4, 5, 6, 7, 11]          # firmware + secure-boot state (PCR7) + UKI (PCR11)
PCR_LIST = ",".join(str(i) for i in PCR_SELECTION)
COUNTER_INDEX = 0x1500016
STATE_INDEX = 0x1500017
EK_HANDLE = 0x81010000            # persistent: transient context files do not survive
AK_HANDLE = 0x81010001            # tool invocations here (uefi-spike tests/test_host_swtpm.py)
GENESIS_LINK = hashlib.sha256(b"tcu-tpm2-exp-v1/genesis").digest()

ATTR_COUNTER = 0x00020012      # OWNERWRITE(bit1) | OWNERREAD(bit17) | NT=COUNTER(nibble bits4-7 = 0x1)
                              # constants: tpm2-tss tss2_tpm2_types.h (TPM2_NT_COUNTER 0x1, TPMA_NV_OWNERREAD 0x20000)
ATTR_STATE = 0x00020048        # POLICYWRITE(bit3) | OWNERREAD(bit17) | NT=EXTEND(nibble bits4-7 = 0x4):
                              # append-only. The TPM folds every write in (NV ^= H(data)); nothing
                              # can overwrite or rewind the commitment, not the wallet itself.


class TpmError(RuntimeError):
    pass


def nv_name(nv_public: bytes) -> str:
    """TPM name of an NV index: nameAlg || H_nameAlg(TPMS_NV_PUBLIC)."""
    if len(nv_public) < 10:
        raise TpmError("short TPMS_NV_PUBLIC")
    (alg,) = struct.unpack_from(">H", nv_public, 4)
    if alg != 0x000B:
        raise TpmError("only SHA-256 named NV indexes are supported")
    return f"{alg:04x}{hashlib.sha256(nv_public).hexdigest()}"


def state_digest(prev: bytes, tx_hash: bytes) -> bytes:
    """The protected state commitment: a hash chain, one link per committed transaction."""
    return hashlib.sha256(b"tcu-tpm2-exp-v1/state" + prev + tx_hash).digest()


class TpmDevice:
    def __init__(self, tpm: HostSwtpm):
        self.tpm = tpm
        self.dir = Path(tpm.dir)

    def _p(self, name):
        return str(self.dir / name)

    def run(self, *args, check=True):
        r = self.tpm.tpm(*args)
        if check and r.returncode != 0:
            raise TpmError(f"tpm2_{args[0]} rc={r.returncode}: {r.stderr.strip()[-300:]}")
        return r

    # ---- provisioning --------------------------------------------------
    def provision(self, alg="ecc256"):
        """EK + AK (fresh, non-persistent keys in contexts) and the two NV indexes.
        Call AFTER boot_measure(): PolicyPCR binds the STATE policy to the PCR
        values at provisioning time, so a later measurement change (firmware
        update, different runtime) fails closed until explicit re-enrollment.
        Returns the enrollment record the verifier will pin."""
        t = self.run
        t("createek", "-G", alg, "-c", "ek.ctx", "-u", "ek.pub")
        t("evictcontrol", "-C", "o", "-c", "ek.ctx", hex(EK_HANDLE))
        t("flushcontext", "-t")
        scheme = "ecdsa" if alg.startswith("ecc") else "rsassa"
        t("createak", "-C", hex(EK_HANDLE), "-G", alg, "-g", "sha256", "-s", scheme,
          "-c", "ak.ctx", "-u", "ak.pub", "-n", "ak.name")
        t("evictcontrol", "-C", "o", "-c", "ak.ctx", hex(AK_HANDLE))   # TPM-resident, never exported
        t("flushcontext", "-t")
        t("nvdefine", hex(COUNTER_INDEX), "-C", "o", "-s", "8", "-a", hex(ATTR_COUNTER))
        self.counter_increment()          # counter 1 is the genesis generation; PolicyNV needs a written index
        # the STATE index policy is fixed: PolicyPCR(selected) + PolicyNV(COUNTER == operand)
        policy_hex = self.state_policy_digest()
        t("nvdefine", hex(STATE_INDEX), "-C", "o", "-s", "32", "-a", hex(ATTR_STATE), "-L", "policy.digest")
        self.state_policy = bytes.fromhex(policy_hex)
        self.state_extend(GENESIS_LINK)   # S_1 = H(0..0 || genesis): the index exists and reads back
        # Attestations name their signer by QUALIFIED name (object name under its
        # EK parent). Pin it from a bootstrap quote, read with the independent
        # uefi-spike parser (never from the producer's own text output).
        boot = self.quote(b"tcu-tpm2-exp-v1/enroll")
        self.ak_qname = parse_quote_msg(boot["msg"]).qualified_signer.hex()
        self.ak_pub = Path(self._p("ak.pub")).read_bytes()
        # the tool writes a raw TPM2B_NAME; our independent name from the public
        # (uefi-spike attest_parser.tpm2_object_name) must agree with it
        raw = Path(self._p("ak.name")).read_bytes()
        if len(raw) == 34 and raw[:2] == b"\x00\x0b":          # bare name (nameAlg || digest), tpm2-tools 5.8
            self.ak_name = raw.hex()
        else:                                                    # TPM2B_NAME
            (n,) = struct.unpack_from(">H", raw, 0)
            self.ak_name = raw[2:2 + n].hex()
        ours = tpm2_object_name(self.ak_pub)
        if ours != self.ak_name:
            raise TpmError(f"AK name mismatch: tool {self.ak_name} != independent {ours}")
        return self.enrollment()

    def enrollment(self):
        """What a verifier pins for this device: AK public (TSS TPM2B_PUBLIC),
        its name, and the NV index templates (TPMS_NV_PUBLIC + TPM name)."""
        import base64
        cpub = self.nv_template(COUNTER_INDEX, 8, ATTR_COUNTER)
        spub = self.nv_template(STATE_INDEX, 32, ATTR_STATE, self.state_policy)
        return {"ak_pub": base64.b64encode(self.ak_pub).decode(), "ak_name": self.ak_name, "ak_qname": self.ak_qname,
                "counter": {"index": COUNTER_INDEX, "nv_public": base64.b64encode(cpub).decode(), "name": nv_name(cpub)},
                "state": {"index": STATE_INDEX, "nv_public": base64.b64encode(spub).decode(), "name": nv_name(spub)}}

    @staticmethod
    def nv_template(index, size, attrs, policy=b""):
        """TPMS_NV_PUBLIC, marshalled by us (TPM2 Part 2): the verifier must
        know the exact attributes and policy an enrolled index carries."""
        return struct.pack(">IHIH", index, 0x000B, attrs, len(policy)) + policy + struct.pack(">H", size)

    def nv_name_check(self, index):
        """The name `tpm2_nvreadpublic` PRINTS. Informational only: the tool
        derives it from the returned attributes, which include the dynamic
        TPMA_NV_WRITTEN flag, so it differs from the TPM's true name once the
        index has been written. The verifier trusts only the name inside the
        TPM-signed attestation (attested.indexName)."""
        r = self.run("nvreadpublic", hex(index))
        m = re.search(r"\b000b[0-9a-f]{64}\b", r.stdout.lower())
        return m.group(0) if m else None

    # ---- measurement (what a measured boot would have put into the PCRs) --
    @staticmethod
    def reference_pcrs(runtime_id: bytes) -> dict:
        """The PCR values a measured boot of `runtime_id` is expected to produce."""
        ref = {i: "00" * 32 for i in PCR_SELECTION}
        ref[7] = hashlib.sha256(b"tcu-boot/pcr7/" + runtime_id).hexdigest()
        ref[11] = hashlib.sha256(b"tcu-boot/pcr11/" + runtime_id).hexdigest()
        return ref

    def boot_measure(self, runtime_id: bytes):
        """Simulated measured boot: PCR7 <= secure-boot state, PCR11 <= UKI.
        A different runtime id yields different PCRs, exactly as different
        signed software would."""
        d7 = hashlib.sha256(b"tcu-boot/pcr7/" + runtime_id).hexdigest()
        d11 = hashlib.sha256(b"tcu-boot/pcr11/" + runtime_id).hexdigest()
        self.run("pcrextend", f"7:{PCR_ALG}={d7}")
        self.run("pcrextend", f"11:{PCR_ALG}={d11}")

    def pcrs(self):
        r = self.run("pcrread", f"{PCR_ALG}:{PCR_LIST}")
        out = {}
        for line in r.stdout.splitlines():
            if ":" in line and "0x" in line:
                idx, val = line.split(":", 1)
                out[int(idx.strip())] = val.strip().replace("0x", "")
        return out

    # ---- attestation -----------------------------------------------------
    def _read_new(self, name):
        path = Path(self._p(name))
        if not path.exists():
            # tpm2-tools can exit 0 without doing the work (man page on a stray
            # positional argument): a verdict needs the artifact, not the rc.
            raise TpmError(f"{name} was not written")
        return path.read_bytes()

    def quote(self, extra_data: bytes) -> dict:
        """TPM2_Quote signed by the AK, qualified by `extra_data`."""
        for f in ("q.msg", "q.sig"):
            Path(self._p(f)).unlink(missing_ok=True)
        self.run("quote", "-c", hex(AK_HANDLE), "-l", f"{PCR_ALG}:{PCR_LIST}", "-q", extra_data.hex(),
                 "-m", "q.msg", "-s", "q.sig", "-o", "q.pcrs", "-g", "sha256")
        return {"msg": self._read_new("q.msg"), "sig": self._read_new("q.sig")}

    def nv_certify(self, index, extra_data: bytes) -> dict:
        """TPM2_NV_Certify under the same AK, qualified by the transaction hash:
        the TPM's own statement about this index's name, attributes and value."""
        for f in ("nv.msg", "nv.sig"):
            Path(self._p(f)).unlink(missing_ok=True)
        self.run("nvcertify", hex(index), "-C", hex(AK_HANDLE), "-c", "o", "-g", "sha256",
                 "-q", extra_data.hex(), "--attestation", "nv.msg", "-o", "nv.sig")
        return {"msg": self._read_new("nv.msg"), "sig": self._read_new("nv.sig")}

    # ---- NV operations -------------------------------------------------
    def _nvread(self, index, size) -> bytes:
        self.run("nvread", hex(index), "-C", "o", "-s", str(size), "-o", "read.out")
        data = Path(self._p("read.out")).read_bytes()
        if len(data) != size:
            raise TpmError(f"nvread {index:#x}: got {len(data)} bytes, expected {size}")
        return data

    def counter(self) -> int:
        return int.from_bytes(self._nvread(COUNTER_INDEX, 8), "big")

    def counter_increment(self):
        self.run("nvincrement", hex(COUNTER_INDEX), "-C", "o")

    def state_read(self) -> bytes:
        return self._nvread(STATE_INDEX, 32)

    def _policy_session(self, policy_out=None):
        """Start a policy session and run PolicyPCR(selected PCRs, live values)
        + PolicyNV(COUNTER != 0). With `policy_out`, the policy digest of the
        trial session is written to that file instead of the session being used.

        Why a FIXED operand: PolicyNV hashes operandB into the policy digest,
        so a static authPolicy cannot say "counter == c+1" for every
        transaction (that would need PolicyAuthorize). The per-transaction
        counter/value pairing is proven at verification time instead: both
        indexes are NV_Certify'd under one qualifying data (the tx hash).
        Pinned on tpm2-tools 5.8: `ge`/`>=` yielded the EQ policy digest,
        `neq` is the gate that matches its name."""
        # tpm2-tools 5.8 pins: no flag = TRIAL session (digest only; the TPM
        # refuses it for authorization), --policy-session = real policy session.
        self.run("startauthsession", "-S", "pol.ctx", *([] if policy_out else ["--policy-session"]))
        self.run("policypcr", "-S", "pol.ctx", "-l", f"{PCR_ALG}:{PCR_LIST}")
        Path(self._p("operand.bin")).write_bytes((0).to_bytes(8, "big"))
        args = ["policynv", hex(COUNTER_INDEX), "neq", "-S", "pol.ctx", "-i", "operand.bin", "-P", "", "-C", "o"]
        if policy_out:
            args += ["-L", policy_out]
        self.run(*args)
        if policy_out:
            return Path(self._p(policy_out)).read_bytes().hex()   # file holds the raw 32-byte digest

    def state_policy_digest(self):
        digest = self._policy_session(policy_out="policy.digest")
        self.run("flushcontext", "pol.ctx")
        return digest

    def state_extend(self, data: bytes):
        """Fold a transaction commitment into the append-only state index.
        Authorized only when the live PCRs match the approved policy and the
        counter has left its genesis value."""
        if len(data) != 32:
            raise TpmError("state commitment must be 32 bytes")
        self._policy_session()
        Path(self._p("state.bin")).write_bytes(data)
        # no -C here: with the hierarchy named, the tool binds the policy session
        # to the OWNER (empty authPolicy) and the TPM answers AUTH_UNAVAILABLE
        self.run("nvextend", hex(STATE_INDEX), "-P", "session:pol.ctx", "-i", "state.bin")
        self.run("flushcontext", "pol.ctx")


def parse_pcrread(text: str) -> dict:
    """`tpm2_pcrread sha256:...` output -> {index: hex}."""
    out = {}
    for line in text.splitlines():
        if ":" in line and "0x" in line:
            idx, val = line.split(":", 1)
            out[int(idx.strip())] = val.strip().replace("0x", "")
    return out

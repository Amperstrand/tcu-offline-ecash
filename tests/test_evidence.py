"""tcu-tpm2-exp-v1 evidence against a direct swtpm (uefi-spike HostSwtpm):
one positive control, then every negative control the brief names."""
import copy

from tcu_ecash import evidence, nutxx, policy
from tcu_ecash.evidence import GENESIS_COUNTER, Rejected, chain_step, tx_hash, unb64
from tcu_ecash.qual import Blocked, case
from tcu_ecash.tpm.device import TpmDevice, TpmError

from helpers import APPROVED, Lab, genesis_links


def _first(lab, amount=7):
    k, D, proofs = lab.pay_material(amount)
    T = evidence.transcript(lab.dev["dev"], lab.pol["id"], lab.mint.url, "sat", k.hex(), D, proofs, b"\x01" * 16)
    att = lab.evidence_for(T, genesis_links(), [tx_hash(T).hex()])
    return k, D, proofs, T, att


def _second(lab, amount=5, frm=None, links=None):
    k, D, proofs = lab.pay_material(amount)
    T = evidence.transcript(lab.dev["dev"], lab.pol["id"], lab.mint.url, "sat", k.hex(), D, proofs, b"\x02" * 16)
    th = tx_hash(T).hex()
    att = lab.evidence_for(T, frm if frm is not None else genesis_links(), (links if links is not None else lab.last_links) + [th])
    lab.last_links = (links if links is not None else lab.last_links) + [th]
    return k, D, proofs, T, att


def _rejects(fn, needle):
    try:
        fn()
    except Rejected as e:
        assert needle in str(e), f"rejected for the wrong reason: {e} (wanted {needle!r})"
        return str(e)
    raise AssertionError(f"evidence was ACCEPTED (wanted: {needle!r})")


@case("TPM-01", "positive control: enrolled AK, approved measurements, transaction-bound quote + NV certify verify offline",
      needs=["swtpm"], pairs=["TPM-02", "TPM-03", "TPM-04", "TPM-05", "TPM-06"])
def test_positive():
    with Lab() as lab:
        lab.last_links = []
        k, D, proofs, T, att = _first(lab)
        lab.last_links = [tx_hash(T).hex()]
        facts = lab.verify(att, k, D, proofs)
        assert facts["counter"] == GENESIS_COUNTER + 1 and facts["anchored"]
        assert facts["state"] == chain_step(evidence.GENESIS_STATE, tx_hash(T)).hex(), "TPM chain is SHA256(prev||link)"
        assert facts["attest_bytes"] == 145 + 72 + 149 + 72 + 173 + 72
        # second transaction chains from the first
        k2, D2, proofs2, T2, att2 = _second(lab)
        facts2 = lab.verify(att2, k2, D2, proofs2, ledger=facts)
        assert facts2["counter"] == GENESIS_COUNTER + 2
        return {"counter": facts["counter"], "attest_bytes": facts["attest_bytes"], "nv_names": facts["nv_names"],
                "second_counter": facts2["counter"]}


@case("TPM-02", "negative: wrong AK (other enrolled device), forged and cross-device attestations are rejected", needs=["swtpm"])
def test_wrong_ak():
    with Lab() as lab:
        k, D, proofs, T, att = _first(lab)
        enr2, dev2 = lab.other_device()
        real_dev = lab.dev
        r = [_rejects(lambda: lab.verify(att, k, D, proofs, signed=lab.sign_update(lambda p: p.update(devices=[]))), "not enrolled")]
        lab.sign_update(lambda p: None)                     # back to the original policy
        # identity of device A enrolled with the WRONG AK (device B's): every signature fails
        swapped = dict(real_dev, ak_pub=dev2["ak_pub"], ak_qname=dev2["ak_qname"])
        from tcu_ecash.evidence import verify_evidence
        try:
            verify_evidence(att, dev_rec=swapped, policy=dict(lab.pol, devices=[swapped]), k_hex=k.hex(), D=D, proofs=proofs,
                            mint=lab.mint.url, unit="sat", ledger=None, formats_offered=[evidence.FMT])
            raise AssertionError("accepted under a foreign AK")
        except Rejected as e:
            assert "signature does not verify" in str(e), e
            r.append(str(e))
        # a verifier holding only device B's record, asked about device A
        r.append(_rejects(lambda: lab.verify(att, k, D, proofs, dev_rec=dev2), "not enrolled"))
        bad = copy.deepcopy(att)
        bad["q"]["s"] = att["nc"][0]["s"]
        r.append(_rejects(lambda: lab.verify(bad, k, D, proofs), "signature does not verify"))
        bad = copy.deepcopy(att)
        bad["q"]["m"] = att["nc"][0]["m"]
        r.append(_rejects(lambda: lab.verify(bad, k, D, proofs), "malformed attestation"))
        return {"controls": len(r)}


@case("TPM-03", "negative: wrong PCR measurements / software identity; other software cannot even commit TPM state", needs=["swtpm"])
def test_wrong_pcr():
    with Lab() as lab:
        k, D, proofs, T, att = _first(lab)
        bad = copy.deepcopy(att)
        bad["q"]["p"]["7"] = "11" * 32
        _rejects(lambda: lab.verify(bad, k, D, proofs), "do not match the quote's PCR digest")
        # the same attestation evaluated against a DIFFERENT approved reference (policy says: other runtime approved)
        ref = copy.deepcopy(lab.dev)
        ref["pcr_reference"]["7"] = TpmDevice.reference_pcrs(b"some-other-runtime")[7]
        from tcu_ecash.evidence import verify_evidence
        try:
            verify_evidence(att, dev_rec=ref, policy=lab.pol, k_hex=k.hex(), D=D, proofs=proofs, mint=lab.mint.url, unit="sat",
                            ledger=None, formats_offered=[evidence.FMT])
            raise AssertionError("accepted")
        except Rejected as e:
            assert "approved measurement reference" in str(e), e
        # a runtime with different measurements: the TPM's PolicyPCR refuses to extend the state
        lab.d.boot_measure(b"malicious-or-updated-runtime")
        try:
            lab.d.state_extend(b"\x09" * 32)
            raise AssertionError("other software extended the protected state")
        except TpmError as e:
            assert "policy" in str(e).lower(), e
        return {"controls": 3}


@case("TPM-04", "negative: tampered payment digest, recipient, amount, keyset, mint, unit and proofs are rejected", needs=["swtpm"])
def test_tampered_payload():
    with Lab() as lab:
        k, D, proofs, T, att = _first(lab)
        lab.verify(att, k, D, proofs)                      # paired positive
        n = 0
        n += bool(_rejects(lambda: lab.verify(att, k, b"\x00" * 32, proofs), "different payment digest"))
        _, k_other = nutxx.new_receiver_key()
        n += bool(_rejects(lambda: lab.verify(att, k_other, D, proofs), "different receiver key"))
        q = copy.deepcopy(proofs); q[0] = dict(q[0], amount=q[0]["amount"] + 1)
        n += bool(_rejects(lambda: lab.verify(att, k, D, q), "transcript proofs differ"))
        q = copy.deepcopy(proofs); q[0] = dict(q[0], id="00" * 32)
        n += bool(_rejects(lambda: lab.verify(att, k, D, q), "transcript proofs differ"))
        q = copy.deepcopy(proofs); q[0] = dict(q[0], C="04" + "00" * 64)
        n += bool(_rejects(lambda: lab.verify(att, k, D, q), "transcript proofs differ"))
        n += bool(_rejects(lambda: lab.verify(att, k, D, proofs[::-1]), "transcript proofs differ"))
        T2 = copy.deepcopy(T); T2["mint"] = "http://evil.invalid"
        bad = copy.deepcopy(att); bad["T"] = evidence.b64(nutxx.canonical(T2))
        n += bool(_rejects(lambda: lab.verify(bad, k, D, proofs), "different mint or unit"))
        T2 = copy.deepcopy(T); T2["unit"] = "usd"
        bad = copy.deepcopy(att); bad["T"] = evidence.b64(nutxx.canonical(T2))
        n += bool(_rejects(lambda: lab.verify(bad, k, D, proofs), "different mint or unit"))
        T2 = copy.deepcopy(T); T2["proofs"][0]["amount"] += 1
        bad = copy.deepcopy(att); bad["T"] = evidence.b64(nutxx.canonical(T2))
        n += bool(_rejects(lambda: lab.verify(bad, k, D, proofs), "transcript proofs differ"))
        bad = copy.deepcopy(att); bad["T"] = bad["T"][:-6] + "AAAAAA"
        n += bool(_rejects(lambda: lab.verify(bad, k, D, proofs), "transcript is not JSON"))
        return {"controls": n}


@case("TPM-05", "negative: attestation replay and cross-transaction NV evidence are rejected", needs=["swtpm"])
def test_replay_cross_tx():
    with Lab() as lab:
        lab.last_links = []
        k, D, proofs, T, att = _first(lab)
        lab.last_links = [tx_hash(T).hex()]
        facts = lab.verify(att, k, D, proofs)
        k2, D2, proofs2, T2, att2 = _second(lab)
        facts2 = lab.verify(att2, k2, D2, proofs2, ledger=facts)
        r = []
        r.append(_rejects(lambda: lab.verify(att2, k2, D2, proofs2, ledger=facts2), "not ahead"))
        r.append(_rejects(lambda: lab.verify(att, k, D, proofs, ledger=facts2), "not ahead"))
        mixed = copy.deepcopy(att); mixed["nc"] = att2["nc"]
        r.append(_rejects(lambda: lab.verify(mixed, k, D, proofs), "differing qualifying data"))
        mixed = copy.deepcopy(att2); mixed["q"] = att["q"]
        r.append(_rejects(lambda: lab.verify(mixed, k2, D2, proofs2, ledger=facts), "differing qualifying data"))
        return {"controls": len(r)}


@case("TPM-06", "negative: unenrolled device, revoked device, stale/downgraded policy, unsigned policy are rejected", needs=["swtpm"])
def test_policy_controls():
    with Lab() as lab:
        k, D, proofs, T, att = _first(lab)
        lab.verify(att, k, D, proofs)
        r = []
        r.append(_rejects(lambda: lab.verify(att, k, D, proofs, signed=lab.sign_update(lambda p: p.update(devices=[]))), "not enrolled"))
        r.append(_rejects(lambda: lab.verify(att, k, D, proofs, signed=lab.sign_update(lambda p: p.update(revoked_devices=[lab.dev["dev"]]))), "revoked"))
        old = lab.pol["id"]
        r.append(_rejects(lambda: lab.verify(att, k, D, proofs, signed=lab.sign_update(lambda p: p.update(id="pol-test-2"))), "different (stale or downgraded) policy"))
        lab.sign_update(lambda p: p.update(id=old))
        r.append(bool(policy.staleness(lab.pol, lab.now + 10_000)))
        r.append(bool(policy.staleness(dict(lab.pol, min_version=2), lab.now)))
        unsigned = {"policy": lab.pol, "sig": evidence.b64(b"\x00" * 64)}
        try:
            policy.open_signed(unsigned, lab.pub)
            raise AssertionError("unsigned policy accepted")
        except policy.PolicyError:
            r.append(True)
        return {"controls": len(r)}


@case("TPM-07", "TPM-enforced: counter is +1 only and refuses writes; NV indexes must be the enrolled ones", needs=["swtpm"])
def test_tpm_enforced():
    with Lab() as lab:
        k, D, proofs, T, att = _first(lab)
        c0 = lab.d.counter()
        r = lab.d.run("nvwrite", "0x1500016", "-C", "o", "-i", "operand.bin", check=False)
        assert r.returncode != 0 and lab.d.counter() == c0, "counter accepted a write"
        ref = copy.deepcopy(lab.dev)
        tp = bytearray(evidence.unb64(ref["counter"]["nv_public"])); tp[3] = 0x7A   # a different NV index
        ref["counter"]["nv_public"] = evidence.b64(bytes(tp))
        from tcu_ecash.evidence import verify_evidence
        try:
            verify_evidence(att, dev_rec=ref, policy=lab.pol, k_hex=k.hex(), D=D, proofs=proofs, mint=lab.mint.url, unit="sat",
                            ledger=None, formats_offered=[evidence.FMT])
            raise AssertionError("foreign NV index accepted")
        except Rejected as e:
            assert "not the enrolled" in str(e), e
        return {"counter": c0}


@case("TPM-08", "negative: broken hash chain after the anchor (disk rollback, conflicting prepared state, forged links) is rejected", needs=["swtpm"])
def test_chain():
    with Lab() as lab:
        lab.last_links = []
        k, D, proofs, T, att = _first(lab)
        lab.last_links = [tx_hash(T).hex()]
        facts = lab.verify(att, k, D, proofs)
        forged = ["00" * 32]
        k2, D2, proofs2, T2, att2 = _second(lab, links=forged)
        # a link BEFORE the receiver's anchor is irrelevant: the chain is verified from the anchor
        assert lab.verify(att2, k2, D2, proofs2, ledger=facts)["counter"] == 3
        # a fresh receiver verifies from genesis: the forged link breaks it
        r = [_rejects(lambda: lab.verify(att2, k2, D2, proofs2), "does not chain")]
        # a third payment whose window lies about what happened after the anchor
        k3, D3, proofs3, T3, att3 = _second(lab, links=[forged[0], "11" * 32])
        r.append(_rejects(lambda: lab.verify(att3, k3, D3, proofs3, ledger=facts), "does not chain"))
        # conflicting prepared state: att2's TPM evidence reused for a different transcript
        bad = copy.deepcopy(att2); bad["T"] = evidence.b64(nutxx.canonical(T3))
        r.append(_rejects(lambda: lab.verify(bad, k2, D2, proofs2, ledger=facts), "different receiver key"))
        # and the honest third payment chains from the anchor
        k4, D4, proofs4, T4, att4 = _second(lab, frm=3, links=[tx_hash(T2).hex(), tx_hash(T3).hex()])
        assert lab.verify(att4, k4, D4, proofs4, ledger=facts)["counter"] == 5
        return {"controls": len(r)}

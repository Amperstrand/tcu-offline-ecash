"""tcu-tpm2-exp-v1: transaction-bound TPM2 evidence for a NUT-XX `att` option.

EXPERIMENTAL, unregistered local identifier. Not an upstream format; nothing
here claims approval by cashubtc/nuts. It follows the NUT-XX draft's list of
what a format MUST state (identifier, members, commitment to D, checks, what
it proves); see docs/PROTOCOL-tcu-tpm2-exp-v1.md.

Commitment (all three attestations carry the SAME `extraData`):
  th        = SHA256("tcu-tpm2-exp-v1/transcript" || canonical(T))
  extraData = SHA256("tcu-tpm2-exp-v1/attest" || dev || pol || D || th || counter || state)
  T binds: mint URL, unit, receiver key k, draft digest D, every proof's
           (amount, keyset id, C, Y), policy id, device id, tx nonce.
  counter   = TPM2 NV counter (NT=COUNTER: the TPM only ever adds 1)
  state     = NT=EXTEND index: the TPM computes S_i = SHA256(S_(i-1) || th_i)
              (TPM2_NV_Extend on a digest-sized index is an ordered hash chain)
"""
import base64
import hashlib
import json
import struct

from . import nutxx, secp
from .tpm import attest_ext, attest_parser as ap
from .tpm.device import COUNTER_INDEX, GENESIS_LINK, PCR_SELECTION, STATE_INDEX, TpmDevice, nv_name

FMT = nutxx.FORMAT
WINDOW = 16                                   # chain links a payer carries
GENESIS_COUNTER = 1                           # provisioning consumes counter value 1
ZERO = bytes(32)
GENESIS_STATE = None                           # set below: S_1 = H(0^32 || GENESIS_LINK)


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def unb64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def public_proof(p: dict) -> dict:
    """What the transcript commits to per proof. Secrets travel only inside D
    (SHA256(secret)), exactly as the draft specifies."""
    return {"id": p["id"], "amount": p["amount"], "C": p["C"],
            "Y": p.get("Y") or secp.y_of(p["secret"]).hex()}


def transcript(dev: str, pol: str, mint: str, unit: str, k_hex: str, D: bytes, proofs, nonce: bytes) -> dict:
    return {"fmt": FMT, "dev": dev, "pol": pol, "mint": mint, "unit": unit, "k": k_hex,
            "D": D.hex(), "proofs": [public_proof(p) for p in proofs], "nonce": nonce.hex()}


def tx_hash(T: dict) -> bytes:
    return hashlib.sha256(b"tcu-tpm2-exp-v1/transcript" + nutxx.canonical(T)).digest()


def chain_step(prev: bytes, link: bytes) -> bytes:
    """TPM2_NV_Extend on an index whose size equals the nameAlg digest size."""
    return hashlib.sha256(prev + link).digest()


GENESIS_STATE = hashlib.sha256(ZERO + GENESIS_LINK).digest()


def extra_data(dev: str, pol: str, D: bytes, th: bytes, counter: int, state: bytes) -> bytes:
    return hashlib.sha256(b"tcu-tpm2-exp-v1/attest" + bytes.fromhex(dev) + pol.encode("ascii")
                          + D + th + counter.to_bytes(8, "big") + state).digest()


def produce(tpm: TpmDevice, dev: str, pol: str, T: dict, links_from: int, links: list) -> dict:
    """The payer side. Exactly one counter increment and one state extend per
    transaction; the three attestations are qualified by one extraData."""
    th = tx_hash(T)
    before, prev_state = tpm.counter(), tpm.state_read()
    tpm.counter_increment()
    tpm.state_extend(th)
    counter, state = tpm.counter(), tpm.state_read()
    if counter != before + 1:
        raise RuntimeError(f"counter moved {before} -> {counter}, expected exactly +1")
    if state != chain_step(prev_state, th):
        raise RuntimeError("TPM state did not advance by one chain step")
    xd = extra_data(dev, pol, bytes.fromhex(T["D"]), th, counter, state)
    q = tpm.quote(xd)
    c = tpm.nv_certify(COUNTER_INDEX, xd)
    s = tpm.nv_certify(STATE_INDEX, xd)
    pcrs = tpm.pcrs()
    return {"f": FMT, "v": 1, "dev": dev, "pol": pol, "T": b64(nutxx.canonical(T)),
            "chain": {"from": links_from, "links": list(links)},
            "q": {"m": b64(q["msg"]), "s": b64(q["sig"]), "p": {str(i): pcrs[i] for i in PCR_SELECTION}},
            "nc": [{"m": b64(x["msg"]), "s": b64(x["sig"])} for x in (c, s)]}


class Rejected(ValueError):
    """The evidence is not valid. .args[0] is the reason."""


def _check(cond, reason):
    if not cond:
        raise Rejected(reason)


def _name_with_written(nv_public: bytes) -> str:
    """swtpm 0.10.2 returns the NV name with TPMA_NV_WRITTEN set once the index
    has been written (hardware TPMs compute names with it CLEAR). Accept either
    and tell the caller which one was seen."""
    if len(nv_public) < 10:
        raise Rejected("bad NV template")
    attrs = int.from_bytes(nv_public[6:10], "big") | 0x20000000
    return nv_name(nv_public[:6] + attrs.to_bytes(4, "big") + nv_public[10:])


def verify_evidence(att: dict, *, dev_rec: dict, policy: dict, k_hex: str, D: bytes, proofs, mint: str, unit: str,
                    ledger: dict, formats_offered) -> dict:
    """The OFFLINE verifier. A pure function of the envelope, the signed policy
    and the receiver's ledger. No network, no TPM, no tpm2-tools.
    Raises Rejected(reason); returns the facts the ledger will store."""
    _check(isinstance(att, dict), "evidence is not an object")
    _check(att.get("f") == FMT, "evidence format is unknown or was not offered")
    _check(FMT in formats_offered, "receiver did not offer this format")
    _check(att.get("v") == 1, "unsupported evidence version")
    _check(att.get("pol") == policy["id"], "evidence was produced under a different (stale or downgraded) policy")
    dev = att.get("dev")
    _check(dev_rec is not None and dev_rec["dev"] == dev, "device is not enrolled")
    _check(dev not in policy.get("revoked_devices", []), "device is revoked")
    fmt_pol = next((f for f in policy["formats"] if f["f"] == FMT), None)
    _check(fmt_pol is not None, "policy does not allow this format")
    ak_pub = unb64(dev_rec["ak_pub"])

    # 1. three TPM-generated attestations, one signer, one qualifying data
    try:
        q = attest_ext.parse_quote(unb64(att["q"]["m"]))
        ncs = [attest_ext.parse_nv_certify_msg(unb64(x["m"])) for x in att["nc"]]
    except (ap.AttestError, KeyError, TypeError, ValueError) as e:
        raise Rejected(f"malformed attestation: {e}") from None
    _check(len(ncs) == 2, "need counter and state certification")
    msgs, sigs = [att["q"]["m"], *[x["m"] for x in att["nc"]]], [att["q"]["s"], *[x["s"] for x in att["nc"]]]
    for m, s in zip(msgs, sigs):
        try:
            ok = ap.verify_ak_signature(ak_pub, unb64(m), unb64(s))
        except (ap.AttestError, ValueError, KeyError, struct.error):
            ok = False
        _check(ok, "attestation signature does not verify under the enrolled AK")
    _check(q.qualified_signer.hex() == dev_rec["ak_qname"], "quote is signed by a different AK")
    for n in ncs:
        _check(n.att.qualified_signer.hex() == dev_rec["ak_qname"], "NV certification is signed by a different AK")
    extras = {q.extra_data, *[n.att.extra_data for n in ncs]}
    _check(len(extras) == 1, "attestations are not bound to one transaction (differing qualifying data)")
    xd = q.extra_data
    for n in ncs:
        _check(n.att.safe == 1, "clock safe flag is disabled")
        _check((n.att.reset_count, n.att.restart_count) == (q.reset_count, q.restart_count), "attestations span a TPM reset")
        _check(n.att.clock >= q.clock, "NV certification predates the quote (cross-transaction NV evidence)")

    # 2. measurements: PCR values hash to the quoted digest and equal the enrolled reference
    pcrs = {int(i): v for i, v in att["q"]["p"].items()}
    sel = sorted(fmt_pol["pcr_selection"])
    _check(sorted(pcrs) == sel, "PCR selection differs from the policy")
    _check(q.pcr_selections == [(0x000B, sel)], "quote covers a different PCR selection")
    _check(attest_ext.pcr_digest(pcrs, sel) == q.pcr_digest, "PCR values do not match the quote's PCR digest")
    ref = dev_rec["pcr_reference"]
    diff = [i for i in sel if pcrs[i] != ref[str(i)]]
    _check(not diff, f"PCR {diff} differ from the approved measurement reference (boot state / software identity)")

    # 3. NV indexes are the enrolled ones; their values feed the commitment
    cnt, stt = ncs
    seen = {}
    for label, n, tmpl, size in (("counter", cnt, dev_rec["counter"], 8), ("state", stt, dev_rec["state"], 32)):
        tp = unb64(tmpl["nv_public"])
        _check(n.nv_size == size, f"{label} index has size {n.nv_size}, expected {size}")
        ok_plain, ok_written = n.index_name.hex() == nv_name(tp), n.index_name.hex() == _name_with_written(tp)
        _check(ok_plain or ok_written, f"{label} certification names an index that is not the enrolled one")
        seen[label] = "written-flag" if (ok_written and not ok_plain) else "template"
    counter, state = cnt.value_int(), stt.value

    # 4. the transcript says exactly what the payload says
    try:
        T = json.loads(unb64(att["T"]))
    except Exception:
        raise Rejected("transcript is not JSON") from None
    _check(unb64(att["T"]) == nutxx.canonical(T), "transcript is not canonical")
    th = tx_hash(T)
    _check(T.get("fmt") == FMT and T.get("dev") == dev and T.get("pol") == policy["id"], "transcript header differs")
    _check(T.get("mint") == mint and T.get("unit") == unit, "transcript binds a different mint or unit")
    _check(T.get("k") == k_hex, "transcript is bound to a different receiver key")
    _check(T.get("D") == D.hex(), "transcript is bound to a different payment digest")
    _check(T.get("proofs") == [public_proof(p) for p in proofs], "transcript proofs differ from the payload (amount/keyset/C/Y)")
    _check(xd == extra_data(dev, policy["id"], D, th, counter, state), "qualifying data does not bind this transaction")

    # 5. monotonic state: counter ahead of the ledger, hash chain verified, TPM clock sane
    chain = att.get("chain") or {}
    links = [bytes.fromhex(x) for x in chain.get("links", [])]
    frm = chain.get("frm") if "frm" in chain else chain.get("from")
    _check(isinstance(frm, int) and links and links[-1] == th and frm == counter - len(links) + 1,
           "chain window does not end at this transaction")
    _check(len(links) <= WINDOW, "chain window too long")
    if ledger:
        _check(counter > ledger["counter"], f"counter {counter} is not ahead of the last seen {ledger['counter']} (replay or rollback)")
        _check(frm <= ledger["counter"] + 1, "chain window does not reach the receiver's last-seen state (insufficient links)")
        if (ledger["reset_count"], ledger["restart_count"]) == (q.reset_count, q.restart_count):
            _check(q.clock > ledger["clock"], "TPM clock did not advance since the last payment from this device")
        S, start = bytes.fromhex(ledger["state"]), ledger["counter"] + 1
        anchored = True
    else:
        if frm != GENESIS_COUNTER + 1:
            _check(fmt_pol.get("allow_unanchored", False),
                  "no ledger for this device and the chain does not start at genesis (unanchored history)")
            anchored = False
            S, start = ZERO, frm     # cannot anchor: the chain is only self-consistent from `frm`
        else:
            S, start, anchored = GENESIS_STATE, GENESIS_COUNTER + 1, True
    for link in links[start - frm:]:
        S = chain_step(S, link)
    _check(S == state, "state commitment does not chain from the last seen state "
                       "(disk rollback, conflicting prepared state or foreign history)")
    return {"dev": dev, "counter": counter, "state": state.hex(), "clock": q.clock, "reset_count": q.reset_count,
            "restart_count": q.restart_count, "anchored": anchored, "nv_names": seen,
            "attest_bytes": sum(len(unb64(m)) + len(unb64(s)) for m, s in zip(msgs, sigs))}

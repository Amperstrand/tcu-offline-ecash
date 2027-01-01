"""The NUT-XX draft mechanics this prototype interoperates with.

Source: cashubtc/nuts PR #507 "NUT-XX: Attested offline payments", head
ec13e281f6556a5733af3d0df995d33574ca4422 (MIT). OPEN DRAFT: not merged, not a
registered NUT. This module implements only what the draft text defines:

  digest D      SHA256("cashu-att-pay-v1" || k || SHA256(secret_1) || ...)
  `att` option  of a NUT-18 payment request: {k, f, exp?, mx?}
  payload       PaymentRequestPayload {memos, proofs}; each proof carries `att`
  envelope      {id?, E, c}: NIP-44 v2 to the x coordinate of k
  result        {id?, s: settled|pending|unconfirmed|rejected, r?}

`tcu-tpm2-exp-v1` is an EXPERIMENTAL, unregistered evidence format defined in
docs/PROTOCOL-tcu-tpm2-exp-v1.md. It is not an upstream format and this
repository does not claim upstream approval for it.
"""
import hashlib
import json
import secrets

from . import nip44, secp

FORMAT = "tcu-tpm2-exp-v1"
D_LABEL = b"cashu-att-pay-v1"
STATES = ("settled", "pending", "unconfirmed", "rejected")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def digest_D(k: bytes, secrets_in_order):
    """k: the receiver's 33-byte compressed public key; secrets: the proofs'
    `secret` strings in payload order."""
    if len(k) != 33 or k[0] not in (2, 3):
        raise ValueError("k must be a 33-byte compressed point")
    h = hashlib.sha256(D_LABEL + k)
    for s in secrets_in_order:
        h.update(hashlib.sha256(s.encode("utf-8")).digest())
    return h.digest()


def new_receiver_key():
    """One-time challenge key: (private scalar, 33-byte compressed public)."""
    while True:
        d = int.from_bytes(secrets.token_bytes(32), "big")
        if 0 < d < secp.N:
            break
    return d, secp.compress(secp.mul(d, secp.G))


def att_option(k: bytes, formats, mx=None, exp=None):
    att = {"k": k.hex(), "f": list(formats)}
    if exp is not None:
        att["exp"] = int(exp)
    if mx is not None:
        att["mx"] = int(mx)
    return att


def payment_request(mints, unit, att, amount=None, req_id=None):
    """NUT-18 payment request with the `att` option (tags t, a?, u, m, att)."""
    req = {"t": "P", "u": unit, "m": list(mints), "att": att}
    if amount is not None:
        req["a"] = int(amount)
    if req_id is not None:
        req["id"] = req_id
    return req


def payload_with_evidence(proofs, att):
    return {"memos": [], "proofs": [dict(p, att=att) for p in proofs]}


def seal(payload, k_point):
    """Encrypt to k with a fresh ephemeral key (e, E). e is discarded here:
    it never leaves this function, so the envelope can be retransmitted but
    the payload cannot be re-encrypted differently by this wallet."""
    e, E = new_receiver_key()
    conv = nip44.conversation_key(e, secp.xbytes(k_point))
    return {"E": E.hex(), "c": nip44.encrypt(canonical(payload), conv)}


def open_envelope(envelope: dict, k_priv: int) -> dict:
    """The receiver's side. Raises ValueError on any tampering or malformation."""
    try:
        E = secp.from_bytes(bytes.fromhex(envelope["E"]))
        conv = nip44.conversation_key(k_priv, secp.xbytes(E))
        doc = json.loads(nip44.decrypt(envelope["c"], conv).decode("utf-8"))
    except (KeyError, TypeError, secp.CurveError, UnicodeDecodeError, json.JSONDecodeError) as ex:
        raise ValueError(f"envelope does not open: {ex}") from None
    if not isinstance(doc, dict):
        raise ValueError("payload is not an object")
    return doc


def att_tlv(att: dict) -> bytes:
    """NUT-26 encoding of the `att` option: top-level tag 0x0c, sub-TLVs
    0x01 key, 0x02 format (repeatable, in order), 0x03 expiry u64, 0x04 limit u64.
    Lengths are 2 bytes big-endian, exactly as the draft's vector encodes them."""
    def tlv(tag, value):
        if len(value) > 0xFFFF:
            raise ValueError("TLV value too long")
        return bytes([tag]) + len(value).to_bytes(2, "big") + value
    body = tlv(0x01, bytes.fromhex(att["k"]))
    for f in att["f"]:
        body += tlv(0x02, f.encode("ascii"))
    if "exp" in att:
        body += tlv(0x03, int(att["exp"]).to_bytes(8, "big"))
    if "mx" in att:
        body += tlv(0x04, int(att["mx"]).to_bytes(8, "big"))
    return tlv(0x0C, body)


def result(state: str, reason=None, req_id=None):
    if state not in STATES:
        raise ValueError(state)
    r = {"s": state}
    if reason is not None:
        r["r"] = str(reason)[:200]
    if req_id is not None:
        r["id"] = req_id
    return r

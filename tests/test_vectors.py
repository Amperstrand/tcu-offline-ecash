"""Specification-derived interoperability vectors. No TPM and no network.

Sources (all committed under tests/fixtures with their provenance):
  * NIP-44 v2  paulmillr/nip44 nip44.vectors.json, sha256
               269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040
               (the checksum the NIP text publishes)
  * NUT-XX     cashubtc/nuts PR #507 tests/xx-tests.md @ ec13e281f6556a5733af3d0df995d33574ca4422
"""
import hashlib
import json
import os

from tcu_ecash import cashu, nip44, nutxx, secp, synthetic
from tcu_ecash.qual import case

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
VECTORS_SHA256 = "269ed0f69e4c192512cc779e78c555090cebc7c785b609e338a62afc3ce25040"


def _v2():
    with open(os.path.join(FIX, "nip44.vectors.json")) as f:
        return json.load(f)["v2"]


def _x(pub_hex):
    """Vectors carry x-only (32-byte) or compressed (33-byte) public keys."""
    raw = bytes.fromhex(pub_hex)
    if len(raw) == 32:
        if secp.lift_x(int.from_bytes(raw, "big")) is None:
            raise secp.CurveError("public key is not on the curve")
        return raw
    return secp.xbytes(secp.from_bytes(raw))


@case("VEC-01", "NIP-44 vectors file is the one the NIP publishes (sha256)")
def test_nip44_vectors_file_integrity():
    h = hashlib.sha256(open(os.path.join(FIX, "nip44.vectors.json"), "rb").read()).hexdigest()
    assert h == VECTORS_SHA256, h
    return {"sha256": h}


@case("VEC-02", "NIP-44 v2 agrees with every official valid vector (keys, padding, encrypt/decrypt, long messages)",
      pairs=["VEC-03"])
def test_nip44_valid_vectors():
    v = _v2()["valid"]
    n = 0
    for x in v["get_conversation_key"]:
        assert nip44.conversation_key(secp.scalar_from_hex(x["sec1"]), _x(x["pub2"])).hex() == x["conversation_key"]
        n += 1
    gmk = v["get_message_keys"]
    for x in gmk["keys"]:
        ck, cn, mk = nip44.message_keys(bytes.fromhex(gmk["conversation_key"]), bytes.fromhex(x["nonce"]))
        assert (ck.hex(), cn.hex(), mk.hex()) == (x["chacha_key"], x["chacha_nonce"], x["hmac_key"])
        n += 1
    for a, b in v["calc_padded_len"]:
        assert nip44.padded_len(a) == b, (a, b)
        n += 1
    for x in v["encrypt_decrypt"]:
        conv = nip44.conversation_key(secp.scalar_from_hex(x["sec1"]), secp.xbytes(secp.mul(secp.scalar_from_hex(x["sec2"]), secp.G)))
        nonce = bytes.fromhex(x["nonce"]) if x.get("nonce") else None
        pt = x["plaintext"].encode("utf-8")
        c = nip44.encrypt(pt, conv, nonce)
        assert c == x["payload"], x["plaintext"][:20]
        assert nip44.decrypt(c, conv) == pt
        n += 1
    for x in v["encrypt_decrypt_long_msg"]:
        conv, nonce = bytes.fromhex(x["conversation_key"]), bytes.fromhex(x["nonce"])
        pt = x["pattern"].encode("utf-8") * x["repeat"]
        assert hashlib.sha256(pt).hexdigest() == x["plaintext_sha256"]
        c = nip44.encrypt(pt, conv, nonce)
        assert hashlib.sha256(c.encode()).hexdigest() == x["payload_sha256"], "long-message payload hash"
        assert nip44.decrypt(c, conv) == pt
        n += 1
    return {"vectors_checked": n}


@case("VEC-03", "NIP-44 v2 rejects every official invalid vector (bad version, base64, MAC, padding, length, keys)")
def test_nip44_invalid_vectors():
    v = _v2()["invalid"]
    rejected, notes = 0, []
    for x in v["decrypt"]:
        try:
            nip44.decrypt(x["payload"], bytes.fromhex(x["conversation_key"]))
        except nip44.Nip44Error:
            rejected += 1
        else:
            notes.append("accepted: " + x["note"])
    for x in v["get_conversation_key"]:
        try:
            nip44.conversation_key(int(x["sec1"], 16), bytes.fromhex(x["pub2"]))
        except nip44.Nip44Error:
            rejected += 1
        else:
            notes.append("accepted key: " + x["note"])
    try:
        nip44.encrypt(b"", bytes(32))
        notes.append("accepted empty plaintext")
    except nip44.Nip44Error:
        rejected += 1
    assert not notes, notes
    return {"rejected": rejected}


@case("VEC-04", "secp256k1 arithmetic agrees with the `cryptography` library (generator mul, ECDH)")
def test_secp_cross_check():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    n = 0
    for d in (1, 2, 0x1234, secp.N - 1, int.from_bytes(b"\x05" * 32, "big") % secp.N):
        mine = secp.compress(secp.mul(d, secp.G))
        theirs = ec.derive_private_key(d, ec.SECP256K1()).public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
        assert mine == theirs, d
        n += 1
    a, b = 0x0A11CE, 0xB0B
    ka, kb = ec.derive_private_key(a, ec.SECP256K1()), ec.derive_private_key(b, ec.SECP256K1())
    x_c = ka.exchange(ec.ECDH(), kb.public_key())
    assert secp.xbytes(secp.mul(a, secp.mul(b, secp.G))) == x_c, "ECDH"
    for enc in (secp.compress(secp.mul(a, secp.G)), secp.uncompressed(secp.mul(a, secp.G))):
        assert secp.compress(secp.from_bytes(enc)) == secp.compress(secp.mul(a, secp.G))
        n += 1
    return {"checks": n + 1}


# ---- NUT-XX draft vectors (tests/xx-tests.md @ ec13e281) -----------------
# Read verbatim from the committed fixture, never retyped.
with open(os.path.join(FIX, "nutxx-tests.md")) as _f:
    _BLOCKS = [b.strip() for b in __import__("re").findall(r"```shell\n(.*?)```", _f.read(), __import__("re").S)]
_KV, _E, _CK, _NONCE = (ln.split(":", 1)[1].strip() for ln in _BLOCKS[3].splitlines())
PAYLOAD = _BLOCKS[4]
ENVELOPE_C = _BLOCKS[5]
TLV_V = _BLOCKS[7]
K_V = bytes.fromhex(_KV)
_S = dict(ln.split(":", 1) for ln in _BLOCKS[0].splitlines())
S1, S2 = _S["secret_1"].strip(), _S["secret_2"].strip()
D12, D21, DPAY = _BLOCKS[1].split(":", 1)[1].strip(), _BLOCKS[2].split(":", 1)[1].strip(), _BLOCKS[6].split(":", 1)[1].strip()


@case("VEC-05", "NUT-XX draft digest D vectors (order-sensitive) and the payment's D", pairs=["VEC-06"])
def test_nutxx_digest_vectors():
    assert nutxx.digest_D(K_V, [S1, S2]).hex() == D12
    assert D12 == "6aea0b9b1f0521fc86f6bdf7f7a38a7e7bfbaf4686c63db5167d68144a692832", "fixture D changed"
    assert nutxx.digest_D(K_V, [S2, S1]).hex() == D21
    secret = json.loads(PAYLOAD)["proofs"][0]["secret"]
    assert nutxx.digest_D(K_V, [secret]).hex() == DPAY
    assert DPAY == "f264763317b9c5957603cc01fd8be5c47da130862c7879020a514dca86d80fbe", "fixture payment D changed"
    return {"vectors": 3}


@case("VEC-06", "NUT-XX draft payment envelope vector: fixed nonce NIP-44 ciphertext and round trip")
def test_nutxx_envelope_vector():
    conv = nip44.conversation_key(2, secp.xbytes(secp.G))
    nonce = bytes.fromhex(_NONCE)
    assert conv.hex() == _CK
    c = nip44.encrypt(PAYLOAD.encode("utf-8"), conv, nonce)
    assert c == ENVELOPE_C, "envelope ciphertext differs from the draft's vector"
    env = {"E": _E, "c": c}
    assert nutxx.open_envelope(env, 1) == json.loads(PAYLOAD)
    try:
        nutxx.open_envelope(dict(env, c=c[:-8] + "AAAAAAAA"), 1)
        raise AssertionError("tampered envelope opened")
    except ValueError:
        pass
    return {"payload_bytes": len(PAYLOAD.encode())}


@case("VEC-07", "NUT-26 `att` option TLV encoding matches the draft's vector")
def test_nut26_tlv_vector():
    att = {"k": K_V.hex(), "f": ["android-rkp", "apple-appattest"], "exp": 1800000000, "mx": 5000}
    assert nutxx.att_tlv(att).hex() == TLV_V
    assert hashlib.sha256(b"cashu-att-enroll-v1").hexdigest() == "429506b9910b7dfda90478363ce1c3a41630cf7ecc5a0cbadf5b2c18baf06e48"
    return {"bytes": len(nutxx.att_tlv(att))}


@case("VEC-08", "legacy NUT-12 DLEQ: honest proof verifies; every single-field tamper fails", pairs=["VEC-08n"])
def test_dleq_positive_negative():
    m = synthetic.SyntheticMint()
    ks = m.keysets()
    proofs = m.mint(21)
    assert [p["amount"] for p in proofs] == [16, 4, 1]
    for p in proofs:
        ok, why, _ = cashu.check_proof(p, ks, m.url, "sat")
        assert ok, why
    p = proofs[1]
    ok, why, _ = cashu.check_proof(dict(p, dleq=None), ks, m.url, "sat")
    assert not ok and "not supported" in why, why
    bad = []
    for field in ("e", "s", "r"):
        q = dict(p, dleq=dict(p["dleq"]))
        q["dleq"][field] = format((int(q["dleq"][field], 16) + 1) % secp.N, "064x")
        bad.append(q)
    bad.append(dict(p, C=secp.uncompressed(secp.add(secp.from_hex(p["C"]), secp.G)).hex()))
    bad.append(dict(p, secret=p["secret"] + "x"))
    bad.append(dict(p, amount=p["amount"] * 2))
    other = synthetic.SyntheticMint()
    bad.append(dict(p, id=other.keyset["id"]))
    for q in bad:
        ok, why, _ = cashu.check_proof(q, {**ks, **other.keysets()}, m.url, "sat")
        assert not ok, (q.get("amount"), "accepted a tampered proof")
    return {"honest": len(proofs), "tampered_rejected": len(bad)}


@case("VEC-08n", "synthetic mint and receiver agree on spend: a proof the receiver accepts is spent exactly once")
def test_synthetic_mint_spend():
    m = synthetic.SyntheticMint()
    proofs = m.mint(7)
    assert m.spend(proofs)
    assert not m.spend(proofs), "double spend accepted by the synthetic mint"
    p = dict(proofs[0], dleq=None)
    assert not m.spend([p])
    return {"ok": True}

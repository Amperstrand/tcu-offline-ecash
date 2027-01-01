"""NIP-44 version 2, as the NUT-XX draft requires for the payment envelope.

Implemented from the NIP text (nostr-protocol/nips 44.md @ 8b67ed19), not from
application code:

  conversation_key = HKDF-Extract(salt="nip44-v2", IKM=x-only ECDH)      (32)
  message keys     = HKDF-Expand(PRK=conversation_key, info=nonce, L=76)
                     chacha_key (0..32) || chacha_nonce (32..44) || mac_key (44..76)
  padding          pow2(>=32) >= len+1: [len u16 BE][msg][zeros]
  ciphertext       ChaCha20 (RFC 8439) ; mac = HMAC-SHA256(mac_key, nonce || ct)
  payload          base64(0x02 || nonce(32) || ciphertext || mac(32))

The x-only keys mean the conversation key does not depend on key roles:
conv(a, B) == conv(b, A).
"""
import base64
import hashlib
import hmac
import os
import struct

from . import secp

VERSION = 2
MIN_PLAINTEXT, MAX_PLAINTEXT = 1, 2 ** 32 - 1


class Nip44Error(ValueError):
    """Malformed or unauthenticated envelope (fail closed)."""


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def _x(a, B) -> bytes:
    """x-only ECDH: the 32-byte x coordinate of a*B."""
    return secp.xbytes(secp.mul(a, B))


def conversation_key(priv: int, pub_x: bytes) -> bytes:
    """Strict keys, as the official invalid.get_conversation_key vectors require:
    a scalar of 0 or >= N and a non-curve public key both raise."""
    if not 0 < priv < secp.N:
        raise Nip44Error("secret key must be in 1..N-1")
    if len(pub_x) != 32:
        raise Nip44Error("public key must be the 32-byte x coordinate")
    B = secp.lift_x(int.from_bytes(pub_x, "big"))
    if B is None:
        raise Nip44Error("public key is not on the curve")
    return hkdf_extract(b"nip44-v2", _x(priv, B))


def message_keys(conv: bytes, nonce: bytes) -> tuple:
    if len(conv) != 32 or len(nonce) != 32:
        raise Nip44Error("conversation key and nonce must be 32 bytes")
    mk = hkdf_expand(conv, nonce, 76)
    return mk[0:32], mk[32:44], mk[44:76]


def padded_len(n: int) -> int:
    """NIP-44 v2 padding size of the message region (paulmillr/nip44
    nip44.vectors.json, `valid.calc_padded_len`):

        nextPow2 = smallest power of two >= n
        chunk   = max(32, nextPow2 / 8)
        padded  = ceil(n / chunk) * chunk

    Not a plain power of two: 400 -> 448, 65 -> 96, 16 -> 32."""
    if n < MIN_PLAINTEXT or n > MAX_PLAINTEXT:
        raise Nip44Error("plaintext length out of range")
    next_pow2 = 1 << (n - 1).bit_length()
    chunk = max(32, next_pow2 // 8)
    return -(-n // chunk) * chunk


def pad(msg: bytes) -> bytes:
    """[len u16 BE][msg][zeros]; the region after the prefix is padded_len(n) bytes."""
    n = len(msg)
    prefix = n.to_bytes(2, "big") if n < 65536 else b"\x00\x00" + n.to_bytes(4, "big")
    return prefix + msg + bytes(padded_len(n) - n)


def unpad(padded: bytes) -> bytes:
    if len(padded) < 2:
        raise Nip44Error("bad padding")
    n = int.from_bytes(padded[0:2], "big")
    if n == 0:
        if len(padded) < 6:
            raise Nip44Error("bad padding")
        n = int.from_bytes(padded[2:6], "big")
        prefix = 6
    else:
        prefix = 2
    if n == 0 or len(padded) != prefix + padded_len(n):
        raise Nip44Error("bad padding length")
    return padded[prefix:prefix + n]


def _rotl(v, n):
    return ((v << n) & 0xffffffff) | (v >> (32 - n))


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> list:
    """One ChaCha20 block, RFC 8439 (96-bit nonce, 32-bit counter)."""
    k = struct.unpack("<8I", key)
    n = struct.unpack("<3I", nonce)
    state = (0x61707865, 0x3320646e, 0x79622d32, 0x6b206574) + k + (counter,) + n
    w = list(state)

    def qr(a, b, c, d):
        w[a] = (w[a] + w[b]) & 0xffffffff; w[d] = _rotl(w[d] ^ w[a], 16)
        w[c] = (w[c] + w[d]) & 0xffffffff; w[b] = _rotl(w[b] ^ w[c], 12)
        w[a] = (w[a] + w[b]) & 0xffffffff; w[d] = _rotl(w[d] ^ w[a], 8)
        w[c] = (w[c] + w[d]) & 0xffffffff; w[b] = _rotl(w[b] ^ w[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return [(w[i] + state[i]) & 0xffffffff for i in range(16)]


def _chacha(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """ChaCha20 stream with the counter starting at 0 (NIP-44 v2 / noble chacha20)."""
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = struct.pack("<16I", *_chacha20_block(key, i // 64, nonce))
        out += bytes(b ^ k for b, k in zip(data[i:i + 64], ks))
    return bytes(out)


def encrypt(plaintext: bytes, conv: bytes, nonce: bytes = None) -> str:
    nonce = nonce or os.urandom(32)
    ck, cn, mk = message_keys(conv, nonce)
    ct = _chacha(ck, cn, pad(plaintext))
    mac = hmac.new(mk, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(bytes([VERSION]) + nonce + ct + mac).decode("ascii")


def decrypt(payload: str, conv: bytes) -> bytes:
    if payload.startswith("#"):
        raise Nip44Error("version not supported")
    if len(payload) < 132:
        raise Nip44Error("payload too short")
    try:
        raw = base64.b64decode(payload, validate=True)
    except Exception:
        raise Nip44Error("bad base64") from None
    if len(raw) < 99 or raw[0] != VERSION:
        raise Nip44Error("version not supported")
    nonce, ct, mac = raw[1:33], raw[33:-32], raw[-32:]
    ck, cn, mk = message_keys(conv, nonce)
    if not hmac.compare_digest(mac, hmac.new(mk, nonce + ct, hashlib.sha256).digest()):
        raise Nip44Error("MAC mismatch")
    return unpad(_chacha(ck, cn, ct))

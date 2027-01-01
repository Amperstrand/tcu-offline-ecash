"""Pure-Python secp256k1 arithmetic for the tcu-offline-ecash research prototype.

NOT constant-time. Synthetic test vectors only; never for real value.

Curves, encodings and hashes follow what the reference implementations do, so
that proofs minted by Nutshell (cashubtc/nutshell, MIT) verify here:

  hash-to-curve   NUT-00:  Y = lift_x(SHA256("Secp256k1_HashToCurve_Cashu_" || msg
                                 || ctr_le32)), ctr from 0, even y
  blind signature NUT-02 (pre-v3):  B' = Y + r*G ; C' = a*B' ; C = C' - r*A
  DLEQ            legacy NUT-12:     e = SHA256(hex(R1)||hex(R2)||hex(A)||hex(C'))
                                     R1 = s*G - e*A ; R2 = s*B' - e*C'
                                     (uncompressed 65-byte SEC1, lowercase hex)
  Carol's check   the receiver knows (secret, r, C, e, s, A), rebuilds B' and C'.

The prototype REJECTS v3 (BLS) keysets: their pairing check is not implemented
here, and "reject unsupported proof types" is an acceptance criterion.
"""
import hashlib

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
H2C_DOMAIN = b"Secp256k1_HashToCurve_Cashu_"


class CurveError(ValueError):
    """Malformed point, scalar or encoding (fail closed)."""


def is_on_curve(pt) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < P and 0 <= y < P):
        return False
    return (y * y - x * x * x - 7) % P == 0


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = 3 * x1 * x1 * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def neg(p):
    return None if p is None else (p[0], (P - p[1]) % P)


def sub(p, q):
    return add(p, neg(q))


def mul(k: int, p):
    """Scalar multiplication. k is reduced mod N; a result of infinity raises
    (a zero point is never a valid key, signature or witness here)."""
    if p is None:
        raise CurveError("multiplying the point at infinity")
    k %= N
    r = None
    a = p
    while k:
        if k & 1:
            r = add(r, a)
        a = add(a, a)
        k >>= 1
    if r is None:
        raise CurveError("scalar multiplication produced infinity")
    return r


def compress(p) -> bytes:
    return bytes([2 + (p[1] & 1)]) + p[0].to_bytes(32, "big")


def uncompressed(p) -> bytes:
    return b"\x04" + p[0].to_bytes(32, "big") + p[1].to_bytes(32, "big")


def xbytes(p) -> bytes:
    return p[0].to_bytes(32, "big")


def lift_x(x: int):
    """BIP-340 lift_x: the even-y point with the given x, or None."""
    if not 0 <= x < P:
        return None
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        return None
    return (x, y if y % 2 == 0 else P - y)


def from_bytes(b: bytes):
    """Parse a SEC1 public key (33-byte compressed or 65-byte uncompressed)."""
    if len(b) == 33 and b[0] in (2, 3):
        x = int.from_bytes(b[1:], "big")
        pt = lift_x(x)
        if pt is None:
            raise CurveError("not on curve")
        if (pt[1] & 1) != (b[0] & 1):
            pt = (pt[0], P - pt[1])
        return pt
    if len(b) == 65 and b[0] == 4:
        x = int.from_bytes(b[1:33], "big")
        y = int.from_bytes(b[33:], "big")
        if not is_on_curve((x, y)):
            raise CurveError("not on curve")
        return (x, y)
    raise CurveError("bad public key encoding")


def from_hex(s: str):
    try:
        return from_bytes(bytes.fromhex(s))
    except ValueError as e:
        raise CurveError(f"bad public key hex: {e}") from None


def scalar_from_bytes(b: bytes) -> int:
    """A scalar exactly as the reference libraries encode it: 32 bytes big
    endian, reduced mod N (PrivateKey(bytes) in coincurve reduces)."""
    if len(b) != 32:
        raise CurveError("scalar must be 32 bytes")
    return int.from_bytes(b, "big") % N


def scalar_from_hex(s: str) -> int:
    try:
        raw = bytes.fromhex(s)
    except ValueError:
        raise CurveError("bad scalar hex") from None
    return scalar_from_bytes(raw)


def hash_to_curve(message: bytes):
    msg_to_hash = hashlib.sha256(H2C_DOMAIN + message).digest()
    for counter in range(2 ** 16):
        h = hashlib.sha256(msg_to_hash + counter.to_bytes(4, "little")).digest()
        pt = lift_x(int.from_bytes(h, "big"))
        if pt is not None:
            return pt
    raise CurveError("hash_to_curve: no point found (probability 2^-65536)")


def hash_e(*points) -> bytes:
    e_ = "".join(uncompressed(p).hex() for p in points)
    return hashlib.sha256(e_.encode("utf-8")).digest()


def dleq_verify(B_, C_, e: int, s: int, A) -> bool:
    """legacy NUT-12, the receiving side's equation (alice_verify_dleq)."""
    try:
        R1 = sub(mul(s, G), mul(e, A))
        R2 = sub(mul(s, B_), mul(e, C_))
    except CurveError:
        return False
    return e == int.from_bytes(hash_e(R1, R2, A, C_), "big")


def carol_verify_dleq(secret: str, r: int, C, e: int, s: int, A) -> bool:
    """What a receiver who did not blind the message can check (NUT-12)."""
    try:
        Y = hash_to_curve(secret.encode("utf-8"))
        B_ = add(Y, mul(r, G))
        C_ = add(C, mul(r, A))
    except CurveError:
        return False
    return dleq_verify(B_, C_, e, s, A)


def verify_mint_signature(secret: str, r: int, C, e: int, s: int, A) -> bool:
    """The mint signature verifies against cached keys -- pre-v3 keysets only.

    A receiver cannot compute a*Y (it has A = a*G, not a), so the NUT-00
    equation C == a*Y is checked through legacy NUT-12: the DLEQ shows
    log_G(A) == log_B'(C'), and with C' = C + r*A rebuilt from the proof the
    equation C == a*Y follows algebraically. No DLEQ -> no verification.
    """
    return carol_verify_dleq(secret, r, C, e, s, A)


def y_of(secret: str) -> bytes:
    """Y = hash_to_curve(secret), COMPRESSED SEC1 (33 bytes): the encoding the
    reference mint uses as a proof's identifier (nutshell: PublicKey.serialize())."""
    return compress(hash_to_curve(secret.encode("utf-8")))

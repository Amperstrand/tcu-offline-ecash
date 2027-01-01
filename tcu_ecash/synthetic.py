"""An in-process synthetic Cashu mint for tests that must not depend on a
running Nutshell. Implements exactly the pre-v3 algorithms of NUT-02 / legacy
NUT-12 (random DLEQ nonce). Its proofs are verified by the same receiver code
that verifies Nutshell's; the live-mint cases prove the two agree."""
import secrets

from . import secp

DENOMS = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024]


def _rand():
    return int.from_bytes(secrets.token_bytes(32), "big") % secp.N


def dleq_sign(B_, a: int):
    """Bob's side of legacy NUT-12: returns (C_, e, s) with C_ = a*B'."""
    C_ = secp.mul(a, B_)
    A = secp.mul(a, secp.G)
    p = _rand()
    R1 = secp.mul(p, secp.G)
    R2 = secp.mul(p, B_)
    e = int.from_bytes(secp.hash_e(R1, R2, A, C_), "big")
    s = (p + e * a) % secp.N
    return C_, e, s


class SyntheticMint:
    def __init__(self, url="http://synthetic.invalid", unit="sat", seed_label="synthetic"):
        self.url, self.unit = url, unit
        self.keys = {d: _rand() for d in DENOMS}                      # amount -> private key
        self.keyset = {"id": "0" * 63 + "1", "unit": unit, "active": True, "input_fee_ppk": 0,
                       "keys": {d: secp.mul(a, secp.G) for d, a in self.keys.items()}}
        self.spent = set()
        self.label = seed_label

    def public_keysets(self):
        from . import cashu
        return {self.keyset["id"]: cashu.keyset_to_public(self.keyset)}

    def keysets(self):
        return {self.keyset["id"]: self.keyset}

    def mint(self, amount: int) -> list:
        from . import cashu
        proofs = []
        for d in cashu.split_amount(amount, self.keyset):
            secret = cashu.new_secret()
            out, r, _ = cashu.blind(secret, d, self.keyset["id"])
            C_, e, s = dleq_sign(secp.from_hex(out["B_"]), self.keys[d])
            C = secp.sub(C_, secp.mul(r, self.keyset["keys"][d]))
            proofs.append({"id": self.keyset["id"], "amount": d, "secret": secret,
                           "Y": secp.y_of(secret).hex(), "C": secp.uncompressed(C).hex(),
                           "dleq": {"e": format(e, "064x"), "s": format(s, "064x"), "r": format(r, "064x")}})
        return proofs

    def spend(self, proofs) -> bool:
        """True iff every proof is valid and unspent; marks them spent (all-or-nothing).
        The mint knows `a`, so it checks C == a*Y directly (NUT-00) -- an
        independent cross-check of the receiver's DLEQ-based verification."""
        ys = [secp.y_of(p["secret"]) for p in proofs]
        if len({y for y in ys}) != len(ys) or any(y in self.spent for y in ys):
            return False
        for p in proofs:
            try:
                a = self.keys[p["amount"]]
                Y = secp.hash_to_curve(p["secret"].encode("utf-8"))
                if secp.uncompressed(secp.from_hex(p["C"])) != secp.uncompressed(secp.mul(a, Y)):
                    return False
            except (KeyError, secp.CurveError, TypeError):
                return False
        self.spent.update(ys)
        return True

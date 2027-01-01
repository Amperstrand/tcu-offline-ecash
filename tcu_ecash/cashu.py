"""Cashu proofs: wallet-side blinding, a minimal Nutshell v1 mint client, and
the receiver's cryptographic checks (mint signature via legacy NUT-12 DLEQ).

Everything here is derived from the NUT texts and the wire format of the
reference mint (cashubtc/nutshell 0.22.1, MIT); no application code is copied.
The receiver's checks need NO network: they take a cached keyset.
"""
import json
import secrets
import urllib.error
import urllib.request

from . import secp


class MintError(Exception):
    def __init__(self, status, detail):
        super().__init__(f"mint {status}: {detail}")
        self.status, self.detail = status, detail


class UnsupportedProof(ValueError):
    """A proof type this prototype cannot verify (v3/BLS, missing DLEQ...)."""


# ---------------------------------------------------------------- keysets
def _amounts(keys: dict) -> dict:
    """NUT-02 key amount strings: decimal in current mints (nutshell 0.22:
    "1","2",...,"16"), hex in older ones (0.20: "10" meant 16). Detect: every
    parsed value must be a positive power of two."""
    for base in (10, 16):
        try:
            parsed = {int(k, base): secp.from_hex(v) for k, v in keys.items()}
        except (ValueError, secp.CurveError):
            continue
        if parsed and all(a > 0 and a & (a - 1) == 0 for a in parsed):
            return parsed
    raise UnsupportedProof("keyset amounts are neither decimal nor hex powers of two")


def parse_keysets(doc: dict) -> dict:
    """`GET /v1/keys` / `GET /v1/keys/{id}` body -> {keyset_id: keyset}.
    Only pre-v3 secp256k1 keysets are understood; anything else is reported
    as unsupported rather than guessed at."""
    out = {}
    for ks in doc.get("keysets", []):
        try:
            keys = _amounts(ks["keys"])
        except (KeyError, ValueError, secp.CurveError, UnsupportedProof) as e:
            raise UnsupportedProof(f"keyset {ks.get('id')}: not a pre-v3 secp256k1 keyset ({e})") from None
        out[ks["id"]] = {"id": ks["id"], "unit": ks.get("unit"), "keys": keys,
                         "active": ks.get("active"),
                         "input_fee_ppk": ks.get("input_fee_ppk", 0)}
    return out


def keyset_to_public(ks: dict) -> dict:
    return {"id": ks["id"], "unit": ks["unit"], "active": ks.get("active", True),
            "input_fee_ppk": ks.get("input_fee_ppk", 0),
            "keys": {str(a): secp.uncompressed(A).hex() for a, A in ks["keys"].items()}}


def keyset_from_public(doc: dict) -> dict:
    return {"id": doc["id"], "unit": doc["unit"], "active": doc.get("active", True),
            "input_fee_ppk": doc.get("input_fee_ppk", 0),
            "keys": {int(a): secp.from_hex(pk) for a, pk in doc["keys"].items()}}


# ---------------------------------------------------------------- wallet side
def new_secret() -> str:
    return "tcu-offline-ecash05:" + secrets.token_hex(32)


def blind(secret: str, amount: int, keyset_id: str) -> tuple:
    """NUT-02 pre-v3 step 1. Returns (output wire dict, r, Y)."""
    r = int.from_bytes(secrets.token_bytes(32), "big") % secp.N
    Y = secp.hash_to_curve(secret.encode("utf-8"))
    B_ = secp.add(Y, secp.mul(r, secp.G))
    return {"id": keyset_id, "amount": amount, "B_": secp.compress(B_).hex()}, r, Y


def split_amount(amount: int, keyset: dict):
    """Exact denomination split of `amount` with the keyset's powers of two (largest first)."""
    rest, out = amount, []
    for d in sorted(keyset["keys"], reverse=True):
        if d <= rest:
            rest -= d
            out.append(d)
    if rest:
        raise ValueError(f"cannot split {amount} with denominations {sorted(keyset['keys'])}")
    return out


# ---------------------------------------------------------------- mint client
class MintClient:
    """Only the online side (payer top-up, receiver settlement) ever uses this.
    An offline verifier must not hold one: see verifier.Receiver."""

    def __init__(self, url: str, timeout: float = 10):
        self.url, self.timeout = url.rstrip("/"), timeout

    def _call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as e:
            raise MintError(e.code, e.read().decode("utf-8", "replace")[:300]) from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise MintError(0, f"unreachable: {e}") from None

    def info(self):
        return self._call("GET", "/v1/info")

    def keysets(self):
        return self._call("GET", "/v1/keysets")

    def keys(self, keyset_id=None):
        return parse_keysets(self._call("GET", f"/v1/keys/{keyset_id}" if keyset_id else "/v1/keys"))

    def mint_quote(self, amount: int, unit="sat"):
        return self._call("POST", "/v1/mint/quote/bolt11", {"amount": amount, "unit": unit})

    def quote_state(self, quote_id):
        return self._call("GET", f"/v1/mint/quote/bolt11/{quote_id}")

    def mint(self, quote_id, outputs):
        # nutshell 0.22.x: POST /v1/mint/bolt11 (0.20.x used /v1/mint/{quote})
        doc = self._call("POST", "/v1/mint/bolt11", {"quote": quote_id, "outputs": outputs})
        return doc["signatures"]

    def swap(self, proofs, outputs):
        doc = self._call("POST", "/v1/swap", {"inputs": spendable(proofs), "outputs": outputs})
        return doc["signatures"]

    def melt_quote(self, payment_request, unit="sat"):
        return self._call("POST", "/v1/melt/quote/bolt11", {"unit": unit, "request": payment_request})

    def melt(self, proofs, quote_id):
        return self._call("POST", "/v1/melt/bolt11", {"quote": quote_id, "inputs": spendable(proofs)})

    def proof_states(self, proofs):
        """NUT-07 via /v1/checkstate (nutshell 0.22.x: two boolean lists)."""
        ys = [secp.y_of(p["secret"]).hex() for p in proofs]
        doc = self._call("POST", "/v1/checkstate", {"Ys": ys})
        states = doc.get("states", [])
        if isinstance(states, list):                        # nutshell 0.22.x: [{"Y": ..., "state": "UNSPENT", ...}]
            return {x["Y"]: x["state"] for x in states}
        return states


def spendable(proofs):
    """The fields the mint reads from a proof (NUT-01/00); DLEQ and evidence stay with the receiver."""
    return [{"id": p["id"], "amount": p["amount"], "secret": p["secret"], "C": p["C"]}
            for p in proofs]


def mint_online(client: MintClient, amount: int, unit="sat") -> tuple:
    """Top up `amount` with the real mint: quote -> mint -> unblind.
    Returns (proofs, keyset). Each proof carries its NUT-12 DLEQ and r."""
    ks = next(k for k in client.keys().values() if k["active"] and k["unit"] == unit)
    quote_id = client.mint_quote(amount, unit)["quote"]
    outs, keep = [], []
    for d in split_amount(amount, ks):
        secret = new_secret()
        out, r, _ = blind(secret, d, ks["id"])
        outs.append(out)
        keep.append((secret, r, d))
    sigs = client.mint(quote_id, outs)
    proofs = []
    for (secret, r, d), sig in zip(keep, sigs):
        dleq = sig.get("dleq")
        if not dleq or "e" not in dleq or "s" not in dleq:
            raise UnsupportedProof(f"mint returned no NUT-12 DLEQ (keyset {ks['id']}); v3 keysets are not supported")
        C = secp.sub(secp.from_hex(sig["C_"]), secp.mul(r, ks["keys"][d]))
        proofs.append({"id": ks["id"], "amount": d, "secret": secret,
                       "Y": secp.y_of(secret).hex(), "C": secp.compress(C).hex(),
                       "dleq": {"e": dleq["e"], "s": dleq["s"], "r": format(r, "064x")}})
    return proofs, ks


# ---------------------------------------------------------------- receiver side
def check_proof(proof: dict, keysets: dict, mint_url: str, unit: str):
    """Offline crypto check of one proof against cached keysets.
    Returns (ok, reason, info). Never touches the network."""
    if not isinstance(proof, dict):
        return False, "proof is not an object", None
    kid = proof.get("id")
    ks = keysets.get(kid)
    if ks is None:
        return False, "proof keyset is not in the cached keysets", None
    if ks.get("unit") != unit:
        return False, "keyset unit differs from the request unit", None
    amt = proof.get("amount")
    if not isinstance(amt, int) or isinstance(amt, bool) or amt <= 0 or amt not in ks["keys"]:
        return False, "amount not in keyset", None
    secret = proof.get("secret")
    if not isinstance(secret, str) or not secret:
        return False, "missing secret", None
    try:
        C = secp.from_hex(proof.get("C", ""))
        if "Y" in proof and secp.from_hex(proof["Y"]) != secp.hash_to_curve(secret.encode("utf-8")):
            return False, "Y does not match hash_to_curve(secret)", None
        if proof.get("witness"):
            return False, "not a plain bearer proof (witness present)", None
        d = proof.get("dleq")
        if not isinstance(d, dict) or not all(k in d for k in ("e", "s", "r")):
            raise UnsupportedProof("no NUT-12 DLEQ: v3 / other proof types are not supported by this verifier")
        e, s, r = secp.scalar_from_hex(d["e"]), secp.scalar_from_hex(d["s"]), secp.scalar_from_hex(d["r"])
        A = ks["keys"][amt]
    except (UnsupportedProof, secp.CurveError, ValueError, TypeError) as ex:
        return False, f"crypto: {ex}", None
    if not secp.verify_mint_signature(secret, r, C, e, s, A):
        return False, "mint signature / NUT-12 DLEQ does not verify against cached keys", None
    return True, "ok", {"Y": secp.y_of(secret).hex(), "amount": amt, "keyset": kid}

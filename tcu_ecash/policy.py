"""Signed trust policy (Ed25519, synthetic keys in tests), device enrollment
records and mint key caches. The receiver pins ONE signing public key and
trusts nothing that is not signed under it."""
import base64
import hashlib
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import nutxx, secp
from .evidence import FMT, b64, unb64
from .tpm.device import PCR_SELECTION


class PolicyError(ValueError):
    pass


def new_key():
    return ed25519.Ed25519PrivateKey.generate()


def key_public_b64(key) -> str:
    return b64(key.public_key().public_bytes_raw())


def sign(policy: dict, key) -> dict:
    return {"policy": policy, "sig": b64(key.sign(nutxx.canonical(policy)))}


def open_signed(signed: dict, signer_pub_b64: str) -> dict:
    """Signature first, then shape. Raises PolicyError."""
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(unb64(signer_pub_b64))
        pub.verify(unb64(signed["sig"]), nutxx.canonical(signed["policy"]))
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise PolicyError("policy signature is invalid") from None
    p = signed["policy"]
    for k in ("id", "version", "expires_at", "formats", "devices", "mints", "limits"):
        if k not in p:
            raise PolicyError(f"policy lacks {k}")
    return p


def staleness(policy: dict, now: float):
    """None if the policy may be used now, else the reason."""
    exp = policy.get("expires_at")
    if not exp or float(exp) <= now:
        return f"policy {policy['id']} expired at {exp} (now {now:.0f})"
    if policy.get("min_version") and policy["version"] < policy["min_version"]:
        return "policy version is below the enforced minimum"
    return None


def device_record(enrollment: dict, pcrs: dict) -> dict:
    """Enrollment = what a verifier pins: AK public + name, NV templates, and
    the PCR values of the approved boot state / wallet runtime."""
    ak_name = enrollment["ak_name"]
    dev = hashlib.sha256(bytes.fromhex(ak_name)).hexdigest()[:16]
    return {"dev": dev, "ak_pub": enrollment["ak_pub"], "ak_name": ak_name, "ak_qname": enrollment["ak_qname"],
            "counter": enrollment["counter"], "state": enrollment["state"],
            "pcr_reference": {str(i): pcrs[i] for i in PCR_SELECTION}}


def mint_entry(url: str, keysets_public: dict) -> dict:
    return {"url": url, "keysets": list(keysets_public.values())}


def keysets_for_mints(policy: dict, urls) -> dict:
    """Cached mint keys for the mints a request names (offline)."""
    out = {}
    for m in policy["mints"]:
        if m["url"] in urls:
            for ks in m["keysets"]:
                out[ks["id"]] = {"id": ks["id"], "unit": ks["unit"], "active": ks.get("active", True),
                                 "input_fee_ppk": ks.get("input_fee_ppk", 0),
                                 "keys": {int(a, 16): secp.from_hex(pk) for a, pk in ks["keys"].items()}}
    return out


def example_policy(policy_id, expires_at, devices, mints, now):
    return {"id": policy_id, "version": 1, "issued_at": now, "expires_at": expires_at,
            "formats": [{"f": FMT, "pcr_alg": "sha256", "pcr_selection": list(PCR_SELECTION), "allow_unanchored": False}],
            "devices": devices, "mints": mints,
            "limits": {"max_per_payment_sat": 1023, "max_pending_sat": 5000},
            "revoked_devices": []}

# Vendored verbatim from Amperstrand/uefi-spike harness/attest_parser.py @ a22a5307065d9f8ec117821702fb94a6bef4ac9f
# (same owner; MIT-licensed here so others can build on it). Do not edit here except
# through an explicit 'LOCAL CHANGE' note; the independent re-marshaler is the point.
# Original docstring follows.
"""Pure-stdlib TPM2B_ATTEST / TPMS_ATTEST parser + the clock-info ledger.

Why (research 2026-11-21 sections 3+7): Keylime's verifier checks clock
monotonicity AFTER checkquote — resetCount/restartCount must never decrease,
safe must be 1, and the clock must strictly increase between quotes with no
reset — catching TPM replacement/clear that a fresh nonce alone does not.
And systemd's report-sign test verifies with an INDEPENDENT re-marshaler:
never let the producer's tool be the only consumer. This module is our
independent parse: stdlib only, no tpm2-tools, pinned against the committed
golden guest quote (evidence/attest/quote.msg).

Wire format (TPM2 Part 2, big-endian):

  TPM2B_ATTEST  = u16 size || TPMS_ATTEST
  TPMS_ATTEST   = magic u32 (0xFF544347) || type u16 (quote 0x8018)
                  || qualifiedSigner TPM2B_NAME || extraData TPM2B_DATA
                  || clockInfo{clock u64, resetCount u32, restartCount u32,
                               safe u8}
                  || firmwareVersion u64
                  || attested{pcrSelect TPML_PCR_SELECTION,
                              pcrDigest TPM2B_DIGEST}
"""
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path

TPM_GENERATED = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ST_ATTEST_CERTIFY = 0x8017


class AttestError(ValueError):
    pass


@dataclass
class QuoteAttest:
    magic: int
    type: int
    qualified_signer: bytes
    extra_data: bytes            # the nonce (qualifying data)
    clock: int
    reset_count: int
    restart_count: int
    safe: int
    firmware_version: int
    pcr_selections: list = field(default_factory=list)  # [(hash_alg_id, [pcr idx])]
    pcr_digest: bytes = bytes()
    attested_name: bytes = bytes()      # CERTIFY: TPM2B_NAME of the object
    attested_qualified_name: bytes = bytes()
    consumed: int = 0            # bytes consumed (== len(data) on clean parse)

    @property
    def is_quote(self):
        return self.type == TPM_ST_ATTEST_QUOTE

    @property
    def is_certify(self):
        return self.type == TPM_ST_ATTEST_CERTIFY

    @property
    def nonce_hex(self):
        return self.extra_data.hex()


def tpm2_object_name(pub_tss: bytes) -> str:
    """TPM name of an object from its TSS TPM2B_PUBLIC blob (u16 size +
    TPMT_PUBLIC): name = nameAlg(u16 BE) || H(TPMT_PUBLIC bytes). Used to
    check that a CERTIFY attestation really names the exported public."""
    import hashlib as _h
    if len(pub_tss) < 6:
        raise AttestError("public blob too short")
    (size,) = struct.unpack_from(">H", pub_tss, 0)
    body = pub_tss[2:2 + size]
    if len(body) != size:
        raise AttestError("public blob size mismatch")
    _typ, name_alg = struct.unpack_from(">HH", body, 0)
    if name_alg == 0x000B:
        digest = _h.sha256(body).digest()
    elif name_alg == 0x0004:
        digest = _h.sha1(body).digest()
    else:
        raise AttestError(f"unsupported nameAlg 0x{name_alg:04x}")
    return f"{name_alg:04x}{digest.hex()}"


def verify_ak_signature(ak_pub_tss: bytes, message: bytes, sig_tss: bytes) -> bool:
    """Independent (no tpm2-tools, no TPM) verification of an AK signature
    over a TPMS_ATTEST message: parse the RSA public out of the TSS
    TPM2B_PUBLIC, the TPMT_SIGNATURE out of the TSS signature blob, and
    verify RSASSA-PKCS1v15 / ECDSA with the `cryptography` library — the
    systemd report-sign cross-implementation pattern (never let the
    producer's tool be the only consumer)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    # --- TPMT_PUBLIC -> key
    (sz,) = struct.unpack_from(">H", ak_pub_tss, 0)
    b = ak_pub_tss[2:2 + sz]
    off = 0
    typ, name_alg = struct.unpack_from(">HH", b, off); off += 4
    off += 4                                  # objectAttributes
    (plen,) = struct.unpack_from(">H", b, off); off += 2 + plen   # authPolicy
    # parameters: symmetric TPMT_SYM_DEF (alg u16 [+keybits u16 + mode u16]),
    # scheme u16 [+ hash u16], then per-type params
    (sym,) = struct.unpack_from(">H", b, off); off += 2
    if sym != 0x0010:                          # non-NULL symmetric
        off += 4
    (scheme,) = struct.unpack_from(">H", b, off); off += 2
    if scheme != 0x0010:
        off += 2                               # scheme hash alg
    if typ == 0x0001:                          # RSA
        keybits, exp = struct.unpack_from(">HI", b, off); off += 6
        (mlen,) = struct.unpack_from(">H", b, off); off += 2
        modulus = int.from_bytes(b[off:off + mlen], "big")
        key = rsa.RSAPublicNumbers(exp or 65537, modulus).public_key()
    elif typ == 0x0023:                        # ECC
        off += 4                               # curveID + kdf
        (xlen,) = struct.unpack_from(">H", b, off); off += 2
        x = int.from_bytes(b[off:off + xlen], "big"); off += xlen
        (ylen,) = struct.unpack_from(">H", b, off); off += 2
        y = int.from_bytes(b[off:off + ylen], "big")
        curves = {0x0003: ec.SECP256R1, 0x0004: ec.SECP384R1, 0x0005: ec.SECP521R1}
        key = ec.EllipticCurvePublicNumbers(x, y, curves[name_alg and 0x0003 or 0x0003]()).public_key()
    else:
        raise AttestError(f"unsupported key type 0x{typ:04x}")

    # --- TPMT_SIGNATURE (tpm2-tools writes it BARE: sigAlg u16, hashAlg u16,
    # then the signature as TPM2B(s))
    salg, halg = struct.unpack_from(">HH", sig_tss, 0)
    hmap = {0x0004: hashes.SHA1, 0x000B: hashes.SHA256,
            0x000C: hashes.SHA384, 0x000D: hashes.SHA512}
    h = hmap[halg]()
    try:
        if salg in (0x0014, 0x0016):           # RSASSA / RSAPSS
            (slen,) = struct.unpack_from(">H", sig_tss, 4)
            sig = sig_tss[6:6 + slen]
            pad = (padding.PKCS1v15() if salg == 0x0014 else
                   padding.PSS(mgf=padding.MGF1(h), salt_length=padding.PSS.AUTO))
            key.verify(sig, message, pad, h)
        elif salg == 0x0018:                   # ECDSA
            (rl,) = struct.unpack_from(">H", sig_tss, 4)
            r = int.from_bytes(sig_tss[6:6 + rl], "big")
            o = 6 + rl
            (sl,) = struct.unpack_from(">H", sig_tss, o)
            sig = int.from_bytes(sig_tss[o + 2:o + 2 + sl], "big")
            key.verify(encode_dss_signature(r, sig), message, ec.ECDSA(h))
        else:
            raise AttestError(f"unsupported sig alg 0x{salg:04x}")
    except (InvalidSignature, ValueError):
        return False
    return True


def _tpm2b(data, off, what):
    if off + 2 > len(data):
        raise AttestError(f"truncated {what} size")
    (n,) = struct.unpack_from(">H", data, off)
    off += 2
    if off + n > len(data):
        raise AttestError(f"truncated {what} body")
    return data[off:off + n], off + n


def parse_quote_msg(data: bytes) -> QuoteAttest:
    """Parse a tpm2_quote -m message. Accepts BOTH shapes seen in the
    wild: tpm2-tools writes the BARE TPMS_ATTEST (magic at offset 0 —
    pinned against our committed golden quote); TSS2-JSON/marshal paths
    wrap it in a TPM2B_ATTEST u16 size. Raises AttestError on malformed
    input; on success consumes EXACTLY len(data) bytes (trailing bytes or
    early EOF are both errors — fail closed on shape)."""
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == TPM_GENERATED:
        body, prefix = data, 0         # bare TPMS_ATTEST
    else:
        try:
            (size,) = struct.unpack_from(">H", data, 0)
        except struct.error:
            raise AttestError("short buffer") from None
        body = data[2:]
        if len(body) != size:
            raise AttestError(f"TPM2B size {size} != body {len(body)}")
        prefix = 2
    off = 0

    def u(fmt, what):
        nonlocal off
        fmt = ">" + fmt
        try:
            (v,) = struct.unpack_from(fmt, body, off)
        except struct.error:
            raise AttestError(f"truncated {what}") from None
        off += struct.calcsize(fmt)
        return v

    magic = u("I", "magic")
    typ = u("H", "type")
    if magic != TPM_GENERATED:
        raise AttestError(f"bad magic 0x{magic:08x} (not TPM_GENERATED)")
    if typ not in (TPM_ST_ATTEST_QUOTE, TPM_ST_ATTEST_CERTIFY):
        raise AttestError(f"attest type 0x{typ:04x} not quote/certify")
    qsigner, off = _tpm2b(body, off, "qualifiedSigner")
    extra, off = _tpm2b(body, off, "extraData")
    clock = u("Q", "clock")
    reset_count = u("I", "resetCount")
    restart_count = u("I", "restartCount")
    safe = u("B", "safe")
    fwver = u("Q", "firmwareVersion")

    attested_name = attested_qname = b""
    if typ == TPM_ST_ATTEST_QUOTE:
        # attested.quote: TPML_PCR_SELECTION + TPM2B_DIGEST
        count = u("I", "pcrSelect.count")
        if count > 16:
            raise AttestError(f"implausible pcrSelect count {count}")
        sels = []
        for _ in range(count):
            halg = u("H", "hashAlg")
            sel_len = u("B", "sizeofSelect")
            if off + sel_len > len(body):
                raise AttestError("truncated pcrSelect bitmap")
            bm = body[off:off + sel_len]
            off += sel_len
            pcrs = [i for i in range(sel_len * 8) if bm[i // 8] >> (i % 8) & 1]
            sels.append((halg, pcrs))
        digest, off = _tpm2b(body, off, "pcrDigest")
    else:
        # attested.certify: TPM2B_NAME name + TPM2B_NAME qualifiedName
        attested_name, off = _tpm2b(body, off, "certify.name")
        attested_qname, off = _tpm2b(body, off, "certify.qualifiedName")
        sels, digest = [], b""
    if off != len(body):
        raise AttestError(f"{len(body) - off} trailing bytes in attest body")

    return QuoteAttest(magic, typ, qsigner, extra, clock, reset_count,
                       restart_count, safe, fwver, sels, digest,
                       consumed=off + prefix,
                       attested_name=attested_name, attested_qualified_name=attested_qname)


class ClockLedger:
    """Per-device last-seen clockInfo + Keylime's check_quote_timing rules
    (keylime/tpm/tpm_main.py): resetCount and restartCount never decrease,
    safe == 1, and with no reset/restart the clock strictly increases.
    First observation is recorded without comparison (safe still checked).
    Persisted as JSON so a verifier survives restarts."""

    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self.devices = {}
        if self.path and self.path.exists():
            self.devices = json.loads(self.path.read_text())

    def _save(self):
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.devices, indent=1, sort_keys=True))

    def check(self, device: str, att: QuoteAttest, record=True):
        """(ok, reason). ok=False records nothing."""
        if att.safe != 1:
            return False, "clock safe flag is disabled"
        prev = self.devices.get(device)
        if prev is None:
            if record:
                self._store(device, att)
            return True, "first observation (recorded)"
        rd = att.reset_count - prev["reset_count"]
        sd = att.restart_count - prev["restart_count"]
        if rd < 0:
            return False, (f"resetCount decreased ({prev['reset_count']} -> "
                           f"{att.reset_count}): TPM replaced or cleared?")
        if sd < 0:
            return False, (f"restartCount decreased ({prev['restart_count']} -> "
                           f"{att.restart_count})")
        if rd == 0 and sd == 0 and att.clock - prev["clock"] <= 0:
            return False, (f"clock did not increase between quotes "
                           f"({prev['clock']} -> {att.clock})")
        if record:
            self._store(device, att)
        return True, (f"ok (clock +{att.clock - prev['clock']}, "
                      f"reset +{rd}, restart +{sd})")

    def _store(self, device, att):
        self.devices[device] = {
            "clock": att.clock, "reset_count": att.reset_count,
            "restart_count": att.restart_count, "safe": att.safe,
        }
        self._save()

"""NV_Certify attestation parsing (TPM2_ST_ATTEST_NV), reusing the vendored
uefi-spike parser's primitives. Independent of tpm2-tools: the verifier never
runs the producer's tools.

Wire layout (read off the bytes swtpm 0.10.2 produced, TPM2 Part 2):
  TPMS_ATTEST header as in attest_parser (magic, type=0x8014, qualifiedSigner,
  extraData, clockInfo, firmwareVersion) followed by TPMS_NV_CERTIFY_INFO:
      TPM2B_NAME indexName || UINT16 offset || UINT16 nvSize || BYTE digest[nvSize]
  (NO attributes field, and the digest is BARE -- no TPM2B prefix; pinned
  against the bytes swtpm 0.10.2 produces).
"""
import struct

from . import attest_parser as ap

TPM_ST_ATTEST_NV = 0x8014


class NvCertify:
    def __init__(self, att, index_name, offset, nv_size, digest):
        self.att, self.index_name, self.offset, self.nv_size, self.digest = att, index_name, offset, nv_size, digest

    @property
    def value(self) -> bytes:
        return self.digest

    def value_int(self) -> int:
        return int.from_bytes(self.digest, "big")


def parse_nv_certify_msg(data: bytes) -> NvCertify:
    """Parse a tpm2_nvcertify attestation. Bare TPMS_ATTEST or TPM2B-wrapped;
    exact consumption required (fail closed on shape)."""
    if len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] == ap.TPM_GENERATED:
        body, prefix = data, 0
    else:
        try:
            (size,) = struct.unpack_from(">H", data, 0)
        except struct.error:
            raise ap.AttestError("short buffer") from None
        body = data[2:]
        if len(body) != size:
            raise ap.AttestError(f"TPM2B size {size} != body {len(body)}")
        prefix = 2
    off = 0

    def u(fmt, what):
        nonlocal off
        (v,) = struct.unpack_from(">" + fmt, body, off)
        off += struct.calcsize(fmt)
        return v

    try:
        magic, typ = u("I", "magic"), u("H", "type")
        if magic != ap.TPM_GENERATED:
            raise ap.AttestError(f"bad magic 0x{magic:08x} (not TPM_GENERATED)")
        if typ != TPM_ST_ATTEST_NV:
            raise ap.AttestError(f"attest type 0x{typ:04x} is not NV certify (0x8014)")
        signer, off = ap._tpm2b(body, off, "qualifiedSigner")
        extra, off = ap._tpm2b(body, off, "extraData")
        clock, reset, restart, safe, fw = u("Q", "clock"), u("I", "resetCount"), u("I", "restartCount"), u("B", "safe"), u("Q", "firmwareVersion")
        name, off = ap._tpm2b(body, off, "indexName")
        offset, nv_size = u("H", "offset"), u("H", "nvSize")
        if nv_size > len(body) - off:
            raise ap.AttestError("truncated NV digest")
        digest = body[off:off + nv_size]
        off += nv_size
    except struct.error:
        raise ap.AttestError("truncated NV attestation") from None
    if off != len(body):
        raise ap.AttestError(f"{len(body) - off} trailing bytes in attest body")
    if offset != 0 or len(digest) != nv_size:
        raise ap.AttestError("NV certify does not cover the whole index")
    att = ap.QuoteAttest(magic, typ, signer, extra, clock, reset, restart, safe, fw, consumed=off + prefix)
    return NvCertify(att, name, offset, nv_size, digest)


def parse_quote(data: bytes) -> ap.QuoteAttest:
    att = ap.parse_quote_msg(data)
    if not att.is_quote:
        raise ap.AttestError("not a quote")
    return att


def pcr_digest(values: dict, selection) -> bytes:
    """SHA-256 over the concatenated PCR values, ascending index (TPM2_Quote)."""
    import hashlib
    h = hashlib.sha256()
    for i in sorted(selection):
        h.update(bytes.fromhex(values[i]))
    return h.digest()

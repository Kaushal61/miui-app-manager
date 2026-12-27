#!/usr/bin/env python3
"""Pack AndroidManifest.xml + classes.dex with max deflate and zero padding,
then sign using unpadded APK Signature Scheme v2 (EC P-256 / SHA-256).

Standard apksigner pads the ZIP to a 4096-byte boundary and inserts a
VERITY_PADDING_BLOCK_ID (0x42726577) filling the signing block to 4096 bytes.
For a ~1.6 KB APK that adds ~5.8 KB of pure zero padding.
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871A
SIG_ALG_ECDSA_WITH_SHA256 = 0x0201
CHUNK_SIZE = 1048576  # 1 MiB


def lp(data: bytes) -> bytes:
    """uint32 little-endian length prefix."""
    return struct.pack("<I", len(data)) + data


def build_clean_zip(entries: list[tuple[bytes, bytes]]) -> tuple[bytes, bytes, bytes]:
    local_parts: list[bytes] = []
    cd_parts: list[bytes] = []
    offset = 0
    for name, raw in entries:
        comp = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
        cdata = comp.compress(raw) + comp.flush()
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        # No extra fields, zero timestamps for smallest size and determinism.
        lfh = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, 8, 0, 0, crc, len(cdata), len(raw), len(name), 0,
        )
        local_parts.append(lfh + name + cdata)
        cdh = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0, 8, 0, 0, crc, len(cdata), len(raw), len(name),
            0, 0, 0, 0, 0, offset,
        )
        cd_parts.append(cdh + name)
        offset += len(lfh) + len(name) + len(cdata)
    sec1 = b"".join(local_parts)
    sec3 = b"".join(cd_parts)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50, 0, 0, len(entries), len(entries), len(sec3), len(sec1), 0,
    )
    return sec1, sec3, eocd


def compute_v2_digest(sec1: bytes, sec3: bytes, sec4: bytes) -> bytes:
    chunk_digests: list[bytes] = []
    for sec in (sec1, sec3, sec4):
        for off in range(0, len(sec), CHUNK_SIZE):
            chunk = sec[off : off + CHUNK_SIZE]
            h = hashlib.sha256()
            h.update(b"\xa5" + struct.pack("<I", len(chunk)))
            h.update(chunk)
            chunk_digests.append(h.digest())
    h = hashlib.sha256()
    h.update(b"\x5a" + struct.pack("<I", len(chunk_digests)))
    for cd in chunk_digests:
        h.update(cd)
    return h.digest()


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit(f"Usage: {sys.argv[0]} <manifest_apk> <classes.dex> <out.apk>")

    manifest_apk, dex_path, out_apk = sys.argv[1], sys.argv[2], sys.argv[3]

    with zipfile.ZipFile(manifest_apk, "r") as z:
        manifest_raw = z.read("AndroidManifest.xml")
    with open(dex_path, "rb") as f:
        dex_raw = f.read()

    # Omit empty resources.arsc since manifest uses only literal strings and @android: refs.
    sec1, sec3, eocd = build_clean_zip([
        (b"AndroidManifest.xml", manifest_raw),
        (b"classes.dex", dex_raw),
    ])

    sig_start = len(sec1)
    sec4_for_digest = bytearray(eocd)
    struct.pack_into("<I", sec4_for_digest, 16, sig_start)
    digest = compute_v2_digest(sec1, sec3, bytes(sec4_for_digest))

    with tempfile.TemporaryDirectory() as td:
        key_pem = os.path.join(td, "key.pem")
        csr_pem = os.path.join(td, "req.csr")
        cert_der = os.path.join(td, "cert.der")
        pub_der = os.path.join(td, "pub.der")
        sd_bin = os.path.join(td, "sd.bin")
        sg_der = os.path.join(td, "sg.der")

        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key_pem],
            check=True,
        )
        subprocess.run(
            ["openssl", "req", "-new", "-key", key_pem, "-subj", "/CN=A", "-out", csr_pem],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        # x509 -req without extfile produces a minimal v1 cert (~279 bytes DER).
        subprocess.run(
            [
                "openssl", "x509", "-req", "-in", csr_pem, "-signkey", key_pem,
                "-days", "10000", "-sha256", "-outform", "DER", "-out", cert_der,
            ],
            check=True,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "ec", "-in", key_pem, "-pubout", "-outform", "DER", "-out", pub_der],
            check=True,
            stderr=subprocess.DEVNULL,
        )

        with open(cert_der, "rb") as f:
            cert_bytes = f.read()
        with open(pub_der, "rb") as f:
            pub_bytes = f.read()

        digests_field = lp(lp(struct.pack("<I", SIG_ALG_ECDSA_WITH_SHA256) + lp(digest)))
        certs_field = lp(lp(cert_bytes))
        attrs_field = lp(b"")
        signed_data = digests_field + certs_field + attrs_field

        with open(sd_bin, "wb") as f:
            f.write(signed_data)
        subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_pem, "-out", sg_der, sd_bin],
            check=True,
        )
        with open(sg_der, "rb") as f:
            sig_bytes = f.read()

    signatures_field = lp(lp(struct.pack("<I", SIG_ALG_ECDSA_WITH_SHA256) + lp(sig_bytes)))
    signer = lp(signed_data) + signatures_field + lp(pub_bytes)
    v2_value = lp(lp(signer))

    pair = struct.pack("<QI", 4 + len(v2_value), APK_SIGNATURE_SCHEME_V2_BLOCK_ID) + v2_value
    block_size = len(pair) + 8 + 16
    sig_block = (
        struct.pack("<Q", block_size)
        + pair
        + struct.pack("<Q", block_size)
        + APK_SIG_BLOCK_MAGIC
    )

    cd_offset = sig_start + len(sig_block)
    final_eocd = bytearray(eocd)
    struct.pack_into("<I", final_eocd, 16, cd_offset)

    apk_bytes = sec1 + sig_block + sec3 + bytes(final_eocd)
    with open(out_apk, "wb") as f:
        f.write(apk_bytes)

    print(
        f"Wrote {out_apk}: {len(apk_bytes)} bytes "
        f"(zip={len(sec1)}, v2_sig={len(sig_block)}, cd={len(sec3)}, eocd={len(final_eocd)})"
    )


if __name__ == "__main__":
    main()

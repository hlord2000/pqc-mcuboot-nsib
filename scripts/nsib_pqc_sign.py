#!/usr/bin/env python3
"""
NSIB (zeroth-stage immutable bootloader) Post-Quantum Cryptography (ML-DSA)
keygen, signing, validation-info appending, tamper-generation, and HEX merging tool.

Uses OpenSSL 3.5+ native FIPS 204 ML-DSA-44 / ML-DSA-65 (no external pip deps).
Produces authentic NSIB `struct fw_validation_info` trailers matching
`nrf/subsys/bootloader/bl_validation/bl_validation.c`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

# NSIB / fw_info constants (from nrf/subsys/fw_info/Kconfig & bl_validation/Kconfig)
FW_INFO_MAGIC_COMMON = 0x281EE6DE
FW_INFO_MAGIC_FIRMWARE_INFO = 0x8FCEBB4C
SB_VALIDATION_INFO_MAGIC = 0x86518483
FW_INFO_HARDWARE_ID_NRF54L = 54
FW_INFO_MAGIC_COMPATIBILITY_ID = 0
SB_VALIDATION_INFO_VERSION = 2

ALG_PARAMS = {
    "ml-dsa-44": {
        "openssl_name": "ML-DSA-44",
        "pk_len": 1312,
        "sig_len": 2420,
        "crypto_id": 4,  # 1=ECDSA-P256, 2=Ed25519, 4=ML-DSA-44, 5=ML-DSA-65
    },
    "ml-dsa-65": {
        "openssl_name": "ML-DSA-65",
        "pk_len": 1952,
        "sig_len": 3309,
        "crypto_id": 5,
    },
}


# ---------------------------------------------------------------------------
# Minimal self-contained Intel HEX reader/writer (zero external deps)
# ---------------------------------------------------------------------------
class SimpleHex:
    def __init__(self) -> None:
        self.mem: dict[int, int] = {}

    @classmethod
    def from_file(cls, path: Path) -> "SimpleHex":
        sh = cls()
        ext_linear = 0
        ext_seg = 0
        with open(path, "r", encoding="ascii") as f:
            for line_no, raw in enumerate(f, 1):
                line = raw.strip()
                if not line:
                    continue
                if not line.startswith(":"):
                    raise ValueError(f"{path}:{line_no}: invalid Intel HEX line")
                rec = bytes.fromhex(line[1:])
                count = rec[0]
                addr16 = (rec[1] << 8) | rec[2]
                rtype = rec[3]
                data = rec[4 : 4 + count]
                if rtype == 0x00:
                    base = ext_linear + ext_seg + addr16
                    for i, b in enumerate(data):
                        sh.mem[base + i] = b
                elif rtype == 0x01:
                    break
                elif rtype == 0x02:
                    ext_seg = ((data[0] << 8) | data[1]) << 4
                elif rtype == 0x04:
                    ext_linear = ((data[0] << 8) | data[1]) << 16
                # Ignore 0x03 / 0x05 start address records
        return sh

    def min_addr(self) -> int:
        return min(self.mem.keys())

    def max_addr(self) -> int:
        return max(self.mem.keys())

    def to_bytes(self, start: int, length: int, pad: int = 0xFF) -> bytes:
        return bytes(self.mem.get(start + i, pad) for i in range(length))

    def put_bytes(self, start: int, data: bytes) -> None:
        for i, b in enumerate(data):
            self.mem[start + i] = b

    def merge(self, other: "SimpleHex") -> None:
        overlap = set(self.mem.keys()) & set(other.mem.keys())
        if overlap:
            raise ValueError(
                f"HEX address overlap at 0x{min(overlap):08x} ({len(overlap)} bytes)"
            )
        self.mem.update(other.mem)

    def write_file(self, path: Path) -> None:
        addrs = sorted(self.mem.keys())
        if not addrs:
            raise ValueError("Cannot write empty HEX")
        lines: list[str] = []
        cur_upper = -1

        def emit_record(addr16: int, rtype: int, data: bytes) -> None:
            rec = bytes([len(data), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rtype]) + data
            csum = (-sum(rec)) & 0xFF
            lines.append(":" + (rec + bytes([csum])).hex().upper())

        i = 0
        n = len(addrs)
        while i < n:
            start = addrs[i]
            upper = (start >> 16) & 0xFFFF
            if upper != cur_upper:
                emit_record(0, 0x04, struct.pack(">H", upper))
                cur_upper = upper
            chunk = bytearray([self.mem[start]])
            j = i + 1
            while (
                j < n
                and len(chunk) < 16
                and addrs[j] == start + len(chunk)
                and ((addrs[j] >> 16) & 0xFFFF) == cur_upper
            ):
                chunk.append(self.mem[addrs[j]])
                j += 1
            emit_record(start & 0xFFFF, 0x00, bytes(chunk))
            i = j

        emit_record(0, 0x01, b"")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="ascii")


# ---------------------------------------------------------------------------
# ASN.1 DER SubjectPublicKeyInfo -> raw ML-DSA public key bytes
# ---------------------------------------------------------------------------
def _read_der_len(buf: bytes, pos: int) -> tuple[int, int]:
    first = buf[pos]
    pos += 1
    if first < 0x80:
        return first, pos
    nbytes = first & 0x7F
    length = int.from_bytes(buf[pos : pos + nbytes], "big")
    return length, pos + nbytes


def extract_raw_pubkey_from_spki_der(der: bytes, expected_len: int) -> bytes:
    """Parse SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }."""
    pos = 0
    if der[pos] != 0x30:
        raise ValueError("Expected SEQUENCE in SPKI DER")
    _, pos = _read_der_len(der, pos + 1)
    # Skip AlgorithmIdentifier SEQUENCE
    if der[pos] != 0x30:
        raise ValueError("Expected AlgorithmIdentifier SEQUENCE")
    alg_len, pos = _read_der_len(der, pos + 1)
    pos += alg_len
    # Read BIT STRING
    if der[pos] != 0x03:
        raise ValueError("Expected BIT STRING in SPKI DER")
    bs_len, pos = _read_der_len(der, pos + 1)
    unused_bits = der[pos]
    if unused_bits != 0:
        raise ValueError(f"Unexpected unused bits in BIT STRING: {unused_bits}")
    raw = der[pos + 1 : pos + bs_len]
    if len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len} raw pubkey bytes, got {len(raw)}")
    return raw


# ---------------------------------------------------------------------------
# OpenSSL 3.5+ FIPS 204 ML-DSA helpers
# ---------------------------------------------------------------------------
def _openssl_cmd() -> tuple[str, dict[str, str]]:
    """Prefer system /usr/bin/openssl (3.5+) without NCS toolchain LD_LIBRARY_PATH."""
    env = dict(os.environ)
    if Path("/usr/bin/openssl").exists():
        env.pop("LD_LIBRARY_PATH", None)
        return "/usr/bin/openssl", env
    return "openssl", env


def openssl_keygen(alg: str, out_priv: Path, out_pub_raw: Path) -> bytes:
    params = ALG_PARAMS[alg]
    ossl, env = _openssl_cmd()
    out_priv.parent.mkdir(parents=True, exist_ok=True)
    out_pub_raw.parent.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(
        [ossl, "genpkey", "-algorithm", params["openssl_name"], "-out", str(out_priv)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        env=env,
    )
    with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as tf:
        pub_der_path = Path(tf.name)
    try:
        subprocess.check_call(
            [
                ossl,
                "pkey",
                "-in",
                str(out_priv),
                "-pubout",
                "-outform",
                "DER",
                "-out",
                str(pub_der_path),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
        )
        raw_pk = extract_raw_pubkey_from_spki_der(pub_der_path.read_bytes(), params["pk_len"])
    finally:
        pub_der_path.unlink(missing_ok=True)
    out_pub_raw.write_bytes(raw_pk)
    return raw_pk


def openssl_sign_raw(alg: str, priv_pem: Path, message: bytes) -> bytes:
    params = ALG_PARAMS[alg]
    ossl, env = _openssl_cmd()
    with tempfile.TemporaryDirectory() as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(message)
        subprocess.check_call(
            [
                ossl,
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_pem),
                "-rawin",
                "-in",
                str(msg_p),
                "-out",
                str(sig_p),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
        )
        sig = sig_p.read_bytes()
    if len(sig) != params["sig_len"]:
        raise RuntimeError(f"Expected {params['sig_len']}B signature, got {len(sig)}B")
    return sig


def write_rot_hash_header(raw_pk: bytes, alg: str, out_header: Path) -> bytes:
    digest = hashlib.sha256(raw_pk).digest()
    out_header.parent.mkdir(parents=True, exist_ok=True)
    hex_bytes = ", ".join(f"0x{b:02x}" for b in digest)
    content = (
        "/* Auto-generated by scripts/nsib_pqc_sign.py -- DO NOT EDIT */\n"
        f"/* Algorithm: {alg.upper()}, Raw Public Key: {len(raw_pk)} bytes */\n"
        f"/* SHA-256(pk): {digest.hex()} */\n"
        "#ifndef NSIB_ROT_PUBKEY_HASH_H__\n"
        "#define NSIB_ROT_PUBKEY_HASH_H__\n\n"
        "#include <stdint.h>\n\n"
        f"#define NSIB_PQC_ROT_KEY_HASH_LEN 32U\n"
        "static const uint8_t nsib_rot_pubkey_hash[NSIB_PQC_ROT_KEY_HASH_LEN] = {\n"
        f"\t{hex_bytes}\n"
        "};\n\n"
        "#endif /* NSIB_ROT_PUBKEY_HASH_H__ */\n"
    )
    out_header.write_text(content, encoding="ascii")
    return digest


# ---------------------------------------------------------------------------
# Locate fw_info inside S0 firmware image
# ---------------------------------------------------------------------------
def parse_fw_info(sh: SimpleHex) -> dict[str, int]:
    base = sh.min_addr()
    img_span = sh.max_addr() - base + 1
    raw = sh.to_bytes(base, img_span, pad=0xFF)
    needle = struct.pack("<II", FW_INFO_MAGIC_COMMON, FW_INFO_MAGIC_FIRMWARE_INFO)
    idx = raw.find(needle)
    if idx < 0:
        raise RuntimeError("Could not locate struct fw_info magic in input HEX")
    # struct fw_info: magic[3] (12B), total_size (4B), size (4B), version (4B),
    #                 address (4B), boot_address (4B), valid (4B)
    magic0, magic1, magic2, total_size, size, version, address, boot_address, valid = (
        struct.unpack_from("<IIIIIIIII", raw, idx)
    )
    return {
        "offset": idx,
        "magic2": magic2,
        "total_size": total_size,
        "size": size,
        "version": version,
        "address": address,
        "boot_address": boot_address,
        "valid": valid,
    }


def build_validation_info(alg: str, boot_address: int, raw_pk: bytes, signature: bytes) -> bytes:
    params = ALG_PARAMS[alg]
    compat_word = (
        (SB_VALIDATION_INFO_VERSION)
        | (FW_INFO_HARDWARE_ID_NRF54L << 8)
        | (params["crypto_id"] << 16)
        | (FW_INFO_MAGIC_COMPATIBILITY_ID << 24)
    )
    header = struct.pack(
        "<IIII",
        FW_INFO_MAGIC_COMMON,
        SB_VALIDATION_INFO_MAGIC,
        compat_word,
        boot_address,
    )
    return header + raw_pk + signature


def cmd_keygen(args: argparse.Namespace) -> int:
    raw_pk = openssl_keygen(args.alg, args.out_priv, args.out_pub)
    digest = hashlib.sha256(raw_pk).digest()
    if args.out_hash_header:
        write_rot_hash_header(raw_pk, args.alg, args.out_hash_header)
    print(f"[nsib_pqc_sign] Generated {args.alg.upper()} keypair:")
    print(f"  private key : {args.out_priv}")
    print(f"  raw pubkey  : {args.out_pub} ({len(raw_pk)} bytes)")
    print(f"  SHA-256(pk) : {digest.hex()}")
    if args.out_hash_header:
        print(f"  RoT header  : {args.out_hash_header}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    params = ALG_PARAMS[args.alg]
    raw_pk = args.pub.read_bytes()
    if len(raw_pk) != params["pk_len"]:
        raise SystemExit(f"Public key length {len(raw_pk)} != expected {params['pk_len']}")

    sh = SimpleHex.from_file(args.in_hex)
    fwi = parse_fw_info(sh)
    fw_addr = fwi["address"]
    fw_size = fwi["size"]
    boot_addr = fwi["boot_address"]

    fw_bytes = sh.to_bytes(fw_addr, fw_size, pad=0xFF)
    sig = openssl_sign_raw(args.alg, args.priv, fw_bytes)
    vinfo = build_validation_info(args.alg, boot_addr, raw_pk, sig)

    # Word-aligned offset right after fw_addr + fw_size (matches bl_validation.c search_distance=4)
    vinfo_addr = (fw_addr + fw_size + 3) & ~3

    signed_hex = SimpleHex()
    signed_hex.mem = dict(sh.mem)
    signed_hex.put_bytes(vinfo_addr, vinfo)
    signed_hex.write_file(args.out_hex)

    print(f"[nsib_pqc_sign] Signed {args.in_hex} with {args.alg.upper()}:")
    print(f"  fw_info.address      = 0x{fw_addr:08x}")
    print(f"  fw_info.boot_address = 0x{boot_addr:08x}")
    print(f"  fw_info.size         = {fw_size} bytes")
    print(f"  fw_info.version      = {fwi['version']}")
    print(f"  fw_validation_info   = 0x{vinfo_addr:08x} ({len(vinfo)} bytes: 16B hdr + {len(raw_pk)}B pk + {len(sig)}B sig)")
    print(f"  output HEX           = {args.out_hex}")

    if args.out_tampered_hex:
        tampered = SimpleHex()
        tampered.mem = dict(signed_hex.mem)
        # Flip 1 bit near the end of the signed firmware payload (well past fw_info at 0x600)
        tamper_addr = fw_addr + fw_size - 16
        orig = tampered.mem.get(tamper_addr, 0xFF)
        tampered.mem[tamper_addr] = orig ^ 0x01
        tampered.write_file(args.out_tampered_hex)
        print(
            f"  tampered HEX         = {args.out_tampered_hex} "
            f"(flipped 1 bit at 0x{tamper_addr:08x}: 0x{orig:02x} -> 0x{tampered.mem[tamper_addr]:02x})"
        )

    if args.out_wrongkey_hex:
        with tempfile.TemporaryDirectory() as td:
            w_priv = Path(td) / "wrong.pem"
            w_pub = Path(td) / "wrong.pub"
            w_raw_pk = openssl_keygen(args.alg, w_priv, w_pub)
            w_sig = openssl_sign_raw(args.alg, w_priv, fw_bytes)
            w_vinfo = build_validation_info(args.alg, boot_addr, w_raw_pk, w_sig)
        wrong = SimpleHex()
        wrong.mem = dict(sh.mem)
        wrong.put_bytes(vinfo_addr, w_vinfo)
        wrong.write_file(args.out_wrongkey_hex)
        print(f"  wrong-key HEX        = {args.out_wrongkey_hex}")

    return 0


def cmd_merge(args: argparse.Namespace) -> int:
    b0 = SimpleHex.from_file(args.b0)
    s0 = SimpleHex.from_file(args.s0)
    b0.merge(s0)
    b0.write_file(args.out)
    print(f"[nsib_pqc_sign] Merged {args.b0} + {args.s0} -> {args.out}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="NSIB PQC (ML-DSA) keygen & signing tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    pk = sub.add_parser("keygen", help="Generate ML-DSA keypair and RoT SHA-256 header")
    pk.add_argument("--alg", choices=list(ALG_PARAMS), default="ml-dsa-44")
    pk.add_argument("--out-priv", type=Path, required=True)
    pk.add_argument("--out-pub", type=Path, required=True)
    pk.add_argument("--out-hash-header", type=Path, default=None)
    pk.set_defaults(func=cmd_keygen)

    ps = sub.add_parser("sign", help="Sign S0 HEX image and append fw_validation_info")
    ps.add_argument("--alg", choices=list(ALG_PARAMS), default="ml-dsa-44")
    ps.add_argument("--priv", type=Path, required=True)
    ps.add_argument("--pub", type=Path, required=True)
    ps.add_argument("--in-hex", type=Path, required=True)
    ps.add_argument("--out-hex", type=Path, required=True)
    ps.add_argument("--out-tampered-hex", type=Path, default=None)
    ps.add_argument("--out-wrongkey-hex", type=Path, default=None)
    ps.set_defaults(func=cmd_sign)

    pm = sub.add_parser("merge", help="Merge B0 and signed S0 HEX files")
    pm.add_argument("--b0", type=Path, required=True)
    pm.add_argument("--s0", type=Path, required=True)
    pm.add_argument("--out", type=Path, required=True)
    pm.set_defaults(func=cmd_merge)

    args = p.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

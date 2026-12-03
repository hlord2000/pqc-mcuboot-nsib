#!/usr/bin/env python3
"""
MCUboot PQC (ML-DSA-44 / ML-DSA-65) image signer, tamper generator, and HEX merger
for nRF54L15 (slot0 @ 0x10000, header-size 0x800, slot-size 0xB2000).
"""

import argparse
import os
import subprocess
import sys
import tempfile
from intelhex import IntelHex


def run(cmd):
    subprocess.check_call(cmd)


def merge_hex(mcuboot_hex, app_hex, out_hex):
    ih = IntelHex(mcuboot_hex)
    ih.merge(IntelHex(app_hex), overlap="error")
    ih.write_hex_file(out_hex)


def tamper_hex(signed_app_hex, out_hex, offset_from_start=0x900):
    """Flip 1 bit inside the signed application payload (after the 0x800 header)."""
    ih = IntelHex(signed_app_hex)
    base = ih.minaddr()
    addr = base + offset_from_start
    orig = ih[addr]
    ih[addr] = orig ^ 0x01
    ih.write_hex_file(out_hex)
    print(f"Tampered 1 bit at 0x{addr:08x}: 0x{orig:02x} -> 0x{ih[addr]:02x}")


def main():
    p = argparse.ArgumentParser(description="Sign nRF54L15 app for PQC MCUboot (ML-DSA-44 / ML-DSA-65)")
    p.add_argument("--imgtool", required=True, help="Path to patched imgtool.py")
    p.add_argument("--key", required=True, help="ML-DSA private key PEM")
    p.add_argument("--alg", choices=["mldsa44", "mldsa65"], default="mldsa44")
    p.add_argument("--mcuboot-hex", required=True, help="Built MCUboot zephyr.hex")
    p.add_argument("--app-hex", required=True, help="Built app zephyr.hex (slot0)")
    p.add_argument("--out-dir", required=True, help="Output directory for signed & merged HEX files")
    p.add_argument("--header-size", default="0x800")
    p.add_argument("--slot-size", default="0xb2000")
    p.add_argument("--align", default="4")
    p.add_argument("--version", default="1.0.0+0")
    args = p.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    signed_valid = os.path.join(args.out_dir, f"app_signed_{args.alg}_valid.hex")
    signed_tampered = os.path.join(args.out_dir, f"app_signed_{args.alg}_tampered.hex")
    signed_wrongkey = os.path.join(args.out_dir, f"app_signed_{args.alg}_wrongkey.hex")

    merged_valid = os.path.join(args.out_dir, f"mcuboot_{args.alg}_valid.hex")
    merged_tampered = os.path.join(args.out_dir, f"mcuboot_{args.alg}_tampered.hex")
    merged_wrongkey = os.path.join(args.out_dir, f"mcuboot_{args.alg}_wrongkey.hex")

    sign_base = [
        sys.executable, args.imgtool, "sign",
        "--header-size", args.header_size,
        "--align", args.align,
        "--version", args.version,
        "--slot-size", args.slot_size,
    ]

    # 1. Valid signed image
    run(sign_base + ["-k", args.key, args.app_hex, signed_valid])
    run([sys.executable, args.imgtool, "verify", "-k", args.key, signed_valid])
    merge_hex(args.mcuboot_hex, signed_valid, merged_valid)

    # 2. 1-bit tampered image
    tamper_hex(signed_valid, signed_tampered)
    merge_hex(args.mcuboot_hex, signed_tampered, merged_tampered)

    # 3. Wrong-key signed image
    with tempfile.TemporaryDirectory() as td:
        wrong_key = os.path.join(td, f"wrong_{args.alg}.pem")
        run([sys.executable, args.imgtool, "keygen", "-k", wrong_key, "-t", args.alg])
        run(sign_base + ["-k", wrong_key, args.app_hex, signed_wrongkey])
    merge_hex(args.mcuboot_hex, signed_wrongkey, merged_wrongkey)

    print("Generated:")
    print(f"  VALID:    {merged_valid}")
    print(f"  TAMPERED: {merged_tampered}")
    print(f"  WRONGKEY: {merged_wrongkey}")


if __name__ == "__main__":
    main()

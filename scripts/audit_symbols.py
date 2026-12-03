#!/usr/bin/env python3
"""
Audit an ELF binary (MCUboot / NSIB / app) for:
  1. Flash & RAM usage (via arm-zephyr-eabi-size)
  2. Classical EC / RSA linked code & data symbols (must be ZERO for pure-PQC)
  3. Classical EC / RSA Kconfig (absolute 'A') symbols (informational)
  4. PQC linked code & data symbols (ML-DSA / Dilithium / LMS / XMSS / HSS / SLH-DSA)
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

CLASSICAL_PATTERNS = [
    r"(^|_)ecdsa($|_)",
    r"(^|_)ed25519($|_)",
    r"(^|_)x25519($|_)",
    r"(^|_)curve25519($|_)",
    r"(^|_)eddsa($|_)",
    r"(^|_)ecp($|_)",
    r"(^|_)ecdh($|_)",
    r"(^|_)ecc($|_)",
    r"(^|_)secp256",
    r"(^|_)secp384",
    r"(^|_)nist_p256",
    r"(^|_)p256($|_)",
    r"(^|_)p384($|_)",
    r"(^|_)rsa($|_)",
    r"mbedtls_rsa",
    r"mbedtls_ecp",
    r"mbedtls_ecdsa",
    r"mbedtls_pk_rsa",
    r"oberon.*(ecdsa|ed25519|ecdh|rsa|p256|p384|curve25519)",
    r"cracen.*(ecdsa|ed25519|ecdh|rsa|ecp|ecc|p256|p384|edwards|montgomery)",
    r"uECC_",
    r"tinycrypt.*ecc",
    r"bootutil_verify_sig_ec",
    r"bootutil_verify_sig_rsa",
    r"bootutil_verify_sig_ed25519",
]

PQC_PATTERNS = [
    r"mldsa",
    r"ml_dsa",
    r"dilithium",
    r"(^|_)lms($|_)",
    r"lmots",
    r"(^|_)hss($|_)",
    r"(^|_)xmss",
    r"slh_dsa",
    r"sphincs",
    r"bootutil_verify_sig_lms",
    r"bootutil_verify_sig_mldsa",
]


def find_tool(candidates):
    for c in candidates:
        p = shutil.which(c)
        if p:
            return p
        if Path(c).exists():
            return c
    raise FileNotFoundError(f"None of {candidates} found")


def get_size(elf_path: str):
    size_bin = find_tool([
        "/home/h/ncs/toolchains/197d1ad490/opt/zephyr-sdk/gnu/arm-zephyr-eabi/bin/arm-zephyr-eabi-size",
        "arm-zephyr-eabi-size",
        "arm-none-eabi-size",
        "size",
    ])
    out = subprocess.check_output([size_bin, elf_path], text=True)
    lines = [l.strip() for l in out.strip().splitlines() if l.strip()]
    if len(lines) < 2:
        return {}
    parts = lines[1].split()
    text, data, bss = int(parts[0]), int(parts[1]), int(parts[2])
    return {
        "text": text,
        "data": data,
        "bss": bss,
        "flash_bytes": text + data,
        "ram_bytes": data + bss,
    }


def get_symbols(elf_path: str):
    nm_bin = find_tool([
        "/home/h/ncs/toolchains/197d1ad490/opt/zephyr-sdk/gnu/arm-zephyr-eabi/bin/arm-zephyr-eabi-nm",
        "arm-zephyr-eabi-nm",
        "arm-none-eabi-nm",
        "nm",
    ])
    out = subprocess.check_output([nm_bin, "--defined-only", "-S", elf_path], text=True)
    syms = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            if len(parts) == 4:
                addr, sz_hex, stype, name = parts
                size = int(sz_hex, 16)
            else:
                addr, stype, name = parts[0], parts[1], parts[2]
                size = 0
            syms.append({"name": name, "type": stype, "size": size})
    return syms


def match_patterns(syms, patterns):
    compiled = [re.compile(p, re.IGNORECASE) for p in patterns]
    matched = []
    for s in syms:
        for rx in compiled:
            if rx.search(s["name"]):
                matched.append(s)
                break
    return matched


def main():
    ap = argparse.ArgumentParser(description="Audit ELF Flash/RAM and EC/RSA vs PQC symbols")
    ap.add_argument("elf", help="Path to ELF file")
    ap.add_argument("--json", action="store_true", help="Output JSON")
    ap.add_argument("--fail-on-classical", action="store_true", help="Exit 1 if any classical EC/RSA code/data symbols found")
    args = ap.parse_args()

    elf = Path(args.elf)
    if not elf.exists():
        print(f"ERROR: ELF not found: {elf}", file=sys.stderr)
        sys.exit(2)

    sz = get_size(str(elf))
    syms = get_symbols(str(elf))
    code_data_syms = [
        s for s in syms
        if s["type"].upper() != "A"
        and not (s["type"] == "W" and s["size"] == 0 and re.search(r"\.[ch]\.[0-9a-f]{8}$", s["name"]))
    ]
    kconfig_syms = [s for s in syms if s["type"].upper() == "A"]

    classical_code = match_patterns(code_data_syms, CLASSICAL_PATTERNS)
    classical_cfg = match_patterns(kconfig_syms, CLASSICAL_PATTERNS)
    pqc_code = match_patterns(code_data_syms, PQC_PATTERNS)
    pqc_cfg = match_patterns(kconfig_syms, PQC_PATTERNS)

    result = {
        "elf": str(elf),
        "size": sz,
        "total_defined_symbols": len(syms),
        "classical_code_data_count": len(classical_code),
        "classical_code_data_bytes": sum(s["size"] for s in classical_code),
        "classical_code_data_symbols": classical_code,
        "classical_kconfig_count": len(classical_cfg),
        "pqc_code_data_count": len(pqc_code),
        "pqc_code_data_bytes": sum(s["size"] for s in pqc_code),
        "pqc_code_data_symbols": pqc_code,
        "pqc_kconfig_count": len(pqc_cfg),
    }

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"=== ELF Audit: {elf} ===")
        print(f"Flash (text+data): {sz.get('flash_bytes', 0):,} bytes  (text={sz.get('text', 0):,}, data={sz.get('data', 0):,})")
        print(f"RAM   (data+bss):  {sz.get('ram_bytes', 0):,} bytes  (data={sz.get('data', 0):,}, bss={sz.get('bss', 0):,})")
        print(f"Total defined symbols: {len(syms)} (code/data={len(code_data_syms)}, Kconfig A={len(kconfig_syms)})")
        print(f"Classical EC/RSA code/data symbols: {len(classical_code)} ({sum(s['size'] for s in classical_code):,} bytes)")
        for s in classical_code[:30]:
            print(f"  [CLASSICAL] {s['type']} {s['size']:6d}  {s['name']}")
        if len(classical_code) > 30:
            print(f"  ... and {len(classical_code) - 30} more")
        print(f"PQC code/data symbols: {len(pqc_code)} ({sum(s['size'] for s in pqc_code):,} bytes)")
        for s in pqc_code[:30]:
            print(f"  [PQC]       {s['type']} {s['size']:6d}  {s['name']}")
        if len(pqc_code) > 30:
            print(f"  ... and {len(pqc_code) - 30} more")

    if args.fail_on_classical and classical_code:
        sys.exit(1)


if __name__ == "__main__":
    main()

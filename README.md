# nRF54L15 Post-Quantum Cryptography (PQC) MCUboot + NSIB PoC

Local-only Proof of Concept replacing classical Elliptic Curve (Ed25519 / ECDSA) and RSA image verification in **MCUboot** and **NSIB (`sdk-nrf/samples/bootloader`)** with pure **FIPS 204 ML-DSA** (**ML-DSA-44** and **ML-DSA-65**) accelerated by the nRF54L15 **CRACEN PSA Crypto** driver (hardware SHAKE128/SHAKE256 + SHA-256), verified live on an **nRF54L15 DK (PCA10156)**.

- **Zero classical EC/RSA symbols** linked into any PQC bootloader binary (`audit_symbols.py --fail-on-classical` = `0 bytes`).
- **Zero modifications** to `/home/h/ncs/ncs-v3.5.0-preview4` — all upstream changes are preserved as clean `git apply`-verified patches in `patches/`.
- **9/9 live hardware-in-the-loop (HIL) tests passed** on nRF54L15 DK `1057720622` (valid boot, 1-bit tamper rejection, and wrong-key rejection across MCUboot ML-DSA-44, MCUboot ML-DSA-65, and NSIB-PQC ML-DSA-44).

See [docs/PQC_BOOTLOADER_POC.md](docs/PQC_BOOTLOADER_POC.md) for the full NCS v3.5.0-preview4 audit, architecture notes, symbol-elimination proof, and verbatim UART capture logs.

## Summary Results (nRF54L15 DK `1057720622`, NCS v3.5.0-preview4)

| Target | Algorithm | Flash (`text+data`) | RAM (`data+bss`) | Classical EC/RSA Symbols | PQC Verify Time (on-chip) | HIL Tests (Valid / Tamper / Wrong-Key) |
| :--- | :--- | ---: | ---: | ---: | ---: | :---: |
| **MCUboot (Baseline)** | Classical Ed25519 (CRACEN PSA) | 41,004 B | 30,834 B | 17 (1,633 B) | ~32.0 ms *(UART boot delta)* | Valid booted |
| **MCUboot PQC** | **ML-DSA-44** (NIST L2, CRACEN PSA) | **45,292 B** (+4,288 B) | 73,082 B | **0 (0 B)** | **10.12 ms** (`10,117 us`) | **3/3 PASS** |
| **MCUboot PQC** | **ML-DSA-65** (NIST L3, CRACEN PSA) | **46,628 B** (+5,624 B) | 83,443 B | **0 (0 B)** | **15.81 ms** (`15,811 us`) | **3/3 PASS** |
| **NSIB-PQC (`b0`)** | **ML-DSA-44** (NIST L2, CRACEN PSA) | **35,700 B** | 47,577 B | **0 (0 B)** | **10.40 ms** (`10,402 us`) + `24 us` RoT hash | **3/3 PASS** |

> All three PQC bootloaders fit comfortably inside the default 62 KB (`0xF800`) nRF54L15 `boot_partition`.

## Repository Layout

```text
├── docs/PQC_BOOTLOADER_POC.md       # Full audit, benchmarks, symbol proof & verbatim UART logs
├── patches/
│   ├── mcuboot-mldsa-pqc.patch      # Upstream MCUboot + imgtool ML-DSA-44/65 patch (git apply --check clean)
│   └── nsib-mldsa-pqc.patch         # Upstream NCS nrf/ NSIB ML-DSA-44/65 patch (git apply --check clean)
├── mcuboot_pqc/                     # MCUboot ML-DSA-44/65 Kconfig fragments + slot0 demo app
├── nsib_pqc/                        # Self-contained NSIB-PQC b0 + s0_app + build script
└── scripts/
    ├── ncs_env.sh                   # NCS v3.5.0-preview4 + toolchain 197d1ad490 env helper
    ├── build_mcuboot_pqc.sh         # One-shot build & sign for MCUboot ML-DSA-44 or ML-DSA-65
    ├── mcuboot_pqc_sign.py          # imgtool wrapper: valid, 1-bit tampered & wrong-key merged HEXes
    ├── nsib_pqc_sign.py             # OpenSSL 3.5.5 ML-DSA keygen, RoT hash header & fw_validation_info signer
    ├── audit_symbols.py             # Flash/RAM + zero classical EC/RSA symbol verification
    └── hil_capture.py               # nrfutil flash/reset + ms-timestamped UART capture
```

## Quickstart: Build, Audit & Flash on nRF54L15 DK

### 1. MCUboot PQC (ML-DSA-44 or ML-DSA-65)

```bash
# Build pure PQC MCUboot + slot0 demo app + valid/tampered/wrongkey merged HEXes
./scripts/build_mcuboot_pqc.sh mldsa44   # or: mldsa65

# Verify zero classical EC/RSA symbols
python3 scripts/audit_symbols.py --fail-on-classical build/mcuboot_mldsa44/zephyr/zephyr.elf

# Flash & capture live UART on nRF54L15 DK (use --recover on first flash if APPROTECT is set)
python3 scripts/hil_capture.py --snr 1057720622 --recover \
  --flash build/mcuboot_mldsa44_out/mcuboot_mldsa44_valid.hex

# Verify 1-bit tamper & wrong-key rejection
python3 scripts/hil_capture.py --snr 1057720622 \
  --flash build/mcuboot_mldsa44_out/mcuboot_mldsa44_tampered.hex
python3 scripts/hil_capture.py --snr 1057720622 \
  --flash build/mcuboot_mldsa44_out/mcuboot_mldsa44_wrongkey.hex
```

### 2. NSIB-PQC (`b0` Zeroth-Stage Bootloader + `s0_app`)

```bash
# Build pure PQC NSIB b0 + s0_app + valid/tampered/wrongkey merged HEXes
./nsib_pqc/build_nsib_pqc.sh

# Verify zero classical EC/RSA symbols
python3 scripts/audit_symbols.py --fail-on-classical build/nsib_pqc/b0/zephyr/zephyr.elf

# Flash & capture live UART
python3 scripts/hil_capture.py --snr 1057720622 --flash build/nsib_pqc/nsib_pqc_valid.hex
python3 scripts/hil_capture.py --snr 1057720622 --flash build/nsib_pqc/nsib_pqc_tampered.hex
python3 scripts/hil_capture.py --snr 1057720622 --flash build/nsib_pqc/nsib_pqc_wrongkey.hex
```

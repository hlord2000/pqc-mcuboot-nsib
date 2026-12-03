# nRF54L15 PQC Bootloader PoC: MCUboot + NSIB (FIPS 204 ML-DSA)

**Target Hardware:** Nordic nRF54L15 DK (`PCA10156`, `NRF54L15_xxAA_REV2`, J-Link SNR `1057720622`, cpuapp console `/dev/ttyACM1` @ 115200 8N1)  
**SDK Baseline:** nRF Connect SDK `v3.5.0-preview4` (`/home/h/ncs/ncs-v3.5.0-preview4`, untouched) + Toolchain `197d1ad490` (`arm-zephyr-eabi-gcc 14.3.0`) + Host OpenSSL `3.5.5`

---

## 1. NCS v3.5.0-preview4 Cryptographic Audit

### 1.1 What Ships Today (Classical vs. PQC)

| Component | Location in NCS v3.5.0-preview4 | Current Signature Algorithms | Native PQC Support Today? |
| :--- | :--- | :--- | :--- |
| **CRACEN PSA Crypto Driver** | `nrf/subsys/nrf_security/.../cracenpsa/src/internal/ml_dsa/` | Ed25519, ECDSA (P-256/384), RSA, **ML-DSA-44/65/87** | **YES** — Full native FIPS 204 ML-DSA (`PSA_ALG_ML_DSA`, `PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY`, `PSA_WANT_ML_DSA_KEY_SIZE_44/65/87`) with hardware SHAKE128/SHAKE256 |
| **MCUboot** | `bootloader/mcuboot/` | RSA-2048/3072, ECDSA-P256, **Ed25519** *(default on nRF54L15 via `ed25519_psa.c`)* | **NO** — Zero PQC support in `bootutil`, `boot/zephyr`, or `scripts/imgtool` |
| **NSIB (Zeroth-Stage Bootloader)** | `nrf/samples/bootloader/`, `nrf/subsys/bootloader/{bl_crypto,bl_validation}` | **Ed25519** (`SB_CRYPTO_PSA_ED25519`, default on nRF54L15 via CRACEN PSA + KMU slots 242/244/246), Oberon/CC310 ECDSA-P256; RSA-PSS2048 commented out | **NO** — Zero PQC support in `bl_crypto`, `bl_validation`, or `nrf/scripts/bootloader/{do_sign,keygen,validation_data}.py` |

### 1.2 Key Architecture Choice: Pure FIPS 204 ML-DSA via CRACEN PSA

Because NCS `v3.5.0-preview4` already includes a production-grade **CRACEN PSA ML-DSA** driver (`cracen_ml_dsa_verify_internal` + `cracen_ml_dsa_ntt` + hardware SHAKE128/256) and the host has **OpenSSL 3.5.5** with native `ML-DSA-44` / `ML-DSA-65` support:

- We implemented **pure stateless PQC** using **FIPS 204 ML-DSA-44** (NIST Level 2: `pk = 1,312 B`, `sig = 2,420 B`) and **ML-DSA-65** (NIST Level 3: `pk = 1,952 B`, `sig = 3,309 B`) — zero classical EC/RSA fallback, zero third-party C crypto forks, zero external Python packages.
- **MCUboot PQC (`patches/mcuboot-mldsa-pqc.patch`):**
  - Adds `CONFIG_BOOT_SIGNATURE_TYPE_ML_DSA_44` and `CONFIG_BOOT_SIGNATURE_TYPE_ML_DSA_65`.
  - Adds `image_mldsa.c` and `mldsa_psa.c` calling `psa_import_key(PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY)` + `psa_verify_message(kid, PSA_ALG_ML_DSA, hash, 32, sig, sig_len)` with on-chip `k_cycle_get_32()` / `k_cyc_to_us_floor64()` timing.
  - Embeds the raw ML-DSA public key (no ASN.1 parser linked) and defines `IMAGE_TLV_ML_DSA_44` (`0x26`) and `IMAGE_TLV_ML_DSA_65` (`0x27`).
  - Extends `imgtool` (`keys/mldsa.py`, `image.py`, `main.py`) using OpenSSL 3.5.5 for native `keygen`, `getpub`, `sign`, and `verify`.
  - Note on nRF54L15 slot0 header alignment: `CONFIG_ROM_START_OFFSET=0x800` is the nRF54L15 default for `CONFIG_BOOTLOADER_MCUBOOT=y`, so `scripts/mcuboot_pqc_sign.py` signs with `--header-size 0x800`.
- **NSIB PQC (`patches/nsib-mldsa-pqc.patch` + `nsib_pqc/`):**
  - NSIB IS natively supported on `nrf54l15dk/nrf54l15/cpuapp` (`socs/nrf54l15_cpuapp.conf`, `boards/nrf54l15dk_nrf54l15_cpuapp_minimal.conf`).
  - Preserves NSIB's Root-of-Trust key-hash architecture: only the 32-byte SHA-256 digest of the ML-DSA public key is stored in RoT (`bl_storage`), while `(public_key, signature)` travel in `fw_validation_info` appended to the S0 image.
  - Boot verification computes `SHA-256(pk)` via CRACEN PSA (`PSA_ALG_SHA_256`), rejects immediately on RoT mismatch (`-EHASHINV`, `25 us`), then verifies the S0 image with `psa_verify_message(kid, PSA_ALG_ML_DSA, ...)` (`10.40 ms`), chainloading S0 via Cortex-M33 VTOR on success.
  - Note on stack sizing: `cracen_ml_dsa_verify_internal()` requires ~12–16 KB stack for ML-DSA-44 (vs. NSIB's default 2 KB `MAIN_STACK_SIZE`), so `nsib_pqc/b0/prj.conf` configures `CONFIG_MAIN_STACK_SIZE=24576`.

---

## 2. Measured Footprint & Performance on nRF54L15

All measurements were taken directly from built ELF binaries (`arm-zephyr-eabi-size` + `arm-zephyr-eabi-nm` via `scripts/audit_symbols.py`) and live UART captures on nRF54L15 DK `1057720622`.

| Build | Algorithm | Flash (`text+data`) | Flash `text` | Flash `data` | RAM (`data+bss`) | RAM `bss` | Classical EC/RSA Code/Data Symbols | PQC Code/Data Symbols | On-Chip Verify Time |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **MCUboot Baseline** | Classical Ed25519 | 41,004 B | 30,312 B | 10,692 B | 30,834 B | 20,142 B | 17 (1,633 B) | 0 (0 B) | ~32.0 ms *(UART delta)* |
| **MCUboot PQC** | **ML-DSA-44** | **45,292 B** | 31,516 B | 13,776 B | 73,082 B | 59,306 B | **0 (0 B)** | 5 (3,676 B) | **10.12 ms** (`10,117 us`) |
| **MCUboot PQC** | **ML-DSA-65** | **46,628 B** | 31,572 B | 15,056 B | 83,443 B | 68,387 B | **0 (0 B)** | 5 (4,384 B) | **15.81 ms** (`15,811 us`) |
| **NSIB-PQC (`b0`)** | **ML-DSA-44** | **35,700 B** | 24,332 B | 11,368 B | 47,577 B | 36,209 B | **0 (0 B)** | 3 (2,400 B) | **10.40 ms** (`10,402 us`) + `24 us` RoT hash |

**Key Takeaways:**
- **Minimal Flash overhead:** Replacing Ed25519 with FIPS 204 ML-DSA-44 in MCUboot adds only **+4,288 bytes** of Flash (`45,292 B` total = 71.3% of the default 62 KB `boot_partition`); ML-DSA-65 adds **+5,624 bytes** (`46,628 B` = 73.5% of 62 KB).
- **Sub-16 ms verification on real hardware:** CRACEN hardware SHAKE128/SHAKE256 makes ML-DSA-44 verify in **10.12 ms** (MCUboot) / **10.40 ms** (NSIB) and ML-DSA-65 verify in **15.81 ms** on nRF54L15.
- **RAM note:** Because nRF54L15 has 256 KB SRAM, the temporary ML-DSA verification stack/heap (`~47–83 KB` RAM during boot, completely reclaimed when jumping to the application) fits with >170 KB headroom.

---

## 3. EC / RSA Elimination Proof (`audit_symbols.py --fail-on-classical`)

Running `python3 scripts/audit_symbols.py --fail-on-classical <elf>` (which invokes `arm-zephyr-eabi-nm --defined-only -S` and checks all linked code/data symbols against ECDSA, Ed25519, Curve25519, P-256/P-384, RSA, mbedTLS ECP/RSA, Oberon EC/RSA, CRACEN ECC/RSA, uECC, and TinyCrypt ECC patterns):

### Baseline Classical MCUboot (Ed25519) — 17 Classical Symbols Present
```text
=== ELF Audit: /tmp/pqc_baseline_mcuboot/mcuboot/zephyr/zephyr.elf ===
Flash (text+data): 41,004 bytes  (text=30,312, data=10,692)
RAM   (data+bss):  30,834 bytes  (data=10,692, bss=20,142)
Classical EC/RSA code/data symbols: 17 (1,633 bytes)
  [CLASSICAL] t    168  check_ecc_key_attributes.constprop.0
  [CLASSICAL] d     20  CMD_EDDSA_PTMUL
  [CLASSICAL] d     20  CMD_EDDSA_VER
  [CLASSICAL] T    136  cracen_ecc_get_ecurve_from_psa
  [CLASSICAL] T    736  cracen_signature_ecc_verify.constprop.0
  [CLASSICAL] d     44  ed25519_pub_key
  [CLASSICAL] D     16  sx_curve_ed25519
  [CLASSICAL] T    400  sx_pk_list_ecc_inslots
  ...
PQC code/data symbols: 0 (0 bytes)
```

### Pure PQC Bootloaders — ZERO Classical EC/RSA Symbols (Exit Code 0)
```text
=== ELF Audit: build/mcuboot_mldsa44/zephyr/zephyr.elf ===
Flash (text+data): 45,292 bytes  (text=31,516, data=13,776)
RAM   (data+bss):  73,082 bytes  (data=13,776, bss=59,306)
Total defined symbols: 2250 (code/data=1419, Kconfig A=704)
Classical EC/RSA code/data symbols: 0 (0 bytes)
PQC code/data symbols: 5 (3,676 bytes)
  [PQC]       T    140  cracen_ml_dsa_ntt
  [PQC]       T   2176  cracen_ml_dsa_verify_internal.constprop.0
  [PQC]       R      8  log_const_mldsa_psa
  [PQC]       D     40  ml_dsa_44_params.lto_priv.0
  [PQC]       D   1312  mldsa_pub_key

=== ELF Audit: build/mcuboot_mldsa65/zephyr/zephyr.elf ===
Flash (text+data): 46,628 bytes  (text=31,572, data=15,056)
RAM   (data+bss):  83,443 bytes  (data=15,056, bss=68,387)
Total defined symbols: 2250 (code/data=1419, Kconfig A=704)
Classical EC/RSA code/data symbols: 0 (0 bytes)
PQC code/data symbols: 5 (4,384 bytes)
  [PQC]       T    140  cracen_ml_dsa_ntt
  [PQC]       T   2244  cracen_ml_dsa_verify_internal.constprop.0
  [PQC]       R      8  log_const_mldsa_psa
  [PQC]       D     40  ml_dsa_65_params.lto_priv.0
  [PQC]       D   1952  mldsa_pub_key

=== ELF Audit: build/nsib_pqc/b0/zephyr/zephyr.elf ===
Flash (text+data): 35,700 bytes  (text=24,332, data=11,368)
RAM   (data+bss):  47,577 bytes  (data=11,368, bss=36,209)
Total defined symbols: 1958 (code/data=1278, Kconfig A=583)
Classical EC/RSA code/data symbols: 0 (0 bytes)
PQC code/data symbols: 3 (2,400 bytes)
  [PQC]       t    140  cracen_ml_dsa_ntt
  [PQC]       t   2220  cracen_ml_dsa_verify_internal.constprop.0
  [PQC]       d     40  ml_dsa_44_params
```

---

## 4. Live Hardware-in-the-Loop (HIL) Verification Logs (`1057720622`)

### 4.1 MCUboot ML-DSA-44 (3/3 PASS)

**Test 1 — Valid ML-DSA-44 signed app (`mcuboot_mldsa44_valid.hex`):**
```text
*** Booting MCUboot v2.3.0-dev-2b21b8b1bd3e ***
*** Using nRF Connect SDK v3.4.99-0581fccc95ff ***
*** Using Zephyr OS v4.4.99-474bc1411799 ***
I: Starting bootloader
I: LCS-awareness disabled, skipping LCS check
I: Primary image: magic=unset, swap_type=0x1, copy_done=0x3, image_ok=0x3
I: Secondary image: magic=unset, swap_type=0x1, copy_done=0x3, image_ok=0x3
I: Boot source: none
I: Image index: 0, Swap type: none
I: PQC ML-DSA-44 verify PASSED in 10117 us
I: Bootloader chainload address offset: 0x10000
I: Image version: v1.0.0
I: Jumping to the first image slot
*** Booting nRF Connect SDK v3.4.99-0581fccc95ff ***
*** Using Zephyr OS v4.4.99-474bc1411799 ***
====================================================
PQC-VERIFIED APP BOOTED ON nRF54L15! (uptime=15 ms)
Signature verified by pure ML-DSA MCUboot (zero EC/RSA)
====================================================
```

**Test 2 — 1-bit tampered app (`0x00010900: 0x45 -> 0x44`, `mcuboot_mldsa44_tampered.hex`):**
```text
*** Booting MCUboot v2.3.0-dev-2b21b8b1bd3e ***
I: Starting bootloader
...
E: Image in the primary slot is not valid!
E: Unable to find bootable image
```

**Test 3 — Wrong ML-DSA-44 key (`mcuboot_mldsa44_wrongkey.hex`):**
```text
*** Booting MCUboot v2.3.0-dev-2b21b8b1bd3e ***
I: Starting bootloader
...
E: Image in the primary slot is not valid!
E: Unable to find bootable image
```

### 4.2 MCUboot ML-DSA-65 (3/3 PASS)

**Test 4 — Valid ML-DSA-65 signed app (`mcuboot_mldsa65_valid.hex`):**
```text
*** Booting MCUboot v2.3.0-dev-2b21b8b1bd3e ***
I: Starting bootloader
...
I: PQC ML-DSA-65 verify PASSED in 15811 us
I: Bootloader chainload address offset: 0x10000
I: Image version: v1.0.0
I: Jumping to the first image slot
*** Booting nRF Connect SDK v3.4.99-0581fccc95ff ***
*** Using Zephyr OS v4.4.99-474bc1411799 ***
====================================================
PQC-VERIFIED APP BOOTED ON nRF54L15! (uptime=15 ms)
Signature verified by pure ML-DSA MCUboot (zero EC/RSA)
====================================================
```

**Test 5 & 6 — 1-bit tampered (`mcuboot_mldsa65_tampered.hex`) & Wrong ML-DSA-65 key (`mcuboot_mldsa65_wrongkey.hex`):**
```text
E: Image in the primary slot is not valid!
E: Unable to find bootable image
```

### 4.3 NSIB-PQC `b0` -> `s0_app` ML-DSA-44 (3/3 PASS)

**Test 7 — Valid ML-DSA-44 S0 (`nsib_pqc_valid.hex`):**
```text
*** NSIB-PQC (b0) Zeroth-Stage Bootloader [ML-DSA-44 / CRACEN PSA] ***
NSIB-PQC: RoT key hash: 6e5b2f03...de373c62
NSIB-PQC: Found S0 fw_info at 0x00010600 (version=1, size=32912, boot=0x00010000)
NSIB-PQC: Verifying S0 (32912 bytes) with FIPS 204 ML-DSA-44 (CRACEN PSA)...
NSIB-PQC: VERIFIED OK! pk_hash=24 us, ml_dsa_44_verify=10402 us (10.402 ms)
NSIB-PQC: Chainloading S0 at 0x00010000...
*** Booting nRF Connect SDK v3.4.99-0581fccc95ff ***
*** Using Zephyr OS v4.4.99-474bc1411799 ***

====================================================
[NSIB-S0] Stage-1 firmware booted via ML-DSA-44 PQC!
[NSIB-S0] Board: nrf54l15dk/nrf54l15/cpuapp
[NSIB-S0] fw_info version: 1, valid: 0x9102ffff
====================================================
```

**Test 8 — 1-bit tampered S0 (`nsib_pqc_tampered.hex`):**
```text
*** NSIB-PQC (b0) Zeroth-Stage Bootloader [ML-DSA-44 / CRACEN PSA] ***
NSIB-PQC: RoT key hash: 6e5b2f03...de373c62
NSIB-PQC: Found S0 fw_info at 0x00010600 (version=1, size=32912, boot=0x00010000)
NSIB-PQC: Verifying S0 (32912 bytes) with FIPS 204 ML-DSA-44 (CRACEN PSA)...
NSIB-PQC: REJECTED (-ESIGINV): ML-DSA-44 signature invalid! (10392 us)
NSIB-PQC: No bootable image found. Aborting boot.
```

**Test 9 — Wrong ML-DSA-44 key S0 (`nsib_pqc_wrongkey.hex`):**
```text
*** NSIB-PQC (b0) Zeroth-Stage Bootloader [ML-DSA-44 / CRACEN PSA] ***
NSIB-PQC: RoT key hash: 6e5b2f03...de373c62
NSIB-PQC: Found S0 fw_info at 0x00010600 (version=1, size=32912, boot=0x00010000)
NSIB-PQC: Verifying S0 (32912 bytes) with FIPS 204 ML-DSA-44 (CRACEN PSA)...
NSIB-PQC: REJECTED (-EHASHINV): ML-DSA public key hash mismatch! (25 us)
NSIB-PQC: No bootable image found. Aborting boot.
```

---

## 5. Upstream Patches & Production Next Steps

Both upstream patches apply cleanly against unmodified NCS `v3.5.0-preview4` (`git apply --check` verified):
- `patches/mcuboot-mldsa-pqc.patch` → applies to `/home/h/ncs/ncs-v3.5.0-preview4/bootloader/mcuboot`
- `patches/nsib-mldsa-pqc.patch` → applies to `/home/h/ncs/ncs-v3.5.0-preview4/nrf`

### Next Steps for Production Hardening
1. **End-to-end 2-stage chain (`NSIB-PQC b0 -> MCUboot-PQC s0/s1 -> App`):** Allocate `b0_partition` (`40 KB`) + `s0_partition`/`s1_partition` (`48 KB` each) in nRF54L15 RRAM and lock `b0` write-protect via RRAMC (`SB_DISABLE_NEXT_W`). Note that on nRF54L15, RRAMC region 4 is 31 KB by default; tightening NSIB-PQC Flash from `35.7 KB` to `<31 KB` (e.g. disabling UART/printk in production `prj_minimal.conf`) keeps `b0` within a single RRAMC lock region.
2. **Provision RoT key hash into KMU/OTP:** Store the 32-byte `SHA-256(ML-DSA public key)` in nRF54L15 KMU/UICR OTP slots instead of compiled-in flash rodata.
3. **DFU & Swap-Move Testing:** Test MCUboot slot1→slot0 upgrade with ML-DSA-44/65 signed updates and verify TLV allowance (`BOOT_MAX_IMG_SECTORS`, `BOOT_SIGNATURE_KEY_FILE`) across rollback scenarios.

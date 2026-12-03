#!/usr/bin/env bash
# Reproducible local-only build of pure PQC MCUboot (ML-DSA-44 or ML-DSA-65)
# + signed nRF54L15 demo app, leaving /home/h/ncs/ncs-v3.5.0-preview4 untouched.
set -euo pipefail

ALG="${1:-mldsa44}" # mldsa44 or mldsa65
if [[ "$ALG" != "mldsa44" && "$ALG" != "mldsa65" ]]; then
  echo "Usage: $0 [mldsa44|mldsa65]" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NCS_MCUBOOT="/home/h/ncs/ncs-v3.5.0-preview4/bootloader/mcuboot"
BUILD_DIR="$REPO_ROOT/build"
MCUBOOT_SRC="$BUILD_DIR/mcuboot_src"
KEYS_DIR="$BUILD_DIR/keys"
OUT_DIR="$BUILD_DIR/mcuboot_${ALG}_out"

source "$REPO_ROOT/scripts/ncs_env.sh"

# 1. Prepare clean patched local copy of MCUboot if not already present
if [[ ! -d "$MCUBOOT_SRC/.git" ]]; then
  mkdir -p "$BUILD_DIR"
  git clone --local --no-hardlinks "$NCS_MCUBOOT" "$MCUBOOT_SRC"
  git -C "$MCUBOOT_SRC" apply "$REPO_ROOT/patches/mcuboot-mldsa-pqc.patch"
fi

# 2. Generate ML-DSA signing key if missing
mkdir -p "$KEYS_DIR"
KEY_PEM="$KEYS_DIR/root-${ALG}.pem"
if [[ ! -f "$KEY_PEM" ]]; then
  python3 "$MCUBOOT_SRC/scripts/imgtool.py" keygen -k "$KEY_PEM" -t "$ALG"
fi

# 3. Build pure PQC MCUboot
west build --no-sysbuild -p auto -b nrf54l15dk/nrf54l15/cpuapp \
  "$MCUBOOT_SRC/boot/zephyr" \
  -d "$BUILD_DIR/mcuboot_${ALG}" \
  -- -DEXTRA_CONF_FILE="$REPO_ROOT/mcuboot_pqc/mcuboot_${ALG}.conf" \
     -DCONFIG_BOOT_SIGNATURE_KEY_FILE="\"$KEY_PEM\""

# 4. Build slot0 demo app
west build --no-sysbuild -p auto -b nrf54l15dk/nrf54l15/cpuapp \
  "$REPO_ROOT/mcuboot_pqc/app" \
  -d "$BUILD_DIR/app"

# 5. Sign & merge valid, 1-bit tampered, and wrong-key HEX images
python3 "$REPO_ROOT/scripts/mcuboot_pqc_sign.py" \
  --imgtool "$MCUBOOT_SRC/scripts/imgtool.py" \
  --key "$KEY_PEM" \
  --alg "$ALG" \
  --mcuboot-hex "$BUILD_DIR/mcuboot_${ALG}/zephyr/zephyr.hex" \
  --app-hex "$BUILD_DIR/app/zephyr/zephyr.hex" \
  --out-dir "$OUT_DIR"

echo "Done! Artifacts in $OUT_DIR"

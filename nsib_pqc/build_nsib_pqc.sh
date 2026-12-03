#!/usr/bin/env bash
# Build, sign, and audit the nRF54L15 NSIB PQC (ML-DSA-44) PoC.
# Outputs ready-to-flash HEX files in build/nsib_pqc/:
#   - nsib_pqc_valid.hex      (b0 + valid ML-DSA-44 signed s0_app)
#   - nsib_pqc_tampered.hex   (b0 + 1-bit tampered s0_app -> rejected with -ESIGINV)
#   - nsib_pqc_wrongkey.hex   (b0 + wrong-key signed s0_app -> rejected with -EHASHINV)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${ROOT_DIR}/scripts/ncs_env.sh"

BOARD="${HIL_BOARD:-nrf54l15dk/nrf54l15/cpuapp}"
OUT_DIR="${ROOT_DIR}/build/nsib_pqc"
KEY_DIR="${OUT_DIR}/keys"
B0_GEN_DIR="${ROOT_DIR}/nsib_pqc/b0/generated"
SIGNER="${ROOT_DIR}/scripts/nsib_pqc_sign.py"

mkdir -p "${OUT_DIR}" "${KEY_DIR}" "${B0_GEN_DIR}"

echo "=== 1. Generating ML-DSA-44 RoT keypair & SHA-256 key-hash header ==="
if [[ ! -f "${KEY_DIR}/nsib_mldsa44_priv.pem" ]]; then
  python3 "${SIGNER}" keygen \
    --alg ml-dsa-44 \
    --out-priv "${KEY_DIR}/nsib_mldsa44_priv.pem" \
    --out-pub "${KEY_DIR}/nsib_mldsa44_pub.bin" \
    --out-hash-header "${B0_GEN_DIR}/rot_pubkey_hash.h"
else
  echo "Reusing existing keypair in ${KEY_DIR}"
fi

echo "=== 2. Building NSIB-PQC b0 bootloader (${BOARD}) ==="
west build -p auto -b "${BOARD}" -d "${OUT_DIR}/b0" "${ROOT_DIR}/nsib_pqc/b0" --no-sysbuild

echo "=== 3. Building Stage-1 s0_app (${BOARD}) ==="
west build -p auto -b "${BOARD}" -d "${OUT_DIR}/s0_app" "${ROOT_DIR}/nsib_pqc/s0_app" --no-sysbuild

echo "=== 4. Signing s0_app with ML-DSA-44 + generating tamper & wrong-key images ==="
python3 "${SIGNER}" sign \
  --alg ml-dsa-44 \
  --priv "${KEY_DIR}/nsib_mldsa44_priv.pem" \
  --pub "${KEY_DIR}/nsib_mldsa44_pub.bin" \
  --in-hex "${OUT_DIR}/s0_app/zephyr/zephyr.hex" \
  --out-hex "${OUT_DIR}/s0_signed.hex" \
  --out-tampered-hex "${OUT_DIR}/s0_tampered.hex" \
  --out-wrongkey-hex "${OUT_DIR}/s0_wrongkey.hex"

echo "=== 5. Merging b0 + s0 HEX images ==="
python3 "${SIGNER}" merge \
  --b0 "${OUT_DIR}/b0/zephyr/zephyr.hex" \
  --s0 "${OUT_DIR}/s0_signed.hex" \
  --out "${OUT_DIR}/nsib_pqc_valid.hex"

python3 "${SIGNER}" merge \
  --b0 "${OUT_DIR}/b0/zephyr/zephyr.hex" \
  --s0 "${OUT_DIR}/s0_tampered.hex" \
  --out "${OUT_DIR}/nsib_pqc_tampered.hex"

python3 "${SIGNER}" merge \
  --b0 "${OUT_DIR}/b0/zephyr/zephyr.hex" \
  --s0 "${OUT_DIR}/s0_wrongkey.hex" \
  --out "${OUT_DIR}/nsib_pqc_wrongkey.hex"

echo "=== 6. Auditing NSIB-PQC b0 ELF for ZERO classical EC/RSA symbols ==="
python3 "${ROOT_DIR}/scripts/audit_symbols.py" "${OUT_DIR}/b0/zephyr/zephyr.elf" --fail-on-classical

echo "=== DONE! Artifacts in ${OUT_DIR} ==="
ls -lh "${OUT_DIR}"/nsib_pqc_*.hex

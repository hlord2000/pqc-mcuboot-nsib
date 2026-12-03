/*
 * NSIB PQC (FIPS 204 ML-DSA-44) Root-of-Trust verification using nRF54L15 CRACEN PSA.
 *
 * Replaces classical ECDSA-P256 / Ed25519 in nrf/subsys/bootloader/bl_crypto:
 *  1. Computes SHA-256(public_key) via CRACEN PSA and constant-time compares
 *     against the 32-byte Root-of-Trust public key hash.
 *  2. Imports the 1312-byte ML-DSA-44 public key into PSA and verifies the
 *     2420-byte ML-DSA-44 signature over the firmware payload using
 *     psa_verify_message(kid, PSA_ALG_ML_DSA, ...).
 */

#include "bl_crypto_mldsa.h"

#include <errno.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <psa/crypto.h>

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t diff = 0U;

	for (size_t i = 0; i < len; i++) {
		diff |= (uint8_t)(a[i] ^ b[i]);
	}
	return diff == 0U;
}

int bl_mldsa_init(void)
{
	psa_status_t status = psa_crypto_init();

	if (status != PSA_SUCCESS) {
		printk("NSIB-PQC: psa_crypto_init() failed (%d)\r\n", (int)status);
		return -EIO;
	}
	return 0;
}

int bl_mldsa_rot_verify(const uint8_t *public_key,
			const uint8_t *expected_pk_hash,
			const uint8_t *signature,
			const uint8_t *firmware,
			uint32_t firmware_len,
			struct bl_mldsa_timings *timings)
{
	psa_status_t status;
	uint8_t actual_hash[SB_MLDSA_PK_HASH_LEN];
	size_t hash_len = 0;
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t kid = PSA_KEY_ID_NULL;
	uint32_t t0, t1, t2;

	if (!public_key || !expected_pk_hash || !signature || !firmware || firmware_len == 0U) {
		return -EINVAL;
	}

	/* Step 1: Verify SHA-256(public_key) against 32-byte RoT hash */
	t0 = k_cycle_get_32();
	status = psa_hash_compute(PSA_ALG_SHA_256,
				  public_key, SB_MLDSA44_PUBLIC_KEY_LEN,
				  actual_hash, sizeof(actual_hash), &hash_len);
	t1 = k_cycle_get_32();

	if (timings) {
		timings->pk_hash_us = k_cyc_to_us_floor32(t1 - t0);
	}

	if (status != PSA_SUCCESS || hash_len != SB_MLDSA_PK_HASH_LEN) {
		printk("NSIB-PQC: psa_hash_compute failed (%d)\r\n", (int)status);
		return -EIO;
	}

	if (!ct_equal(actual_hash, expected_pk_hash, SB_MLDSA_PK_HASH_LEN)) {
		return -BL_PQC_EHASHINV;
	}

	/* Step 2: Import ML-DSA-44 public key and verify FIPS 204 signature */
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
	psa_set_key_algorithm(&attr, PSA_ALG_ML_DSA);
	psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);

	t1 = k_cycle_get_32();
	status = psa_import_key(&attr, public_key, SB_MLDSA44_PUBLIC_KEY_LEN, &kid);
	psa_reset_key_attributes(&attr);
	if (status != PSA_SUCCESS) {
		printk("NSIB-PQC: psa_import_key(ML-DSA-44) failed (%d)\r\n", (int)status);
		return -EIO;
	}

	status = psa_verify_message(kid, PSA_ALG_ML_DSA,
				    firmware, firmware_len,
				    signature, SB_MLDSA44_SIGNATURE_LEN);
	t2 = k_cycle_get_32();

	(void)psa_destroy_key(kid);

	if (timings) {
		timings->sig_verify_us = k_cyc_to_us_floor32(t2 - t1);
	}

	if (status != PSA_SUCCESS) {
		return -BL_PQC_ESIGINV;
	}

	return 0;
}

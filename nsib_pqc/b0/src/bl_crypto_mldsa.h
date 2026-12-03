/*
 * NSIB PQC (ML-DSA-44) Root-of-Trust verification backend for nRF54L15 CRACEN PSA.
 */

#ifndef BL_CRYPTO_MLDSA_H__
#define BL_CRYPTO_MLDSA_H__

#include <stdint.h>
#include <stddef.h>

#define BL_PQC_EHASHINV 101
#define BL_PQC_ESIGINV  102

/* FIPS 204 ML-DSA-44 sizes */
#define SB_MLDSA44_PUBLIC_KEY_LEN 1312U
#define SB_MLDSA44_SIGNATURE_LEN  2420U
#define SB_MLDSA_PK_HASH_LEN      32U

struct bl_mldsa_timings {
	uint32_t pk_hash_us;
	uint32_t sig_verify_us;
};

int bl_mldsa_init(void);

int bl_mldsa_rot_verify(const uint8_t *public_key,
			const uint8_t *expected_pk_hash,
			const uint8_t *signature,
			const uint8_t *firmware,
			uint32_t firmware_len,
			struct bl_mldsa_timings *timings);

#endif /* BL_CRYPTO_MLDSA_H__ */

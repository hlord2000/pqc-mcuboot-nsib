/*
 * NSIB (Zeroth-Stage Immutable Bootloader) PQC PoC for nRF54L15.
 * Modeled on nrf/samples/bootloader/src/main.c + bl_validation.c + bl_boot.c,
 * replacing classical ECDSA-P256 / Ed25519 with pure FIPS 204 ML-DSA-44
 * via nRF54L15 CRACEN PSA Crypto.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/storage/flash_map.h>
#include <cmsis_core.h>
#include <fw_info.h>
#include <string.h>

#include "bl_crypto_mldsa.h"
#include "rot_pubkey_hash.h"

#define S0_ADDR PARTITION_ADDRESS(s0_partition)
#define S0_SIZE PARTITION_SIZE(s0_partition)

/* Authentic NSIB validation info magic (bl_validation_magic.cmake) */
#define SB_VALIDATION_INFO_MAGIC_WORD 0x86518483U
#define SB_VALIDATION_INFO_VERSION    2U
#define SB_CRYPTO_ID_MLDSA44          4U
#define SB_VALIDATION_COMPAT_WORD     ( \
	(SB_VALIDATION_INFO_VERSION) | \
	((uint32_t)CONFIG_FW_INFO_HARDWARE_ID << 8) | \
	(SB_CRYPTO_ID_MLDSA44 << 16) | \
	((uint32_t)CONFIG_FW_INFO_MAGIC_COMPATIBILITY_ID << 24))

struct __packed fw_validation_info_mldsa44 {
	uint32_t magic[MAGIC_LEN_WORDS];
	uint32_t address;
	uint8_t  public_key[SB_MLDSA44_PUBLIC_KEY_LEN];
	uint8_t  signature[SB_MLDSA44_SIGNATURE_LEN];
};

static bool within(uint32_t addr, uint32_t start, uint32_t end)
{
	return (start <= end) && (addr >= start) && (addr < end);
}

static const struct fw_validation_info_mldsa44 *
find_validation_info(uint32_t start_address, uint32_t search_distance)
{
	const uint32_t expected_magic[MAGIC_LEN_WORDS] = {
		CONFIG_FW_INFO_MAGIC_COMMON,
		SB_VALIDATION_INFO_MAGIC_WORD,
		SB_VALIDATION_COMPAT_WORD,
	};

	for (uint32_t i = 0; i <= search_distance; i++) {
		const struct fw_validation_info_mldsa44 *vinfo =
			(const struct fw_validation_info_mldsa44 *)(start_address + i);
		if (memcmp(vinfo->magic, expected_magic, sizeof(expected_magic)) == 0) {
			return vinfo;
		}
	}
	return NULL;
}

static void boot_next_stage(uint32_t boot_address)
{
	const uint32_t *vt = (const uint32_t *)boot_address;
	uint32_t msp = vt[0];
	void (*reset_handler)(void) = (void (*)(void))vt[1];

	/* Allow final UART characters to flush before handoff */
	k_busy_wait(10000);

	__disable_irq();

	/* Disable SysTick and clear pending interrupts */
	SysTick->CTRL = 0;
	SysTick->LOAD = 0;
	SysTick->VAL  = 0;

	for (uint32_t i = 0; i < ARRAY_SIZE(NVIC->ICER); i++) {
		NVIC->ICER[i] = 0xFFFFFFFFU;
		NVIC->ICPR[i] = 0xFFFFFFFFU;
	}

	SCB->VTOR = boot_address;
	__DSB();
	__ISB();

	__set_MSP(msp);
	__set_CONTROL(0);
	__ISB();

	reset_handler();
	while (1) {
	}
}

static bool validate_s0_mldsa(const struct fw_info *fwinfo)
{
	uint32_t fw_addr = fwinfo->address;
	uint32_t fw_end = fw_addr + fwinfo->size;

	if (!fw_info_check((uint32_t)fwinfo)) {
		printk("NSIB-PQC: Invalid fw_info format.\r\n");
		return false;
	}
	if (fw_addr != S0_ADDR) {
		printk("NSIB-PQC: fw_info.address 0x%08x != S0 0x%08x.\r\n", fw_addr, S0_ADDR);
		return false;
	}
	if (fwinfo->valid != CONFIG_FW_INFO_VALID_VAL) {
		printk("NSIB-PQC: Firmware invalidated (0x%08x).\r\n", fwinfo->valid);
		return false;
	}
	if (fwinfo->size > S0_SIZE || fwinfo->total_size > fwinfo->size) {
		printk("NSIB-PQC: Invalid fw_info size (%u).\r\n", fwinfo->size);
		return false;
	}
	if (!within(fwinfo->boot_address, fw_addr, fw_end)) {
		printk("NSIB-PQC: boot_address out of signed region.\r\n");
		return false;
	}

	const uint32_t *vt = (const uint32_t *)fwinfo->boot_address;
	if (!within(vt[1], fw_addr, fw_end)) {
		printk("NSIB-PQC: Reset handler 0x%08x out of signed region.\r\n", vt[1]);
		return false;
	}

	const struct fw_validation_info_mldsa44 *vinfo =
		find_validation_info(fw_addr + fwinfo->size, 4U);
	if (!vinfo) {
		printk("NSIB-PQC: Could not find ML-DSA-44 fw_validation_info at 0x%08x.\r\n",
		       fw_addr + fwinfo->size);
		return false;
	}
	if (vinfo->address != fwinfo->boot_address) {
		printk("NSIB-PQC: Validation info address mismatch.\r\n");
		return false;
	}

	int err = bl_mldsa_init();
	if (err != 0) {
		return false;
	}

	struct bl_mldsa_timings timings = {0};

	printk("NSIB-PQC: Verifying S0 (%u bytes) with FIPS 204 ML-DSA-44 (CRACEN PSA)...\r\n",
	       fwinfo->size);

	err = bl_mldsa_rot_verify(vinfo->public_key,
				  nsib_rot_pubkey_hash,
				  vinfo->signature,
				  (const uint8_t *)fw_addr,
				  fwinfo->size,
				  &timings);

	if (err == 0) {
		printk("NSIB-PQC: VERIFIED OK! pk_hash=%u us, ml_dsa_44_verify=%u us (%u.%03u ms)\r\n",
		       timings.pk_hash_us,
		       timings.sig_verify_us,
		       timings.sig_verify_us / 1000U,
		       timings.sig_verify_us % 1000U);
		return true;
	}

	if (err == -BL_PQC_EHASHINV) {
		printk("NSIB-PQC: REJECTED (-EHASHINV): ML-DSA public key hash mismatch! (%u us)\r\n",
		       timings.pk_hash_us);
	} else if (err == -BL_PQC_ESIGINV) {
		printk("NSIB-PQC: REJECTED (-ESIGINV): ML-DSA-44 signature invalid! (%u us)\r\n",
		       timings.sig_verify_us);
	} else {
		printk("NSIB-PQC: REJECTED (err=%d)\r\n", err);
	}
	return false;
}

int main(void)
{
	printk("\r\n*** NSIB-PQC (b0) Zeroth-Stage Bootloader [ML-DSA-44 / CRACEN PSA] ***\r\n");
	printk("NSIB-PQC: RoT key hash: %02x%02x%02x%02x...%02x%02x%02x%02x\r\n",
	       nsib_rot_pubkey_hash[0], nsib_rot_pubkey_hash[1],
	       nsib_rot_pubkey_hash[2], nsib_rot_pubkey_hash[3],
	       nsib_rot_pubkey_hash[28], nsib_rot_pubkey_hash[29],
	       nsib_rot_pubkey_hash[30], nsib_rot_pubkey_hash[31]);

	const struct fw_info *s0_info = fw_info_find(S0_ADDR);
	if (!s0_info) {
		printk("NSIB-PQC: No fw_info found in S0 (0x%08x). Aborting boot.\r\n", S0_ADDR);
		return 0;
	}

	printk("NSIB-PQC: Found S0 fw_info at 0x%08x (version=%u, size=%u, boot=0x%08x)\r\n",
	       (uint32_t)s0_info, s0_info->version, s0_info->size, s0_info->boot_address);

	if (validate_s0_mldsa(s0_info)) {
		printk("NSIB-PQC: Chainloading S0 at 0x%08x...\r\n", s0_info->boot_address);
		boot_next_stage(s0_info->boot_address);
	}

	printk("NSIB-PQC: No bootable image found. Aborting boot.\r\n");
	while (1) {
		k_busy_wait(1000000);
	}
	return 0;
}

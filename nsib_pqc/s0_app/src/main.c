/*
 * Stage-1 (S0) firmware payload for nRF54L15 NSIB PQC (ML-DSA-44) PoC.
 * Carries an authentic Nordic `struct fw_info` header (CONFIG_FW_INFO=y)
 * and is signed with FIPS 204 ML-DSA-44 via scripts/nsib_pqc_sign.py.
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <fw_info.h>

int main(void)
{
	printk("\r\n====================================================\r\n");
	printk("[NSIB-S0] Stage-1 firmware booted via ML-DSA-44 PQC!\r\n");
	printk("[NSIB-S0] Board: %s\r\n", CONFIG_BOARD_TARGET);
	printk("[NSIB-S0] fw_info version: %u, valid: 0x%08x\r\n",
	       CONFIG_FW_INFO_FIRMWARE_VERSION, CONFIG_FW_INFO_VALID_VAL);
	printk("====================================================\r\n");

	while (1) {
		k_sleep(K_SECONDS(5));
	}
	return 0;
}

/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

int main(void)
{
	printk("====================================================\n");
	printk("PQC-VERIFIED APP BOOTED ON nRF54L15! (uptime=%lld ms)\n", k_uptime_get());
	printk("Signature verified by pure ML-DSA MCUboot (zero EC/RSA)\n");
	printk("====================================================\n");

	while (1) {
		k_sleep(K_SECONDS(5));
	}
	return 0;
}

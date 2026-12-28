/*
    run.c — TEE_IOC_ENCLAVE_RUN 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>

#include "../drv_internal.h"
#include "enclave_abi.h"
#include "ioctl_ops.h"

long tee_ioctl_enclave_run(unsigned long arg) {
	struct sbiret ret;

	(void)arg;
	ret = sbi_enclave_ecall_0(SBI_ENCLAVE_EXT_ENCLAVE_RUN);

	if ((long)ret.error < 0) {
		return tee_sbi_error("RUN(547)", (long)ret.error);
	}
	return 0;
}

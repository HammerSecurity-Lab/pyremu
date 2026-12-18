/*
    run.c — TEE_IOC_RUN 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

long tee_ioctl_run(unsigned long arg) {
	struct sbiret ret;

	(void)arg;
	ret = sbi_enclave_ecall_0(SBI_ENCLAVE_EXT_ENCLAVE_RUN);

	if ((long)ret.error < 0) {
		pr_err("tee_enclave: RUN(547) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return 0;
}

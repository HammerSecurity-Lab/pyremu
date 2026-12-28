/*
    batch_release.c — TEE_IOC_BATCH_RELEASE (546) 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "enclave_abi.h"
#include "ioctl_ops.h"

/* 546: 释放批记录. */
long tee_ioctl_batch_release(unsigned long arg) {
	struct tee_batch_id_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_1(SBI_ENCLAVE_EXT_BATCH_RELEASE, kargs.batch_id);
	if ((long)ret.error < 0) {
		return tee_sbi_error("BATCH_RELEASE(546)", (long)ret.error);
	}
	return 0;
}

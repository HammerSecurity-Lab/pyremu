/*
    batch_release.c — TEE_IOC_BATCH_RELEASE (546) 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

/* 546: 释放批记录. */
long tee_ioctl_batch_release(unsigned long arg) {
	struct tee_batch_token_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_1(SBI_ENCLAVE_EXT_BATCH_RELEASE, kargs.batch_id);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: BATCH_RELEASE(546) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return 0;
}

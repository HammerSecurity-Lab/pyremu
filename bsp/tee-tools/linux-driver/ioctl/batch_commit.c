/*
    batch_commit.c — TEE_IOC_BATCH_COMMIT (542) 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

/* 542: 提交批次. 成功时成员数写入 a0, 由 ioctl 返回值带回. */
long tee_ioctl_batch_commit(unsigned long arg) {
	struct tee_batch_token_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_1(SBI_ENCLAVE_EXT_BATCH_COMMIT, kargs.batch_id);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: BATCH_COMMIT(542) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return (long)ret.error;
}

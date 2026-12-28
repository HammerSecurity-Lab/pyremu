/*
    batch_result.c — TEE_IOC_BATCH_RESULT (545) 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "enclave_abi.h"
#include "ioctl_ops.h"

/* 545: 查询一项的结果. */
long tee_ioctl_batch_result(unsigned long arg) {
	struct tee_batch_result_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_2(
		SBI_ENCLAVE_EXT_BATCH_RESULT, kargs.batch_id, kargs.index
	);
	if ((long)ret.error < 0) {
		return tee_sbi_error("BATCH_RESULT(545)", (long)ret.error);
	}
	kargs.state		= (unsigned long long)ret.error;
	kargs.exit_code = (unsigned long long)ret.value;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

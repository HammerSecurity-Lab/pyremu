/*
    enter.c — TEE_IOC_ENTER 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "enclave_abi.h"
#include "ioctl_ops.h"

long tee_ioctl_enter(unsigned long arg) {
	struct tee_run_args kargs;
	struct sbiret ret;
	long rc = 0;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	ret = sbi_enclave_ecall_3(
		SBI_ENCLAVE_EXT_ENTER, kargs.enclave_id, kargs.token, kargs.max_seconds
	);

	if ((long)ret.error < 0) {
		long ret_errno = sbi_err_to_errno((long)ret.error);

		pr_err(
			"tee_enclave: ENTER(401) id=%llu failed, sbi_error=%ld, errno=%ld\n",
			kargs.enclave_id, ret.error, ret_errno
		);
		rc = ret_errno;
	} else {
		unsigned long long value = (unsigned long long)ret.value;

		kargs.exit_code = value >> 32;
		if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
			return -EFAULT;
		}
		/* 控制已交还 host, 低 32 位为运行状态枚举 tee_run_state. */
		rc = (long)(value & 0xFFFFFFFFULL);
	}
	return rc;
}

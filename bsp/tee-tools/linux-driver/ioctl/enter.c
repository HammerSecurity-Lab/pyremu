/*
    enter.c — TEE_IOC_ENTER 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

long tee_ioctl_enter(unsigned long arg) {
	struct tee_enclave_run_args kargs;
	struct sbiret ret;
	long rc = 0;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	struct tee_guest_state guest_state = tee_guest_enter();
	ret								   = sbi_enclave_ecall_3(
		SBI_ENCLAVE_EXT_ENTER, kargs.enclave_id, kargs.token, kargs.max_seconds
	);
	tee_guest_exit(guest_state);

	if ((long)ret.error < 0) {
		pr_err(
			"tee_enclave: ENTER(401) id=%llu failed, error=%ld\n", kargs.enclave_id,
			ret.error
		);
		rc = sbi_err_to_errno((long)ret.error);
	} else {
		/* 控制已交还 host, 返回值即运行状态枚举 tee_run_state. */
		rc = (long)ret.value;
	}
	return rc;
}

/*
    suspend.c — TEE_IOC_SUSPEND 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

long tee_ioctl_suspend(unsigned long arg) {
	struct tee_enclave_token_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	struct tee_guest_state guest_state = tee_guest_enter();
	ret =
		sbi_enclave_ecall_2(SBI_ENCLAVE_EXT_SUSPEND, kargs.enclave_id, kargs.token);
	tee_guest_exit(guest_state);

	if ((long)ret.error < 0) {
		pr_err(
			"tee_enclave: SUSPEND(404) id=%llu failed, error=%ld\n",
			kargs.enclave_id, ret.error
		);
		return sbi_err_to_errno((long)ret.error);
	}
	return 0;
}

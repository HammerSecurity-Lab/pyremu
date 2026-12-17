/*
    as_one_enter.c — TEE_IOC_ENTER_BATCH 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

long tee_ioctl_as_one_enter(unsigned long arg) {
	struct sbiret ret;
	struct tee_enclave_token_args kargs;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	struct tee_guest_state guest_state = tee_guest_enter();
	ret =
		sbi_enclave_ecall_2(SBI_ENCLAVE_EXT_ENTER_BATCH, kargs.enclave_id, kargs.token);
	tee_guest_exit(guest_state);

	if ((long)ret.error < 0) {
		pr_err("tee_enclave: ENTER_BATCH(516) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	/* 与 ENTER 相同: a1 为交还控制时的运行状态. */
	return (long)ret.value;
}

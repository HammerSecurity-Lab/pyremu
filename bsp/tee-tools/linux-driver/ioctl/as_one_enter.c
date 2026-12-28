/*
    as_one_enter.c — TEE_IOC_AS_ONE_ENTER 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "../drv_internal.h"
#include "enclave_abi.h"
#include "ioctl_ops.h"

long tee_ioctl_as_one_enter(unsigned long arg) {
	struct sbiret ret;
	struct tee_as_one_enter_args kargs;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	ret = sbi_enclave_ecall_2(
		SBI_ENCLAVE_EXT_AS_ONE_ENTER, kargs.enclave_id, kargs.token
	);

	if ((long)ret.error < 0) {
		return tee_sbi_error("AS_ONE_ENTER(516)", (long)ret.error);
	}
	{
		unsigned long long value = (unsigned long long)ret.value;

		kargs.exit_code = value >> 32;
		if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
			return -EFAULT;
		}
		/* 与 ENTER 相同: 低 32 位为交还控制时的运行状态. */
		return (long)(value & 0xFFFFFFFFULL);
	}
}

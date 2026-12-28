/*
    as_one_query.c — TEE_IOC_AS_ONE_QUERY 的实现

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

long tee_ioctl_as_one_query(unsigned long arg) {
	struct sbiret ret;

	struct tee_as_one_query_args kargs;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_2(
		SBI_ENCLAVE_EXT_AS_ONE_QUERY, kargs.enclave_id, kargs.index
	);
	if ((long)ret.error < 0) {
		return tee_sbi_error("AS_ONE_QUERY(517)", (long)ret.error);
	}
	kargs.state = ret.error;
	kargs.pa	= ret.value;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

/*
    as_one_query.c — TEE_IOC_TA_QUERY 的实现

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

long tee_ioctl_as_one_query(unsigned long arg) {
	struct sbiret ret;

	struct tee_ta_query_args kargs;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_2(SBI_ENCLAVE_EXT_TA_QUERY, kargs.enclave_id, kargs.index);
	if ((long)ret.error < 0) {
		return sbi_err_to_errno((long)ret.error);
	}
	kargs.state = ret.error;
	kargs.pa	= ret.value;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

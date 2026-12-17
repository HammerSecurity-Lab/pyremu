/*
    module_req.c — TEE_IOC_MODULE_REQ 的实现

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

long tee_ioctl_module_req(unsigned long arg) {
	struct sbiret ret;

	struct tee_enclave_args kargs;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	ret = sbi_enclave_ecall_2(
		SBI_ENCLAVE_EXT_MODULE_REQ, kargs.enclave_id, kargs.token
	);
	if ((long)ret.error < 0) {
		pr_err(
			"tee_enclave: MODULE_REQ(503) id=%llu failed, error=%ld\n",
			kargs.enclave_id, ret.error
		);
		return sbi_err_to_errno((long)ret.error);
	}
	kargs.req.module_id = (unsigned long long)ret.error;
	kargs.req.kind		= (unsigned long long)ret.value;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

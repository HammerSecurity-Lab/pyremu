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
#include "enclave_abi.h"
#include "ioctl_ops.h"

long tee_ioctl_module_req(unsigned long arg) {
	struct sbiret ret;

	struct tee_module_args kargs;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	ret = sbi_enclave_ecall_2(
		SBI_ENCLAVE_EXT_MODULE_REQ, kargs.enclave_id, kargs.token
	);
	if ((long)ret.error < 0) {
		long ret_errno = sbi_err_to_errno((long)ret.error);

		pr_err(
			"tee_enclave: MODULE_REQ(503) id=%llu failed, sbi_error=%ld, errno=%ld\n",
			kargs.enclave_id, ret.error, ret_errno
		);
		return ret_errno;
	}
	kargs.req.module_id = (unsigned long long)ret.error;
	kargs.req.kind		= (unsigned long long)ret.value;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

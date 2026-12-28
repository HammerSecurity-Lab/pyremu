/*
    request_shutdown.c — TEE_IOC_REQUEST_SHUTDOWN 的实现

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

long tee_ioctl_request_shutdown(unsigned long arg) {
	struct sbiret ret;

	struct tee_token_args kargs;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}

	ret = sbi_enclave_ecall_2(
		SBI_ENCLAVE_EXT_REQUEST_SHUTDOWN, kargs.enclave_id, kargs.token
	);
	if ((long)ret.error < 0) {
		long ret_errno = sbi_err_to_errno((long)ret.error);

		pr_err(
			"tee_enclave: REQUEST_SHUTDOWN(410) id=%llu failed, "
			"sbi_error=%ld, errno=%ld\n",
			kargs.enclave_id, ret.error, ret_errno
		);
		return ret_errno;
	}
	return 0;
}

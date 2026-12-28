/*
    shutdown.c — TEE_IOC_SHUTDOWN 的实现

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

long tee_ioctl_shutdown(unsigned long arg) {
	struct sbiret ret;
	struct tee_token_args kargs;
	long rc;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret =
		sbi_enclave_ecall_2(SBI_ENCLAVE_EXT_SHUTDOWN, kargs.enclave_id, kargs.token);
	if ((long)ret.error < 0) {
		rc = sbi_err_to_errno((long)ret.error);
		if (rc == -EIO) {
			/* 飞地已自行终止或槽位已回收时, 二次 SHUTDOWN 返回 EIO 属清理阶段预期结果. */
			pr_debug(
				"tee_enclave: SHUTDOWN(403) id=%llu already gone, "
				"sbi_error=%ld, errno=%ld\n",
				kargs.enclave_id, ret.error, rc
			);
		} else {
			pr_err(
				"tee_enclave: SHUTDOWN(403) id=%llu failed, "
				"sbi_error=%ld, errno=%ld\n",
				kargs.enclave_id, ret.error, rc
			);
		}
		return rc;
	}
	return 0;
}

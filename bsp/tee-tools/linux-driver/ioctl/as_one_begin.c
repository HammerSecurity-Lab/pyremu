/*
    as_one_begin.c — TEE_IOC_TA_BATCH_BEGIN 的实现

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

long tee_ioctl_as_one_begin(unsigned long arg) {
	struct sbiret ret;

	struct tee_ta_batch_args kargs;
	void *manifest_buf = NULL;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	// 清单占一件 2 MiB 分区, 固件按同一上界拒绝更长的清单.
	if (kargs.manifest_len == 0 || kargs.manifest_len > (2UL << 20)) {
		return -EINVAL;
	}
	manifest_buf = vmalloc(kargs.manifest_len);
	if (!manifest_buf) {
		return -ENOMEM;
	}
	if (copy_from_user(
			manifest_buf, (void __user *)(unsigned long)kargs.manifest_ptr,
			kargs.manifest_len
		)) {
		vfree(manifest_buf);
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_5(
		SBI_ENCLAVE_EXT_TA_BATCH_BEGIN, kargs.enclave_id, kargs.token, kargs.count,
		(unsigned long)manifest_buf, kargs.manifest_len
	);
	vfree(manifest_buf);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: TA_BATCH_BEGIN(514) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return 0;
}

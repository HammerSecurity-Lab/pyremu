/*
    batch_begin.c — TEE_IOC_BATCH_BEGIN (540) 的实现

    清单经内核缓冲区中转, M 模式只读取 U=0 的页, 与 514 的处理一致.

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "../drv_internal.h"
#include "enclave_abi.h"
#include "ioctl_ops.h"

/* 540: 建立批次. 成功时 batch_id 为出参. */
long tee_ioctl_batch_begin(unsigned long arg) {
	struct tee_batch_create_args kargs;
	struct sbiret ret;
	void *manifest_buf = NULL;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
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
	ret = sbi_enclave_ecall_4(
		SBI_ENCLAVE_EXT_BATCH_BEGIN, (unsigned long)manifest_buf, kargs.manifest_len,
		kargs.count, kargs.flags
	);
	vfree(manifest_buf);
	if ((long)ret.error < 0) {
		return tee_sbi_error("BATCH_BEGIN(540)", (long)ret.error);
	}
	kargs.batch_id = (unsigned long long)ret.error;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

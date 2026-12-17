/*
    batch_add.c — TEE_IOC_BATCH_ADD (541) 的实现

    载荷与 argv 经内核缓冲区中转, M 模式只读取 U=0 的页.

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

/* 541: 交付一项. 成功时 index 为出参. */
long tee_ioctl_batch_add(unsigned long arg) {
	struct tee_batch_add_args kargs;
	struct sbiret ret;
	void *payload_buf = NULL;
	void *argv_buf	  = NULL;
	long rc			  = 0;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	if (kargs.payload_size == 0 || kargs.payload_size > (128UL << 20)) {
		return -EINVAL;
	}
	payload_buf = vmalloc(kargs.payload_size);
	if (!payload_buf) {
		return -ENOMEM;
	}
	if (copy_from_user(
			payload_buf, (void __user *)(unsigned long)kargs.payload_ptr,
			kargs.payload_size
		)) {
		rc = -EFAULT;
		goto out;
	}
	rc = serialize_argv(kargs.argv_ptr, kargs.argc, &argv_buf);
	if (rc < 0) {
		goto out;
	}
	ret = sbi_enclave_ecall_5(
		SBI_ENCLAVE_EXT_BATCH_ADD, kargs.batch_id, (unsigned long)payload_buf,
		kargs.payload_size, (unsigned long)argv_buf, kargs.argc
	);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: BATCH_ADD(541) failed, error=%ld\n", ret.error);
		rc = sbi_err_to_errno((long)ret.error);
		goto out;
	}
	kargs.index = (unsigned long long)ret.error;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		rc = -EFAULT;
		goto out;
	}
	rc = 0;
out:
	vfree(argv_buf);
	vfree(payload_buf);
	return rc;
}

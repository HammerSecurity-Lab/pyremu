/*
    as_one_add.c — TEE_IOC_TA_ADD 的实现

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

long tee_ioctl_as_one_add(unsigned long arg) {
	struct sbiret ret;
	long rc = 0;

	struct tee_ta_add_args kargs;
	void *payload_buf = NULL;
	void *argv_buf	  = NULL;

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
		goto out_as_one_add;
	}
	rc = serialize_argv(kargs.argv_ptr, kargs.argc, &argv_buf);
	if (rc < 0) {
		goto out_as_one_add;
	}
	ret = sbi_enclave_ecall_6(
		SBI_ENCLAVE_EXT_TA_ADD, kargs.enclave_id, kargs.token,
		(unsigned long)payload_buf, kargs.payload_size, (unsigned long)argv_buf,
		kargs.argc
	);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: TA_ADD(515) failed, error=%ld\n", ret.error);
		rc = sbi_err_to_errno((long)ret.error);
		goto out_as_one_add;
	}
	// skip_regs_update 让 a0 原样带回项索引.
	kargs.index = (unsigned long long)ret.error;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		rc = -EFAULT;
		goto out_as_one_add;
	}
	rc = 0;
out_as_one_add:
	vfree(argv_buf);
	vfree(payload_buf);
	return rc;
}

/*
    create.c — TEE_IOC_CREATE 的实现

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

long tee_ioctl_create(unsigned long arg) {
	struct tee_create_args kargs;
	struct sbiret ret;
	void *payload_buf = NULL;
	void *argv_buf	  = NULL;
	long rc			  = 0;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	if (kargs.payload_size > (128UL << 20)) {
		return -EINVAL;
	}

	/* 载荷与执行参数在创建时交给 M 模式, 由它登记分区并写入启动参数. */
	if (kargs.payload_size) {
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
	}
	rc = serialize_argv(kargs.argv_ptr, kargs.argc, &argv_buf);
	if (rc < 0) {
		goto out;
	}

	struct tee_guest_state guest_state = tee_guest_enter();
	ret								   = sbi_enclave_ecall_6(
		SBI_ENCLAVE_EXT_CREATE, kargs.token, (unsigned long)payload_buf,
		kargs.payload_size, kargs.argc, (unsigned long)argv_buf, kargs.flags
	);
	tee_guest_exit(guest_state);

	if ((long)ret.error < 0) {
		pr_err("tee_enclave: CREATE(400) failed, error=%ld\n", ret.error);
		rc = sbi_err_to_errno((long)ret.error);
		goto out;
	}
	/* 成功时 a0 为 enclave_id, 写回用户态. */
	kargs.enclave_id = (unsigned long long)ret.error;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		rc = -EFAULT;
		goto out;
	}

out:
	vfree(argv_buf);
	vfree(payload_buf);
	return rc;
}

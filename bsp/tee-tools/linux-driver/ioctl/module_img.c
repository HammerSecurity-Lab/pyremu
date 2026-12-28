/*
    module_img.c — TEE_IOC_MODULE_IMG 的实现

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

long tee_ioctl_module_img(unsigned long arg) {
	struct sbiret ret;
	long rc = 0;

	struct tee_module_args kargs;
	void *image_buf = NULL;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	if (kargs.image.size == 0) {
		return -EINVAL;
	}

	image_buf = vmalloc(kargs.image.size);
	if (!image_buf) {
		return -ENOMEM;
	}
	if (copy_from_user(
			image_buf, (void __user *)(unsigned long)kargs.image.buf_ptr,
			kargs.image.size
		)) {
		rc = -EFAULT;
		goto out_free_image;
	}

	ret = sbi_enclave_ecall_4(
		SBI_ENCLAVE_EXT_MODULE_IMG, kargs.enclave_id, kargs.token,
		(unsigned long)image_buf, kargs.image.size
	);
	if ((long)ret.error < 0) {
		long ret_errno = sbi_err_to_errno((long)ret.error);

		pr_err(
			"tee_enclave: MODULE_IMG(505) id=%llu size=%llu failed, "
			"sbi_error=%ld, errno=%ld\n",
			kargs.enclave_id, kargs.image.size, ret.error, ret_errno
		);
		rc = ret_errno;
		goto out_free_image;
	}
	kargs.image.status = (unsigned long long)ret.error;
	kargs.image.pa	   = (unsigned long long)ret.value;
	rc				   = 0;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		rc = -EFAULT;
	}
out_free_image:
	vfree(image_buf);
	return rc;
}

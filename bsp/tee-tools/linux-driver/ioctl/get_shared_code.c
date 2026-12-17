/*
    get_shared_code.c — TEE_IOC_GET_SHARED_CODE 的实现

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

long tee_ioctl_get_shared_code(unsigned long arg) {
	struct sbiret ret;

	struct tee_shared_code code;

	ret = sbi_enclave_ecall_0(SBI_ENCLAVE_EXT_GET_SHARED_CODE);
	/*
            a0 = pa,
            a1 = len
        */
	code.pa	 = ret.error;
	code.len = ret.value;
	if (copy_to_user((void __user *)arg, &code, sizeof(code))) {
		return -EFAULT;
	}
	return 0;
}

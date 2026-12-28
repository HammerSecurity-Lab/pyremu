/*
    get_enclave_id.c — TEE_IOC_GET_ENCLAVE_ID 的实现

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

long tee_ioctl_get_enclave_id(unsigned long arg) {
	struct sbiret ret;

	ret = sbi_enclave_ecall_0(SBI_ENCLAVE_EXT_GET_ENCLAVE_ID);
	/* a0 = 当前mdid的取值 */
	if (copy_to_user((void __user *)arg, &ret.error, sizeof(unsigned long long))) {
		return -EFAULT;
	}
	return 0;
}

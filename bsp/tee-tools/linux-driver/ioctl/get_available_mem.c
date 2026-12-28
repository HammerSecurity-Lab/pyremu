/*
    get_available_mem.c — TEE_IOC_GET_AVAILABLE_MEM 的实现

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

long tee_ioctl_get_available_mem(unsigned long arg) {
	struct sbiret ret;

	struct tee_mem_info info;
	ret = sbi_enclave_ecall_0(SBI_ENCLAVE_EXT_GET_AVAILABLE_MEM);
	/*
            a0 = free_total,
            a1 = max_contiguous
        */
	info.free_total		= ret.error;
	info.max_contiguous = ret.value;
	if (copy_to_user((void __user *)arg, &info, sizeof(info))) {
		return -EFAULT;
	}
	return 0;
}

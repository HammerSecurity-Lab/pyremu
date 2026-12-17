/*
    get_capacity.c — TEE_IOC_GET_CAPACITY 的实现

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

long tee_ioctl_get_capacity(unsigned long arg) {
	struct sbiret ret;

	struct tee_capacity cap;

	ret = sbi_enclave_ecall_0(SBI_ENCLAVE_EXT_GET_CAPACITY);
	/*
            a0 = free_slots,
            a1 = total_slots
        */
	cap.free_slots	= ret.error;
	cap.total_slots = ret.value;
	if (copy_to_user((void __user *)arg, &cap, sizeof(cap))) {
		return -EFAULT;
	}
	return 0;
}

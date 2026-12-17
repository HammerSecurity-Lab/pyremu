/*
    batch_wait.c — TEE_IOC_BATCH_WAIT (544) 的实现

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#include "../drv_internal.h"
#include "ioctl_ops.h"
#include "tee_enclave_drv.h"

/* 544: 等待整批完成. 等待期间成员在本 hart 上运行,
 * 须在进入飞地期间关中断并禁止抢占, 交还之后再恢复. */
long tee_ioctl_batch_wait(unsigned long arg) {
	struct tee_batch_token_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	struct tee_guest_state guest_state = tee_guest_enter();
	ret = sbi_enclave_ecall_1(SBI_ENCLAVE_EXT_BATCH_WAIT, kargs.batch_id);
	tee_guest_exit(guest_state);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: BATCH_WAIT(544) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return 0;
}

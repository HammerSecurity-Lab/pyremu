/*
    batch_enclaves.c — 批量可信应用 (540 至 546) 的实现

    每次提交为每个载荷创建一个独立飞地. 清单与载荷经内核缓冲区中转, M 模式只读取
    U=0 的页, 与 514/515 的处理一致.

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
		SBI_ENCLAVE_BATCH_BEGIN, (unsigned long)manifest_buf, kargs.manifest_len,
		kargs.count, kargs.flags
	);
	vfree(manifest_buf);
	if ((long)ret.error < 0) {

		if ((long)ret.error == SBI_ERR_NO_SHMEM) {
			pr_debug(
				"tee_enclave: BATCH_BEGIN(540) capacity rejection, error=%ld\n",
				ret.error
			);
		} else {
			pr_err("tee_enclave: BATCH_BEGIN(540) failed, error=%ld\n", ret.error);
		}
		return sbi_err_to_errno((long)ret.error);
	}
	kargs.batch_id = (unsigned long long)ret.error;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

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
		SBI_ENCLAVE_BATCH_ADD, kargs.batch_id, (unsigned long)payload_buf,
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

/* 542: 提交批次. 成功时成员数写入 a0, 由 ioctl 返回值带回. */
long tee_ioctl_batch_commit(unsigned long arg) {
	struct tee_batch_token_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_1(SBI_ENCLAVE_BATCH_COMMIT, kargs.batch_id);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: BATCH_COMMIT(542) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return (long)ret.error;
}

/* 543: 查询一项. */
long tee_ioctl_batch_item(unsigned long arg) {
	struct tee_batch_item_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_2(SBI_ENCLAVE_BATCH_ITEM, kargs.batch_id, kargs.index);
	if ((long)ret.error < 0) {
		return sbi_err_to_errno((long)ret.error);
	}
	kargs.enclave_id = (unsigned long long)ret.error;
	kargs.state		 = (unsigned long long)ret.value;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

/* 544: 等待整批完成. */
long tee_ioctl_batch_wait(unsigned long arg) {
	struct tee_batch_token_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_1(SBI_ENCLAVE_BATCH_WAIT, kargs.batch_id);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: BATCH_WAIT(544) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return 0;
}

/* 545: 查询一项的结果. */
long tee_ioctl_batch_result(unsigned long arg) {
	struct tee_batch_result_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_2(SBI_ENCLAVE_BATCH_RESULT, kargs.batch_id, kargs.index);
	if ((long)ret.error < 0) {
		return sbi_err_to_errno((long)ret.error);
	}
	kargs.state		= (unsigned long long)ret.error;
	kargs.exit_code = (unsigned long long)ret.value;
	if (copy_to_user((void __user *)arg, &kargs, sizeof(kargs))) {
		return -EFAULT;
	}
	return 0;
}

/* 546: 释放批记录. */
long tee_ioctl_batch_release(unsigned long arg) {
	struct tee_batch_token_args kargs;
	struct sbiret ret;

	if (copy_from_user(&kargs, (void __user *)arg, sizeof(kargs))) {
		return -EFAULT;
	}
	ret = sbi_enclave_ecall_1(SBI_ENCLAVE_BATCH_RELEASE, kargs.batch_id);
	if ((long)ret.error < 0) {
		pr_err("tee_enclave: BATCH_RELEASE(546) failed, error=%ld\n", ret.error);
		return sbi_err_to_errno((long)ret.error);
	}
	return 0;
}

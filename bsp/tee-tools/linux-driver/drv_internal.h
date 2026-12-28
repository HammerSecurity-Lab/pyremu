/*
    drv_internal.h — 驱动内各源文件共用的声明

    只在本目录内使用, 不对外暴露.

    SPDX-License-Identifier: MIT
*/

#ifndef TEE_ENCLAVE_DRV_INTERNAL_H
#define TEE_ENCLAVE_DRV_INTERNAL_H

#include <asm/sbi.h>
#include <linux/fs.h>
#include <linux/types.h>

/* 进入飞地期间的中断与抢占状态. */
struct tee_guest_state {
	unsigned long flags;
	bool is_context_tracked;
};

struct tee_guest_state tee_guest_enter(void);
void tee_guest_exit(struct tee_guest_state guest_state);

/* 按参数个数封装 SBI 调用, 参数含义见各调用号的注释. */
struct sbiret sbi_enclave_ecall_0(unsigned long func_id);
struct sbiret sbi_enclave_ecall_1(
	unsigned long func_id,
	unsigned long a0_val
);
struct sbiret sbi_enclave_ecall_2(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val
);
struct sbiret sbi_enclave_ecall_3(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val
);
struct sbiret sbi_enclave_ecall_4(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val,
	unsigned long a3_val
);
struct sbiret sbi_enclave_ecall_5(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val,
	unsigned long a3_val,
	unsigned long a4_val
);
struct sbiret sbi_enclave_ecall_6(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val,
	unsigned long a3_val,
	unsigned long a4_val,
	unsigned long a5_val
);

/* 把用户态 argv 序列化为内核缓冲区; 成功时 *out_buf 由 kfree 释放. */
int serialize_argv(
	unsigned long long argv_ptr,
	unsigned long long argc,
	void **out_buf
);

/* SBI 错误码到 errno 的换算. */
int sbi_err_to_errno(long err);

/* 记录失败的 SBI 调用并返回对应 errno. */
long tee_sbi_error(
	const char *op,
	long sbi_error
);

/* ioctl 分发, 由 drv_main.c 的 file_operations 引用. */
long tee_ioctl(
	struct file *filp,
	unsigned int cmd,
	unsigned long arg
);

#endif /* TEE_ENCLAVE_DRV_INTERNAL_H */

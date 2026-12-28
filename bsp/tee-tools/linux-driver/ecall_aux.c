/*
    ecall_aux.c — SBI 飞地调用的执行辅助

    本文件汇集发起 SBI 调用所需的部分: 进入飞地期间的中断与抢占状态, 各调用号
    的参数个数封装, 宿主 argv 的序列化, 以及 SBI 错误码到 errno 的换算.

    SPDX-License-Identifier: MIT
*/

#include <asm/sbi.h>
#include <linux/atomic.h>
#include <linux/context_tracking.h>
#include <linux/cpumask.h>
#include <linux/irqflags.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "drv_internal.h"
#include "enclave_abi.h"

static atomic_t g_guest_count = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(g_guest_wait);

/*
 * 同一时刻最多让一个 CPU 留在飞地之外. 飞地执行停留在机器模式期间该 hart
 * 无法调度 Linux 任务; 若全部在线 CPU 都进入飞地, RCU 宽限期线程无法运行,
 * 长时间批次会出现 rcu_sched stall 与 NMI 超时. 等待槽位的调用方在 Linux 中
 * 睡眠, 使至少一个 CPU 保持可调度.
 */
static int guest_slot_limit(void) {
	int cpus = num_online_cpus();
	return cpus > 1 ? cpus - 1 : 1;
}

static void guest_slot_acquire(void) {
	for (;;) {
		int limit = guest_slot_limit();
		int count = atomic_read(&g_guest_count);

		if (count < limit &&
			atomic_cmpxchg(&g_guest_count, count, count + 1) == count) {
			return;
		}
		wait_event(g_guest_wait, atomic_read(&g_guest_count) < guest_slot_limit());
	}
}

static void guest_slot_release(void) {
	atomic_dec(&g_guest_count);
	wake_up_all(&g_guest_wait);
}

/*
 * 进入飞地期间关中断并禁止抢占。所有待响应的中断均推迟到交还控制权后处理
 *
 * 上下文跟踪生效时本 hart 在飞地执行期内处于 RCU 扩展静默态, RCU 不等待它回应;
 * 未生效时只在进入与交还处各报告一次静默态, 其间开始的宽限期仍会等待本 hart
 * 直至报告停顿, 故要求内核配置 CONFIG_CONTEXT_TRACKING_USER_FORCE=y.
 *
 * 用 local_irq_save/restore 而非 disable/enable确保交还与进入时的中断状态一致.
 */
struct tee_guest_state tee_guest_enter(void) {
	struct tee_guest_state guest_state;

	preempt_disable();
	local_irq_save(guest_state.flags);
	vtime_account_guest_enter();
	guest_state.is_context_tracked = context_tracking_guest_enter();
	if (!guest_state.is_context_tracked) {
		pr_warn_once(
			"tee_enclave: context tracking is disabled, "
			"RCU cannot treat enclave execution as an extended quiescent state; "
			"enable CONFIG_CONTEXT_TRACKING_USER_FORCE\n"
		);
		rcu_note_context_switch(false);
	}
	return guest_state;
}

void tee_guest_exit(struct tee_guest_state guest_state) {
	context_tracking_guest_exit();
	if (!guest_state.is_context_tracked) {
		rcu_note_context_switch(false);
	}
	vtime_account_guest_exit();
	local_irq_restore(guest_state.flags);
	preempt_enable();
}

/*
 * 飞地扩展的全部 SBI 调用统一经过这里进入与离开飞地执行窗口. 窗口内关中断并
 * 禁止抢占, 上下文跟踪生效时本 hart 处于 RCU 扩展静默态, 使长时间停留在机器
 * 模式的 544, 547 以及批量提交与回收路径不会被 RCU 判定为停顿.
 */
static struct sbiret sbi_enclave_ecall_guest(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val,
	unsigned long a3_val,
	unsigned long a4_val,
	unsigned long a5_val
) {
	struct tee_guest_state guest_state;
	struct sbiret ret;

	guest_slot_acquire();
	guest_state = tee_guest_enter();
	ret			= sbi_ecall(
		SBI_ENCLAVE_EXT_ID, func_id, a0_val, a1_val, a2_val, a3_val, a4_val, a5_val
	);
	tee_guest_exit(guest_state);
	guest_slot_release();
	return ret;
}

struct sbiret sbi_enclave_ecall_5(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val,
	unsigned long a3_val,
	unsigned long a4_val
) {
	return sbi_enclave_ecall_guest(
		func_id, a0_val, a1_val, a2_val, a3_val, a4_val, 0
	);
}

/* ENTER 需六个参数:
 * a0..a4 为 enclave_id,argc,argv,payload地址,载荷长度,
 * a5 为管理令牌.
 */
struct sbiret sbi_enclave_ecall_6(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val,
	unsigned long a3_val,
	unsigned long a4_val,
	unsigned long a5_val
) {
	return sbi_enclave_ecall_guest(
		func_id, a0_val, a1_val, a2_val, a3_val, a4_val, a5_val
	);
}

struct sbiret sbi_enclave_ecall_2(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val
) {
	return sbi_enclave_ecall_guest(func_id, a0_val, a1_val, 0, 0, 0, 0);
}

/* MODULE_SIZE: a0..a2 为 enclave_id,token,映像字节数. */
struct sbiret sbi_enclave_ecall_3(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val
) {
	return sbi_enclave_ecall_guest(func_id, a0_val, a1_val, a2_val, 0, 0, 0);
}

/* MODULE_IMG: a0..a3 为 enclave_id,token,宿主缓冲区地址,映像字节数. */
struct sbiret sbi_enclave_ecall_4(
	unsigned long func_id,
	unsigned long a0_val,
	unsigned long a1_val,
	unsigned long a2_val,
	unsigned long a3_val
) {
	return sbi_enclave_ecall_guest(func_id, a0_val, a1_val, a2_val, a3_val, 0, 0);
}

struct sbiret sbi_enclave_ecall_0(unsigned long func_id) {
	return sbi_enclave_ecall_guest(func_id, 0, 0, 0, 0, 0, 0);
}

struct sbiret sbi_enclave_ecall_1(
	unsigned long func_id,
	unsigned long a0_val
) {
	return sbi_enclave_ecall_guest(func_id, a0_val, 0, 0, 0, 0, 0);
}

int serialize_argv(
	unsigned long long argv_ptr,
	unsigned long long argc,
	void **out_buf
) {
	unsigned long *uargv = NULL;
	size_t *lens		 = NULL;
	void *buf			 = NULL;
	int rc				 = 0;

	*out_buf = NULL;
	if (argc == 0 || argv_ptr == 0) {
		return 0;
	}
	if (argc > TEE_MAX_ARGC) {
		return -E2BIG;
	}

	size_t nargc = (size_t)argc;

	uargv = kmalloc_array(nargc, sizeof(unsigned long), GFP_KERNEL);
	if (!uargv) {
		return -ENOMEM;
	}
	if (
		copy_from_user(
			uargv, (void __user *)(unsigned long)argv_ptr,
			nargc * sizeof(unsigned long)
		) //
	) {
		rc = -EFAULT;
		goto out;
	}

	lens = kmalloc_array(nargc, sizeof(size_t), GFP_KERNEL);
	if (!lens) {
		rc = -ENOMEM;
		goto out;
	}
	size_t total = nargc * sizeof(unsigned long);
	for (size_t i = 0; i < nargc; i++) {
		long n = strnlen_user((char __user *)uargv[i], TEE_MAX_ARGSTRLEN);
		if (n == 0) {
			rc = -EFAULT;
			goto out;
		}
		if (n > TEE_MAX_ARGSTRLEN) {
			rc = -E2BIG;
			goto out;
		}
		lens[i] = (size_t)n;
		total += (size_t)n;
	}

	buf = vmalloc(total);
	if (!buf) {
		rc = -ENOMEM;
		goto out;
	}

	unsigned long *slots = buf;
	char *strs			 = (char *)(slots + nargc);
	size_t off			 = 0;
	for (size_t i = 0; i < nargc; i++) {
		slots[i] = (unsigned long)(strs + off);
		if (copy_from_user(strs + off, (char __user *)uargv[i], lens[i])) {
			vfree(buf);
			buf = NULL;
			rc	= -EFAULT;
			goto out;
		}
		off += lens[i];
	}

	*out_buf = buf;
	buf		 = NULL;

out:
	kfree(lens);
	kfree(uargv);
	return rc;
}

/* SBI 错误码解释 */
int sbi_err_to_errno(long err) {
	switch (err) {
	case SBI_ERR_FAILURE:
		return -EIO;
	case SBI_ERR_NOT_SUPPORTED:
		return -EOPNOTSUPP;
	case SBI_ERR_INVALID_PARAM:
	case SBI_ERR_INVALID_STATE:
		return -EINVAL;
	case SBI_ERR_DENIED:
	case SBI_ERR_DENIED_LOCKED:
		return -EACCES;
	case SBI_ERR_INVALID_ADDRESS:
		return -EFAULT;
	case SBI_ERR_ALREADY_AVAILABLE:
	case SBI_ERR_ALREADY_STARTED:
	case SBI_ERR_ALREADY_STOPPED:
		return -EALREADY;
	case SBI_ERR_NO_SHMEM:
		return -ENOMEM;
	case SBI_ERR_BAD_RANGE:
		return -ERANGE;
	case SBI_ERR_TIMEOUT:
		return -ETIMEDOUT;
	case SBI_ERR_ENCLAVE_QUEUE_FULL:
		/* 该 TA 已有未取回的模块请求: 本次请求未被受理, 已有请求不受影响. */
		return -EBUSY;
	case SBI_ERR_ENCLAVE_GONE:
		/* 等待期内该编号的飞地已被终止: 该对象不再存在, 重试同一编号不会成功. */
		return -ENOENT;
	case SBI_ERR_IO:
	default:
		return -EIO;
	}
}

long tee_sbi_error(
	const char *op,
	long sbi_error
) {
	long rc = sbi_err_to_errno(sbi_error);

	pr_err("tee_enclave: %s failed, sbi_error=%ld, errno=%ld\n", op, sbi_error, rc);
	return rc;
}

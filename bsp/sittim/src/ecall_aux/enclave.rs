//! 飞地生命周期与宿主交互相关的 ecall.

use core::arch::asm;

use crate::consts::*;
use crate::trap::hang::park;

use super::common::ecall_3;

#[inline]
pub fn enclave_call_suspend(short_msg: u64) -> (u64, u64, u64) {
	enclave_call_suspend_with_ta(short_msg, 0)
}

/// 携带 TA 标识的让出调用: `ta_id` 写入 a1, 供 M 模式把模块请求归属到对应 TA.
#[inline]
pub fn enclave_call_suspend_with_ta(short_msg: u64, ta_id: u64) -> (u64, u64, u64) {
	let a0: u64;
	let a1: u64;
	let a2: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_SUSPEND,
			in("a0") short_msg,
			inlateout("a1") ta_id => a1,
			lateout("a0") a0,
			lateout("a2") a2,
		);
	}
	(a0, a1, a2)
}

/// 通知 M 模式启动阶段结束, 释放启动代码分区供本 TA 装载代码段.
/// 返回 0 表示成功, 其余为 SBI 错误码.
#[inline]
pub fn enclave_call_boot_done() -> u64 {
	(unsafe { ecall_3(ENCLAVE_EXT_ID, ENCLAVE_CALL_BOOT_DONE, 0, 0, 0) }).0
}

/// 按 TA 标识取回本飞地模块请求的结果, 返回
/// `(执行结果, 宿主报告的字节数, 接收内存范围首字节的物理地址, 实际写入的字节数)`.
#[inline]
pub fn enclave_call_module_result(ta_id: u64) -> (u64, u64, u64, u64) {
	let a0: u64;
	let a1: u64;
	let a2: u64;
	let a3: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_MODULE_RESULT,
			in("a0") ta_id,
			lateout("a0") a0,
			lateout("a1") a1,
			lateout("a2") a2,
			lateout("a3") a3,
		);
	}
	(a0, a1, a2, a3)
}

/// 登记模块映像接收缓冲区, 入参为缓冲区的起始虚拟地址、字节数与 TA 标识。
///
/// 返回 0 表示已登记, 其余取值为 SBI 错误码。
#[inline]
pub fn enclave_call_module_img_recv_buf(va: u64, len: u64, ta_id: u64) -> u64 {
	(unsafe {
		ecall_3(
			ENCLAVE_EXT_ID,
			ENCLAVE_CALL_MODULE_IMG_RECV_BUF,
			va,
			len,
			ta_id,
		)
	})
	.0
}

/// 释放并返回到host
pub fn enclave_call_exit(code: u64) -> ! {
	unsafe {
		ecall_3(ENCLAVE_EXT_ID, ENCLAVE_CALL_SHUTDOWN, code, 0, 0);
	}
	// 退出调用返回说明固件没有终止本飞地. 此处不再经 fault_halt 处置, 否则批成员
	// 会再次走退出路径, 在退出与挂起之间反复; 统一冻结并保持中断打开.
	crate::println!("enclave_call_exit: ecall returned\n");
	park()
}

/// Returns a flags bitmask: bit0=SHUTDOWN_REQUESTED.
#[inline]
pub fn enclave_call_query_requests() -> u64 {
	let ret: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_QUERY_REQUESTS,
			lateout("a0") ret,
		);
	}
	ret
}

/// 请求 M 模式加载 stval 所属的区域节点, 使本次访问故障的指令可以重试.
///
/// 返回 0 表示 M 模式已加载该区域并刷新本域翻译缓存, 调用方重试原访问即可;
/// 返回 M 模式 enclave_types.h 的 SBI_ERR_ENCLAVE_ACCESS_UNRECOVERABLE 表示该次访问
/// 不可恢复, 加载无法使它成立, 重试不会成功.
#[inline]
pub fn enclave_call_unmatched_acc_fault(stval: u64, scause: u64) -> u64 {
	(unsafe {
		ecall_3(
			ENCLAVE_EXT_ID,
			ENCLAVE_CALL_UNMATCHED_ACC_FAULT,
			stval,
			scause,
			0,
		)
	})
	.0
}

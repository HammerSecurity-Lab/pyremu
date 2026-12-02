//! 查询、随机数、定时器与控制台输出相关的 ecall.

use core::arch::asm;

use crate::constants::*;
use crate::csr;
use crate::probe_feats::PlatformFeatures;

use super::common::ecall_3;
use crate::mm::va_to_pa;

/// Get the current enclave ID.
#[inline]
#[allow(dead_code)]
pub fn enclave_call_get_id() -> u64 {
	let ret: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_GET_ID,
			lateout("a0") ret,
		);
	}
	ret
}

#[inline]
#[allow(dead_code)]
pub fn enclave_call_get_hartid() -> u64 {
	let ret: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_GET_HARTID,
			lateout("a0") ret,
		);
	}
	ret
}

/// 请求 M-mode 向buf写入随机字节, 返回实际写入的字节数.
///
/// 缓冲区地址以物理地址形式交给 M-mode, 因此只可用于运行时
/// 自身的内存; 载荷的缓冲区是 U 模式虚拟地址, 须先分块拷入本地缓冲.
/// 失败时返回 0 表示未写入任何字节.
#[inline]
pub fn enclave_call_get_rand_num(buf: &mut [u8]) -> u64 {
	let Some(pa) = va_to_pa(buf.as_ptr() as u64) else {
		return 0;
	};
	(unsafe {
		ecall_3(
			ENCLAVE_EXT_ID,
			ENCLAVE_CALL_GET_RAND_NUM,
			pa,
			buf.len() as u64,
			0,
		)
	})
	.0
}

/// 使用ecall通过传统SBI控制台输出接口输出单个字符
#[inline]
#[allow(dead_code)]
pub fn sbi_putchar(c: u8) {
	unsafe {
		asm!(
			"ecall",
			in("a7") SBI_LEGACY_PUTCHAR_EXT,
			in("a6") 0_u64,
			in("a0") c as u64,
		);
	}
}

/// 通过ecall请求向固件侧调用串口输出
#[inline]
pub fn sbi_console_write(buf: &[u8]) {
	if let Some(pa) = va_to_pa(buf.as_ptr() as u64) {
		let len = buf.len() as u64;
		let ret: u64;
		unsafe {
			asm!(
				"ecall",
				in("a7") SBI_DBCN_EXT,
				in("a6") SBI_DBCN_CONSOLE_WRITE,
				in("a0") len,
				in("a1") pa,
				in("a2") 0_u64,
				lateout("a0") ret,
			);
		}
		if ret == 0 {
			return;
		}
	}
	for &byte in buf {
		sbi_putchar(byte);
	}
}

/// 请求设置定时器中断
#[inline]
pub fn sbi_set_timer(stime_value: u64) {
	unsafe {
		ecall_3(SBI_TIMER_EXT, SBI_SET_TIMER_FUNC, stime_value, 0, 0);
	}
}

/// 设定下一次 S 模式时钟中断的截止时间。
///
/// 平台提供 sstc 时直接写 stimecmp; 否则经 SBI TIME 调用交给 M 模式, 由机器模式的
/// 定时器事件列表按最早的截止时间设定 mtimecmp。挂起位不在本函数内清除: sip.STIP 对
/// S 模式只读, 无 sstc 时由 M 模式在设定时清除, 有 sstc 时由硬件在写入未来的
/// stimecmp 时清除。
#[inline]
pub fn set_smode_timer(deadline: u64) {
	if PlatformFeatures::load().has_sstc() {
		csr::write_stimecmp(deadline);
	} else {
		sbi_set_timer(deadline);
	}
}

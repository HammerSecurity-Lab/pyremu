//! 内存池与地址换算相关的 ecall.

use core::arch::asm;

use crate::consts::*;

use super::common::ecall_3;

/// Request 2 MiB memory chunks from M-mode.
/// `attr` 给出这批分区的类别.
/// 返回 `(allocated_count, physical_address)`.
pub fn enclave_call_mem_alloc(chunk_nums: u64, attr: u64) -> (u64, u64) {
	unsafe { ecall_3(ENCLAVE_EXT_ID, ENCLAVE_CALL_MEM_ALLOC, 0, chunk_nums, attr) }
}

/// 归还本飞地拥有的连续分区段, 仅用于释放装载完成后的载荷暂存分区.
/// 返回 0 表示成功, 其余取值为 SBI 错误码.
#[inline]
pub fn enclave_call_mem_free(paddr: u64, partition_num: u64) -> u64 {
	(unsafe {
		ecall_3(
			ENCLAVE_EXT_ID,
			ENCLAVE_CALL_MEM_FREE,
			paddr,
			partition_num,
			0,
		)
	})
	.0
}

/// 设置 [paddr, paddr + partition_num * 2 MiB) 的类别。
/// 区间须按 2 MiB 分区对齐并整体落在本飞地拥有的分区内。
/// 返回 0 表示成功, 其余取值为 SBI 错误码。
#[inline]
pub fn enclave_call_set_mem_attr(paddr: u64, partition_num: u64, attr: u64) -> u64 {
	(unsafe {
		ecall_3(
			ENCLAVE_EXT_ID,
			ENCLAVE_CALL_SET_MEM_CLASS,
			paddr,
			partition_num,
			attr,
		)
	})
	.0
}

/// 向M模式查询可信应用内存池的容量.
/// 返回 `(free_total, max_contiguous, total)` in units of 2 MiB partitions.
#[inline]
#[allow(dead_code)]
pub fn enclave_call_get_available_mem() -> (u64, u64, u64) {
	let a0: u64;
	let a1: u64;
	let a2: u64;
	unsafe {
		asm!(
			"ecall",
			in("a7") ENCLAVE_EXT_ID,
			in("a6") ENCLAVE_CALL_GET_AVAILABLE_MEM,
			in("a0") 0,
			in("a1") 0,
			in("a2") 0,
			lateout("a0") a0,
			lateout("a1") a1,
			lateout("a2") a2,
		);
	}
	(a0, a1, a2)
}

//! 内存管理与地址翻译.
//!
//! ``mem`` 维护 S 模式页池与各段的映射, ``paging`` 实现 Sv39 页表操作与
//! 地址换算所需的页表接口.

pub mod mem;
pub mod paging;

use crate::constants::*;
use crate::context;

/// 把运行时的虚拟地址换算为物理地址, 供按物理地址解释参数的调用使用.
/// 缓冲区是栈上局部量, MMU 使能后其地址落入高 VA 空间.
///
/// 未建立映射时返回 None, 由调用方决定失败后的相应处理.
#[inline]
pub fn va_to_pa(va: u64) -> Option<u64> {
	// 模块内存范围的判定必须先于管理器内存范围: 模块内存基地址高于管理器内存基地址,
	// 不先判定则模块地址落进按管理器内存范围换算的分支并得到错误的物理地址。
	// 模块各块的物理地址由独立一次分配取得, 块间不保证连续, 无固定偏移可用,
	// 故按页表查询。
	if va >= ENCLAVE_MODULE_LOAD_VA_INIT {
		return paging::get_pa(va);
	}
	if va >= ENCLAVE_MAN_VA_START {
		// 管理程序自身的三段: 共享代码段、数据段与 S 模式页池. 页池的虚拟地址
		// 高于数据段, 故先判定.
		let ctx = context::ctx();
		if va >= ctx.smode_pool.va {
			Some(ctx.smode_pool.pa + (va - ctx.smode_pool.va))
		} else if va >= ENCLAVE_MAN_VA_START + CHUNK_2M_SIZE {
			Some(ctx.data_pa + (va - (ENCLAVE_MAN_VA_START + CHUNK_2M_SIZE)))
		} else {
			Some(ctx.code_pa + (va - ENCLAVE_MAN_VA_START))
		}
	} else if va >= LINEAR_MAP_OFFSET {
		// 载荷/argv 的线性映射所得地址 VA = PA + LINEAR_MAP_OFFSET.
		Some(va.wrapping_sub(LINEAR_MAP_OFFSET))
	} else {
		// MMU 未使能时.
		Some(va)
	}
}

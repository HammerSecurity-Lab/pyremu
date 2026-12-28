//! 调试断点判定与上下文转换.

use crate::ffi::FfiBpCtx;

/// 判定当前取指地址是否命中调试断点.
#[inline(always)]
pub(crate) fn check_bp_hit(
	pc: u64,
	breakpoints: &[u64],
	fetch_pa: Option<u64>,
) -> bool {
	if breakpoints.is_empty() {
		return false;
	}
	// 直接比较虚拟地址, 覆盖设在虚拟地址上的断点.
	if breakpoints.iter().any(|&bp| bp == pc) {
		return true;
	}
	// 再比较物理地址, 覆盖设在物理地址上的断点: 启用 MMU 地址翻译时 PC 是虚拟地址,
	// 断点值可能是物理地址. 判定与 Python 侧 ``_bp_match_pc`` 一致.
	if let Some(pa) = fetch_pa {
		if pa != pc {
			return breakpoints.iter().any(|&bp| bp == pa);
		}
	}
	false
}

/// 把 FFI 断点上下文转换为断点地址切片; 未提供断点时返回空切片.
pub(crate) unsafe fn build_breakpoints(bp: *const FfiBpCtx) -> &'static [u64] {
	if bp.is_null() {
		return &[];
	}
	let bp = &*bp;
	if bp.count == 0 || bp.addrs.is_null() {
		return &[];
	}
	std::slice::from_raw_parts(bp.addrs, bp.count as usize)
}

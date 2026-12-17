//! 主存、PMP 与 TLB 的跨 FFI 结构.

/// 主存范围与 PIE 链接地址区间构成的内存上下文.
#[repr(C)]
pub struct MemCtx {
	pub ram: *mut u8,
	pub ram_size: u64,
	pub ram_base: u64,
	pub shadow_base: u64,
	pub shadow_size: u64,
}

/// 跨 FFI 边界的 PMP 配置.
/// Rust 借此就地写回 PMP 的 CSR 取值.
#[repr(C)]
pub struct FfiPmpCtx {
	pub cfg: *mut u8,
	pub addr: *mut u64,
	pub num: u8,
	pub pmpsplit: u8,
}

/// 跨 FFI 边界的内存与保护上下文，暂存有主存范围、PIE 链接地址区间与 PMP.
#[repr(C)]
pub struct FfiMemCtx {
	pub mem: *const MemCtx,
	pub pmp: *const FfiPmpCtx,
}

/// TLB 刷新计数跨 FFI 边界传递的两处存放位置. 两处均由调用方持有, 引擎每轮
/// 结束把取值写回, 故两个调用之间积累的刷新对下一轮仍然可见.
#[repr(C)]
pub struct FfiTlbCtx {
	pub flush_cnt: *mut u64,
	pub flush_cnt_per_hart: *mut u64,
}

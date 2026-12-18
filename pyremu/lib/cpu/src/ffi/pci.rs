//! PCIe ECAM 配置空间的跨 FFI 结构.

/// 单个 PCIe 功能的配置空间共享字节与 BAR 写入掩码.
#[repr(C)]
pub struct FfiPciFunctionCtx {
	/// 总线、设备与功能号组成的 16 位请求号.
	pub bdf: u64,
	/// 256 字节配置头的共享缓冲区地址.
	pub config: *mut u8,
	/// 六个 BAR 寄存器各自的 32 位可写地址位掩码.
	pub bar_writable: [u32; 6],
	/// MSI-X 消息控制寄存器在配置空间中的偏移; 取 0 表示没有 MSI-X.
	pub msix_control_offset: u32,
}

unsafe impl Send for FfiPciFunctionCtx {}
unsafe impl Sync for FfiPciFunctionCtx {}

/// 跨 FFI 边界的 PCIe ECAM 主机桥上下文.
#[repr(C)]
pub struct FfiPciEcamCtx {
	/// ECAM 窗口在物理地址空间中的基址.
	pub base: u64,
	/// ECAM 设备区间的字节数.
	pub size: u64,
	/// 总线范围对应的有效 ECAM 字节数.
	pub window_size: u64,
	/// 已挂接功能的元数据数组.
	pub functions: *const FfiPciFunctionCtx,
	/// 已挂接功能的个数.
	pub num_functions: u64,
	/// 起始总线号.
	pub bus_start: u32,
	/// 结束总线号.
	pub bus_end: u32,
}

unsafe impl Send for FfiPciEcamCtx {}
unsafe impl Sync for FfiPciEcamCtx {}

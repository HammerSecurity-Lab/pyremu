//! 跨线程传递的 FFI 裸指针包装类型.

use std::sync::atomic::AtomicU64;

use crate::ffi::{DevAddrInfo, FfiDeviceEntry};

//  FFI 裸指针的 Send 与 Sync 包装类型
//
// Python 在整个 FFI 调用期间占有对内存的使用权，例如 bytearray, ctypes 数组.
// 这些包装类型断言 Send 与 Sync, 使其可以安全地跨线程边界传递.

/// 设置 ``MemCtx`` 的 Send 与 Sync 类型.
///
/// # Safety
/// Python 侧的 FFI 调用方必须保持其传递的内存是有效的.
#[derive(Clone, Copy)]
pub(crate) struct SharedMemCtx {
	pub ram: *mut u8,
	pub ram_size: u64,
	pub ram_base: u64,
	pub shadow_base: u64,
	pub shadow_size: u64,
	/// 每个 hart 的 LR 与 SC 预留槽位. LR 把 slot[hid] 置为物理地址,
	/// 任一存储指令清除所有槽位. 该数组在 ``ModuleState`` 中分配.
	pub lr_reserved: *mut AtomicU64,
}
unsafe impl Send for SharedMemCtx {}
unsafe impl Sync for SharedMemCtx {}

/// 包装 PMP 指针的 Send 与 Sync 类型.
#[derive(Clone, Copy)]
pub(crate) struct SharedPmpCtx {
	pub cfg: *mut u8,
	pub addr: *mut u64,
	pub num: u8,
}
unsafe impl Send for SharedPmpCtx {}
unsafe impl Sync for SharedPmpCtx {}

/// 包装设备登记表与 MMIO 地址表指针的 Send 与 Sync 类型.
///
/// 设备之间只以 `kind` 与上下文指针区分, 本结构不随设备数量或种类改变.
#[derive(Clone, Copy)]
pub(crate) struct SharedDevCtx {
	/// 设备登记表; `dev_num` 为其中的条目数.
	pub devices: *const FfiDeviceEntry,
	pub dev_num: u64,
	/// MMIO 地址范围表; `addrs_num` 为其中的条目数.
	pub addrs: *const DevAddrInfo,
	pub addrs_num: u64,
}
unsafe impl Send for SharedDevCtx {}
unsafe impl Sync for SharedDevCtx {}

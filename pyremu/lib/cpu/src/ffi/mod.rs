//! FFI 边界上下文结构体: 与 Python ctypes 逐一对应的 `#[repr(C)]` 定义.
//!
//! 按设备与子系统分文件存放: 处理器与设备表共用的登记结构保留在本模块,
//! 其余位于 ``mem``、``interrupt``、``uart``、``serial``、``spi``、``virtio``
//! 与 ``watchdog`` 子模块, 并在本模块统一重导出. 处理器自身的状态
//! ``HartState``、``TlbEntry`` 与 ``ImsicFile`` 位于 [state](crate::state).
//!
//! 布局约束: 每个结构体在 Python 侧都有 ctypes 镜像, 两侧必须逐字段一致,
//! 否则 Rust 在错误的偏移处读取字段而引发段错误.

use crate::hook::FfiHookCtx;
use crate::state::HartState;

mod consts;
mod interrupt;
mod mem;
mod pci;
mod serial;
mod spi;
mod uart;
mod virtio;
mod watchdog;

pub use consts::*;
pub use interrupt::*;
pub use mem::*;
pub use pci::*;
pub use serial::*;
pub use spi::*;
pub use uart::*;
pub use virtio::*;
pub use watchdog::*;

#[repr(C)]
pub struct InstrToBeExec {
	pub total_instrs: u64,
	pub exit_reason: u8,
	pub exit_hart_id: u8,
	pub exit_pc: u64,
	pub exit_instr: u32,
	pub trap_cause: u32,
	pub trap_tval: u64,
	pub trap_is_interrupt: u8,
	pub trap_delegated: u8,
	pub _pad: [u8; 6],
}

/// 跨 FFI 边界的各设备 MMIO 地址范围.
///
/// 由 ``FfiDevicesCtx`` 携带.
/// 一个设备地址窗口.
#[repr(C)]
pub struct DevAddrInfo {
	pub base: u64,
	pub end: u64,
	pub attr: u64,
	pub data_len: u64,
	pub data: *const u8,
}

/// 跨 FFI 传递的设备窗口表.
#[repr(C)]
pub struct DevMMIOAddrInfo {
	pub addrs: *const DevAddrInfo,
	pub num: u64,
}

#[repr(C)]
pub struct FfiHartCtx {
	pub states: *mut HartState,
	pub harts_num: u32,
	pub instr_group: *mut InstrToBeExec,
	pub stop_flag: *const u8,
	pub ext_irq: *mut FfiExtIrqCtx,
	/// 通用执行钩子上下文; 为空表示不启用钩子.
	pub hook: *const FfiHookCtx,
}

/// 跨 FFI 边界的设备登记项.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfiDeviceEntry {
	/// 类别专属上下文; 由引擎按 `kind` 解释.
	pub ctx: *mut core::ffi::c_void,
	/// 设备的 MMIO 基址; 不占用 MMIO 的设备取 0.
	pub base: u64,
	/// 设备类别.
	pub kind: u64,
}

/// 跨 FFI 边界的设备上下文: MMIO 地址范围表与设备登记表.
#[repr(C)]
pub struct FfiDevicesCtx {
	pub dev: *const DevMMIOAddrInfo,
	pub devices: *const FfiDeviceEntry,
	pub num: u64,
}

/// 跨 FFI 边界传递的断点配置.
#[repr(C)]
pub struct FfiBpCtx {
	pub addrs: *const u64,
	pub count: u32,
}

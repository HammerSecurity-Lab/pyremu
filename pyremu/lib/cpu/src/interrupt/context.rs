//! 并发安全的中断与 hart 表上下文.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicU8};

use crate::ffi::FfiClintCtx;
use crate::state::HartState;

//  并发安全的 CLINT 上下文结构

/// 时钟源与定时器比较状态.
///
/// 由 CLINT 的 mtime、各 hart 的 mtimecmp 与时钟源频率组成. 与 hart 表分开,
/// 使只使用定时器的路径不必接触跨 hart 的唤醒句柄.
pub struct TimerCtx {
	pub base: u64,
	/// 共享 mtime 计数器, 由 ``advance_clock_source`` 按已执行的指令条数
	/// 推进, 据此换算受调试程序的 mtime.
	pub mtime: *const AtomicU64,
	/// 指令计数换算 mtime 的亚 tick 余数, 由调用方跨轮持有.
	pub mtime_frac: *const AtomicU64,
	/// 每个 hart 的 mtimecmp 寄存器, 按 hart_id 索引.
	pub mtimecmp: *const AtomicU64,
	/// mtime 时钟源频率, 单位为 Hz; 为 0 时表示禁用时钟源.
	pub timebase_hz: u64,
}

/// 跨 hart 的 hart 表、唤醒句柄与 IPI 通道.
///
/// MSIP 建模为边沿计数器而非电平: 每次写入 1 都递增该 hart 的计数器,
/// ``sync_msip`` 与此前记录的取值比较以识别新的边沿. 连续写入 1 而中间没有
/// 写入 0 的情形因此不会漏检, 纯电平检测会漏掉这种情形.
pub struct HartTable {
	/// 每个 hart 的 MSIP 电平字节, 按 hart_id 索引.
	pub msip: *const AtomicU8,
	pub harts_num: u32,
	pub msip_pending: Cell<*const AtomicU64>,
	pub hart_threads: Cell<*const std::thread::Thread>,
	/// 每个 hart 的 ``HartState`` 数组.
	///
	/// 双重用途:
	/// 1. 跨 hart 读取 ``stimecmp`` (SSTC). ``wfi_check_all_idle`` 据此在全部
	///    hart 处于 WFI 空闲时确定下一截止时间并以 WFI_WAIT 退出. 此处不推进
	///    mtime; Python 侧按真实剩余休眠时间与流逝时间补偿 mtime. 传统 PLIC 模式与
	///    AIA 模式都需要该指针, 内核的时钟事件设备在传统 PLIC 模式下同样使用 SSTC.
	/// 2. AIA 模式下 ``try_handle_imsic_concurrent`` 跨 hart 置位或清除目标 hart 的
	///    IMSIC eip 位, 即 seteipnum 与 clreipnum 的 MMIO 访问.
	///
	/// 由 ``run_parallel`` 在成功解析 FFI 后无条件写入.
	pub hart_states: Cell<*const HartState>,
}

/// 并发执行的中断相关共享状态: 时钟与 hart 表.
///
/// 指针来自 Python ctypes 数组的类型转换; 在 x86-64 上 ``AtomicU64`` 与 ``u64`` 的
/// 布局相同, 即 8 字节大小与 8 字节对齐; ``AtomicU8`` 与 ``u8`` 的布局相同,
/// 即 1 字节大小与 1 字节对齐.
pub struct IrqCtx {
	pub timer: TimerCtx,
	pub harts: HartTable,
}

// 安全性: Python 在 FFI 调用期间保持 ctypes 数组有效, 全部指针都指向正确对齐的原子类型.
unsafe impl Send for TimerCtx {}
unsafe impl Sync for TimerCtx {}
unsafe impl Send for HartTable {}
unsafe impl Sync for HartTable {}
unsafe impl Send for IrqCtx {}
unsafe impl Sync for IrqCtx {}

impl IrqCtx {
	/// 由 FFI 的 ``FfiClintCtx`` 裸指针构造.
	///
	/// # Safety
	///
	/// 调用方必须保证底层 ctypes 数组的生命周期长于本结构.
	/// 在 x86-64 上把 ``*mut u64`` 转换为 ``*const AtomicU64`` 是合法的,
	/// 因为两种类型的大小与对齐相同.
	pub unsafe fn from_ffi(raw: &FfiClintCtx, harts_num: u32) -> Self {
		IrqCtx {
			timer: TimerCtx {
				base: raw.base,
				mtime: raw.mtime as *const AtomicU64,
				mtime_frac: raw.mtime_frac as *const AtomicU64,
				mtimecmp: raw.mtimecmp as *const AtomicU64,
				timebase_hz: raw.timebase_hz,
			},
			harts: HartTable {
				msip: raw.msip as *const AtomicU8,
				harts_num,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		}
	}

	/// 取 hart_id 对应的 MSIP 待处理状态, 未初始化时返回空指针.
	///
	/// 槽位地址为 ``msip_pending`` 数组首地址加 ``hart_id * MSIP_PENDING_STRIDE``,
	/// 与 ``ModuleState::new`` 的分配跨步一致.
	#[inline]
	pub(crate) fn msip_pending_slot(&self, hart_id: usize) -> *const AtomicU64 {
		let base = self.harts.msip_pending.get();
		if base.is_null() {
			return std::ptr::null();
		}
		unsafe { base.add(hart_id * MSIP_PENDING_STRIDE) }
	}
}

/// 每 hart 的 MSIP 待处理槽位占用的元素个数: hart 索引乘本值即该 hart 的槽位下标,
/// 相邻 hart 的槽位相距 64 字节.
///
/// 槽位由向其发送 IPI 的 hart 置位, 由本 hart 的 ``sync_msip`` 读取并写入 0.
pub const MSIP_PENDING_STRIDE: usize = 8;

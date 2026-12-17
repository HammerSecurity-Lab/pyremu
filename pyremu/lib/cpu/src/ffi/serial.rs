//! 串行外设串口的跨 FFI 结构.

use super::interrupt::{FfiExtIrqCtx, FfiPlicCtx};

/// 跨 FFI 边界的环形缓冲区.
///
/// ``ctrl`` 是与方向对应的控制寄存器副本: 发送方向为 TXCTRL, 接收方向为
/// RXCTRL. 两个方向都按字节存放, 索引以字节为单位.
#[repr(C)]
pub struct FfiRingCtx {
	/// 环形缓冲区的后备字节.
	pub buf: *mut u8,
	/// ``buf`` 的字节容量, 取 2 的幂.
	pub cap: u32,
	/// 写索引, 以条目为单位, 由生产者写.
	pub wr: *mut u32,
	/// 读索引, 以条目为单位, 由消费者写.
	pub rd: *mut u32,
	/// 控制寄存器副本, 发送方向为 TXCTRL, 接收方向为 RXCTRL.
	pub ctrl: std::sync::atomic::AtomicU32,
}

unsafe impl Send for FfiRingCtx {}
unsafe impl Sync for FfiRingCtx {}

/// 跨 FFI 边界的串行外设串口上下文.
///
/// 与 ``FfiUartCtx`` 的区别是接收方向也由引擎完成: Python 把链路到达的字节
/// 写入接收环形缓冲区, 引擎从 RXDATA 读出时推进读索引并同步 PLIC 电平;
/// 发送方向按 ``[hid, byte]`` 条目写入发送环形缓冲区, Python 在执行边界
/// 成批取走.
#[repr(C)]
pub struct FfiSerialCtx {
	/// 串口的 MMIO 基址.
	pub base: u64,
	/// 发送环形缓冲区, 按字节存放.
	pub tx: FfiRingCtx,
	/// 接收环形缓冲区, 按字节存放.
	pub rx: FfiRingCtx,
	/// UART IE 寄存器 (偏移 0x10) 的副本.
	pub ie: std::sync::atomic::AtomicU32,
	/// UART DIV 寄存器 (偏移 0x18) 的副本.
	pub div: std::sync::atomic::AtomicU32,
	/// PLIC 上下文; 为空指针时接收中断只置位 ``ext_irq``.
	pub plic: *mut FfiPlicCtx,
	/// 外部中断上下文; 接收方向变为可投递时置位其 ``pending``.
	pub ext_irq: *mut FfiExtIrqCtx,
	/// 发送环形缓冲区由空变为非空时通知的 eventfd; 取负值表示不通知.
	pub tx_notify_fd: i32,
	/// 本串口在 PLIC 中的中断源编号; 取 0 表示不投递.
	pub irq: u32,
}

unsafe impl Send for FfiSerialCtx {}
unsafe impl Sync for FfiSerialCtx {}

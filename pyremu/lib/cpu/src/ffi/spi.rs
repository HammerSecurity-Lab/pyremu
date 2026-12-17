//! SPI 主控制器与 AT86RF230 从设备的跨 FFI 结构.

use super::interrupt::{FfiExtIrqCtx, FfiPlicCtx};

/// 跨 FFI 边界的定长槽位帧环形缓冲区.
///
/// 每个槽位占 128 字节: 首字节为帧长, 随后为帧字节. 索引以槽位为单位,
/// 写索引由生产者推进, 读索引由消费者推进.
#[repr(C)]
pub struct FfiFrameRingCtx {
	/// 槽位缓冲区, 共 ``slots * 128`` 字节.
	pub buf: *mut u8,
	/// 槽位数量.
	pub slots: u32,
	/// 写索引, 由生产者写.
	pub wr: *mut u32,
	/// 读索引, 由消费者写.
	pub rd: *mut u32,
}

unsafe impl Send for FfiFrameRingCtx {}
unsafe impl Sync for FfiFrameRingCtx {}

/// 跨 FFI 边界的 SPI 主控制器与 AT86RF230 从设备上下文.
///
/// 引擎就地处理 SPI 主控制器的全部寄存器访问与 AT86RF230 的 SPI 命令序列,
/// 发送帧经 ``tx_frames`` 环形缓冲区交给 Python 侧链路, 接收帧由 Python 在
/// 两条加速执行路径之间注入本结构体的收发器状态.
#[repr(C)]
pub struct FfiSpiCtx {
	/// SPI 主控制器的 MMIO 基址; 取 0 表示不存在 SPI 设备.
	pub base: u64,
	/// 时钟除数寄存器 (偏移 0x00).
	pub sckdiv: u32,
	/// 时钟模式寄存器 (偏移 0x04).
	pub sckmode: u32,
	/// 片选编号寄存器 (偏移 0x10).
	pub csid: u32,
	/// 片选空闲电平寄存器 (偏移 0x14).
	pub csdef: u32,
	/// 片选模式寄存器 (偏移 0x18): 0 为自动, 2 为保持, 3 为关闭.
	pub csmode: u32,
	/// 片选与时钟延迟寄存器 (偏移 0x28).
	pub delay0: u32,
	/// 传输间延迟寄存器 (偏移 0x2C).
	pub delay1: u32,
	/// 帧格式寄存器 (偏移 0x40).
	pub fmt: u32,
	/// 发送比较阈值寄存器 (偏移 0x50).
	pub txmark: u32,
	/// 接收比较阈值寄存器 (偏移 0x54).
	pub rxmark: u32,
	/// 闪存接口控制寄存器 (偏移 0x60).
	pub fctrl: u32,
	/// 闪存指令格式寄存器 (偏移 0x64).
	pub ffmt: u32,
	/// 中断使能寄存器 (偏移 0x70).
	pub ie: u32,
	/// 接收 FIFO 的后备字节.
	pub rx_fifo: [u8; 8],
	/// 接收 FIFO 队首下标.
	pub rx_head: u32,
	/// 接收 FIFO 占用字节数.
	pub rx_len: u32,
	/// 当前保持片选的编号; 取 -1 表示未选中从设备.
	pub active_cs: i32,
	/// 收发器是否挂在本控制器上; 取 0 表示无收发器.
	pub radio_attached: u8,
	/// 收发器所在的片选编号.
	pub radio_cs: u32,
	/// AT86RF230 寄存器文件 (地址 0x00 至 0x3F).
	pub radio_regs: [u8; 64],
	/// 收发器状态机状态.
	pub radio_state: u8,
	/// 收发器挂起的中断位.
	pub radio_irq_status: u8,
	/// 收发器的 TRAC 状态位.
	pub radio_trac: u8,
	/// 最近一次片选开始时的命令字节; 取 -1 表示尚未收到命令.
	pub radio_cmd: i32,
	/// 收发器帧缓冲区.
	pub radio_frame: [u8; 256],
	/// 帧缓冲区中有效字节数.
	pub radio_frame_len: u32,
	/// 帧缓冲区当前读出位置.
	pub radio_frame_pos: u32,
	/// PLIC 上下文; 为空指针时中断只置位 ``ext_irq``.
	pub plic: *mut FfiPlicCtx,
	/// 外部中断上下文; 中断线拉高时置位其 ``pending``.
	pub ext_irq: *mut FfiExtIrqCtx,
	/// SPI 主控制器在 PLIC 中的中断源编号; 取 0 表示不投递.
	pub spi_irq: u32,
	/// 收发器在 PLIC 中的中断源编号; 取 0 表示不投递.
	pub radio_irq: u32,
	/// 发送帧环形缓冲区由空变为非空时通知的 eventfd; 取负值表示不通知.
	pub tx_notify_fd: i32,
	/// 发送帧环形缓冲区中因满载而丢弃的帧数.
	pub tx_dropped: u32,
	/// 发送帧环形缓冲区: 引擎写入 PSDU 槽位, Python 侧取出并发送.
	pub tx_frames: FfiFrameRingCtx,
}

unsafe impl Send for FfiSpiCtx {}
unsafe impl Sync for FfiSpiCtx {}

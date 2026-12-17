//! virtio 设备的跨 FFI 结构.

use super::interrupt::{FfiExtIrqCtx, FfiPlicCtx};

/// virtio-mmio 支持的最大队列条数, 与 Python 侧的队列数组长度一致.
pub const VIRTIO_MAX_QUEUES: usize = 2;

/// virtio 设备配置空间的字节容量, 覆盖 virtio-net 的 MAC、状态、队列对数与 MTU.
pub const VIRTIO_CFG_SPACE_BYTES: usize = 32;

/// 跨 FFI 边界的定长槽位帧环形缓冲区.
///
/// 每个槽位容量由两侧约定的字节数给出: 前两字节为小端帧长, 其后为帧字节.
/// 索引以槽位为单位, 写索引由生产者推进, 读索引由消费者推进.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FfiNetRingCtx {
	/// 槽位缓冲区, 共 ``slots * 槽位字节数`` 字节.
	pub buf: *mut u8,
	/// 槽位数量.
	pub slots: u32,
	/// 写索引, 由生产者写.
	pub wr: *mut u32,
	/// 读索引, 由消费者写.
	pub rd: *mut u32,
}

/// 跨 FFI 边界的 virtio MMIO 就地处理上下文.
///
/// 除下列强制退出加速执行的写操作外, Rust 在加速执行内就地处理全部 MMIO
/// 寄存器读写, 设备探测与队列配置过程无需退出至 Python:
/// - 驱动写 ``QueueNotify`` (偏移 0x050) 时, 网卡在 ``net_offload`` 非零时由
///   引擎内联处理队列, 其余设备置 ``notify_pending`` 并返回 ``None``;
/// - 写 ``QueueReady`` (偏移 0x044) 与写 ``Status``=0 时强制退出, 由 Python 侧
///   设备模型维护队列消费位置或复位状态;
/// - 清空全部中断位的 ``InterruptACK`` (偏移 0x064) 对网卡内联路径就地同步
///   中断线, 其余设备强制退出, 由 Python 拉低 PLIC 中断线.
///
/// 字段与 Python 侧 virtio 设备的 MMIO 状态逐项对应; Python 在每轮加速执行前
/// 写入这些字段, 结束后读回被 Rust 改动的字段.
#[repr(C)]
pub struct FfiVirtIoCtx {
	/// virtio 的 MMIO 基址; 取 0 表示不存在 virtio 设备.
	pub base: u64,
	/// 设备类型编号: 1 为网卡, 2 为块设备.
	pub device_id: u32,
	/// 队列最大条目数, 只读.
	pub queue_num_max: u32,
	/// 设备的队列条数.
	pub num_queues: u32,
	/// 设备声明的特性, 共 64 位; 按 ``device_features_sel`` 选择特性页读出.
	pub dev_feats: u64,
	/// 偏移 0x100 起的设备配置空间字节映像.
	pub cfg_space: [u8; VIRTIO_CFG_SPACE_BYTES],

	// ---- 特性协商 ----
	/// 设备特性页选择寄存器, 写偏移 0x014.
	pub device_features_sel: u32,
	/// 驱动特性页选择寄存器, 写偏移 0x024.
	pub driver_features_sel: u32,
	/// 受调试程序接受的驱动特性, 写偏移 0x020, 共 64 位, 按页选择分两次写入.
	pub driver_features: u64,

	// ---- 队列设置 ----
	/// 当前选中的队列索引, 写偏移 0x030.
	pub queue_sel: u32,
	/// 各队列长度, 写偏移 0x038; 取值不超过 ``queue_num_max``.
	pub queue_num: [u32; VIRTIO_MAX_QUEUES],
	/// 各队列就绪标志, 写偏移 0x044.
	pub queue_ready: [u8; VIRTIO_MAX_QUEUES],
	// 各队列环地址: 描述符表、可用环与已用环.
	pub queue_desc: [u64; VIRTIO_MAX_QUEUES],
	pub queue_driver: [u64; VIRTIO_MAX_QUEUES],
	pub queue_device: [u64; VIRTIO_MAX_QUEUES],

	// ---- 设备状态与中断 ----
	/// 设备状态寄存器, 偏移 0x070; 写入 0 复位设备.
	pub status: u32,
	/// 中断状态, 偏移 0x060; 位 0 表示已用缓冲区通知.
	pub interrupt_status: u32,

	// QueueNotify 待处理标志
	/// 驱动写 ``QueueNotify`` (偏移 0x050) 时 Rust 置 1, 并强制退出加速执行.
	/// Python 在进入虚拟队列处理前将该字段清零.
	pub notify_pending: u8,
	/// ``QueueNotify`` 写入的队列索引.
	pub notify_queue: u8,
	/// 取 1 时 Python 在加速执行结束后调用 ``lower_irq_if_idle`` 拉低 PLIC 中断线.
	/// 当前没有代码置位该字段.
	pub irq_maybe_lower: u8,

	// ---- virtio-net 队列内联处理 ----
	/// 主存起始地址; 仅在 ``net_offload`` 非零时使用.
	pub ram: *mut u8,
	/// 主存容量与起始物理地址; 仅在 ``net_offload`` 非零时使用.
	pub ram_size: u64,
	pub ram_base: u64,
	/// 传统 PLIC 上下文; 网卡队列在引擎内处理中断时直接更新其电平与挂起位.
	pub plic: *mut FfiPlicCtx,
	/// 外部中断上下文; 网卡拉高中断线时置位其 ``pending``.
	pub ext_irq: *mut FfiExtIrqCtx,
	/// 网卡在 PLIC 中的中断源编号.
	pub irq: u32,
	/// 取 1 表示网卡队列由引擎内联处理, QueueNotify 不再退出到 Python.
	pub net_offload: u8,
	/// 发送帧环形缓冲区由空变为非空时通知 Python 侧发送线程的 eventfd.
	pub tx_notify_fd: i32,
	/// 发送与接收方向因环形缓冲区满而丢弃的帧数.
	pub tx_dropped: u32,
	pub rx_dropped: u32,
	/// 各队列已消费的可用环索引.
	pub last_avail_idx: [u32; VIRTIO_MAX_QUEUES],
	/// 发送帧环形缓冲区: 引擎写入, Python 侧取出并发送.
	pub tx_frames: FfiNetRingCtx,
	/// 接收帧环形缓冲区: Python 侧写入, 引擎取出并填入接收队列.
	pub rx_frames: FfiNetRingCtx,
}

// 安全性: Python 在 FFI 调用期间保持底层 ctypes 数组不被 gc 回收.
unsafe impl Send for FfiVirtIoCtx {}
unsafe impl Sync for FfiVirtIoCtx {}

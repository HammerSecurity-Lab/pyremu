//! 中断控制器的跨 FFI 结构.

/// 跨 FFI 边界的 CLINT 状态.
/// Rust 借此就地更新 MSIP、MTIMECMP 与 MTIME.
#[repr(C)]
pub struct FfiClintCtx {
	pub mtime: *mut u64,
	pub mtimecmp: *mut u64,
	pub msip: *mut u8,
	pub base: u64,
	/// mtime 的计数频率 (Hz); 取 0 表示不按指令推进 mtime.
	/// 加速执行内按本 hart 本轮已执行的指令数 instr_delta 换算 mtime:
	/// target = time_base_val + instr_delta * timebase_hz * NS_PER_INSTR / NS_PER_SEC
	pub timebase_hz: u64,
	/// 指令计数换算 mtime 时不足以整除时间单位的小数部分.
	/// 由调用方持有并跨轮保留, 使短轮次不丢失累计的计算结果.
	pub mtime_frac: *mut u64,
}

/// 跨 FFI 边界的 PLIC 状态. Rust 就地更新优先级、pending、使能、
/// 阈值与 claimed 等状态, 并执行 claim 与 complete 语义, 避免受调试程序直接映射访问
/// PLIC 时退出加速执行. 电平由 Python 在设备中断线变化时写入.
///
/// Python 持有底层 ctypes 数组, 并在每轮加速执行边界同步两个方向的状态;
/// 设备中断的投递目标经 ``set_irq`` 直接写入该数组, 本轮加速执行内新到达的
/// 设备中断因而对 Rust 可见.
#[repr(C)]
pub struct FfiPlicCtx {
	/// PLIC 的 MMIO 基址; 取 0 表示不存在 PLIC 设备.
	pub base: u64,
	/// 中断源个数; 中断源 0 保留, 有效中断源为 1..=irqs_num.
	pub irqs_num: u32,
	/// 上下文个数; 每个 hart 通常有 2 个, 分别为 M 模式与 S 模式.
	pub num_contexts: u32,
	/// 每个中断源的优先级. 索引范围 0..=irqs_num.
	pub priority: *mut u8,
	/// 每个中断源的 pending 标志, 与 Python 设备侧的 set_irq 共享.
	pub pending: *mut u8,
	/// 每个中断源的电平标志. complete 时电平仍为高则重新置位 pending.
	pub level: *mut u8,
	/// 每个上下文的中断使能位图: enable[ctx * num_words + word_idx], 每个元素为一个 u32 字,
	/// 位 i 对应中断源 word_idx * 32 + i; 中断源 0 保留.
	/// num_words = (irqs_num + 31) / 32
	pub enable: *mut u32,
	/// 每个上下文的阈值.
	pub threshold: *mut u8,
	/// 每个上下文已 claim 的中断源; 取 0 表示没有.
	pub claimed: *mut u32,
}

/// 跨 FFI 边界的中断控制器上下文，记录 CLINT 提供的定时器与 IPI.
#[repr(C)]
pub struct FfiInterruptCtx {
	pub clint: *const FfiClintCtx,
}

/// Python 持有的共享外部中断上下文, 由 Rust 在 hart 循环内读取.
///
/// PLIC 与设备状态位于 Python 侧. 设备置位或拉低中断线时 Python 更新本结构体.
/// 链接库在 hart 循环内读取 ``pending``: 置位时对未被 IMSIC 文件占用的线路就地置位
/// ``mip`` 的 MEIP 与 SEIP, 对已被占用的线路改为由该文件的 eip 派生对应的 ``mip`` 位.
/// 该标志同时是 WFI 的唤醒条件; 每轮加速执行结束时, 接收环形缓冲区与
/// UART FIFO 均为空则 Python 将其清零.
#[repr(C)]
pub struct FfiExtIrqCtx {
	/// 非 0 表示至少一个外部中断源已置位, PLIC 状态可能已改变. Rust 在 hart 循环内读取该字段.
	pub pending: u8,
	/// 待处理中断源的位图, 位 i 对应 PLIC 中断源 i, 例如 1 为 virtio 块设备、10 为 UART.
	/// 当前没有代码读取或写入该字段.
	pub sources: u32,
	/// 当前待处理中断源中的最高优先级, 无待处理源时为 0.
	/// 当前没有代码读取或写入该字段.
	pub max_priority: u8,
	/// 非 0 表示 Python 侧有待服务的主机事件, 例如链路到达帧尚未排空.
	/// 引擎在 WFI 等待中据此退出本轮, 由主循环排空链路并注入设备.
	pub host_work: u8,
	/// 非 0 表示设备有待服务的宿主帧; 引擎在每个指令边界与 WFI 循环内检查,
	/// 清零后由设备从宿主环形缓冲区填充接收队列.
	pub device_work: u8,
}

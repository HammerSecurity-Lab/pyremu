//! 控制台 UART 的跨 FFI 结构.

/// 跨 FFI 边界的 UART 上下文.
#[repr(C)]
pub struct FfiUartCtx {
	/// UART 的 MMIO 基址, 如 0x10000000.
	pub base: u64,
	/// 发送环形缓冲区: 每条目为 ``[hid, byte]`` 两个字节, 故条目容量为 ``tx_cap / 2``
	pub tx_buf: *mut u8,
	/// ``tx_buf`` 的字节容量.
	pub tx_cap: u32,
	/// ``tx_buf`` 的写索引, 以条目为单位; 每写入一条目加 1, 以 2^32 为取模对象,
	/// 槽位下标为写索引对条目容量取模.
	pub tx_wr: *mut u32,
	/// UART IE 寄存器(偏移 0x10)的副本
	pub ie: u32,
	/// UART TXCTRL 寄存器 (偏移 0x08) 的副本, 供寄存器读取与 IP 的 TX 位计算.
	pub txctrl: u32,
	/// UART RXCTRL 寄存器 (偏移 0x0C) 的副本, 供 IP 的 RX 位计算.
	pub rxctrl: u32,
	/// RX FIFO 的近似占用量, 由 Python 在取值变化时写入.
	pub rx_fifo_len: u32,
	/// 兼容性字段, 取 -1 表示未设置
	pub tx_notify_fd: i32,
	/// 发送输出 eventfd: 每写入一个发送条目后增加其计数, 由终端线程写入 stdout.
	pub tx_stdout_fd: i32,
	/// 取非 0 时 Rust 只写发送环形缓冲区, 不调用 libc::write 写标准输出;
	/// 标准输出由 Python 的 UART 待发送队列提交.
	pub no_stdout: u8,
	/// 接收通知标志. TermIO 守护线程把标准输入的新字节写入接收环形缓冲区后置位.
	/// 进入 WFI 等待前的检查以该标志作为唤醒条件; 字节由接收守护线程搬入
	/// UART FIFO, 中断经中断控制器在本轮内投递.
	pub rx_notify: *mut u8,
}

// 由 Python 在 FFI 调用期间保持底层 ctypes 数组不被 gc 回收.
unsafe impl Send for FfiUartCtx {}
unsafe impl Sync for FfiUartCtx {}

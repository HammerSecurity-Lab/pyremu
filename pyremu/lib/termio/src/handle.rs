//! Python ctypes 传入的 FFI 句柄.

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU32, AtomicU8};

/// 环形缓冲区的共享存储与索引.
///
/// 写者推进 ``wr``, 读者推进 ``rd``, 两个索引均按 u32 单调递增,
/// 对容量取模得到槽位.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ring {
	pub buf: *mut u8,
	/// 以字节计的容量, 取值为 2 的幂.
	pub cap: u32,
	pub wr: *mut AtomicU32,
	pub rd: *mut AtomicU32,
}

/// 接收方向: 标准输入写入接收环形缓冲区, 受调试程序读取 RXDATA 时由 Python 读出.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RxSide {
	pub ring: Ring,
	/// 本线程写入环形缓冲区后设置 1, CPU 引擎在每个指令边界检查该标志,
	/// 以对应投递外部中断.
	pub notify: *mut AtomicU8,
	/// 本线程写入环形缓冲区后增加 1 个计数, 唤醒 Python 侧的接收守护线程,
	/// 该线程由 poll 事件驱动, 不做轮询.
	pub notify_fd: RawFd,
	/// 接收排空 eventfd. Python 消费环形缓冲区并推进 ``ring.rd`` 后
	/// 向其增加 1 个计数, 唤醒本线程投递接收缓冲区中剩余的可转发字节.
	pub drain_fd: RawFd,
}

/// 发送方向: 各 hart 的 CPU 线程写入发送环形缓冲区, 输出线程写入 stdout.
///
/// 条目占据字节 [2e] 与 [2e+1], 依次存放 hart_id 与字节值, 故容量以条目计.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TxSide {
	pub ring: Ring,
	/// 发送输出 eventfd. CPU 引擎每写入一个发送条目后增加其计数,
	/// 输出线程据此把发送环形缓冲区写入 stdout.
	pub notify_fd: RawFd,
}

/// 终端输入输出线程的共享状态, 由 Python 分配并在启动时传入一次.
/// 所有指针在线程生命周期内保持有效.
#[repr(C)]
pub struct TermIoHandle {
	/// 标准输入的文件描述符, 通常为 0.
	pub stdin_fd: RawFd,
	/// 标准输出的文件描述符, 通常为 1.
	pub stdout_fd: RawFd,
	pub rx: RxSide,
	pub tx: TxSide,
	/// 停止标志, Python 置 1 请求本线程退出.
	pub stop_flag: *mut AtomicU8,
	/// 暂停标志, 调试器中断时 Python 置 1, 恢复运行时置 0.
	pub pause_flag: *mut AtomicU8,
}

// 安全前提: 所有指针由 Python 的 ctypes 数组持有, 在线程生命周期内保持有效;
// 各位置遵循上述单个写者的假设.
unsafe impl Send for TermIoHandle {}

/// 复制句柄的全部字段, 供输入线程与输出线程各自持有一份.
///
/// 调用方持有的句柄位于 Python 栈上, FFI 调用返回后即失效,
/// 线程必须持有字段的副本.
pub(crate) fn dup_handle(h: &TermIoHandle) -> TermIoHandle {
	TermIoHandle {
		stdin_fd: h.stdin_fd,
		stdout_fd: h.stdout_fd,
		rx: h.rx,
		tx: h.tx,
		stop_flag: h.stop_flag,
		pause_flag: h.pause_flag,
	}
}

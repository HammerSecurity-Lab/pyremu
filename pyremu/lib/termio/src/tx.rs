//! 发送环形缓冲区到标准输出的排空线程.

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

use crate::handle::{dup_handle, TermIoHandle};
use crate::io::{drain_fd, notify_eventfd, write_all};

/// 发送输出线程. 与输入线程分离, stdout 阻塞时不影响键盘输入.
static TX_THREAD_HANDLE: Mutex<Option<std::thread::JoinHandle<()>>> =
	Mutex::new(None);
/// 发送输出 eventfd 的副本, 停止时用于唤醒输出线程.
static TX_STDOUT_FD: AtomicI32 = AtomicI32::new(-1);

/// 从发送环形缓冲区把待排空条目的字节收集到 chunk, 跳过 hart_id 字节.
/// 返回新的排空索引与收集到的字节数. 该函数为纯函数, 便于测试索引跨越容量边界的情形.
pub(crate) fn gather_tx_chunk(
	buf: &[u8],
	ecap: u32,
	mut drain: u32,
	wr: u32,
	chunk: &mut [u8],
) -> (u32, usize) {
	let mut n = 0usize;
	while drain != wr && n < chunk.len() {
		let e = (drain % ecap) as usize;
		chunk[n] = buf[2 * e + 1];
		n += 1;
		drain = drain.wrapping_add(1);
	}
	(drain, n)
}

/// 通过输出到 stdout 清空发送环形缓冲区. 本线程是 ``ring.rd`` 的唯一写者.
fn drain_tx(h: &TermIoHandle, chunk: &mut [u8]) {
	let cap = h.tx.ring.cap;
	if cap == 0 || h.tx.ring.buf.is_null() {
		return;
	}
	let tx_wr = unsafe { &*h.tx.ring.wr };
	let tx_drain = unsafe { &*h.tx.ring.rd };
	let stop = unsafe { &*h.stop_flag };
	let buf =
		unsafe { std::slice::from_raw_parts(h.tx.ring.buf, (cap as usize) * 2) };
	loop {
		// 此处的 Acquire 与 CPU 引擎设置 tx_wr 时的 Release 配对, 读到新索引即可读到对应槽位的数据.
		let wr = tx_wr.load(Ordering::Acquire);
		let drain = tx_drain.load(Ordering::Relaxed); // 单写者: 本线程
		if drain == wr {
			return;
		}
		let (new_drain, n) = gather_tx_chunk(buf, cap, drain, wr, chunk);
		write_all(h.stdout_fd, &chunk[..n], stop);
		tx_drain.store(new_drain, Ordering::Release);
	}
}

/// 发送输出线程: 等待发送输出 eventfd, 把发送环形缓冲区写入 stdout.
/// 本线程独占 stdout 与 ``tx.ring.rd``; 阻塞在 stdout 上时不影响输入线程.
pub(crate) fn termio_tx_thread(h: TermIoHandle) {
	let stop = unsafe { &*h.stop_flag };
	let mut chunk = [0u8; 4096];
	while stop.load(Ordering::Acquire) == 0 {
		let mut pfd = libc::pollfd {
			fd: h.tx.notify_fd,
			events: libc::POLLIN,
			revents: 0,
		};
		let ret = unsafe { libc::poll(&mut pfd, 1, -1) };
		if ret < 0 {
			if unsafe { *libc::__errno_location() } == libc::EINTR {
				continue;
			}
			break;
		}
		drain_fd(h.tx.notify_fd);
		drain_tx(&h, &mut chunk);
	}
	drain_tx(&h, &mut chunk);
}

/// 在句柄启用发送输出 eventfd 时启动输出线程.
pub(crate) fn spawn_tx_thread(h: &TermIoHandle) {
	if h.tx.notify_fd < 0 || h.tx.ring.buf.is_null() {
		return;
	}
	let hc = dup_handle(h);
	TX_STDOUT_FD.store(hc.tx.notify_fd, Ordering::Release);
	let jh = std::thread::spawn(move || termio_tx_thread(hc));
	*TX_THREAD_HANDLE.lock().unwrap() = Some(jh);
}

/// 唤醒输出线程并等待其退出; 未启动时为空操作.
pub(crate) fn stop_tx_thread() {
	notify_eventfd(TX_STDOUT_FD.load(Ordering::Acquire) as RawFd);
	let tx = TX_THREAD_HANDLE.lock().unwrap().take();
	if let Some(handle) = tx {
		let _ = handle.join();
	}
	TX_STDOUT_FD.store(-1, Ordering::Release);
}

/// 发送输出线程正在运行时返回 true.
pub(crate) fn is_running() -> bool {
	TX_THREAD_HANDLE.lock().unwrap().is_some()
}

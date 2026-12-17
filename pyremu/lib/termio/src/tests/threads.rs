//! Ctrl+Q 停止路径的单元测试.

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use std::sync::Mutex;

use super::null_handle;
use crate::ffi::{terminal_io_set_emu_kick, terminal_io_set_emu_stop_flag};
use crate::handle::TermIoHandle;
use crate::threads::notify_emu_stop;

/// 以下用例改写进程级的停止与唤醒指针, 必须串行执行.
static TEST_GLOBAL_LOCK: Mutex<()> = Mutex::new(());

/// 构造只含接收通知 eventfd 的句柄, 其余指针与 fd 取空值.
fn stop_notify_handle(rx_notify_fd: RawFd) -> TermIoHandle {
	let mut h = null_handle();
	h.rx.notify_fd = rx_notify_fd;
	h
}

/// 单次 Ctrl+Q 必须直接置位 CPU 引擎的停止标志, 不能只依赖 SIGINT.
/// 主线程阻塞于 run_parallel 时 Python 侧的信号处理函数不执行.
#[test]
fn test_notify_emu_stop_sets_flag() {
	let _guard = TEST_GLOBAL_LOCK.lock().unwrap();
	let flag = AtomicU8::new(0);
	terminal_io_set_emu_stop_flag(&flag as *const AtomicU8 as *mut AtomicU8);

	notify_emu_stop(&stop_notify_handle(-1));
	assert_eq!(flag.load(Ordering::Acquire), 1, "Ctrl+Q 应直连置位停止标志");

	terminal_io_set_emu_stop_flag(std::ptr::null_mut());
}

/// Ctrl+Q 除置位停止标志外, 还必须向接收通知 eventfd 增加 1 个计数.
///
/// 全部 hart 处于 WFI 时引擎不执行指令, 逐指令的停止检查不会发生; Python 主线程
/// 此时阻塞在唤醒事件上, 只有该计数能经接收守护线程把它唤醒. 缺少该计数时,
/// 引擎不执行指令期间的暂停请求要等到下一次定时器到期或键盘输入才生效.
#[test]
fn test_notify_emu_stop_wakes_python_daemon() {
	let _guard = TEST_GLOBAL_LOCK.lock().unwrap();
	let flag = AtomicU8::new(0);
	terminal_io_set_emu_stop_flag(&flag as *const AtomicU8 as *mut AtomicU8);

	let notify_fd = unsafe { libc::eventfd(0, 0) };
	assert!(notify_fd >= 0);

	notify_emu_stop(&stop_notify_handle(notify_fd));

	let mut count = 0u64;
	let n = unsafe {
		libc::read(
			notify_fd,
			&mut count as *mut u64 as *mut libc::c_void,
			std::mem::size_of::<u64>(),
		)
	};
	assert_eq!(n, 8, "Ctrl+Q 应向接收通知 eventfd 写入 8 字节计数");
	assert_eq!(count, 1);
	assert_eq!(flag.load(Ordering::Acquire), 1);

	unsafe {
		libc::close(notify_fd);
	}
	terminal_io_set_emu_stop_flag(std::ptr::null_mut());
}

/// 未注入停止标志指针时 ``notify_emu_stop`` 不执行任何操作, 不崩溃.
#[test]
fn test_notify_emu_stop_null_ptr_noop() {
	let _guard = TEST_GLOBAL_LOCK.lock().unwrap();
	terminal_io_set_emu_stop_flag(std::ptr::null_mut());
	notify_emu_stop(&stop_notify_handle(-1)); // 不应发生 panic
}

static TEST_KICK_COUNT: AtomicU32 = AtomicU32::new(0);

extern "C" fn test_emu_kick() {
	TEST_KICK_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Ctrl+Q 必须在置位停止标志之后调用注入的唤醒函数.
///
/// 全部 hart 处于 WFI 时引擎不执行指令, 只置位标志不会让看门狗与时钟线程
/// 退出等待; 唤醒函数把它们和 WFI 中的 hart 一并唤醒.
#[test]
fn test_notify_emu_stop_invokes_kick() {
	let _guard = TEST_GLOBAL_LOCK.lock().unwrap();
	let flag = AtomicU8::new(0);
	terminal_io_set_emu_stop_flag(&flag as *const AtomicU8 as *mut AtomicU8);
	terminal_io_set_emu_kick(test_emu_kick as *mut u8);

	notify_emu_stop(&stop_notify_handle(-1));

	assert_eq!(flag.load(Ordering::Acquire), 1);
	assert_eq!(
		TEST_KICK_COUNT.load(Ordering::Relaxed),
		1,
		"Ctrl+Q 应调用注入的唤醒函数"
	);
	terminal_io_set_emu_kick(std::ptr::null_mut());
	terminal_io_set_emu_stop_flag(std::ptr::null_mut());
}

//! 由 Python 经 ctypes 调用的入口.

use std::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
use std::sync::Mutex;

use crate::handle::{dup_handle, TermIoHandle};
use crate::io::set_nonblock;
use crate::term::{enter_raw_mode, uninstall_sigcont};
use crate::threads::{
	set_emu_kick, set_emu_stop_flag, termio_thread, termio_thread_simple,
};
use crate::tx::{is_running as tx_is_running, spawn_tx_thread, stop_tx_thread};

/// 输入线程的句柄.
static THREAD_HANDLE: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);

/// 停止标志的指针副本, ``terminal_io_stop`` 据此自行置位, 不依赖 Python 先设置.
static STOP_PTR: AtomicPtr<AtomicU8> = AtomicPtr::new(std::ptr::null_mut());

/// 输入线程是否已启动.
fn is_thread_running() -> bool {
	THREAD_HANDLE.lock().unwrap().is_some()
}

/// 登记停止标志, 启动发送输出线程与输入线程, 保存输入线程的句柄.
fn launch<F>(hc: TermIoHandle, run: F)
where
	F: FnOnce(TermIoHandle) + Send + 'static,
{
	STOP_PTR.store(hc.stop_flag, Ordering::Release);
	spawn_tx_thread(&hc);
	let jh = std::thread::spawn(move || run(hc));
	*THREAD_HANDLE.lock().unwrap() = Some(jh);
}

/// 启动终端输入输出后台线程.
///
/// 返回 0 表示成功, 返回 -1 表示线程已在运行或标准输入不是 TTY.
/// 调用方必须保证 ``handle`` 指向有效的 ``TermIoHandle``, 其缓冲区在线程生命周期内
/// 保持有效.
#[no_mangle]
pub extern "C" fn terminal_io_start(handle: *const TermIoHandle) -> i32 {
	if handle.is_null() || is_thread_running() {
		return -1;
	}
	// 逐字段复制: handle 位于 Python 栈上, FFI 调用返回后即失效.
	let hc = dup_handle(unsafe { &*handle });
	let saved = match enter_raw_mode(&hc) {
		Some(saved) => saved,
		None => return -1,
	};
	launch(hc, move |hc| termio_thread(hc, saved));
	0
}

/// 把输入输出线程连接到已配置好的文件描述符上, 不修改 termios 属性.
/// 终端模式由 Python 以 cbreak 管理, 本函数只做读写.
#[no_mangle]
pub extern "C" fn terminal_io_attach(handle: *const TermIoHandle) -> i32 {
	if handle.is_null() || is_thread_running() {
		return -1;
	}
	let hc = dup_handle(unsafe { &*handle });
	let old_fl = unsafe { libc::fcntl(hc.stdin_fd, libc::F_GETFL) };
	if old_fl >= 0 {
		unsafe {
			libc::fcntl(hc.stdin_fd, libc::F_SETFL, old_fl | libc::O_NONBLOCK)
		};
	}
	// drain_fd 循环读到 EAGAIN 即停止, 排空 eventfd 必须为非阻塞.
	set_nonblock(hc.rx.drain_fd);
	launch(hc, move |hc| termio_thread_simple(hc, old_fl));
	0
}

/// 停止输入输出线程并等待其退出.
///
/// 自行置位停止标志, 不依赖 Python 先设置; 随后等待线程结束, 线程退出前
/// 完成发送方向的最后排空与终端恢复; 最后恢复原有的 SIGCONT 处置.
#[no_mangle]
pub extern "C" fn terminal_io_stop() {
	let stop = STOP_PTR.load(Ordering::Acquire);
	if !stop.is_null() {
		unsafe { &*stop }.store(1, Ordering::Release);
	}
	stop_tx_thread();
	let jh = THREAD_HANDLE.lock().unwrap().take();
	if let Some(handle) = jh {
		let _ = handle.join();
	}
	uninstall_sigcont();
}

/// 注入 CPU 引擎停止标志的指针, 供本线程在 Ctrl+Q 时直接置位.
///
/// Python 在启动本线程前调用, 传入 ``ctypes.addressof(_native_stop_flag)``.
/// 指针由 Python 的 ctypes 对象持有, 在进程存活期内保持有效.
#[no_mangle]
pub extern "C" fn terminal_io_set_emu_stop_flag(ptr: *mut AtomicU8) {
	set_emu_stop_flag(ptr);
}

/// 注入加速执行引擎的唤醒函数地址.
///
/// Ctrl+Q 置位停止标志后调用该函数, 唤醒停驻的看门狗、时钟线程与处于 WFI 的
/// hart; 只置位标志时, 全部 hart 已在 WFI 中的运行要等到下一次设备中断或键盘
/// 输入才把控制交还调试器.
#[no_mangle]
pub extern "C" fn terminal_io_set_emu_kick(ptr: *mut u8) {
	set_emu_kick(ptr);
}

/// 输入输出线程正在运行时返回 1, 否则返回 0.
#[no_mangle]
pub extern "C" fn terminal_io_is_running() -> i32 {
	if is_thread_running() || tx_is_running() {
		1
	} else {
		0
	}
}

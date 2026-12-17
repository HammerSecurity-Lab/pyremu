//! 输入线程的入口与公共循环, 以及 Ctrl+Q 的停止路径.

use std::sync::atomic::{AtomicPtr, AtomicU8, Ordering};

use crate::handle::TermIoHandle;
use crate::io::{drain_fd, notify_eventfd};
use crate::rx::{deliver_rx, read_stdin_into, scan_rx};
use crate::term::{restore_term, SavedTerm};

/// CPU 引擎停止标志的指针, Ctrl+Q 时由本线程直接置位, 不经过 SIGINT 到 Python
/// 处理函数再到 notify_processor 的往返: 主线程阻塞于 run_parallel 时信号处理
/// 函数不执行, 直接置位保证看门狗在 5 ms 内看到停止请求.
static EMU_STOP_PTR: AtomicPtr<AtomicU8> = AtomicPtr::new(std::ptr::null_mut());

/// 加速执行引擎的唤醒函数地址, 由 Python 在启动本线程前注入.
///
/// 置位停止标志只让正在执行指令的 hart 退出; 全部 hart 处于 WFI 时引擎不执行
/// 指令, 看门狗与时钟线程也已停驻, 需要一个与设备中断相同的唤醒动作把它们
/// 唤醒. 该函数即 libdecode 的 ``native_kick_harts``.
static EMU_KICK_PTR: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// 注入 CPU 引擎停止标志的指针, 供本线程在 Ctrl+Q 时直接置位.
///
/// 指针由 Python 的 ctypes 对象持有, 在进程存活期内保持有效.
pub(crate) fn set_emu_stop_flag(ptr: *mut AtomicU8) {
	EMU_STOP_PTR.store(ptr, Ordering::Release);
}

/// 注入加速执行引擎的唤醒函数地址.
///
/// 指针须指向签名为 ``extern "C" fn()`` 的函数, 且在进程存活期内保持有效.
pub(crate) fn set_emu_kick(ptr: *mut u8) {
	EMU_KICK_PTR.store(ptr, Ordering::Release);
}

/// 直接设置 CPU 引擎的停止标志, 而不经过 Python.
/// 主线程阻塞于 run_parallel 时信号处理函数不执行, 该路径使引擎的看门狗与
/// 逐指令检查仍能即时看到停止请求. 独立成函数以便单元测试.
///
/// 除设置停止标志外, 还向接收通知 eventfd 增加 1 个计数. 全部 hart 处于 WFI 时
/// 引擎不执行指令, 逐指令的检查不会发生, Python 主线程阻塞在唤醒事件上;
/// 该计数唤醒 Python 侧的接收守护线程, 由守护线程置位该事件. 计数不会被丢弃,
/// 消费端未运行时写入同样保留.
pub(crate) fn notify_emu_stop(h: &TermIoHandle) {
	let stop = EMU_STOP_PTR.load(Ordering::Acquire);
	if !stop.is_null() {
		unsafe { (*stop).store(1, Ordering::Release) };
	}
	let kick = EMU_KICK_PTR.load(Ordering::Acquire);
	if !kick.is_null() {
		// 需保证 Python 注入的是 libdecode 的 native_kick_harts,
		// 签名为 extern "C" fn(), 在进程生命周期内保持有效才能保证不会崩溃.
		let f: extern "C" fn() = unsafe { core::mem::transmute(kick) };
		f();
	}
	notify_eventfd(h.rx.notify_fd);
}

/// 在接收排空 eventfd 上阻塞到通知到达; 返回 false 表示等待失败.
///
/// 暂停期间既不读标准输入也不运行定时轮询, 由 pause、resume 与 stop 写入
/// 该 eventfd 唤醒线程.
fn wait_drain(fd: libc::c_int) -> bool {
	if fd < 0 {
		return false;
	}
	let mut pfd = libc::pollfd {
		fd,
		events: libc::POLLIN,
		revents: 0,
	};
	loop {
		let ret = unsafe { libc::poll(&mut pfd, 1, -1) };
		if ret >= 0 {
			drain_fd(fd);
			return true;
		}
		if unsafe { *libc::__errno_location() } != libc::EINTR {
			return false;
		}
	}
}

/// 接收线程的公共循环: 等待接收排空通知与标准输入, 解析后投递.
///
/// ``pause`` 非空时每轮检查该标志, 置位期间不读取标准输入.
/// 停止标志置位后退出循环, 退出前仍尝试投递接收缓冲区中可转发的字节.
fn run_rx_loop(h: &TermIoHandle, pause: Option<&AtomicU8>) {
	let stop = unsafe { &*h.stop_flag };
	let drain_rd = h.rx.drain_fd;
	let mut recv: Vec<u8> = Vec::with_capacity(4096);
	let mut stdin_eof = false;

	while stop.load(Ordering::Acquire) == 0 {
		if let Some(pause) = pause {
			if pause.load(Ordering::Acquire) != 0 {
				// 暂停时只等待排空通知; Python 在 pause 与 resume 时都会写入
				// 该 eventfd, 停止路径同样写入, 故无需定时轮询暂停标志.
				if !wait_drain(drain_rd) {
					break;
				}
				continue;
			}
		}
		// 取 -1 时 poll 忽略该项; 不读取标准输入时只等待排空通知.
		let stdin_fd = if !stdin_eof && h.rx.ring.cap > 0 {
			h.stdin_fd
		} else {
			-1
		};
		let mut pfds = [
			libc::pollfd {
				fd: drain_rd,
				events: libc::POLLIN,
				revents: 0,
			},
			libc::pollfd {
				fd: stdin_fd,
				events: libc::POLLIN,
				revents: 0,
			},
		];
		let ret = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
		if ret < 0 {
			if unsafe { *libc::__errno_location() } == libc::EINTR {
				continue;
			}
			break;
		}
		// 读出阻塞条件信号, 即清空通知并停止; stop_flag 在下一轮循环开头检查.
		drain_fd(drain_rd);
		if stdin_fd >= 0 && (pfds[1].revents & libc::POLLIN) != 0 {
			stdin_eof = !read_stdin_into(h, &mut recv);
		} else if stdin_fd >= 0
			&& (pfds[1].revents & (libc::POLLHUP | libc::POLLERR)) != 0
		{
			stdin_eof = true;
		}
		let (deliverable, stop_req) = scan_rx(&mut recv);
		if stop_req {
			notify_emu_stop(h);
		}
		let _ = deliver_rx(h, &mut recv, deliverable);
	}
	// 退出循环前仍尝试把接收缓冲区中的可投递字节写入接收环形缓冲区,
	// 不完整的 ESC 多字节序列保留在接收缓冲区, 不作转发.
	let (deliverable, _) = scan_rx(&mut recv);
	let _ = deliver_rx(h, &mut recv, deliverable);
}

/// 完整输入线程: 运行接收循环, 退出时恢复终端属性与文件描述符标志.
pub(crate) fn termio_thread(h: TermIoHandle, saved: SavedTerm) {
	run_rx_loop(&h, None);
	restore_term(&h, &saved);
}

/// 简化版输入线程, 不设置终端属性.
/// 通过 ``pause_flag`` 支持调试器暂停与恢复.
///
/// 发送方向由加速执行引擎的 UART TXDATA 处理函数直接写 stdout, 本线程只负责
/// 把标准输入转发进接收环形缓冲区.
pub(crate) fn termio_thread_simple(h: TermIoHandle, old_stdin_fl: libc::c_int) {
	let pause = if h.pause_flag.is_null() {
		None
	} else {
		Some(unsafe { &*h.pause_flag })
	};
	run_rx_loop(&h, pause);
	// 启动时把标准输入设为 O_NONBLOCK, 线程退出时恢复原有的标志位,
	// 否则该标志会留给后续 REPL 与 prompt_toolkit 的阻塞读, 导致键盘输入丢失.
	if old_stdin_fl >= 0 {
		unsafe { libc::fcntl(h.stdin_fd, libc::F_SETFL, old_stdin_fl) };
	}
}

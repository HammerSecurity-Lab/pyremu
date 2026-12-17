//! 终端属性的保存与恢复, 以及 SIGCONT 处置.

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};
use std::sync::Mutex;

use crate::handle::TermIoHandle;
use crate::io::set_nonblock;

/// 启动时保存的终端状态, 线程退出时恢复.
pub(crate) struct SavedTerm {
	oldtty: libc::termios,
	old_fl0: libc::c_int,
	old_fl1: libc::c_int,
}

/// 保存终端属性并切换为逐字节模式.
///
/// 同时把标准输入、标准输出与接收排空 eventfd 设为非阻塞, 并登记
/// SIGCONT 处置. 标准输入不是 TTY 或设置失败时返回 ``None``,
/// 终端属性与文件描述符标志保持调用前的取值.
pub(crate) fn enter_raw_mode(h: &TermIoHandle) -> Option<SavedTerm> {
	let mut oldtty: libc::termios = unsafe { std::mem::zeroed() };
	if unsafe { libc::tcgetattr(h.stdin_fd, &mut oldtty) } != 0 {
		return None; // 标准输入不是 TTY, 例如管道或重定向
	}
	let old_fl0 = unsafe { libc::fcntl(h.stdin_fd, libc::F_GETFL) };
	let old_fl1 = unsafe { libc::fcntl(h.stdout_fd, libc::F_GETFL) };
	if old_fl0 < 0 || old_fl1 < 0 {
		return None;
	}
	set_nonblock(h.stdin_fd);
	set_nonblock(h.stdout_fd);
	// drain_fd 循环读到 EAGAIN 即停止, 排空 eventfd 必须为非阻塞.
	set_nonblock(h.rx.drain_fd);

	let saved = SavedTerm {
		oldtty,
		old_fl0,
		old_fl1,
	};
	let raw = raw_termios(&oldtty);
	if unsafe { libc::tcsetattr(h.stdin_fd, libc::TCSANOW, &raw) } != 0 {
		restore_term(h, &saved);
		return None;
	}
	install_sigcont(h.stdin_fd, raw);
	Some(saved)
}

/// 恢复终端属性与标准输入、标准输出的文件描述符标志.
pub(crate) fn restore_term(h: &TermIoHandle, saved: &SavedTerm) {
	unsafe {
		libc::tcsetattr(h.stdin_fd, libc::TCSANOW, &saved.oldtty);
		libc::fcntl(h.stdin_fd, libc::F_SETFL, saved.old_fl0);
		libc::fcntl(h.stdout_fd, libc::F_SETFL, saved.old_fl1);
	}
}

/// 由原属性派生逐字节模式: 关闭回显、行缓冲与信号键, 保留回车换行转换.
fn raw_termios(oldtty: &libc::termios) -> libc::termios {
	let mut raw = *oldtty;
	raw.c_iflag &= !(libc::IGNBRK
        | libc::BRKINT
        | libc::PARMRK
        | libc::ISTRIP
        | libc::INLCR
        | libc::IGNCR
        // 保留 ICRNL: 宿主终端把 \r 转换为 \n, 受调试程序收到 \n 即可结束一行
        | libc::IXON);
	raw.c_oflag |= libc::OPOST; // 保留输出后处理, 把 '\n' 转换为 CRLF
	raw.c_lflag &=
		!(libc::ECHO | libc::ECHONL | libc::ICANON | libc::IEXTEN | libc::ISIG);
	raw.c_cflag &= !(libc::CSIZE | libc::PARENB);
	raw.c_cflag |= libc::CS8;
	raw.c_cc[libc::VMIN] = 1; // 每个按键即时可读
	raw.c_cc[libc::VTIME] = 0;
	raw
}

//  SIGCONT 处置所需的状态
//
//  Ctrl+Z 挂起期间 shell 会把终端复位为 cooked 模式, 恢复运行后需要重新设置为
//  raw 模式.

static TERM_ACTIVE: AtomicBool = AtomicBool::new(false);
static RAW_TTY_PTR: AtomicPtr<libc::termios> = AtomicPtr::new(std::ptr::null_mut());
static SIG_STDIN_FD: AtomicI32 = AtomicI32::new(0);

/// 原有的 SIGCONT 处置, 停止时恢复. ``libc::sigaction`` 含裸指针, 故手动实现 Send.
struct SigActionCell(libc::sigaction);
unsafe impl Send for SigActionCell {}
static OLD_SIGCONT: Mutex<Option<SigActionCell>> = Mutex::new(None);

extern "C" fn sigcont_handler(_sig: libc::c_int) {
	// 只调用异步信号安全的 tcsetattr.
	if !TERM_ACTIVE.load(Ordering::Acquire) {
		return;
	}
	let raw = RAW_TTY_PTR.load(Ordering::Acquire);
	if raw.is_null() {
		return;
	}
	let fd = SIG_STDIN_FD.load(Ordering::Acquire);
	unsafe {
		libc::tcsetattr(fd, libc::TCSANOW, raw);
	}
}

fn install_sigcont(stdin_fd: RawFd, raw: libc::termios) {
	// termios 首次分配后不再释放, 不随启动与停止累积.
	let mut p = RAW_TTY_PTR.load(Ordering::Acquire);
	if p.is_null() {
		p = Box::into_raw(Box::new(raw));
		RAW_TTY_PTR.store(p, Ordering::Release);
	} else {
		unsafe { *p = raw };
	}
	SIG_STDIN_FD.store(stdin_fd, Ordering::Release);
	TERM_ACTIVE.store(true, Ordering::Release);
	unsafe {
		let mut act: libc::sigaction = std::mem::zeroed();
		let f: extern "C" fn(libc::c_int) = sigcont_handler;
		act.sa_sigaction = f as usize;
		act.sa_flags = libc::SA_RESTART;
		let mut old: libc::sigaction = std::mem::zeroed();
		if libc::sigaction(libc::SIGCONT, &act, &mut old) == 0 {
			*OLD_SIGCONT.lock().unwrap() = Some(SigActionCell(old));
		}
	}
}

/// 恢复原有的 SIGCONT 处置.
pub(crate) fn uninstall_sigcont() {
	TERM_ACTIVE.store(false, Ordering::Release);
	if let Some(SigActionCell(old)) = OLD_SIGCONT.lock().unwrap().take() {
		unsafe {
			libc::sigaction(libc::SIGCONT, &old, std::ptr::null_mut());
		}
	}
}

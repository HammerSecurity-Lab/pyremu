//! 文件描述符与 eventfd 的读写辅助函数.

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU8, Ordering};

/// EINTR 时重试, EAGAIN 时等待 POLLOUT 可写后继续写入.
/// 收到停止请求时放弃剩余输出, 避免终端停滞使线程无法结束.
pub(crate) fn write_all(fd: RawFd, buf: &[u8], stop: &AtomicU8) {
	let mut off = 0usize;
	while off < buf.len() {
		let n = unsafe {
			libc::write(
				fd,
				buf.as_ptr().add(off) as *const libc::c_void,
				buf.len() - off,
			)
		};
		if n >= 0 {
			off += n as usize;
			continue;
		}
		let err = unsafe { *libc::__errno_location() };
		if err == libc::EINTR {
			continue;
		}
		if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
			if stop.load(Ordering::Acquire) != 0 {
				return;
			}
			let mut pfd = libc::pollfd {
				fd,
				events: libc::POLLOUT,
				revents: 0,
			};
			unsafe { libc::poll(&mut pfd, 1, 100) };
			continue;
		}
		return; // 其他错误: 放弃剩余输出, 不让输入输出线程崩溃
	}
}

/// 向 eventfd 写入 1 个计数, 唤醒等待方; fd 无效时忽略.
/// eventfd 要求写入 8 字节整数, 写入值累加到计数上.
#[inline]
pub(crate) fn notify_eventfd(fd: RawFd) {
	if fd < 0 {
		return;
	}
	let one: u64 = 1;
	let _ = unsafe {
		libc::write(
			fd,
			&one as *const u64 as *const libc::c_void,
			std::mem::size_of::<u64>(),
		)
	};
}

/// 读出一个非阻塞 fd 中的全部可读字节, 消除 poll 的虚假重复唤醒. 读取错误被忽略.
pub(crate) fn drain_fd(fd: RawFd) {
	if fd < 0 {
		return;
	}
	let mut buf = [0u8; 256];
	loop {
		let n = unsafe {
			libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
		};
		if n > 0 {
			continue;
		}
		break;
	}
}

/// 把 fd 设为非阻塞; fd 无效或取不到当前标志时忽略.
pub(crate) fn set_nonblock(fd: RawFd) {
	if fd < 0 {
		return;
	}
	let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
	if fl >= 0 {
		unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) };
	}
}

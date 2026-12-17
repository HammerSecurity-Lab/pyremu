//! 终端输入输出线程的单元测试.

mod handle;
mod rx;
mod threads;
mod tx;

use std::ptr;

use crate::handle::{Ring, RxSide, TermIoHandle, TxSide};

/// 构造各指针取空值、文件描述符取 -1 的句柄, 用例按需填写参与测试的字段.
fn null_handle() -> TermIoHandle {
	TermIoHandle {
		stdin_fd: -1,
		stdout_fd: -1,
		rx: RxSide {
			ring: Ring {
				buf: ptr::null_mut(),
				cap: 0,
				wr: ptr::null_mut(),
				rd: ptr::null_mut(),
			},
			notify: ptr::null_mut(),
			notify_fd: -1,
			drain_fd: -1,
		},
		tx: TxSide {
			ring: Ring {
				buf: ptr::null_mut(),
				cap: 0,
				wr: ptr::null_mut(),
				rd: ptr::null_mut(),
			},
			notify_fd: -1,
		},
		stop_flag: ptr::null_mut(),
		pause_flag: ptr::null_mut(),
	}
}

//! FFI 结构布局的锁定用例.

use core::mem::{offset_of, size_of};

use crate::handle::TermIoHandle;

/// 锁定 FFI 布局: 与 Python ctypes 的 TermIoHandle 逐字节一致,
/// 后者由 defs_aux.py 从本结构体的调试元数据生成. 修改任一侧时必须同步另一侧.
#[test]
fn test_handle_layout_locked() {
	assert_eq!(size_of::<TermIoHandle>(), 112);
	assert_eq!(offset_of!(TermIoHandle, stdin_fd), 0);
	assert_eq!(offset_of!(TermIoHandle, stdout_fd), 4);
	assert_eq!(offset_of!(TermIoHandle, rx), 8);
	assert_eq!(offset_of!(TermIoHandle, rx.ring.buf), 8);
	assert_eq!(offset_of!(TermIoHandle, rx.ring.cap), 16);
	assert_eq!(offset_of!(TermIoHandle, rx.ring.wr), 24);
	assert_eq!(offset_of!(TermIoHandle, rx.ring.rd), 32);
	assert_eq!(offset_of!(TermIoHandle, rx.notify), 40);
	assert_eq!(offset_of!(TermIoHandle, rx.notify_fd), 48);
	assert_eq!(offset_of!(TermIoHandle, rx.drain_fd), 52);
	assert_eq!(offset_of!(TermIoHandle, tx), 56);
	assert_eq!(offset_of!(TermIoHandle, tx.ring.buf), 56);
	assert_eq!(offset_of!(TermIoHandle, tx.ring.cap), 64);
	assert_eq!(offset_of!(TermIoHandle, tx.ring.wr), 72);
	assert_eq!(offset_of!(TermIoHandle, tx.ring.rd), 80);
	assert_eq!(offset_of!(TermIoHandle, tx.notify_fd), 88);
	assert_eq!(offset_of!(TermIoHandle, stop_flag), 96);
	assert_eq!(offset_of!(TermIoHandle, pause_flag), 104);
}

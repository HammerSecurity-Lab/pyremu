//! 发送方向排空逻辑与输出线程的单元测试.

use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use super::null_handle;
use crate::io::notify_eventfd;
use crate::threads::termio_thread_simple;
use crate::tx::{gather_tx_chunk, termio_tx_thread};

#[test]
fn test_gather_tx_chunk_basic() {
	// 4 个条目, 每个条目含 hid 与 byte
	let ecap = 8u32;
	let mut buf = vec![0u8; (ecap as usize) * 2];
	for (i, ch) in b"abcd".iter().enumerate() {
		buf[2 * i] = 0; // hid
		buf[2 * i + 1] = *ch;
	}
	let mut chunk = [0u8; 16];
	let (d, n) = gather_tx_chunk(&buf, ecap, 0, 4, &mut chunk);
	assert_eq!(d, 4);
	assert_eq!(&chunk[..n], b"abcd");
}

#[test]
fn test_gather_tx_chunk_ring_wrap() {
	// 索引跨越条目容量边界: 条目 6、7、8、9 对应槽位 6、7、0、1
	let ecap = 8u32;
	let mut buf = vec![0u8; (ecap as usize) * 2];
	for (i, ch) in [(6usize, b'w'), (7, b'x'), (0, b'y'), (1, b'z')] {
		buf[2 * i + 1] = ch;
	}
	let mut chunk = [0u8; 16];
	let (d, n) = gather_tx_chunk(&buf, ecap, 6, 10, &mut chunk);
	assert_eq!(d, 10);
	assert_eq!(&chunk[..n], b"wxyz");
}

#[test]
fn test_gather_tx_chunk_u32_wraparound() {
	let ecap = 8u32;
	let mut buf = vec![0u8; (ecap as usize) * 2];
	for (i, ch) in [(6usize, b'p'), (7, b'q'), (0, b'r'), (1, b's')] {
		buf[2 * i + 1] = ch;
	}
	let mut chunk = [0u8; 16];
	let (d, n) = gather_tx_chunk(&buf, ecap, 0xFFFF_FFFE, 2, &mut chunk);
	assert_eq!(d, 2);
	assert_eq!(&chunk[..n], b"pqrs");
}

#[test]
fn test_gather_tx_chunk_respects_chunk_len() {
	let ecap = 8u32;
	let mut buf = vec![0u8; (ecap as usize) * 2];
	for i in 0..6 {
		buf[2 * i + 1] = b'0' + i as u8;
	}
	let mut chunk = [0u8; 4]; // 小于待排空的条目数
	let (d, n) = gather_tx_chunk(&buf, ecap, 0, 6, &mut chunk);
	assert_eq!(d, 4);
	assert_eq!(n, 4);
	assert_eq!(&chunk[..n], b"0123");
	// 继续收集剩余的条目
	let (d2, n2) = gather_tx_chunk(&buf, ecap, d, 6, &mut chunk);
	assert_eq!(d2, 6);
	assert_eq!(&chunk[..n2], b"45");
}

/// 附加输入线程不重放发送环形缓冲区到 stdout: CPU 引擎已就地经 try_write_fd
/// 输出, 线程再调用 drain_tx 会重复输出启动日志; 且 write_all 在 stdout 阻塞时
/// 会同样阻塞线程, 导致键盘输入无法得到响应.
#[test]
fn test_attach_thread_does_not_reemit_tx_ring_to_stdout() {
	let mut fds = [0i32; 6];
	assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
	let (stdout_r, stdout_w) = (fds[0], fds[1]);
	assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
	let (stdin_r, stdin_w) = (fds[0], fds[1]);
	assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
	let (drain_r, drain_w) = (fds[0], fds[1]);
	// terminal_io_attach 会把这些 fd 设为 O_NONBLOCK, 其中 stdout 读端供本测试探测.
	for fd in [stdin_r, drain_r, stdout_r] {
		let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
		unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) };
	}

	let ecap = 8u32;
	let mut tx_buf = vec![0u8; (ecap as usize) * 2];
	let mut rx_buf = vec![0u8; 8usize];
	let tx_wr = AtomicU32::new(0);
	let tx_drain = AtomicU32::new(0);
	let rx_wr = AtomicU32::new(0);
	let rx_rd = AtomicU32::new(0);
	let rx_notify = AtomicU8::new(0);
	let stop = AtomicU8::new(0);
	let pause = AtomicU8::new(0);

	// CPU 引擎已向发送环形缓冲区写入 2 个条目, stdout 已由 try_write_fd 输出.
	tx_buf[0] = 0;
	tx_buf[1] = b'X';
	tx_buf[2] = 1;
	tx_buf[3] = b'Y';
	tx_wr.store(2, Ordering::Release);

	let rx_event = unsafe { libc::eventfd(0, 0) };
	assert!(rx_event >= 0);
	let mut h = null_handle();
	h.stdin_fd = stdin_r;
	h.stdout_fd = stdout_w;
	h.rx.notify_fd = rx_event;
	h.rx.ring.buf = rx_buf.as_mut_ptr();
	h.rx.ring.cap = 8;
	h.rx.ring.wr = &rx_wr as *const AtomicU32 as *mut AtomicU32;
	h.rx.ring.rd = &rx_rd as *const AtomicU32 as *mut AtomicU32;
	h.rx.notify = &rx_notify as *const AtomicU8 as *mut AtomicU8;
	h.tx.ring.buf = tx_buf.as_mut_ptr();
	h.tx.ring.cap = ecap;
	h.tx.ring.wr = &tx_wr as *const AtomicU32 as *mut AtomicU32;
	h.tx.ring.rd = &tx_drain as *const AtomicU32 as *mut AtomicU32;
	h.stop_flag = &stop as *const AtomicU8 as *mut AtomicU8;
	h.pause_flag = &pause as *const AtomicU8 as *mut AtomicU8;
	h.rx.drain_fd = drain_r;

	let handle = std::thread::spawn(move || termio_thread_simple(h, -1));

	// 用户输入一个字符, poll 被唤醒, 经 scan_rx 与 deliver_rx 处理后不写 stdout.
	assert_eq!(
		unsafe { libc::write(stdin_w, b"z".as_ptr() as *const libc::c_void, 1) },
		1
	);
	// 等待线程完成一轮处理: deliver_rx 推进 rx_wr 后写接收通知 eventfd,
	// 测试在 eventfd 上阻塞, 不做周期轮询.
	let mut pfd = libc::pollfd {
		fd: rx_event,
		events: libc::POLLIN,
		revents: 0,
	};
	let ready = unsafe { libc::poll(&mut pfd, 1, 2000) };
	assert_eq!(ready, 1, "attach 线程未在期限内处理 stdin 输入");
	let mut count = 0u64;
	let read = unsafe {
		libc::read(
			rx_event,
			&mut count as *mut u64 as *mut libc::c_void,
			std::mem::size_of::<u64>(),
		)
	};
	assert_eq!(read, std::mem::size_of::<u64>() as isize);
	// 接收路径仍正常: 'z' 已进入接收环形缓冲区.
	assert_eq!(rx_wr.load(Ordering::Acquire), 1);
	assert_eq!(rx_buf[0], b'z');

	// stdout 不应收到发送环形缓冲区中的任何字节.
	let mut probe = [0u8; 16];
	let n = unsafe {
		libc::read(
			stdout_r,
			probe.as_mut_ptr() as *mut libc::c_void,
			probe.len(),
		)
	};
	assert!(
		n <= 0,
		"attach 线程把 TX ring 积压重放到了 stdout: {:?}",
		&probe[..n as usize]
	);

	// 设置 stop 标志后写一个字节, 唤醒阻塞中的 poll.
	stop.store(1, Ordering::Release);
	unsafe { libc::write(stdin_w, b"q".as_ptr() as *const libc::c_void, 1) };
	handle.join().unwrap();

	for fd in [
		stdout_r, stdout_w, stdin_r, stdin_w, drain_r, drain_w, rx_event,
	] {
		unsafe { libc::close(fd) };
	}
}

/// 发送输出 eventfd 就绪时, 输出线程把发送环形缓冲区写入 stdout.
#[test]
fn test_attach_thread_drains_tx_ring_on_stdout_notify() {
	let mut fds = [0i32; 2];
	assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
	let (stdout_r, stdout_w) = (fds[0], fds[1]);
	assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
	let (drain_r, drain_w) = (fds[0], fds[1]);
	let fl = unsafe { libc::fcntl(drain_r, libc::F_GETFL) };
	unsafe { libc::fcntl(drain_r, libc::F_SETFL, fl | libc::O_NONBLOCK) };
	let tx_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
	assert!(tx_fd >= 0);

	let ecap = 8u32;
	let mut tx_buf = vec![0u8; (ecap as usize) * 2];
	let tx_wr = AtomicU32::new(1);
	let tx_drain = AtomicU32::new(0);
	let stop = AtomicU8::new(0);
	tx_buf[0] = 0;
	tx_buf[1] = b'Z';

	let mut h = null_handle();
	h.stdout_fd = stdout_w;
	h.tx.ring.buf = tx_buf.as_mut_ptr();
	h.tx.ring.cap = ecap;
	h.tx.ring.wr = &tx_wr as *const AtomicU32 as *mut AtomicU32;
	h.tx.ring.rd = &tx_drain as *const AtomicU32 as *mut AtomicU32;
	h.tx.notify_fd = tx_fd;
	h.stop_flag = &stop as *const AtomicU8 as *mut AtomicU8;
	h.rx.drain_fd = drain_r;

	let handle = std::thread::spawn(move || termio_tx_thread(h));
	notify_eventfd(tx_fd);

	let mut pfd = libc::pollfd {
		fd: stdout_r,
		events: libc::POLLIN,
		revents: 0,
	};
	assert!(unsafe { libc::poll(&mut pfd as *mut _, 1, 2000) } > 0);
	let mut byte = [0u8; 1];
	let n =
		unsafe { libc::read(stdout_r, byte.as_mut_ptr() as *mut libc::c_void, 1) };
	assert_eq!(n, 1);
	assert_eq!(byte[0], b'Z');
	assert_eq!(tx_drain.load(Ordering::Acquire), 1);

	stop.store(1, Ordering::Release);
	notify_eventfd(tx_fd);
	handle.join().unwrap();
	for fd in [stdout_r, stdout_w, drain_r, drain_w, tx_fd] {
		unsafe { libc::close(fd) };
	}
}

//! 标准输入的解析与向接收环形缓冲区的投递.
//
//  所有输入先保留在接收缓冲区; 解析器每次在至多 6 字节内逐字节判定具体的输入
//  当无法判定时, 例如半个 ESC 序列, 保留在接收缓冲区中作为下一轮解析的开头

use std::sync::atomic::Ordering;

use crate::handle::TermIoHandle;
use crate::io::notify_eventfd;

/// 判定以 ESC 开头的序列是否完整, 暂留用缓冲区至多 6 字节.
/// 返回 ``Some(n)`` 表示序列完整, 共 n 字节; 返回 ``None`` 表示数据不足以判定.
pub(crate) fn esc_seq_len(buf: &[u8]) -> Option<usize> {
	debug_assert!(!buf.is_empty() && buf[0] == 0x1b);
	if buf.len() == 1 {
		return None; // 等下一字节区分 Alt 键与 ESC 序列开头
	}
	let b1 = buf[1];
	if b1 != b'[' && b1 != b'O' {
		return Some(2); // Alt 组合键, 形如 ESC X
	}
	if b1 == b'O' {
		return Some(3); // SS3: ESC O X, 共 3 字节
	}
	// CSI: ESC [ ... final, final 位于 0x40..=0x7e, 在 6 字节以内查找.
	for (idx, &b) in buf[2..].iter().take(4).enumerate() {
		if (0x40..=0x7e).contains(&b) {
			return Some(2 + idx + 1);
		}
	}
	// 已积累超过 6 字节时视为无法重组的长序列: 只把 ESC 作为完整序列,
	// 其余字节按普通字节继续转发, 由受调试程序的终端自行重组.
	if buf.len() > 6 {
		return Some(1);
	}
	None // 不足 6 字节且无 final, 保留等待补全
}

/// 把宿主终端的按键编码改写为受调试程序终端使用的编码, 返回 ``None`` 表示原样转发.
///
/// 受调试程序终端取 xterm 系列, 其 terminfo 的 khome 与 kend 为 ESC O H 与 ESC O F.
/// Ctrl+左键与 Ctrl+右键改写为 ESC b 与 ESC f, 即行编辑器中按词移动的序列;
/// Ctrl+上键与 Ctrl+下键去掉修饰键, 与上键和下键相同.
pub(crate) fn translate_key(seq: &[u8]) -> Option<&'static [u8]> {
	match seq {
		b"\x1b[H" | b"\x1bOH" | b"\x1b[1~" | b"\x1b[7~" => Some(b"\x1bOH"),
		b"\x1b[F" | b"\x1bOF" | b"\x1b[4~" | b"\x1b[8~" => Some(b"\x1bOF"),
		b"\x1b[1;5C" | b"\x1b[5C" | b"\x1bOc" => Some(b"\x1bf"),
		b"\x1b[1;5D" | b"\x1b[5D" | b"\x1bOd" => Some(b"\x1bb"),
		b"\x1b[1;5A" | b"\x1b[5A" => Some(b"\x1bOA"),
		b"\x1b[1;5B" | b"\x1b[5B" => Some(b"\x1bOB"),
		_ => None,
	}
}

/// 扫描接收缓冲区前端: 消费连续的 0x11 运行即停机请求, 识别完整的 ESC 序列并
/// 改写其中的按键编码, 在首个不完整的 ESC 序列处停下. 返回可投递字节数与是否
/// 请求停机.
/// - 可投递字节数为前端可安全写入接收环形缓冲区的字节数, 不含已消费的 0x11 运行
///   与不完整的 ESC 序列; 运行被移除后其后的字节前移, 留在接收缓冲区等待下轮解析.
/// - 停机时运行之前的可投递前缀长度即为返回值, 运行之后的字节仍然保留.
pub(crate) fn scan_rx(recv: &mut Vec<u8>) -> (usize, bool) {
	let mut i = 0usize;
	while i < recv.len() {
		let b = recv[i];
		if b != 0x11 && b != 0x1b {
			i += 1;
			continue;
		} else if b == 0x11 {
			// 消费整个连续的 0x11 运行, 多个连续 Ctrl+Q 视作同一次停机请求.
			let mut j = i;
			while j < recv.len() && recv[j] == 0x11 {
				j += 1;
			}
			recv.drain(i..j);
			return (i, true); // 停机由调用方调用 notify_emu_stop 执行
		}
		match esc_seq_len(&recv[i..]) {
			Some(n) if n <= recv.len() - i => {
				if let Some(out) = translate_key(&recv[i..i + n]) {
					let out_len = out.len();
					recv.splice(i..i + n, out.iter().copied());
					i += out_len;
				} else {
					i += n;
				}
			}
			_ => {
				return (i, false); // ESC 序列不完整, 保留等待补全
			}
		}
	}
	(i, false)
}

/// 把标准输入当前可读的所有字节追加到接收缓冲区, 该 fd 为非阻塞, 读到 EAGAIN 为止.
/// 接收环形缓冲区已满时仍照常读入, 由 ``scan_rx`` 与 ``deliver_rx``
/// 分阶段处理, Ctrl+Q 因而在任意占用下都能被即时检出. 读到文件结束符时返回 false.
pub(crate) fn read_stdin_into(h: &TermIoHandle, recv: &mut Vec<u8>) -> bool {
	let mut tmp = [0u8; 1024];
	loop {
		let n = unsafe {
			libc::read(h.stdin_fd, tmp.as_mut_ptr() as *mut libc::c_void, tmp.len())
		};
		if n > 0 {
			recv.extend_from_slice(&tmp[..n as usize]);
			continue;
		}
		if n == 0 {
			return false;
		}
		// n < 0
		let err = unsafe { *libc::__errno_location() };
		if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
			break;
		}
		break; // 其他错误 (EINTR 等): 停止本轮
	}
	true
}

/// 把 ``scan_rx`` 判定的可投递前缀从接收缓冲区写入接收环形缓冲区, 受空闲容量限制,
/// 装不下的部分留在接收缓冲区等待下一轮, 不丢弃. 返回本次实际写入的字节数.
pub(crate) fn deliver_rx(
	h: &TermIoHandle,
	recv: &mut Vec<u8>,
	deliverable: usize,
) -> usize {
	let cap = h.rx.ring.cap;
	if deliverable == 0 || cap == 0 || h.rx.ring.buf.is_null() {
		return 0;
	}
	let rx_wr = unsafe { &*h.rx.ring.wr };
	let rx_rd = unsafe { &*h.rx.ring.rd };
	let buf = unsafe { std::slice::from_raw_parts_mut(h.rx.ring.buf, cap as usize) };
	let mut wr = rx_wr.load(Ordering::Relaxed);
	let mut delivered = 0usize;
	while delivered < deliverable {
		let used = wr.wrapping_sub(rx_rd.load(Ordering::Acquire));
		let free_now = cap.saturating_sub(used) as usize;
		if free_now == 0 {
			break;
		}
		buf[(wr % cap) as usize] = recv[delivered];
		wr = wr.wrapping_add(1);
		delivered += 1;
	}
	if delivered > 0 {
		rx_wr.store(wr, Ordering::Release);
		unsafe { &*h.rx.notify }.store(1, Ordering::Release);
		// 向接收通知 eventfd 增加 1 个计数, 事件驱动地唤醒 Python 侧的
		// 接收守护线程. 计数不会被丢弃, 不依赖消费端的读取时刻.
		notify_eventfd(h.rx.notify_fd);
		recv.drain(0..delivered);
	}
	delivered
}

//! 输入解析与投递的单元测试.

use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use super::null_handle;
use crate::rx::{deliver_rx, esc_seq_len, scan_rx, translate_key};

/// 覆盖 ``esc_seq_len`` 在 6 字节内对 ESC 序列完整性的判定.
#[test]
fn test_esc_seq_len_variants() {
	assert_eq!(esc_seq_len(&[0x1b]), None); // 孤立 ESC: 等下一字节
	assert_eq!(esc_seq_len(&[0x1b, b'x']), Some(2)); // Alt+key
	assert_eq!(esc_seq_len(&[0x1b, b'O', b'A']), Some(3)); // SS3
	assert_eq!(esc_seq_len(&[0x1b, b'[', b'A']), Some(3)); // CSI 上箭头
	assert_eq!(esc_seq_len(&[0x1b, b'[']), None); // CSI 无 final
	assert_eq!(esc_seq_len(&[0x1b, b'[', b'1']), None); // 参数未完
	assert_eq!(esc_seq_len(&[0x1b, b'[', b'1', b';', b'2', b'H']), Some(6));
	// 已积累 7 字节仍无 final 时只把 ESC 作为完整序列, 其余字节照常转发.
	assert_eq!(
		esc_seq_len(&[0x1b, b'[', b'1', b'2', b'3', b'4', b'5']),
		Some(1)
	);
}

/// 覆盖 ``scan_rx``: 连续的 Ctrl+Q 视作同一次停机, 只消费 0x11, 前后字节不丢失.
#[test]
fn test_scan_rx_ctrl_q_run_consumes_once() {
	let mut recv = vec![b'a', 0x11, 0x11, b'b'];
	let (deliverable, stop) = scan_rx(&mut recv);
	assert!(stop, "连续 Ctrl+Q 应触发停机");
	assert_eq!(deliverable, 1, "0x11 运行前的可投递前缀长度");
	assert_eq!(&recv, b"ab", "0x11 运行被消费, 前后字节保留");
}

/// 无停机字节时全部可投递, 且不修改接收缓冲区.
#[test]
fn test_scan_rx_no_ctrl_q() {
	let mut recv = b"hello".to_vec();
	let (deliverable, stop) = scan_rx(&mut recv);
	assert!(!stop);
	assert_eq!(deliverable, 5);
	assert_eq!(&recv, b"hello");
}

/// 完整的 ESC 序列作为一个整体可投递.
#[test]
fn test_scan_rx_complete_esc_sequence() {
	let mut recv = vec![b'a', 0x1b, b'[', b'A', b'b'];
	let (deliverable, stop) = scan_rx(&mut recv);
	assert!(!stop);
	assert_eq!(deliverable, 5);
	assert_eq!(&recv, b"a\x1b[Ab");
}

/// 不完整的 ESC 序列保留在接收缓冲区, 作为下一轮解析的开头.
#[test]
fn test_scan_rx_incomplete_esc_holdback() {
	let mut recv = vec![b'a', 0x1b];
	let (deliverable, stop) = scan_rx(&mut recv);
	assert!(!stop);
	assert_eq!(deliverable, 1, "仅 'a' 可投递, 孤立 ESC 保留");
	assert_eq!(&recv, b"a\x1b");
}

/// 宿主终端的 Home 与 End 有多个编码, 统一改写为受调试程序终端 terminfo 的
/// khome 与 kend.
#[test]
fn test_translate_key_home_end_variants() {
	for seq in [&b"\x1b[H"[..], b"\x1bOH", b"\x1b[1~", b"\x1b[7~"] {
		assert_eq!(translate_key(seq), Some(&b"\x1bOH"[..]));
	}
	for seq in [&b"\x1b[F"[..], b"\x1bOF", b"\x1b[4~", b"\x1b[8~"] {
		assert_eq!(translate_key(seq), Some(&b"\x1bOF"[..]));
	}
}

/// Ctrl+左右键改写为按词移动的序列, Ctrl+上下键与上下键相同.
#[test]
fn test_translate_key_ctrl_arrows() {
	assert_eq!(translate_key(b"\x1b[1;5D"), Some(&b"\x1bb"[..]));
	assert_eq!(translate_key(b"\x1b[5D"), Some(&b"\x1bb"[..]));
	assert_eq!(translate_key(b"\x1bOd"), Some(&b"\x1bb"[..]));
	assert_eq!(translate_key(b"\x1b[1;5C"), Some(&b"\x1bf"[..]));
	assert_eq!(translate_key(b"\x1b[5C"), Some(&b"\x1bf"[..]));
	assert_eq!(translate_key(b"\x1bOc"), Some(&b"\x1bf"[..]));
	assert_eq!(translate_key(b"\x1b[1;5A"), Some(&b"\x1bOA"[..]));
	assert_eq!(translate_key(b"\x1b[5A"), Some(&b"\x1bOA"[..]));
	assert_eq!(translate_key(b"\x1b[1;5B"), Some(&b"\x1bOB"[..]));
	assert_eq!(translate_key(b"\x1b[5B"), Some(&b"\x1bOB"[..]));
}

/// 方向键与其余 ESC 序列原样转发.
#[test]
fn test_translate_key_passthrough() {
	assert_eq!(translate_key(b"\x1b[A"), None);
	assert_eq!(translate_key(b"\x1b[1;2D"), None);
	assert_eq!(translate_key(b"\x1b[3~"), None);
	assert_eq!(translate_key(b"\x1b"), None);
}

/// scan_rx 在投递前改写按键编码, 改写后的长度变化计入可投递字节数.
#[test]
fn test_scan_rx_translates_keys() {
	let mut recv = b"a\x1b[Hb\x1b[1;5D".to_vec();
	let (deliverable, stop) = scan_rx(&mut recv);
	assert!(!stop);
	assert_eq!(deliverable, recv.len());
	assert_eq!(&recv, b"a\x1bOHb\x1bb");
}

/// 改写不影响不完整序列的保留: 其后的不完整 ESC 序列仍留在接收缓冲区.
#[test]
fn test_scan_rx_translate_then_holdback() {
	let mut recv = b"\x1b[H\x1b[".to_vec();
	let (deliverable, stop) = scan_rx(&mut recv);
	assert!(!stop);
	assert_eq!(deliverable, 3);
	assert_eq!(&recv, b"\x1bOH\x1b[");
}

/// 受空闲容量约束, 装不下的字节保留在接收缓冲区, 不丢弃.
#[test]
fn test_deliver_rx_respects_free_space() {
	let rx_cap = 4u32;
	let mut rx_buf = vec![0u8; rx_cap as usize];
	let rx_wr = AtomicU32::new(0);
	let rx_rd = AtomicU32::new(0);
	let rx_notify = AtomicU8::new(0);
	let mut h = null_handle();
	h.rx.ring.buf = rx_buf.as_mut_ptr();
	h.rx.ring.cap = rx_cap;
	h.rx.ring.wr = &rx_wr as *const AtomicU32 as *mut AtomicU32;
	h.rx.ring.rd = &rx_rd as *const AtomicU32 as *mut AtomicU32;
	h.rx.notify = &rx_notify as *const AtomicU8 as *mut AtomicU8;

	let mut recv = b"abcde".to_vec();
	let delivered = deliver_rx(&h, &mut recv, 5);
	assert_eq!(delivered, 4, "cap=4 只装下前 4 个");
	assert_eq!(&rx_buf, b"abcd");
	assert_eq!(&recv, b"e", "剩余字节保留在 recv");
	assert_eq!(rx_wr.load(Ordering::Acquire), 4);
	assert_eq!(rx_notify.load(Ordering::Acquire), 1, "写入后置 rx_notify");
}

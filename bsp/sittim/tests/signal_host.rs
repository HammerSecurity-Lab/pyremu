//! 信号状态与信号帧在主机目标上的单元测试.
//!
//! 覆盖三件事:
//! - 处置表、屏蔽集合与待投递集合的状态变换;
//! - 进程式 clone 时子进程继承的屏蔽集合与处置表, 以及不继承的待投递集合;
//! - 信号帧构造与恢复时屏蔽集合的置位与还原.
//!
//! 平台依赖只有 sstatus 的读写, 由本文件给出替身; 其余模块取真实源文件.

#![allow(dead_code)]

#[path = "../src/consts.rs"]
mod consts;

#[path = "../src/syscall/errno.rs"]
mod errno;

#[path = "../src/syscall/concurrency/proc_state.rs"]
mod proc_state;

#[path = "../src/syscall/concurrency/sig.rs"]
mod sig;

#[path = "../src/trap/frame.rs"]
mod trap_frame;

/// 源码以 `crate::trap::frame` 引用陷态栈帧; 本入口按根模块别名提供.
mod trap {
	pub(crate) use crate::trap_frame as frame;
}

/// sstatus 的读写替身. 信号帧只保存与恢复它, 用例不关心具体取值.
mod csr {
	use core::sync::atomic::{AtomicU64, Ordering};

	static SSTATUS: AtomicU64 = AtomicU64::new(0);

	pub fn read_sstatus() -> u64 {
		SSTATUS.load(Ordering::SeqCst)
	}

	pub fn write_sstatus(v: u64) {
		SSTATUS.store(v, Ordering::SeqCst);
	}
}

/// sig.rs 只从 syscall 模块取 EINVAL.
mod syscall {
	pub const EINVAL: u64 = crate::errno::EINVAL;
}

use trap_frame::{A0, A1, A2, RA, SP, TrapGprs};

/// 用例使用的信号编号.
const SIGALRM: usize = 14;
const SIGINT: usize = 2;
const SIGKILL: usize = 9;
const SIGSTOP: usize = 19;

/// 读当前屏蔽集合: 以空集合调用 SIG_UNBLOCK, 位图不变而 oldset 写出当前值.
fn read_mask(st: &mut sig::SigState) -> u64 {
	let mut old: u64 = 0;
	let ret = sig::procmask(st, 1, 0, &mut old as *mut u64 as u64, 8);
	assert_eq!(ret, 0);
	old
}

/// 屏蔽或解除屏蔽一个集合.
fn change_mask(st: &mut sig::SigState, how: u64, mask: u64) {
	let ret = sig::procmask(st, how, &mask as *const u64 as u64, 0, 8);
	assert_eq!(ret, 0);
}

/// 安装一个处置函数, 返回处置表中原有的值.
fn install(st: &mut sig::SigState, sig_no: usize, handler: u64) {
	let ret = sig::action(st, sig_no as u64, &handler as *const u64 as u64, 0);
	assert_eq!(ret, 0);
}

#[test]
fn test_action_does_not_change_blocked_mask() {
	let mut st = sig::SigState::new();
	change_mask(&mut st, 0, 1u64 << SIGALRM);
	let before = read_mask(&mut st);

	install(&mut st, SIGALRM, 0x1234);

	assert_eq!(read_mask(&mut st), before);
	assert_eq!(st.handler_of(SIGALRM), 0x1234);
}

#[test]
fn test_action_sig_dfl_clears_pending() {
	let mut st = sig::SigState::new();
	sig::post(&mut st, SIGALRM);
	install(&mut st, SIGALRM, 0);
	assert!(sig::take_pending(&mut st).is_none());
}

#[test]
fn test_procmask_block_unblock_setmask() {
	let mut st = sig::SigState::new();
	let alrm = 1u64 << SIGALRM;

	change_mask(&mut st, 0, alrm);
	assert_eq!(read_mask(&mut st), alrm);

	change_mask(&mut st, 1, alrm);
	assert_eq!(read_mask(&mut st), 0);

	// 不可屏蔽的 SIGKILL 与 SIGSTOP 位被丢弃.
	let raw = alrm | (1u64 << SIGKILL) | (1u64 << SIGSTOP);
	change_mask(&mut st, 2, raw);
	assert_eq!(read_mask(&mut st), alrm);
}

#[test]
fn test_blocked_signal_stays_pending_until_unblocked() {
	let mut st = sig::SigState::new();
	let alrm = 1u64 << SIGALRM;

	change_mask(&mut st, 0, alrm);
	sig::post(&mut st, SIGALRM);
	assert!(sig::take_pending(&mut st).is_none());

	change_mask(&mut st, 1, alrm);
	assert_eq!(sig::take_pending(&mut st), Some(SIGALRM));
	assert!(sig::take_pending(&mut st).is_none());
}

#[test]
fn test_has_deliverable_requires_unblocked_handled_signal() {
	let mut st = sig::SigState::new();
	assert!(!sig::has_deliverable(&st));

	// 默认处置为终止, 未屏蔽时算可投递.
	sig::post(&mut st, SIGALRM);
	assert!(sig::has_deliverable(&st));

	// 屏蔽后不可投递, 解除屏蔽后恢复.
	change_mask(&mut st, 0, 1u64 << SIGALRM);
	assert!(!sig::has_deliverable(&st));
	change_mask(&mut st, 1, 1u64 << SIGALRM);
	assert!(sig::has_deliverable(&st));

	// 忽略处置的信号不打断等待; 重新置位后仍不算可投递.
	install(&mut st, SIGALRM, 1);
	sig::post(&mut st, SIGALRM);
	assert!(!sig::has_deliverable(&st));

	// 装上处理函数后, 同一个待投递信号算可投递.
	install(&mut st, SIGALRM, 0x1234);
	assert!(sig::has_deliverable(&st));
}

#[test]
fn test_inherited_from_copies_handler_and_blocked_not_pending() {
	let mut parent = sig::SigState::new();
	install(&mut parent, SIGALRM, 0xCAFE);
	change_mask(&mut parent, 0, 1u64 << SIGALRM);
	// SIGINT 未被屏蔽, 置位后是可投递的; fork 之后不应随子进程出现.
	sig::post(&mut parent, SIGINT);

	let mut child = parent.inherited_from();

	assert_eq!(child.handler_of(SIGALRM), 0xCAFE);
	assert_eq!(read_mask(&mut child), 1u64 << SIGALRM);
	assert!(sig::take_pending(&mut child).is_none());
}

#[test]
fn test_build_frame_blocks_signal_and_restore_resets_mask() {
	// 用户栈: 帧自栈顶向下生长, 704 字节足够容纳.
	let mut stack = vec![0u64; 1024];
	let top = stack.as_mut_ptr() as u64 + stack.len() as u64 * 8;

	let mut gprs = TrapGprs {
		regs: [0u64; 32],
		sp_before_trap: top,
	};
	gprs.regs[SP] = top;
	gprs.regs[RA] = 0xFEED;
	gprs.regs[A0] = 7;

	let mut st = sig::SigState::new();
	let handler = 0xDEAD_BEEF_u64;
	let sepc = 0x1000_0000_u64;

	let ret = sig::build_frame(&mut st, SIGALRM, handler, &mut gprs, sepc);
	assert_eq!(ret, handler);
	// 处理函数执行的整个区间内本信号被屏蔽.
	assert_eq!(read_mask(&mut st), 1u64 << SIGALRM);
	assert_eq!(gprs.regs[A0], SIGALRM as u64);
	assert_eq!(gprs.regs[A1], gprs.regs[SP] + 304);
	assert_eq!(gprs.regs[A2], gprs.regs[SP] + 432);
	// 处理函数返回时跳转到全局共享的 rt_sigreturn 用户态入口页, 而不是不可执行的用户栈.
	assert_eq!(gprs.regs[RA], sig::RT_SIGRETURN_ENTRY_VA);

	let restored = sig::restore_frame(&mut st, &mut gprs);
	assert_eq!(restored, sepc);
	// 恢复之后屏蔽集合回到投递之前的值.
	assert_eq!(read_mask(&mut st), 0);
	assert_eq!(gprs.regs[RA], 0xFEED);
	assert_eq!(gprs.regs[SP], top);
	assert_eq!(gprs.sp_before_trap, top);
}

#[test]
fn test_build_frame_preserves_mask_set_before_delivery() {
	// 投递前已屏蔽另一个信号: 处理期间集合是二者的并集, 恢复后只剩投递前的那个.
	let mut stack = vec![0u64; 1024];
	let top = stack.as_mut_ptr() as u64 + stack.len() as u64 * 8;
	let mut gprs = TrapGprs {
		regs: [0u64; 32],
		sp_before_trap: top,
	};
	gprs.regs[SP] = top;

	let mut st = sig::SigState::new();
	let int_mask = 1u64 << SIGINT;
	change_mask(&mut st, 0, int_mask);

	let _ = sig::build_frame(&mut st, SIGALRM, 0x1, &mut gprs, 0);
	assert_eq!(read_mask(&mut st), int_mask | (1u64 << SIGALRM));

	let _ = sig::restore_frame(&mut st, &mut gprs);
	assert_eq!(read_mask(&mut st), int_mask);
}

#[test]
fn test_fork_child_state_copies_mask_and_handler_but_not_timers() {
	let mut parent = proc_state::ProcCtl::free();
	parent.used = true;
	parent.pid = 1;
	parent.ppid = 0;
	parent.root_pa = 0x8340_0000;
	install(&mut parent.sig, SIGALRM, 0xBEEF);
	change_mask(&mut parent.sig, 0, 1u64 << SIGALRM);
	sig::post(&mut parent.sig, SIGINT);
	parent.itimer_next = 1234;
	parent.itimer_interval = 100;

	let mem = proc_state::TaMemCtx {
		heap_top: 0x1_0000_2000,
		heap_mapped_end: 0x1_0000_4000,
		mmap_pages_used: 7,
		curr_mmap_pa: 0x8360_0000,
	};
	let child = proc_state::fork_child_state(&parent, 0, 2, 0x8362_3000, mem);

	assert!(child.used);
	assert_eq!(child.pid, 2);
	assert_eq!(child.ppid, 1);
	assert_eq!(child.parent, 0);
	assert_eq!(child.root_pa, 0x8362_3000);
	assert_eq!(child.mem_ctx.heap_top, mem.heap_top);
	assert_eq!(child.mem_ctx.mmap_pages_used, 7);
	// 处置表与屏蔽集合继承, 待投递集合与间隔定时器不继承.
	let mut sig_state = child.sig;
	assert_eq!(sig_state.handler_of(SIGALRM), 0xBEEF);
	assert_eq!(read_mask(&mut sig_state), 1u64 << SIGALRM);
	assert!(sig::take_pending(&mut sig_state).is_none());
	assert_eq!(child.itimer_next, 0);
	assert_eq!(child.itimer_interval, 0);
}

#[test]
fn test_expire_itimer_one_shot_and_periodic() {
	let mut p = proc_state::ProcCtl::free();
	p.used = true;

	p.itimer_next = 100;
	assert!(!proc_state::expire_itimer(&mut p, 99));
	assert!(proc_state::expire_itimer(&mut p, 100));
	// 一次性定时器到期后清 0, 并投递 SIGALRM.
	assert_eq!(p.itimer_next, 0);
	assert_eq!(sig::take_pending(&mut p.sig), Some(SIGALRM));

	// 周期定时器到期后把下次到期时刻加上周期.
	p.itimer_next = 100;
	p.itimer_interval = 50;
	assert!(proc_state::expire_itimer(&mut p, 120));
	assert_eq!(p.itimer_next, 150);
	let _ = sig::take_pending(&mut p.sig);

	// 已退出的进程不再检查定时器.
	p.exited = true;
	p.itimer_next = 10;
	assert!(!proc_state::expire_itimer(&mut p, 1000));
}

#[test]
fn test_wait_status_word_encodes_signal_termination() {
	// 被 SIGALRM 终止的子进程: WIFSIGNALED 为真且 WTERMSIG 为 SIGALRM,
	// WEXITSTATUS 为 0, 不把 128+14 当作正常退出码.
	let status = proc_state::wait_status_word(142, SIGALRM as u8);
	assert_eq!(status & 0x7f, SIGALRM as u32);
	assert_eq!((status >> 8) & 0xff, 0);

	// 正常退出: 退出码位于高 8 位, WIFSIGNALED 为假.
	let normal = proc_state::wait_status_word(2, 0);
	assert_eq!(normal & 0x7f, 0);
	assert_eq!((normal >> 8) & 0xff, 2);

	// 退出码只取低 8 位, 超出部分被截去.
	assert_eq!(proc_state::wait_status_word(0x1ff, 0), 0xff00);
}

#[test]
fn test_trap_proc_snapshot_keeps_entry_slot() {
	proc_state::note_trap_proc(3);
	assert_eq!(proc_state::trap_proc(), 3);
	proc_state::note_trap_proc(1);
	assert_eq!(proc_state::trap_proc(), 1);
}

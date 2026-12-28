//! 陷态投递与特权指令处理的单元测试.

use crate::consts::riscv_mode;
use crate::ffi::FfiUartCtx;
use crate::interrupt::IrqCtx;
use crate::peripheral::bus::BusCtx;
use crate::peripheral::DevCtx;
use crate::smp::SharedDevCtx;
use crate::state::HartState;
use crate::trap::*;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

/// 构造只登记 UART 的设备表, 供 ecall 快速路径的用例使用.
fn test_bus<'a>(uart: *const FfiUartCtx, irq: &'a IrqCtx) -> BusCtx<'a> {
	let entries = [crate::ffi::FfiDeviceEntry {
		ctx: uart as *mut core::ffi::c_void,
		base: 0,
		kind: crate::ffi::FFI_DEV_KIND_UART,
	}];
	let dev = SharedDevCtx {
		devices: entries.as_ptr(),
		dev_num: 1,
		addrs: std::ptr::null(),
		addrs_num: 0,
	};
	BusCtx::new(
		DevCtx {
			addrs: std::ptr::null(),
			num: 0,
		},
		irq,
		&dev,
	)
}

fn default_state() -> HartState {
	let mut s: HartState = unsafe { std::mem::zeroed() };
	s.exec.mode = riscv_mode::M;
	s.mtvec = 0x80000000;
	s.stvec = 0x80004000;
	s.pc = 0x1000;
	s
}

/// 构造单 hart 的计时器上下文, 供 ecall 用例使用.
fn single_hart_irq(
	mtime: &AtomicU64,
	mtimecmp: &AtomicU64,
	msip: &AtomicU8,
) -> IrqCtx {
	IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: mtimecmp as *const AtomicU64,
			timebase_hz: 10_000_000,
		},
		harts: crate::interrupt::HartTable {
			msip: msip as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	}
}

/// 构造一个发送缓冲区可用的串口上下文。
/// ``tx_wr`` 指向调用方的局部变量, 供调用后读取写指针。
fn uart_ctx_with_tx_buffer(tx_buf: *mut u8, tx_wr: *mut u32) -> FfiUartCtx {
	FfiUartCtx {
		base: 0x1000_0000,
		tx_buf,
		tx_cap: 8,
		tx_wr,
		ie: 0,
		txctrl: 0,
		rxctrl: 0,
		rx_fifo_len: 0,
		tx_notify_fd: -1,
		tx_stdout_fd: -1,
		no_stdout: 1,
		rx_notify: std::ptr::null_mut(),
	}
}

// ---- 委派判定测试用例 ----

#[test]
fn trap_delegates_to_smode_when_medeleg_set() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	s.medeleg = 1 << exc_code::ILL_INSTR; // 委派 IllInstr
	deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0xdead);
	assert_eq!(
		s.exec.mode,
		riscv_mode::S,
		"should stay in S-mode when delegated"
	);
	assert_eq!(s.sepc, 0x1000, "sepc should save faulting PC");
	assert_eq!(s.scause, mcause_val(exc_code::ILL_INSTR, false));
	assert_eq!(s.stval, 0xdead);
	assert_eq!(s.pc, 0x80004000, "should jump to stvec base");
}

#[test]
fn trap_not_delegated_from_mmode() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::M;
	s.medeleg = 1 << exc_code::ILL_INSTR; // M 模式下不进行委派判定
	deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0xbeef);
	assert_eq!(s.exec.mode, riscv_mode::M, "M-mode traps never delegate");
	assert_eq!(s.mepc, 0x1000);
	assert_eq!(s.mcause, mcause_val(exc_code::ILL_INSTR, false));
	assert_eq!(s.pc, 0x80000000, "should jump to mtvec base");
}

#[test]
fn trap_not_delegated_when_medeleg_bit_clear() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	s.medeleg = 0; // 未委派任何异常
	deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0xbeef);
	assert_eq!(s.exec.mode, riscv_mode::M, "should switch to M-mode");
	assert_eq!(s.mepc, 0x1000);
}

#[test]
fn interrupt_delegates_to_smode_via_mideleg() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	s.mideleg = 1 << 7; // 委派 MTI, 即定时器中断
	deliver_trap(&mut s, mcause_val(7, true), 0);
	assert_eq!(
		s.exec.mode,
		riscv_mode::S,
		"delegated interrupt stays in S-mode"
	);
	assert_eq!(s.sepc, 0x1000);
	assert_eq!(s.scause, mcause_val(7, true));
}

// ---- S 模式陷态分发测试 ----

#[test]
fn smode_trap_saves_sie_to_spie() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	s.mstatus = MSTATUS_SIE; // SIE 为 1
	s.medeleg = 1 << exc_code::ILL_INSTR;
	deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0);
	assert_eq!(s.mstatus & MSTATUS_SIE, 0, "SIE should be cleared");
	assert_ne!(s.mstatus & MSTATUS_SPIE, 0, "SPIE should be set");
}

#[test]
fn smode_trap_sets_spp() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	s.medeleg = 1 << exc_code::ILL_INSTR;
	deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0);
	let spp = (s.mstatus & MSTATUS_SPP) >> 8;
	assert_eq!(spp, 1, "SPP should be 1 (was S-mode)");
}

#[test]
fn smode_trap_from_umode_sets_spp_0() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::U;
	s.medeleg = 1 << exc_code::ILL_INSTR;
	deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0);
	let spp = (s.mstatus & MSTATUS_SPP) >> 8;
	assert_eq!(spp, 0, "SPP should be 0 (was U-mode)");
}

// ---- M 模式陷态分发测试 ----

#[test]
fn deliver_ill_instr_saves_mepc() {
	let mut s = default_state();
	s.pc = 0xbeef;
	deliver_illegal_instruction(&mut s, 0xdead_beef);
	assert_eq!(s.mepc, 0xbeef);
	assert_eq!(s.mcause, mcause_val(exc_code::ILL_INSTR, false));
	assert_eq!(s.mtval, 0xdead_beef);
}

#[test]
fn deliver_trap_clears_mie() {
	let mut s = default_state();
	s.mstatus = MSTATUS_MIE; // MIE 为 1
	deliver_illegal_instruction(&mut s, 0);
	assert_eq!(s.mstatus & MSTATUS_MIE, 0, "MIE should be cleared");
	assert_eq!(
		s.mstatus & MSTATUS_MPIE,
		MSTATUS_MPIE,
		"MPIE should be set because MIE was 1"
	);
}

#[test]
fn deliver_trap_sets_mpie_correctly_when_mie_was_0() {
	let mut s = default_state();
	s.mstatus = 0; // MIE 为 0
	deliver_illegal_instruction(&mut s, 0);
	assert_eq!(
		s.mstatus & MSTATUS_MPIE,
		0,
		"MPIE should be 0 when MIE was 0"
	);
}

#[test]
fn deliver_trap_switches_to_mmode() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	deliver_illegal_instruction(&mut s, 0);
	assert_eq!(s.exec.mode, riscv_mode::M);
}

#[test]
fn deliver_trap_saves_mpp() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	deliver_illegal_instruction(&mut s, 0);
	let mpp = (s.mstatus & MSTATUS_MPP) >> 11;
	assert_eq!(mpp, mode_to_mpp(riscv_mode::S));
}

#[test]
fn deliver_trap_direct_mtvec() {
	let mut s = default_state();
	s.mtvec = 0x80004000; // mode 为 0, 即 direct
	deliver_illegal_instruction(&mut s, 0);
	assert_eq!(s.pc, 0x80004000); // direct 模式: 跳转到基址
}

#[test]
fn deliver_trap_vectored_exception() {
	let mut s = default_state();
	s.mtvec = 0x80004000 | 1; // vectored 模式
	deliver_illegal_instruction(&mut s, 0);
	// 异常: 跳转到基址, 而非基址加 4 乘原因码
	assert_eq!(s.pc, 0x80004000);
}

#[test]
fn deliver_trap_clears_reservation() {
	let mut s = default_state();
	s.reservation.valid = 1;
	s.reservation.addr = 0x8000_0000;
	deliver_illegal_instruction(&mut s, 0);
	assert_eq!(s.reservation.valid, 0);
}

#[test]
fn mcause_encoding() {
	assert_eq!(mcause_val(2, false), 2);
	assert_eq!(mcause_val(7, true), (1u64 << 63) | 7);
}

//  进入陷态不改变 mip 的硬件源位
//
// MSIP 与 SSIP 分别由 CLINT 的 msip 与软件写入 mip 决定. 投递陷态不改变这两个位,
// 处理函数须写入中断源才能撤销挂起状态.

#[test]
fn deliver_trap_mmode_preserves_msip() {
	let mut s = default_state();
	s.mip.store(1 << 3, Ordering::Release);
	deliver_trap_mmode(&mut s, mcause_val(3, true), 0);
	assert_eq!(
		s.mip.load(Ordering::Acquire) & (1 << 3),
		1 << 3,
		"投递陷态不得清除 MSIP"
	);
}

#[test]
fn deliver_trap_mmode_preserves_msip_for_exception() {
	let mut s = default_state();
	s.mip.store(1 << 3, Ordering::Release);
	deliver_trap_mmode(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0);
	assert_eq!(
		s.mip.load(Ordering::Acquire) & (1 << 3),
		1 << 3,
		"投递异常不得清除 MSIP"
	);
}

#[test]
fn deliver_trap_delegated_preserves_ssip() {
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	s.mip.store(1 << 1, Ordering::Release);
	s.mideleg = 1 << 1;
	s.mstatus |= 1 << 1;
	deliver_trap(&mut s, mcause_val(1, true), 0);
	assert_eq!(
		s.mip.load(Ordering::Acquire) & (1 << 1),
		1 << 1,
		"委派投递不得清除 SSIP"
	);
}

#[test]
fn deliver_trap_mmode_from_smode_preserves_msip() {
	// MSIP 不可委派, S 模式下的该中断经 deliver_trap 的 M 模式路径分发
	let mut s = default_state();
	s.exec.mode = riscv_mode::S;
	s.mip.store(1 << 3, Ordering::Release);
	s.mstatus |= 1 << 1;
	deliver_trap(&mut s, mcause_val(3, true), 0);
	assert_eq!(
		s.mip.load(Ordering::Acquire) & (1 << 3),
		1 << 3,
		"未委派中断的 M 模式投递不得清除 MSIP"
	);
}

//
// 只写 CLINT 的 mtimecmp 而不设 mtip_deadline 时, sync_mtip 落入
// 共享 mtime 的比较分支, 其他活跃 hart 经 fetch_max 使 MTIP
// 提前被设置, 并让当前 hart mret 后立即再次进入陷态。

#[test]
fn sbi_set_timer_fast_path_sets_mtip_deadline() {
	let mut state: HartState = unsafe { std::mem::zeroed() };
	state.mhartid = 0;
	state.total_instrs = 1000;
	// SBI 只在 S 模式下可用; 零初始化的 mode 为 U, 必须显式置为 S,
	state.exec.mode = riscv_mode::S;
	// a0 为目标绝对时间, 取未来值; a6 为 0, a7 为 SBI_TIME 即 0x54494D45。
	state.gprs[10] = 11000;
	state.gprs[16] = 0;
	state.gprs[17] = 0x5449_4d45;

	let mtime = AtomicU64::new(1000);
	let mtimecmp = AtomicU64::new(0);
	let msip = AtomicU8::new(0);

	let irq = IrqCtx {
		timer: crate::interrupt::TimerCtx {
			base: 0x2000000,
			mtime: &mtime as *const AtomicU64,
			mtime_frac: std::ptr::null(),
			mtimecmp: &mtimecmp as *const AtomicU64,
			timebase_hz: 10_000_000,
		},
		harts: crate::interrupt::HartTable {
			msip: &msip as *const AtomicU8,
			harts_num: 1,
			msip_pending: Cell::new(std::ptr::null()),
			hart_threads: Cell::new(std::ptr::null()),
			hart_states: Cell::new(std::ptr::null()),
		},
	};
	let uart: FfiUartCtx = unsafe { std::mem::zeroed() };
	let bus = test_bus(&uart, &irq);

	let advance = priv_ecall_concurrent(&mut state, 0, &bus);

	assert_eq!(advance, 4, "sbi_set_timer 应返回 advance=4");
	assert_eq!(state.gprs[10], 0, "a0 应清零为 0");
	assert_eq!(mtimecmp.load(Ordering::Acquire), 11000, "mtimecmp 应被写入");
	assert_ne!(
		state.timer.mtip_deadline, 0,
		"sbi_set_timer 必须设定 mtip_deadline"
	);
	assert!(
		state.timer.mtip_deadline > state.total_instrs,
		"deadline 必须落在未来, 而非立即到期"
	);
	assert_eq!(
		state.mip.load(Ordering::Acquire) & (1 << 7),
		0,
		"未来定时器不应立即置位 MTIP"
	);
}

// ---- ecall 特权级判定的用例 ----
//
// ``dev.try_ecall`` 与 SBI set_timer 的快速路径只在 S 模式下启用。
// 用户程序的退出序列 li a0,0、li a7,1、ecall 中, a7 与 a6 分别与 SBI 传统
// putchar 的扩展号 0x01 和功能号 0 相同, 缺少该判定时会被串口快速路径
// 得到响应: a0 被当作字符写出且不分发陷态, 程序越过退出 ecall 继续执行。
// 下面两条用例分别覆盖该判定的两侧。

#[test]
fn umode_ecall_with_sbi_putchar_encoding_never_takes_fast_path() {
	let mut state = default_state();
	state.exec.mode = riscv_mode::U;
	state.medeleg = 1 << exc_code::ECALL_UMODE;
	// 用户程序的退出序列: a0 取 0, a7 取 1 即 SBI putchar 的扩展号, a6 取 0。
	state.gprs[10] = 0;
	state.gprs[16] = 0;
	state.gprs[17] = 1;

	let mtime = AtomicU64::new(0);
	let mtimecmp = AtomicU64::new(0);
	let msip = AtomicU8::new(0);
	let irq = single_hart_irq(&mtime, &mtimecmp, &msip);

	let mut tx_buf = [0u8; 8];
	let mut tx_wr: u32 = 0;
	let uart = uart_ctx_with_tx_buffer(tx_buf.as_mut_ptr(), &mut tx_wr as *mut u32);
	let bus = test_bus(&uart, &irq);

	priv_ecall_concurrent(&mut state, 0, &bus);

	assert_eq!(tx_wr, 0, "U 模式 ecall 不得被串口快速路径认领而写出字符");
	assert_eq!(
		state.scause,
		mcause_val(exc_code::ECALL_UMODE, false),
		"U 模式 ecall 必须以 ECALL_UMODE 投递给 S 模式内核"
	);
	assert_eq!(state.sepc, 0x1000, "sepc 应保存发起 ecall 的 PC");
	assert_eq!(state.pc, 0x80004000, "应跳转到 stvec");
}

#[test]
fn smode_ecall_with_sbi_putchar_encoding_takes_fast_path() {
	let mut state = default_state();
	state.exec.mode = riscv_mode::S;
	// S 模式发出相同的编码: a0 取 'A', a6 取 0, a7 取 1。
	state.gprs[10] = 0x41;
	state.gprs[16] = 0;
	state.gprs[17] = 1;

	let mtime = AtomicU64::new(0);
	let mtimecmp = AtomicU64::new(0);
	let msip = AtomicU8::new(0);
	let irq = single_hart_irq(&mtime, &mtimecmp, &msip);

	// 归档侧按两个字节的条目解码, 第一个字节为 hart 标识, 第二个字节为字符,
	// 故该快速路径写入的条目必须带发出该字符的 hart 标识。
	state.mhartid = 2;
	let mut tx_buf = [0u8; 8];
	let mut tx_wr: u32 = 0;
	let uart = uart_ctx_with_tx_buffer(tx_buf.as_mut_ptr(), &mut tx_wr as *mut u32);
	let bus = test_bus(&uart, &irq);

	let advance = priv_ecall_concurrent(&mut state, 0, &bus);

	assert_eq!(advance, 4, "should gain advance=4");
	assert_eq!(tx_wr, 1, "should write one entry");
	assert_eq!(tx_buf[0], 2, "entry byte 0 should carry the hart id");
	assert_eq!(tx_buf[1], 0x41, "entry byte 1 should carry the character");
	assert_eq!(state.gprs[10], 0, "should return 0");
	assert_eq!(state.pc, 0x1000, "should not trap");
}

//! 含支持中断委派判定的陷态处理逻辑。
//!
//! 依据 ``medeleg`` 与 ``mideleg`` 把陷态委派到 S 模式

use crate::consts::riscv_mode;
use crate::csr::MSTATUS_MPRV;
use crate::interrupt::clint::write_mtimecmp;
use crate::peripheral::bus::BusCtx;
use crate::state::read_gpr;
use crate::state::HartState;
use std::sync::atomic::Ordering;

/// RISC-V 异常的原因码, 由 mcause 第 63 位的取值确定是异常还是中断。
#[allow(dead_code)]
pub mod exc_code {
	pub const INSTR_ACCESS_FAULT: u64 = 1;
	pub const ILL_INSTR: u64 = 2;
	pub const BREAKPOINT: u64 = 3;
	pub const LD_MISALIGNED: u64 = 4;
	pub const LD_ACCESS_FAULT: u64 = 5;
	pub const ST_MISALIGNED: u64 = 6;
	pub const ST_ACCESS_FAULT: u64 = 7;
	pub const ECALL_UMODE: u64 = 8;
	pub const ECALL_SMODE: u64 = 9;
	pub const ECALL_MMODE: u64 = 11;
	pub const INSTR_PAGE_FAULT: u64 = 12;
	pub const LD_PAGE_FAULT: u64 = 13;
	pub const ST_PAGE_FAULT: u64 = 15;
}

/// 构造与 ``mcause`` 兼容的值: bit 63 为中断标志, 低位为原因码。
#[inline]
pub fn mcause_val(code: u64, is_interrupt: bool) -> u64 {
	if is_interrupt {
		code | (1u64 << 63)
	} else {
		code
	}
}

//  mstatus 位定义的相关常量

const MSTATUS_SIE: u64 = 1 << 1;
const MSTATUS_MIE: u64 = 1 << 3;
const MSTATUS_SPIE: u64 = 1 << 5;
const MSTATUS_MPIE: u64 = 1 << 7;
const MSTATUS_SPP: u64 = 1 << 8;
const MSTATUS_MPP: u64 = 0b11 << 11;

/// 把特权模式映射为 MPP 的编码。
#[inline]
fn mode_to_mpp(mode: u8) -> u64 {
	match mode {
		riscv_mode::U => 0,
		riscv_mode::S => 1,
		riscv_mode::M => 3,
		_ => 0,
	}
}

/// 把特权模式映射为 SPP 的编码, U 模式为 0, S 模式为 1。
#[inline]
fn mode_to_spp(mode: u8) -> u64 {
	match mode {
		riscv_mode::U => 0,
		riscv_mode::S => 1,
		_ => 0,
	}
}

// 含委派判定的入口

/// 派发一次陷态, 依据 ``medeleg`` 与 ``mideleg`` 判定是否委派。
///
/// 当异常或中断已被委派且 hart 不处于 M 模式时, 把陷态交给 S 模式;
/// 其余情形交给 M 模式。行为与 Python 侧 ``trap_handler.py`` 的
/// ``deliver_trap`` 一致。
///
/// 返回 ``0``, 调用方不得推进 PC, 因为 PC 已改为陷态入口地址。
pub fn deliver_trap(state: &mut HartState, code: u64, tval: u64) -> u64 {
	let is_interrupt = (code >> 63) != 0;
	let exc_code = code & 0x7fff_ffff_ffff_ffff;

	// M 模式发生的陷态永不派发到其他模式处理。
	let delegate = if state.mode != riscv_mode::M {
		if is_interrupt {
			(state.mideleg & (1 << exc_code)) != 0
		} else {
			(state.medeleg & (1 << exc_code)) != 0
		}
	} else {
		false
	};

	if delegate {
		deliver_trap_smode(state, code, tval)
	} else {
		deliver_trap_mmode(state, code, tval)
	}
}

//  S 模式陷态派发

/// 把陷态分发到 S 模式, 保存 PC 与相关 CSR, 并跳转到 ``stvec``。
///
/// 由 ``deliver_trap`` 在满足委派条件时调用, 行为与 Python 侧
/// ``trap_handler.py`` 的 ``_trap_deliver_smode`` 一致。
pub fn deliver_trap_smode(state: &mut HartState, code: u64, tval: u64) -> u64 {
	// 任何陷态都清除 LR/SC 的保留地址。
	state.reservation_valid = 0;
	state.reservation_addr = 0;

	// 从 WFI 等待状态唤醒。
	state.waiting = 0;

	// 把 PC 保存到 sepc。
	state.sepc = state.pc;

	// 保存原因码。
	state.scause = code;

	// 保存 tval。
	state.stval = tval;

	// mstatus: SPIE 取原 SIE, SIE 清 0, SPP 取当前模式。
	let sie_present = (state.mstatus & MSTATUS_SIE) != 0;
	let spp_bits = mode_to_spp(state.mode) << 8;
	if sie_present {
		state.mstatus |= MSTATUS_SPIE;
	} else {
		state.mstatus &= !MSTATUS_SPIE;
	}
	state.mstatus &= !MSTATUS_SIE;
	state.mstatus = (state.mstatus & !MSTATUS_SPP) | spp_bits;

	// 切换到 S 模式。
	state.mode = riscv_mode::S;

	// 跳转到 stvec。
	let stvec = state.stvec;
	let tvec_mode = stvec & 0x3;
	let tvec_base = stvec & !0x3;
	let exc_code = code & 0x7fff_ffff_ffff_ffffu64;
	let is_interrupt = (code >> 63) != 0;
	state.pc = tvec_base; // direct 模式或异常: 跳转到基址。
	if tvec_mode != 0 && is_interrupt {
		// vectored 模式且为中断: 跳转到基址加 4 乘原因码。
		state.pc += 4 * exc_code;
	}

	// 软件中断的挂起位与 IMSIC 的 eip 由软件清除: CLINT 的 msip 写 0, 或经
	// MTOPEI 与 STOPEI 回应中断. 进入陷态时不改变这两者.
	0
}

//  M 模式陷态分发, 未经委派时的去向

/// 把陷态分发给 M 模式, 保存 PC 与相关 CSR, 并跳转到 ``mtvec``。
///
/// 由 ``deliver_trap`` 在陷态未被委派或 hart 已处于 M 模式时调用,
/// 行为与 Python 侧 ``trap_handler.py`` 的 ``_trap_deliver_mmode`` 一致。
pub fn deliver_trap_mmode(state: &mut HartState, code: u64, tval: u64) -> u64 {
	// 任何陷态都清除 LR/SC 的保留地址。
	state.reservation_valid = 0;
	state.reservation_addr = 0;

	// 从 WFI 等待状态唤醒。
	state.waiting = 0;

	// 把 PC 保存到 mepc。
	state.mepc = state.pc;

	// 保存原因码。
	state.mcause = code;

	// 保存 tval。
	state.mtval = tval;

	// mstatus: MPIE 取原 MIE, MIE 清 0, MPP 取当前模式。
	let mie_present = (state.mstatus & MSTATUS_MIE) != 0;
	let mpp_bits = mode_to_mpp(state.mode) << 11;
	if mie_present {
		state.mstatus |= MSTATUS_MPIE;
	} else {
		state.mstatus &= !MSTATUS_MPIE;
	}
	state.mstatus &= !MSTATUS_MIE;
	state.mstatus = (state.mstatus & !MSTATUS_MPP) | mpp_bits;

	// RISC-V 规范规定进入 M 模式陷态时清除 MPRV, 使处理程序访问自身的栈与
	// 数据时不经过上一特权模式的 MMU 翻译。MPRV 为 1 期间发生嵌套中断时,
	// 若不清除该位, M 模式的栈访问会使用 S 模式页表, 破坏 M 模式的栈状态。
	state.mstatus &= !MSTATUS_MPRV; // 清除 MPRV

	// 切换到 M 模式。
	state.mode = riscv_mode::M;

	// 跳转到 mtvec。
	let mtvec = state.mtvec;
	let tvec_mode = mtvec & 0x3;
	let tvec_base = mtvec & !0x3;
	let exc_code = code & 0x7fff_ffff_ffff_ffffu64;
	let is_interrupt = (code >> 63) != 0;

	state.pc = tvec_base; // direct 模式或异常: 跳转到基址。
	if tvec_mode != 0 && is_interrupt {
		// vectored 模式且为中断: 跳转到基址加 4 乘原因码。
		state.pc += 4 * exc_code;
	}

	0 // 推进量为 0, PC 已被改写。
}

/// 为非法编码产生 IllInstr 陷态, 使用 ``deliver_trap`` 做委派判定。
#[inline]
pub fn deliver_illegal_instruction(state: &mut HartState, tval: u64) -> u64 {
	deliver_trap(state, mcause_val(exc_code::ILL_INSTR, false), tval)
}

//  特权指令的处理函数

pub(crate) fn priv_ecall_concurrent(
	state: &mut HartState,
	_instr: u32,
	bus: &BusCtx,
) -> u64 {
	// SBI 是 S 模式到 M 模式的接口, 只有 S 模式发起的 ecall 才可能命中下面的
	// 快速路径: U 模式的 ecall 一律以 ECALL_UMODE 分发给 S 模式内核.
	// U 模式的退出序列 li a0,0、li a7,1、ecall 与 SBI 传统 putchar 的扩展号与
	// 功能号相同, 缺少模式判据时会被串口快速路径得到响应, a0 被当作字符写出且
	// 不分发陷态, 程序越过退出 ecall 继续执行。
	if state.mode != riscv_mode::S {
		let ecall_cause = match state.mode {
			riscv_mode::U => mcause_val(exc_code::ECALL_UMODE, false),
			_ => mcause_val(exc_code::ECALL_MMODE, false),
		};
		deliver_trap(state, ecall_cause, 0);
		return 0;
	}

	let a7 = read_gpr(state, 17);
	let a6 = read_gpr(state, 16);

	// 设备快速路径, 如 UART 的 sbi_putchar, 在当前调用内直接完成, 不退出
	// 本轮加速执行。每输出一个字符退出一次, 每次退出要在 Python 与动态库
	// 之间复制 hart 状态, 约需 1 至 5 毫秒, 是飞地输出密集时吞吐大幅下降的
	// 原因之一。新设备只需实现 ``MmioDevice``, 无需修改此处的分派逻辑。
	if let Some(advance) = bus.try_ecall(state, a7, a6) {
		return advance;
	}

	if a7 == 0x54494d45 && a6 == 0 {
		// SBI_TIME 的 set_timer: 写入 M 模式的 mtimecmp, 使 MTIP 在请求时触发。
		let stime_val = read_gpr(state, 10);
		let clint = bus.irq();
		let hid = state.mhartid as usize;
		if hid < (clint.harts.harts_num as usize) {
			(unsafe { &*clint.timer.mtimecmp.add(hid) })
				.store(stime_val, Ordering::Release);
			// 与 CLINT 的 MMIO 写路径 write_mtimecmp_for_target 一致, 设定一次性的
			// mtip_deadline。否则 mtip_deadline 保持 0, sync_mtip 落入共享 mtime 的
			// 比较分支, 其他活跃 hart 经 fetch_max 推高的共享 mtime 使 MTIP 提前置位,
			// MRET 后立即再次进入陷态而无法推进。飞地经 sbi_set_timer 而非 SSTC 的
			// stimecmp 设定定时器, 是唯一命中该分支的调用方。
			let now = (unsafe { &*clint.timer.mtime }).load(Ordering::Acquire);
			write_mtimecmp(state, now, stime_val, clint.timer.timebase_hz);
		}
		state.gprs[10] = 0;
		return 4;
	}

	// 改为生成 ECALL 陷态, 由 M 模式处理程序设置 S 模式下的跨核请求同步 TLB。

	// 其余 ECALL 一律引发处理器陷态, 在本轮加速执行内继续运行。
	// 至此 state.mode 必为 S: 非 S 模式已在函数开头引发陷态并在得到处理后返回。
	deliver_trap(state, mcause_val(exc_code::ECALL_SMODE, false), 0);
	// deliver_trap 已把 PC 改为 mtvec 或 stvec 的入口, 并把模式改为 M 或 S。
	// 返回 0 使陷态处理重复执行而不退出当前处于链接库下的加速执行。
	0
}

pub(crate) fn priv_mret_concurrent(state: &mut HartState, instr: u32) -> u64 {
	// MRET 只在 M 模式下合法
	if state.mode != riscv_mode::M {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	let mpp = (state.mstatus >> 11) & 0x3;
	let mpie = (state.mstatus >> 7) & 1;
	state.mode = match mpp {
		0 => riscv_mode::U,
		1 => riscv_mode::S,
		3 => riscv_mode::M,
		_ => riscv_mode::M,
	};
	state.mstatus &= !(1 << 3);
	if mpie != 0 {
		state.mstatus |= 1 << 3;
	}
	state.mstatus |= 1 << 7;
	state.mstatus &= !(0b11 << 11);
	// 返回特权级低于 M 时清除 MPRV (RISC-V 特权规范 3.3.2 节)
	if state.mode != riscv_mode::M {
		state.mstatus &= !MSTATUS_MPRV;
	}
	state.pc = state.mepc;
	state.waiting = 0;
	0
}

pub(crate) fn priv_sret_concurrent(
	state: &mut HartState,
	instr: u32,
	_ctx: &crate::mem::translate::WalkCtx,
) -> u64 {
	// mstatus.TSR=1 时 S 模式执行 SRET 触发 IllInstr
	if state.mode < riscv_mode::S
		|| (state.mode == riscv_mode::S && ((state.mstatus >> 22) & 1) != 0)
	{
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	let spp = (state.mstatus >> 8) & 1;
	let spie = (state.mstatus >> 5) & 1;
	state.mode = if spp == 0 {
		riscv_mode::U
	} else {
		riscv_mode::S
	};
	state.mstatus &= !(1 << 1);
	if spie != 0 {
		state.mstatus |= 1 << 1;
	}
	state.mstatus |= 1 << 5;
	state.mstatus &= !(1 << 8);
	// 返回特权级低于 M 时清除 MPRV (RISC-V 特权规范 3.3.2 节)
	state.mstatus &= !MSTATUS_MPRV;
	state.pc = state.sepc;
	state.waiting = 0;
	0
}

pub(crate) fn priv_wfi_concurrent(state: &mut HartState, instr: u32) -> u64 {
	let tw = (state.mstatus >> 21) & 1;
	if tw != 0 && state.mode != riscv_mode::M {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	if state.wfi_woken != 0 {
		state.wfi_woken = 0;
		return 4;
	}
	let pending = state.mip_value() & state.mie;
	if pending != 0 {
		return 4;
	}
	state.waiting = 1;
	4
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::FfiUartCtx;
	use crate::peripheral::DevCtx;
	use crate::shared::{IrqCtx, SharedDevCtx};
	use std::cell::Cell;
	use std::sync::atomic::{AtomicU64, AtomicU8};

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
		s.mode = riscv_mode::M;
		s.mtvec = 0x80000000;
		s.stvec = 0x80004000;
		s.pc = 0x1000;
		s
	}

	/// 构造单 hart 的计时器上下文, 供 ecall 用例使用.
	fn single_hart_clint(
		mtime: &AtomicU64,
		mtimecmp: &AtomicU64,
		msip: &AtomicU8,
	) -> IrqCtx {
		IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x2000000,
				mtime: mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: mtimecmp as *const AtomicU64,
				timebase_hz: 10_000_000,
			},
			harts: crate::shared::HartTable {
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
		s.mode = riscv_mode::S;
		s.medeleg = 1 << exc_code::ILL_INSTR; // 委派 IllInstr
		deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0xdead);
		assert_eq!(
			s.mode,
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
		s.mode = riscv_mode::M;
		s.medeleg = 1 << exc_code::ILL_INSTR; // M 模式下不进行委派判定
		deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0xbeef);
		assert_eq!(s.mode, riscv_mode::M, "M-mode traps never delegate");
		assert_eq!(s.mepc, 0x1000);
		assert_eq!(s.mcause, mcause_val(exc_code::ILL_INSTR, false));
		assert_eq!(s.pc, 0x80000000, "should jump to mtvec base");
	}

	#[test]
	fn trap_not_delegated_when_medeleg_bit_clear() {
		let mut s = default_state();
		s.mode = riscv_mode::S;
		s.medeleg = 0; // 未委派任何异常
		deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0xbeef);
		assert_eq!(s.mode, riscv_mode::M, "should switch to M-mode");
		assert_eq!(s.mepc, 0x1000);
	}

	#[test]
	fn interrupt_delegates_to_smode_via_mideleg() {
		let mut s = default_state();
		s.mode = riscv_mode::S;
		s.mideleg = 1 << 7; // 委派 MTI, 即定时器中断
		deliver_trap(&mut s, mcause_val(7, true), 0);
		assert_eq!(s.mode, riscv_mode::S, "delegated interrupt stays in S-mode");
		assert_eq!(s.sepc, 0x1000);
		assert_eq!(s.scause, mcause_val(7, true));
	}

	// ---- S 模式陷态分发测试 ----

	#[test]
	fn smode_trap_saves_sie_to_spie() {
		let mut s = default_state();
		s.mode = riscv_mode::S;
		s.mstatus = MSTATUS_SIE; // SIE 为 1
		s.medeleg = 1 << exc_code::ILL_INSTR;
		deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0);
		assert_eq!(s.mstatus & MSTATUS_SIE, 0, "SIE should be cleared");
		assert_ne!(s.mstatus & MSTATUS_SPIE, 0, "SPIE should be set");
	}

	#[test]
	fn smode_trap_sets_spp() {
		let mut s = default_state();
		s.mode = riscv_mode::S;
		s.medeleg = 1 << exc_code::ILL_INSTR;
		deliver_trap(&mut s, mcause_val(exc_code::ILL_INSTR, false), 0);
		let spp = (s.mstatus & MSTATUS_SPP) >> 8;
		assert_eq!(spp, 1, "SPP should be 1 (was S-mode)");
	}

	#[test]
	fn smode_trap_from_umode_sets_spp_0() {
		let mut s = default_state();
		s.mode = riscv_mode::U;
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
		s.mode = riscv_mode::S;
		deliver_illegal_instruction(&mut s, 0);
		assert_eq!(s.mode, riscv_mode::M);
	}

	#[test]
	fn deliver_trap_saves_mpp() {
		let mut s = default_state();
		s.mode = riscv_mode::S;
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
		s.reservation_valid = 1;
		s.reservation_addr = 0x8000_0000;
		deliver_illegal_instruction(&mut s, 0);
		assert_eq!(s.reservation_valid, 0);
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
		s.mode = riscv_mode::S;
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
		s.mode = riscv_mode::S;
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
		state.mode = riscv_mode::S;
		// a0 为目标绝对时间, 取未来值; a6 为 0, a7 为 SBI_TIME 即 0x54494D45。
		state.gprs[10] = 11000;
		state.gprs[16] = 0;
		state.gprs[17] = 0x5449_4d45;

		let mtime = AtomicU64::new(1000);
		let mtimecmp = AtomicU64::new(0);
		let msip = AtomicU8::new(0);

		let clint = IrqCtx {
			timer: crate::shared::TimerCtx {
				base: 0x2000000,
				mtime: &mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: &mtimecmp as *const AtomicU64,
				timebase_hz: 10_000_000,
			},
			harts: crate::shared::HartTable {
				msip: &msip as *const AtomicU8,
				harts_num: 1,
				msip_pending: Cell::new(std::ptr::null()),
				hart_threads: Cell::new(std::ptr::null()),
				hart_states: Cell::new(std::ptr::null()),
			},
		};
		let uart: FfiUartCtx = unsafe { std::mem::zeroed() };
		let bus = test_bus(&uart, &clint);

		let advance = priv_ecall_concurrent(&mut state, 0, &bus);

		assert_eq!(advance, 4, "sbi_set_timer 应返回 advance=4");
		assert_eq!(state.gprs[10], 0, "a0 应清零为 0");
		assert_eq!(mtimecmp.load(Ordering::Acquire), 11000, "mtimecmp 应被写入");
		assert_ne!(
			state.mtip_deadline, 0,
			"sbi_set_timer 必须设定 mtip_deadline"
		);
		assert!(
			state.mtip_deadline > state.total_instrs,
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
		state.mode = riscv_mode::U;
		state.medeleg = 1 << exc_code::ECALL_UMODE;
		// 用户程序的退出序列: a0 取 0, a7 取 1 即 SBI putchar 的扩展号, a6 取 0。
		state.gprs[10] = 0;
		state.gprs[16] = 0;
		state.gprs[17] = 1;

		let mtime = AtomicU64::new(0);
		let mtimecmp = AtomicU64::new(0);
		let msip = AtomicU8::new(0);
		let clint = single_hart_clint(&mtime, &mtimecmp, &msip);

		let mut tx_buf = [0u8; 8];
		let mut tx_wr: u32 = 0;
		let uart =
			uart_ctx_with_tx_buffer(tx_buf.as_mut_ptr(), &mut tx_wr as *mut u32);
		let bus = test_bus(&uart, &clint);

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
		state.mode = riscv_mode::S;
		// S 模式发出相同的编码: a0 取 'A', a6 取 0, a7 取 1。
		state.gprs[10] = 0x41;
		state.gprs[16] = 0;
		state.gprs[17] = 1;

		let mtime = AtomicU64::new(0);
		let mtimecmp = AtomicU64::new(0);
		let msip = AtomicU8::new(0);
		let clint = single_hart_clint(&mtime, &mtimecmp, &msip);

		// 归档侧按两个字节的条目解码, 第一个字节为 hart 标识, 第二个字节为字符,
		// 故该快速路径写入的条目必须带发出该字符的 hart 标识。
		state.mhartid = 2;
		let mut tx_buf = [0u8; 8];
		let mut tx_wr: u32 = 0;
		let uart =
			uart_ctx_with_tx_buffer(tx_buf.as_mut_ptr(), &mut tx_wr as *mut u32);
		let bus = test_bus(&uart, &clint);

		let advance = priv_ecall_concurrent(&mut state, 0, &bus);

		assert_eq!(advance, 4, "should gain advance=4");
		assert_eq!(tx_wr, 1, "should write one entry");
		assert_eq!(tx_buf[0], 2, "entry byte 0 should carry the hart id");
		assert_eq!(tx_buf[1], 0x41, "entry byte 1 should carry the character");
		assert_eq!(state.gprs[10], 0, "should return 0");
		assert_eq!(state.pc, 0x1000, "should not trap");
	}
}

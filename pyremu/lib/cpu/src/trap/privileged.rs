//! ECALL、MRET、SRET 与 WFI 的结果处理.

use std::sync::atomic::Ordering;

use crate::consts::{riscv_mode, CFG_H_EXT};
use crate::instr::csr::MSTATUS_MPRV;
use crate::interrupt::clint::write_mtimecmp;
use crate::peripheral::bus::BusCtx;
use crate::state::HartState;

use super::delivery::{deliver_illegal_instruction, deliver_trap};
use super::{
	derive_sd, exc_code, mcause_val, HSTATUS_SPV, HSTATUS_VTSR, HSTATUS_VTW,
	MSTATUS_MIE, MSTATUS_MPIE, MSTATUS_MPP, MSTATUS_MPV, MSTATUS_SD, MSTATUS_SIE,
	MSTATUS_SPIE, MSTATUS_SPP, MSTATUS_TSR, MSTATUS_TW,
};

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
	if state.exec.mode != riscv_mode::S {
		let ecall_cause = match state.exec.mode {
			riscv_mode::U => mcause_val(exc_code::ECALL_UMODE, false),
			_ => mcause_val(exc_code::ECALL_MMODE, false),
		};
		deliver_trap(state, ecall_cause, 0);
		return 0;
	}

	let a7 = state.read_gpr(17);
	let a6 = state.read_gpr(16);

	// 设备快速路径, 如 UART 的 sbi_putchar, 在当前调用内直接完成, 不退出
	// 本轮加速执行。每输出一个字符退出一次, 每次退出要在 Python 与动态库
	// 之间复制 hart 状态, 约需 1 至 5 毫秒, 是飞地输出密集时吞吐大幅下降的
	// 原因之一。新设备只需实现 ``MmioDevice``, 无需修改此处的分派逻辑。
	if let Some(advance) = bus.try_ecall(state, a7, a6) {
		return advance;
	}

	if a7 == 0x54494d45 && a6 == 0 {
		// SBI_TIME 的 set_timer: 写入 M 模式的 mtimecmp, 使 MTIP 在请求时触发。
		let stime_val = state.read_gpr(10);
		let irq = bus.irq();
		let hid = state.mhartid as usize;
		if hid < (irq.harts.harts_num as usize) {
			(unsafe { &*irq.timer.mtimecmp.add(hid) })
				.store(stime_val, Ordering::Release);
			// 与 CLINT 的 MMIO 写路径 write_mtimecmp_for_target 一致, 设定该 hart 的
			// mtip_deadline. 若保持 0, sync_mtip 会按共享 mtime 比较, 其他活跃 hart
			// 经 fetch_max 推高的共享 mtime 会使 MTIP 提前置位, MRET 后立即再次
			// 进入陷态而无法推进.
			let now = (unsafe { &*irq.timer.mtime }).load(Ordering::Acquire);
			write_mtimecmp(state, now, stime_val, irq.timer.timebase_hz);
		}
		state.gprs[10] = 0;
		return 4;
	}

	// 改为生成 ECALL 陷态, 由 M 模式处理程序设置 S 模式下的跨核请求同步 TLB。

	// 其余 ECALL 一律引发处理器陷态, 在本轮加速执行内继续运行。
	// 至此 state.exec.mode 必为 S: 非 S 模式已在函数开头引发陷态并在得到处理后返回。
	deliver_trap(state, mcause_val(exc_code::ECALL_SMODE, false), 0);
	// deliver_trap 已把 PC 改为 mtvec 或 stvec 的入口, 并把模式改为 M 或 S。
	// 返回 0 使陷态处理重复执行而不退出当前处于链接库下的加速执行。
	0
}

fn sstatus_on_sret(status: u64) -> u64 {
	let mut status = status;
	if (status & MSTATUS_SPIE) != 0 {
		status |= MSTATUS_SIE;
	} else {
		status &= !MSTATUS_SIE;
	}
	status |= MSTATUS_SPIE;
	status &= !(MSTATUS_SPP | MSTATUS_MPRV);
	(status & !MSTATUS_SD) | derive_sd(status)
}

pub(crate) fn priv_mret_concurrent(state: &mut HartState, instr: u32) -> u64 {
	// MRET 只在 M 模式下合法
	if state.exec.mode != riscv_mode::M {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	let mut mstatus = state.mstatus;
	let mpp = (mstatus >> 11) & 0x3;
	let mpie = (mstatus >> 7) & 1;
	let prev_mode = match mpp {
		0 => riscv_mode::U,
		1 => riscv_mode::S,
		2 => riscv_mode::H,
		3 => riscv_mode::M,
		_ => riscv_mode::U,
	};
	state.exec.mode = prev_mode;
	if CFG_H_EXT {
		let prev_virt = (mstatus & MSTATUS_MPV) != 0 && prev_mode != riscv_mode::M;
		state.h.is_virtual = u8::from(prev_virt);
		mstatus &= !MSTATUS_MPV;
	}
	if prev_mode != riscv_mode::M {
		mstatus &= !MSTATUS_MPRV;
	}
	if mpie != 0 {
		mstatus |= MSTATUS_MIE;
	} else {
		mstatus &= !MSTATUS_MIE;
	}
	mstatus |= MSTATUS_MPIE;
	mstatus &= !MSTATUS_MPP;
	state.mstatus = mstatus;
	state.pc = state.mepc;
	state.exec.waiting = 0;
	0
}

pub(crate) fn priv_sret_concurrent(
	state: &mut HartState,
	instr: u32,
	_ctx: &crate::mem::translate::WalkCtx,
) -> u64 {
	if state.exec.mode == riscv_mode::U
		|| state.exec.mode == riscv_mode::D
		|| ((state.exec.mode == riscv_mode::S || state.exec.mode == riscv_mode::H)
			&& (state.mstatus & MSTATUS_TSR) != 0)
	{
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	if CFG_H_EXT {
		if state.h.is_virtual != 0
			&& state.exec.mode == riscv_mode::S
			&& (state.h.hstatus & HSTATUS_VTSR) != 0
		{
			deliver_trap(
				state,
				mcause_val(exc_code::VIRTUAL_INSTRUCTION, false),
				instr as u64,
			);
			return 0;
		}
		if state.h.is_virtual != 0 {
			let vsstatus = state.h.vsstatus;
			state.h.vsstatus = sstatus_on_sret(vsstatus);
			state.exec.mode = if (vsstatus & MSTATUS_SPP) != 0 {
				riscv_mode::S
			} else {
				riscv_mode::U
			};
			state.pc = state.h.vsepc;
			state.exec.waiting = 0;
			return 0;
		}
	}
	let mstatus = state.mstatus;
	let prev_mode = if (mstatus & MSTATUS_SPP) != 0 {
		riscv_mode::S
	} else {
		riscv_mode::U
	};
	state.mstatus = sstatus_on_sret(mstatus);
	state.exec.mode = prev_mode;
	if CFG_H_EXT {
		let mut hstatus = state.h.hstatus;
		let prev_virt = (hstatus & HSTATUS_SPV) != 0;
		if prev_virt {
			hstatus &= !HSTATUS_SPV;
			state.h.hstatus = hstatus;
		}
		state.h.is_virtual = u8::from(prev_virt);
	}
	state.pc = state.sepc;
	state.exec.waiting = 0;
	0
}

pub(crate) fn priv_wfi_concurrent(
	state: &mut HartState,
	instr: u32,
	irq: &crate::interrupt::IrqCtx,
) -> u64 {
	if (state.exec.mode == riscv_mode::S || state.exec.mode == riscv_mode::H)
		&& (state.mstatus & MSTATUS_TW) != 0
	{
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	if state.exec.mode == riscv_mode::U && !state.is_virtual() {
		deliver_illegal_instruction(state, instr as u64);
		return 0;
	}
	if CFG_H_EXT
		&& state.h.is_virtual != 0
		&& (state.exec.mode == riscv_mode::U
			|| (state.exec.mode == riscv_mode::S
				&& (state.h.hstatus & HSTATUS_VTW) != 0))
	{
		deliver_trap(
			state,
			mcause_val(exc_code::VIRTUAL_INSTRUCTION, false),
			instr as u64,
		);
		return 0;
	}
	if state.exec.wfi_woken != 0 {
		state.exec.wfi_woken = 0;
		return 4;
	}
	let mtime = (unsafe { &*irq.timer.mtime }).load(Ordering::Relaxed);
	let pending = crate::interrupt::pending_bits(state, mtime);
	let wake_mask = crate::interrupt::wake_mask_bits(state);
	if (pending & wake_mask) != 0 {
		return 4;
	}
	state.exec.waiting = 1;
	state.exec.wfi_woken = 0;
	4
}

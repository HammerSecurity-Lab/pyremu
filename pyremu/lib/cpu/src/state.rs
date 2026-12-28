//! 跨 Python FFI 边界的 `#[repr(C)]` 状态结构体与 hart 工作线程主循环.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::consts::{exit_reason, riscv_mode, TLB_ENTRIES};
#[cfg(feature = "trace")]
use crate::hook::ExecHooks;
use crate::instr::check_ext_isa;
use crate::instr::decode::decode_fields;
use crate::instr::exec::{
	advance_pc, dispatch_concurrent, exec_compressed_concurrent, post_instr_checks,
};
use crate::instr::fetch::step_fetch_instr;
use crate::instr::handlers::EXIT_SENTINEL;
use crate::instr::isa_ext::{IsaExt, IsaExtBits};
use crate::instr::{ExecCtx, Step, WorkerContexts};
use crate::interrupt::clock::advance_clock_source;
use crate::interrupt::imsic::ImsicFile;
use crate::interrupt::{
	step_interrupts, sync_ext_irq_mip,
	wfi::{handle_wfi_state, WfiAction},
};
use crate::mem::translate::{mark_tlb_dirty_if_stale, tlb_flush_all, TlbEntry};
use crate::smp::{HartRun, StopInfo};
use crate::trap::deliver_illegal_instruction;

//  每个 hart 的状态

#[repr(C)]
pub struct HartStateH {
	pub is_virtual: u8,
	pub hstatus: u64,
	pub hedeleg: u64,
	pub hideleg: u64,
	pub hie: u64,
	pub hvip: u64,
	pub hgeip: u64,
	pub hgeie: u64,
	pub htval: u64,
	pub htinst: u64,
	pub mtinst: u64,
	pub hgatp: u64,
	pub hcounteren: u64,
	pub htimedelta: u64,
	pub vsstatus: u64,
	pub vsie: u64,
	pub vsatp: u64,
	pub vstvec: u64,
	pub vsscratch: u64,
	pub vsepc: u64,
	pub vscause: u64,
	pub vstval: u64,
	pub vstimecmp: u64,
	/// 最近一次翻译失败的 guest 物理地址, 供陷态投递写入 htval/mtval2.
	pub fault_guest_gpa: u64,
	/// 最近一次翻译失败对应的隐式转换指令编码.
	pub fault_tinst: u64,
	/// 最近一次翻译失败的 tval 是否为 guest 虚拟地址.
	pub fault_is_gva: u8,
	/// 最近一次翻译失败是否属于 G-stage 故障.
	pub fault_is_guest: u8,
	pub mtval2: u64,
}

#[repr(C)]
pub struct HartTimer {
	pub stimecmp: u64,
	pub stip_deadline: u64,
	pub mtip_deadline: u64,
}

#[repr(C)]
pub struct HartExecState {
	pub mode: u8,
	pub mmu_mode: u8,
	pub waiting: u8,
	pub wfi_woken: u8,
	pub halted: u8,
	pub pmpsplit: u8,
	pub mdid: u64,
	/// 扩展能力载荷与组数, 由调用方按平台声明写入.
	pub isa_exts: IsaExtBits,
}

#[repr(C)]
pub struct HartReservation {
	pub addr: u64,
	/// LR 读入的值, 作为 SC 判定是否写入的期望值.
	/// 若 SC 在比较时重新读取, 读到的总是当前值, 另一个 hart 的并发写入
	/// 不会使 SC 失败, 两个 hart 可同时进入同一临界区.
	pub value: u64,
	pub valid: u8,
}

#[repr(C)]
pub struct HartTlb {
	pub itlb: [TlbEntry; TLB_ENTRIES],
	pub dtlb: [TlbEntry; TLB_ENTRIES],
	pub itlb_hits: u64,
	pub itlb_misses: u64,
	pub dtlb_hits: u64,
	pub dtlb_misses: u64,
}

#[repr(C)]
pub struct HartFp {
	/// 32 个浮点寄存器, 保存原始位模式而非 f64, 以保留 sNaN 与 qNaN
	/// 的载荷以及单精度数的 NaN 语义.
	pub fprs: [u64; 32],
	/// 浮点控制状态寄存器: 位 [7:5] 为 frm, 位 [4:0] 为 fflags.
	pub fcsr: u32,
}

#[repr(C)]
pub struct HartImsic {
	/// 每 hart 的 IMSIC M 文件.
	pub m: ImsicFile,
	/// 每 hart 的 IMSIC S 文件.
	pub s: ImsicFile,
}

#[repr(C)]
pub struct HartState {
	pub gprs: [u64; 32],

	/// 程序计数器与已执行指令总数.
	pub pc: u64,
	/// 该 hart 已执行完成的指令总数, 每轮加速执行结束后累加, 从不清零.
	/// 用于提供该 hart 的 ``minstret`` 与调试器显示.
	pub total_instrs: u64,

	// 特权级 CSR
	pub mstatus: u64,
	pub mtvec: u64,
	pub stvec: u64,
	pub mepc: u64,
	pub sepc: u64,
	pub mcause: u64,
	pub scause: u64,
	pub mtval: u64,
	pub stval: u64,
	pub satp: u64,
	pub mscratch: u64,
	pub sscratch: u64,
	pub mhartid: u64,
	pub mcounteren: u64,
	pub scounteren: u64,

	// 中断 CSR
	pub mie: u64,
	pub mip: AtomicU64,
	/// 位 9 的读出值是本字段与外部中断线的或. ``mip`` 的位 9 保存外部中断线
	/// 的取值, 由 IMSIC、PLIC 与 ext_irq 的同步路径更新; 写入 mip 不改变该线.
	pub software_seip: u8,
	pub medeleg: u64,
	pub mideleg: u64,

	pub timer: HartTimer,
	pub exec: HartExecState,
	pub reservation: HartReservation,
	pub tlb: HartTlb,
	pub fp: HartFp,
	pub imsic: HartImsic,

	// H 扩展状态
	pub h: HartStateH,
}

impl HartState {
	/// mip 的读出值: 硬件驱动的位与软件位 SEIP 的或.
	#[inline]
	pub fn mip_value(&self) -> u64 {
		self.mip.load(Ordering::Acquire) | (((self.software_seip as u64) & 1) << 9)
	}

	/// 当前 hart 是否处于 VS/VU 虚拟模式.
	#[inline]
	pub fn is_virtual(&self) -> bool {
		self.h.is_virtual != 0
	}

	/// 清除最近一次地址翻译失败的 guest 元数据.
	#[inline]
	pub fn clear_translation_fault(&mut self) {
		self.h.fault_guest_gpa = 0;
		self.h.fault_tinst = 0;
		self.h.fault_is_gva = 0;
		self.h.fault_is_guest = 0;
	}

	/// 当前 hart 是否启用了 H 扩展语义.
	#[inline]
	pub fn is_h_active(&self) -> bool {
		self.exec.isa_exts.has(IsaExt::H)
			|| self.exec.mode == riscv_mode::H
			|| self.is_virtual()
	}
	/// 读取通用寄存器; x0 恒为 0.
	#[inline]
	pub(crate) fn read_gpr(&self, rs: u8) -> u64 {
		if rs == 0 {
			0
		} else {
			self.gprs[rs as usize]
		}
	}

	/// 写入通用寄存器; 对 x0 的写入被忽略.
	#[inline]
	pub(crate) fn write_gpr(&mut self, rd: u8, val: u64) {
		if rd != 0 {
			self.gprs[rd as usize] = val;
		}
	}
}

//  hart 工作线程主循环

/// 每 hart 的工作线程主循环.
pub(crate) fn hart_worker(state: &mut HartState, run: &HartRun) {
	let hart_id = run.hart_id;
	let module = run.module;
	let irq = run.irq;
	let stop_flag = run.stop_flag;
	let ext_irq = run.ext_irq;
	let contexts =
		WorkerContexts::new(run.mem, run.pmp, run.dev, irq, module, ext_irq);
	#[cfg(feature = "trace")]
	let hooks = module.hook.map(|hook| ExecHooks::new(hook, hart_id));
	let exec = ExecCtx {
		walk: &contexts.walk,
		pmp: &contexts.pmp,
		bus: &contexts.bus,
		module,
		hart_id,
		#[cfg(feature = "trace")]
		hooks: hooks.as_ref(),
	};

	if !module.is_flush_cnt_persistent {
		tlb_flush_all(&mut state.tlb.itlb);
		tlb_flush_all(&mut state.tlb.dtlb);
	}

	loop {
		if module.stop_flag.load(Ordering::Acquire)
			|| (!stop_flag.is_null() && (unsafe { *stop_flag != 0 }))
		{
			return;
		}
		/*
			mtime 按本 hart 的指令条数增量推进.
			执行循环持续运行, 仅由外部信号暂停, 即 Ctrl+Q 置位 stop_flag.
			外部中断 (UART, VirtIO 等): 守护线程把数据写入 UART 接收 FIFO 后置位挂起,
			此处就地置位 SEIP 与 MEIP, 使受调试程序在本次加速执行内处理该中断.
			仅对未被 IMSIC 占用的线路置位; 无条件置位
			会使 AIA 模式的指令吞吐量下降到约 1/22.
		*/
		advance_clock_source(module, irq, state);
		sync_ext_irq_mip(state, ext_irq);
		if !ext_irq.is_null()
			&& unsafe { std::ptr::read_volatile(&(*ext_irq).device_work) } != 0
		{
			unsafe { std::ptr::write_volatile(&mut (*ext_irq).device_work, 0) };
			exec.bus.service_host_work(state);
		}
		if state.exec.halted != 0 {
			// 已停机的 hart 退出工作函数. 若在此处自旋, 其余 hart 可能在
			// all_in_wfi 中等待本 hart, 造成引擎死锁.
			module.wfi_flags[hart_id as usize].store(1, Ordering::Release);
			module.wfi_count.fetch_add(1, Ordering::Release);
			return;
		}

		// ---- WFI 等待与唤醒 ----
		match handle_wfi_state(state, exec.bus, module, hart_id, stop_flag, ext_irq)
		{
			WfiAction::Exit => return,
			WfiAction::Next => {}
		}

		// ---- 中断 ----
		if step_interrupts(state, exec.bus) {
			continue;
		}

		// TLB 一致性维护
		mark_tlb_dirty_if_stale(
			state,
			&module.tlb_flush_cnt,
			&module.tlb_flush_cnt_per_hart[hart_id as usize],
		);

		// ---- 取指 ----
		let (pc_before, instr_word) =
			match step_fetch_instr(state, &exec, run.breakpoints) {
				Ok(v) => v,
				Err(Step::Continue) => {
					continue;
				}
				Err(Step::Exit) => {
					return;
				}
			};

		// ---- 译码与执行 ----
		let f = decode_fields(instr_word);
		// 平台未声明的扩展所对应的指令不存在, 投递 IllInstr 而不进入处理器.
		// 判定与 Python 侧 ``check_ext_isa`` 一致.
		if !check_ext_isa::check_ext_isa(&state.exec.isa_exts, &f) {
			deliver_illegal_instruction(state, instr_word as u64);
			if !post_instr_checks(state, hart_id, module, run.breakpoints) {
				return;
			}
			continue;
		}
		if f.is_compressed != 0 {
			if !exec_compressed_concurrent(
				state,
				instr_word,
				pc_before,
				&exec,
				run.breakpoints,
			) {
				return;
			}
			continue;
		}
		let advance = dispatch_concurrent(state, &f, instr_word, &exec);
		if advance == EXIT_SENTINEL {
			if module.stop_flag.load(Ordering::Acquire) {
				return;
			}
			module.request_stop(StopInfo {
				reason: exit_reason::MMIO,
				hart_id,
				pc: pc_before,
				instr: instr_word,
				..StopInfo::empty()
			});
			return;
		}

		advance_pc(state, advance, pc_before);

		if !post_instr_checks(state, hart_id, module, run.breakpoints) {
			return;
		}
	}
}

//  测试

#[cfg(test)]
mod tests {
	use super::*;
	use crate::consts::riscv_mode;
	use crate::ffi::InstrToBeExec;
	use std::mem::{align_of, size_of};

	#[test]
	fn hart_state_alignment() {
		assert_eq!(align_of::<HartState>(), 8);
	}

	#[test]
	fn hart_state_size_reasonable() {
		let sz = size_of::<HartState>();
		// 每个 TLB 有 TLB_ENTRIES 个条目, 每个条目 40 字节,
		// itlb 与 dtlb 合计 TLB_ENTRIES * 80 字节.
		assert!(sz < 65536, "HartState size {} should be < 65536", sz);
	}

	#[test]
	fn instr_group_alignment() {
		assert_eq!(align_of::<InstrToBeExec>(), 8);
	}

	#[test]
	fn hart_state_defaults() {
		let mut hs: HartState = unsafe { std::mem::zeroed() };
		hs.exec.mode = riscv_mode::M;
		hs.exec.isa_exts = IsaExtBits::none();
		if crate::CFG_AIA {
			// AIA 使能时标记 IMSIC 状态可用,
			// 使 sync_imsic() 与 imsic_topei_peek()
			// 能读到 eip 与 eie 状态.
			hs.imsic.m.present = 1;
			hs.imsic.s.present = 1;
		}
		assert_eq!(hs.gprs[0], 0);
		assert_eq!(hs.exec.mode, riscv_mode::M);
	}
}

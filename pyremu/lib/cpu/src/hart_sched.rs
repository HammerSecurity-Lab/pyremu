//! 每 hart 一个工作线程: 取指、执行与中断检查的调度循环.

use std::sync::atomic::Ordering;

use crate::concurrent::HartRun;
use crate::consts::exit_reason;
#[cfg(feature = "trace")]
use crate::hook::ExecHooks;
use crate::instr::check_ext_isa;
use crate::instr::decode::decode_fields;
use crate::instr::exec::{
	advance_pc, dispatch_concurrent, exec_compressed_concurrent, post_instr_checks,
};
use crate::instr::fetch::step_fetch_instr;
use crate::instr::handlers::EXIT_SENTINEL;
use crate::instr::{ExecCtx, Step, WorkerContexts};
use crate::interrupt::clock::advance_clock_source;
use crate::interrupt::{
	step_interrupts, sync_ext_irq_mip,
	wfi::{handle_wfi_state, WfiAction},
};
use crate::mem::translate::{mark_tlb_dirty_if_stale, tlb_flush_all};
use crate::shared::StopInfo;
use crate::state::HartState;
use crate::trap::deliver_illegal_instruction;

/// 每 hart 的工作线程主循环.
pub(crate) fn hart_worker(state: &mut HartState, run: &HartRun) {
	let hart_id = run.hart_id;
	let module = run.module;
	let clint = run.clint;
	let stop_flag = run.stop_flag;
	let ext_irq = run.ext_irq;
	let contexts =
		WorkerContexts::new(run.mem, run.pmp, run.dev, clint, module, ext_irq);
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
		tlb_flush_all(&mut state.itlb);
		tlb_flush_all(&mut state.dtlb);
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
		advance_clock_source(module, clint, state);
		sync_ext_irq_mip(state, ext_irq);
		if !ext_irq.is_null()
			&& unsafe { std::ptr::read_volatile(&(*ext_irq).device_work) } != 0
		{
			unsafe { std::ptr::write_volatile(&mut (*ext_irq).device_work, 0) };
			exec.bus.service_host_work(state);
		}
		if state.halted != 0 {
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
		if !check_ext_isa::check_ext_isa(&state.isa_exts, &f) {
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

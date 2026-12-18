//! 并发执行路径的取指: 主存取指、跨页取指与地址翻译.

use std::sync::atomic::{self, Ordering};

use crate::consts::exit_reason;
use crate::consts::riscv_mode;
use crate::instr::exec::{post_instr_checks, ram_read_raw};
use crate::instr::handlers::{pmp_ok, PmpAccess, PmpCtx};
use crate::instr::{ExecCtx, Step};
use crate::mem::access::ram_offset;
use crate::mem::translate::{rwx_exec, translate_va, TranslateFault, WalkCtx};
use crate::peripheral::DevCtx;
use crate::shared::{ModuleState, StopInfo};
use crate::state::HartState;
use crate::trap::{deliver_trap, exc_code, mcause_val};

#[inline(always)]
pub(crate) fn fetch_instr(
	ram: *const u8,
	ram_size: u64,
	ram_base: u64,
	pa: u64,
) -> Option<u32> {
	let offset = pa.wrapping_sub(ram_base);
	if offset > ram_size.saturating_sub(4) {
		return None;
	}
	let ptr = unsafe { ram.add(offset as usize) };
	// Acquire 屏障与 ram_write_raw 中的 Release 配对, 使本 hart 能读到其余 hart
	// 写入的指令字节, 例如写入随后被改为可执行的页面.
	atomic::fence(Ordering::Acquire);
	let b0 = (unsafe { *ptr }) as u32;
	let b1 = (unsafe { *ptr.add(1) }) as u32;
	let b2 = (unsafe { *ptr.add(2) }) as u32;
	let b3 = (unsafe { *ptr.add(3) }) as u32;
	Some(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
}

#[inline(always)]
pub(crate) fn check_bp_hit(
	pc: u64,
	breakpoints: &[u64],
	fetch_pa: Option<u64>,
) -> bool {
	if breakpoints.is_empty() {
		return false;
	}
	// 直接比较虚拟地址, 覆盖设在虚拟地址上的断点.
	if breakpoints.iter().any(|&bp| bp == pc) {
		return true;
	}
	// 再比较物理地址, 覆盖设在物理地址上的断点: 启用 MMU 地址翻译时 PC 是虚拟地址,
	// 断点值可能是物理地址. 判定与 Python 侧 ``_bp_match_pc`` 一致.
	if let Some(pa) = fetch_pa {
		if pa != pc {
			return breakpoints.iter().any(|&bp| bp == pa);
		}
	}
	false
}

pub(crate) fn translate_fetch_pc_concurrent(
	state: &mut HartState,
	ctx: &WalkCtx,
	pc: u64,
	pmp: &PmpCtx,
) -> Option<u64> {
	if state.mmu_mode == 0
		|| state.mode == riscv_mode::M
		|| state.mode == riscv_mode::D
	{
		// Bare 模式、M 模式与 D 模式: 虚拟地址即物理地址.
		return Some(pc);
	}
	match translate_va(state, ctx, pc, rwx_exec(), pmp) {
		Ok(t) => Some(t.pa),
		Err(TranslateFault::PageFault(c)) => {
			deliver_trap(state, mcause_val(c, false), pc);
			None
		}
		Err(TranslateFault::AccessFault) => {
			deliver_trap(state, mcause_val(exc_code::INSTR_ACCESS_FAULT, false), pc);
			None
		}
	}
}

/// ``fetch_instr_word`` 的结果.
pub(crate) enum FetchWord {
	/// 取到的 32 位指令字.
	Word(u32),
	/// 取指的目标物理地址不属于主存.
	NotMainRam,
	/// 已投递陷态.
	Fault,
}

/// 请求退出本轮: 取指的目标物理地址不属于主存.
pub(crate) fn request_not_mainram_exit(
	module: &ModuleState,
	hart_id: u8,
	pc: u64,
) -> Step {
	module.request_stop(StopInfo {
		reason: exit_reason::NOT_MAINRAM,
		hart_id,
		pc,
		..StopInfo::empty()
	});
	Step::Exit
}

/// 从物理内存取一个 32 位指令字.
///
/// PC 位于 4 KiB 页的最后 2 字节内, 即 ``page_offset >= 0xFFE`` 时, 4 字节取指
/// 跨入下一个虚拟页. 两个虚拟页可能映射到不相邻的物理页, 故第二页单独翻译后
/// 各取 2 字节拼接.
#[inline]
pub(crate) fn fetch_instr_word(
	state: &mut HartState,
	ctx: &WalkCtx,
	pc_before: u64,
	page_offset: u64,
	fetch_pa: u64,
	pmp: &PmpCtx,
	dev: &DevCtx,
) -> FetchWord {
	if page_offset < 0xffe {
		if let Some(d) = dev.find(fetch_pa) {
			if (d.attr & 4) == 0 || d.data.is_null() {
				return FetchWord::NotMainRam;
			}
			let ofs = match fetch_pa.checked_sub(d.base) {
				Some(v) if v + 4 <= d.data_len => v,
				_ => {
					return FetchWord::NotMainRam;
				}
			};
			return unsafe {
				let p = d.data.add(ofs as usize);
				FetchWord::Word(
					(*p as u32)
						| ((*p.add(1) as u32) << 8)
						| ((*p.add(2) as u32) << 16)
						| ((*p.add(3) as u32) << 24),
				)
			};
		}
		return match fetch_instr(ctx.ram, ctx.ram_size, ctx.ram_base, fetch_pa) {
			Some(w) => FetchWord::Word(w),
			None => FetchWord::NotMainRam,
		};
	}
	// 取当前页末尾的 2 个字节与下一内存页开头的 2 个字节.
	let fetch_pa2 = match translate_fetch_pc_concurrent(
		state,
		ctx,
		pc_before.wrapping_add(2),
		pmp,
	) {
		Some(pa) => pa,
		None => {
			return FetchWord::Fault;
		}
	};
	// 第二页同样做 PMP 判定, 长度取实际读取的 2 字节: 取 4 字节会把判定范围
	// 伸进第三个页, 在 PMP 区间恰于页边界结束时误报访问故障.
	if !pmp_ok(state, PmpAccess::fetch(fetch_pa2, 2), pmp) {
		deliver_trap(
			state,
			mcause_val(exc_code::INSTR_ACCESS_FAULT, false),
			pc_before,
		);
		return FetchWord::Fault;
	}
	// 两页都必须位于主存: ram_read_raw 在内存范围外返回 0, 故先判定再读取.
	if ram_offset(
		fetch_pa,
		2,
		ctx.ram_base,
		ctx.ram_size,
		ctx.shadow_base,
		ctx.shadow_size,
	)
	.is_none()
		|| ram_offset(
			fetch_pa2,
			2,
			ctx.ram_base,
			ctx.ram_size,
			ctx.shadow_base,
			ctx.shadow_size,
		)
		.is_none()
	{
		if dev.find(fetch_pa).is_some() || dev.find(fetch_pa2).is_some() {
			let half = |pa: u64| -> Option<u32> {
				let d = dev.find(pa)?;
				if (d.attr & 4) == 0 || d.data.is_null() {
					return None;
				}
				let ofs = pa.checked_sub(d.base)?;
				if ofs.checked_add(2)? > d.data_len {
					return None;
				}
				Some(unsafe {
					let p = d.data.add(ofs as usize);
					(*p as u32) | ((*p.add(1) as u32) << 8)
				})
			};
			return match (half(fetch_pa), half(fetch_pa2)) {
				(Some(a), Some(b)) => FetchWord::Word(a | (b << 16)),
				_ => FetchWord::NotMainRam,
			};
		}
		return FetchWord::NotMainRam;
	}
	// 从两个物理页各读 2 字节, 按小端拼接.
	let lo = ram_read_raw(ctx, fetch_pa, 2) as u32;
	let hi = ram_read_raw(ctx, fetch_pa2, 2) as u32;
	FetchWord::Word(lo | (hi << 16))
}

/// 取指流水线: 翻译虚拟地址, 做 PMP 执行权限判定, 读取内存, 匹配断点.
/// 成功返回 `Ok(pc_before, instr_word)`, 投递陷阱或命中断点时返回 `Err(step)`.
pub(crate) fn step_fetch_instr(
	state: &mut HartState,
	exec: &ExecCtx,
	breakpoints: &[u64],
) -> Result<(u64, u32), Step> {
	let pc_before = state.pc;
	let page_offset = pc_before & 0xfff;

	// -- 虚拟地址翻译为物理地址 --
	let fetch_pa: u64 =
		match translate_fetch_pc_concurrent(state, exec.walk, pc_before, exec.pmp) {
			Some(pa) => pa,
			None => {
				let step = if post_instr_checks(
					state,
					exec.hart_id,
					exec.module,
					breakpoints,
				) {
					Step::Continue
				} else {
					Step::Exit
				};
				return Err(step);
			}
		};

	// -- PMP 执行权限判定 --
	if !pmp_ok(state, PmpAccess::fetch(fetch_pa, 4), exec.pmp) {
		deliver_trap(
			state,
			mcause_val(exc_code::INSTR_ACCESS_FAULT, false),
			pc_before,
		);
		let step =
			if post_instr_checks(state, exec.hart_id, exec.module, breakpoints) {
				Step::Continue
			} else {
				Step::Exit
			};
		return Err(step);
	}

	// -- 读取指令字, 处理跨页访问 --
	let instr_word = match fetch_instr_word(
		state,
		exec.walk,
		pc_before,
		page_offset,
		fetch_pa,
		exec.pmp,
		exec.bus.range(),
	) {
		FetchWord::Word(w) => w,
		FetchWord::NotMainRam => {
			return Err(request_not_mainram_exit(
				exec.module,
				exec.hart_id,
				pc_before,
			));
		}
		FetchWord::Fault => {
			let step = if post_instr_checks(
				state,
				exec.hart_id,
				exec.module,
				breakpoints,
			) {
				Step::Continue
			} else {
				Step::Exit
			};
			return Err(step);
		}
	};

	// -- 断点判定 --
	if check_bp_hit(pc_before, breakpoints, Some(fetch_pa)) {
		exec.module.request_stop(StopInfo {
			reason: exit_reason::BREAKPOINT,
			hart_id: exec.hart_id,
			pc: pc_before,
			instr: instr_word,
			..StopInfo::empty()
		});
		return Err(Step::Exit);
	}

	#[cfg(feature = "trace")]
	if let Some(hooks) = exec.hooks {
		hooks.on_fetch(fetch_pa, instr_word);
	}
	Ok((pc_before, instr_word))
}

//! 加速执行引擎的时钟推进与定时器唤醒.
use std::sync::atomic::Ordering;

use crate::interrupt::IrqCtx;
use crate::smp::ModuleState;
use crate::state::HartState;

/// 纳秒与秒的换算常数, 用于把 Duration 换算为时钟计数.
pub(crate) const NS_PER_SEC: u64 = 1_000_000_000;
/// 指令计数推进的换算比率, 即每条指令对应的受调试程序时间, 单位为纳秒.
///
/// 取值为 20, 即每条指令 20 纳秒. 只在确定性时钟模式下使用.
pub const NS_PER_INSTR: u64 = 20;

/// 按宿主已流逝时间推进 mtime, 返回推进后的 mtime.
#[allow(dead_code)]
pub(crate) fn advance_clock_src(module: &ModuleState, irq: &IrqCtx) -> u64 {
	let elapsed_ns = module.st_time_val.elapsed().as_nanos() as u64;
	let ticks = elapsed_ns.saturating_mul(irq.timer.timebase_hz) / NS_PER_SEC;
	let target = module.time_base_val.saturating_add(ticks);
	unsafe { &*irq.timer.mtime }.fetch_max(target, Ordering::Relaxed);
	unsafe { &*irq.timer.mtime }.load(Ordering::Acquire)
}

/// 为已到期的 mtimecmp 与 stimecmp 置位 MTIP/STIP 并唤醒对应 hart.
///
/// 返回距离下一个截止时刻的宿主等待时长; 没有截止时返回 None.
#[allow(dead_code)]
pub(crate) fn deliver_due_timers(irq: &IrqCtx) -> Option<std::time::Duration> {
	let states = irq.harts.hart_states.get();
	if states.is_null() || irq.timer.timebase_hz == 0 {
		return None;
	}
	let now = unsafe { &*irq.timer.mtime }.load(Ordering::Acquire);
	let mut next: Option<u64> = None;
	for hid in 0..irq.harts.harts_num as usize {
		let cmp = unsafe { &*irq.timer.mtimecmp.add(hid) }.load(Ordering::Acquire);
		if cmp != 0 && cmp != u64::MAX {
			if cmp <= now {
				unsafe { &*irq.timer.mtime }.fetch_max(cmp, Ordering::Relaxed);
				let st = unsafe { &*states.add(hid) };
				st.mip.fetch_or(1 << 7, Ordering::AcqRel);
				crate::smp::wake::kick_hart(hid);
			} else if next.is_none_or(|v| cmp < v) {
				next = Some(cmp);
			}
		}
		let st = unsafe { &*states.add(hid) };
		let scmp = st.timer.stimecmp;
		if scmp != 0 && scmp != u64::MAX {
			if scmp <= now {
				unsafe { &*irq.timer.mtime }.fetch_max(scmp, Ordering::Relaxed);
				st.mip.fetch_or(1 << 5, Ordering::AcqRel);
				crate::smp::wake::kick_hart(hid);
			} else if next.is_none_or(|v| scmp < v) {
				next = Some(scmp);
			}
		}
		if let Some(target) = crate::interrupt::virtual_timer_target(st) {
			if target <= now {
				crate::smp::wake::kick_hart(hid);
			} else if next.is_none_or(|v| target < v) {
				next = Some(target);
			}
		}
	}
	next.map(|ticks| {
		std::time::Duration::from_nanos(
			(ticks - now).saturating_mul(NS_PER_SEC) / irq.timer.timebase_hz,
		)
	})
}

/// mtime 从 ``before`` 越过任一 hart 的定时器截止时刻时, 唤醒全部 WFI 中的
/// hart 与看门狗线程, 使其重新同步定时器中断, 不再按固定周期轮询.
#[inline]
fn kick_if_deadline_crossed(irq: &IrqCtx, before: u64) {
	let after = unsafe { &*irq.timer.mtime }.load(Ordering::Relaxed);
	if after <= before {
		return;
	}
	let mut crossed = false;
	for hid in 0..irq.harts.harts_num as usize {
		let cmp = unsafe { &*irq.timer.mtimecmp.add(hid) }.load(Ordering::Acquire);
		if cmp != 0 && cmp != u64::MAX && cmp > before && cmp <= after {
			crossed = true;
			break;
		}
	}
	if crossed {
		crate::smp::wake::kick_all();
		return;
	}
	let states = irq.harts.hart_states.get();
	if !states.is_null() {
		for hid in 0..irq.harts.harts_num as usize {
			let st = unsafe { &*states.add(hid) };
			let cmp = st.timer.stimecmp;
			if cmp > before && cmp <= after {
				crossed = true;
				break;
			}
			if let Some(target) = crate::interrupt::virtual_timer_target(st) {
				if target > before && target <= after {
					crossed = true;
					break;
				}
			}
		}
	}
	if crossed {
		crate::smp::wake::kick_all();
	}
}

/// 按指令计数推进 mtime, 时钟源只取指令条数.
///
/// - 单一时钟源
/// - 单调递增
#[allow(dead_code)]
pub(crate) fn advance_clock_source(
	module: &ModuleState,
	irq: &IrqCtx,
	state: &HartState,
) {
	if irq.timer.timebase_hz == 0 {
		return;
	}
	let hid = state.mhartid as usize;
	if hid >= module.instr_ref_num.len() {
		return;
	}
	let instr_delta = state.total_instrs.wrapping_sub(module.instr_ref_num[hid]);
	if irq.timer.mtime_frac.is_null() {
		// 按本轮起点重算目标值.
		let ticks = instr_delta
			.saturating_mul(irq.timer.timebase_hz)
			.saturating_mul(NS_PER_INSTR)
			/ NS_PER_SEC;
		let target = module.time_base_val.wrapping_add(ticks);
		if unsafe { &*irq.timer.mtime }.load(Ordering::Relaxed) < target {
			let before =
				unsafe { &*irq.timer.mtime }.fetch_max(target, Ordering::Relaxed);
			if target > before {
				kick_if_deadline_crossed(irq, before);
			}
		}
		return;
	}
	// 只有本轮最大的指令增量才计入 mtime; 同一轮内落后的 hart 不重复计数.
	// 先用普通读取挡掉落后 hart 的路径, 避免每条指令执行原子读改写.
	let previous = module.max_progress.load(Ordering::Relaxed);
	if instr_delta <= previous {
		return;
	}
	let prev = if module.active_hart_num <= 1 {
		// 单 hart 运行没有并发推进者, 普通存储即可更新进度.
		module.max_progress.store(instr_delta, Ordering::Relaxed);
		previous
	} else {
		let prev = module
			.max_progress
			.fetch_max(instr_delta, Ordering::Relaxed);
		if instr_delta <= prev {
			return;
		}
		prev
	};
	let sub = (instr_delta - prev)
		.saturating_mul(irq.timer.timebase_hz.saturating_mul(NS_PER_INSTR));
	// 余数由调用方跨轮持有. 单 hart 时没有其他写者, 直接写回;
	// 多 hart 时以 CAS 累加, 保证多个 hart 同时推进时只有一次换算生效.
	let frac = unsafe { &*irq.timer.mtime_frac };
	if module.active_hart_num <= 1 {
		let total = frac.load(Ordering::Relaxed).saturating_add(sub);
		let ticks = total / NS_PER_SEC;
		let rest = total % NS_PER_SEC;
		frac.store(rest, Ordering::Relaxed);
		if ticks != 0 {
			let before =
				unsafe { &*irq.timer.mtime }.fetch_add(ticks, Ordering::Relaxed);
			kick_if_deadline_crossed(irq, before);
		}
		return;
	}
	let mut current = frac.load(Ordering::Relaxed);
	loop {
		let total = current.saturating_add(sub);
		let ticks = total / NS_PER_SEC;
		let rest = total % NS_PER_SEC;
		match frac.compare_exchange_weak(
			current,
			rest,
			Ordering::AcqRel,
			Ordering::Relaxed,
		) {
			Ok(_) => {
				if ticks != 0 {
					let before = unsafe { &*irq.timer.mtime }
						.fetch_add(ticks, Ordering::Relaxed);
					kick_if_deadline_crossed(irq, before);
				}
				return;
			}
			Err(actual) => current = actual,
		}
	}
}

#[inline]
pub(crate) fn timer_deadline_own(
	own_total_instrs: u64,
	now_mtime: u64,
	timecmp: u64,
	timebase_hz: u64,
) -> u64 {
	if timecmp == 0 || timecmp <= now_mtime {
		return 0;
	}
	let ticks_per_instr_scale = timebase_hz.saturating_mul(NS_PER_INSTR);
	if ticks_per_instr_scale == 0 {
		return 0;
	}
	let ticks = timecmp - now_mtime;
	let offset = ticks
		.saturating_mul(NS_PER_SEC) // 向上取整
		.saturating_add(ticks_per_instr_scale - 1)
		.checked_div(ticks_per_instr_scale)
		.unwrap_or(u64::MAX);
	own_total_instrs.wrapping_add(offset)
}

#[cfg(test)]
mod tests {
	use super::*;
	use std::sync::atomic::{AtomicU64, AtomicU8};

	fn ctx<'a>(
		mtime: &'a AtomicU64,
		mtimecmp: &'a [AtomicU64],
		msip: &'a [AtomicU8],
		states: &'a [HartState],
	) -> IrqCtx {
		IrqCtx {
			timer: crate::interrupt::TimerCtx {
				base: 0,
				mtime: mtime as *const AtomicU64,
				mtime_frac: std::ptr::null(),
				mtimecmp: mtimecmp.as_ptr(),
				timebase_hz: 100_000,
			},
			harts: crate::interrupt::HartTable {
				msip: msip.as_ptr(),
				harts_num: states.len() as u32,
				msip_pending: std::cell::Cell::new(std::ptr::null()),
				hart_threads: std::cell::Cell::new(std::ptr::null()),
				hart_states: std::cell::Cell::new(states.as_ptr()),
			},
		}
	}

	/// mtimecmp 取 u64::MAX 时不得被当成十小时后的截止.
	#[test]
	fn unarmed_mtimecmp_is_not_a_deadline() {
		let mtime = AtomicU64::new(100);
		let mtimecmp = [AtomicU64::new(u64::MAX)];
		let msip = [AtomicU8::new(0)];
		let mut states: [HartState; 1] = unsafe { std::mem::zeroed() };
		states[0].timer.stimecmp = 100;
		let irq = ctx(&mtime, &mtimecmp, &msip, &states);

		let next = deliver_due_timers(&irq);
		assert!(next.is_none(), "u64::MAX 不得产生等待时长");
		assert_ne!(
			states[0].mip.load(Ordering::Acquire) & (1 << 5),
			0,
			"到期的 stimecmp 必须置位 STIP"
		);
	}

	/// 有效截止返回剩余时间, 且不改变尚未到期的 mip 位.
	#[test]
	fn armed_deadline_returns_remaining_time() {
		let mtime = AtomicU64::new(100);
		let mtimecmp = [AtomicU64::new(110)];
		let msip = [AtomicU8::new(0)];
		let mut states: [HartState; 1] = unsafe { std::mem::zeroed() };
		states[0].timer.stimecmp = 0;
		let irq = ctx(&mtime, &mtimecmp, &msip, &states);

		let next = deliver_due_timers(&irq).expect("应有下一个截止");
		assert_eq!(next.as_nanos(), 100_000);
		assert_eq!(states[0].mip.load(Ordering::Acquire) & (1 << 7), 0);
	}
}

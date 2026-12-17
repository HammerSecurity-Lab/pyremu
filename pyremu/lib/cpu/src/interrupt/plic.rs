//! 加速并发执行引擎中对 PLIC 的响应实现方案.
//!
//! 布局与 claim、complete 的语义:
//! - 优先级区: 0x000000 + 4*(src-1), u32, bits [2:0] 有效
//! - pending 区: 0x001000 + 4*word, 只读, 由硬件 set_irq 控制
//! - 使能区: 0x002000 + 0x80*ctx + 4*word
//! - context 区: 0x200000 + 0x1000*ctx, 阈值在 +0x000, claim 与 complete 在 +0x004
//!
//! 状态全部定义在 Python 侧分配出的共享 ctypes 数组中，
//! 此处通过 FFI 获取到了对应的内存结构与具体的位置
//! 设备中断的投递目标能直接写入 pending 与 level,
//! 使得加速执行过程中新产生的设备中断对 Rust 侧可见.
//!
//! 中断仲裁结果同步到 mip 的 MEIP 与 SEIP 位

use crate::ffi::FfiPlicCtx;
use crate::state::HartState;
use crate::utils::cache::CacheEntry;
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

// PLIC 地址空间常量
pub(crate) const PLIC_PENDING_BASE: u64 = 0x001000;
pub(crate) const PLIC_ENABLE_BASE: u64 = 0x002000;
pub(crate) const PLIC_ENABLE_STRIDE: u64 = 0x80;
pub(crate) const PLIC_CONTEXT_BASE: u64 = 0x200000;
pub(crate) const PLIC_CONTEXT_STRIDE: u64 = 0x1000;
pub(crate) const PLIC_CTX_THRESHOLD_OFF: u64 = 0x000;
pub(crate) const PLIC_CTX_CLAIM_OFF: u64 = 0x004;

/// PLIC 状态变更序号. 影响仲裁结果的写入、claim 与设备中断投递都使其加一.
static PLIC_STATE_CHANGE: AtomicU64 = AtomicU64::new(0);

/// 在引擎内更新一个中断源的电平并同步当前 hart 的 mip 外部中断位.
pub(crate) fn publish_source(
	state: &mut HartState,
	plic: *mut FfiPlicCtx,
	source: u32,
	is_asserted: bool,
) {
	set_source_level(plic, source, is_asserted);
	if plic.is_null() || state.imsic_m.present != 0 || state.imsic_s.present != 0 {
		return;
	}
	let plic_ref = unsafe { &*plic };
	if plic_ref.base == 0 {
		return;
	}
	let cur = state.mip.load(Ordering::Acquire);
	plic_recompute_mip_from(state, plic_ref, cur);
}

/// 串行化同一 PLIC 的 claim、complete 与寄存器写入, 防止多个 hart 重复领走
/// 同一个挂起源, 或丢失对使能位与 claimed 的并发更新.
static PLIC_OP_LOCK: Mutex<()> = Mutex::new(());

// 每个 hart 线程持有的仲裁结果. 标识由 PLIC 地址与 hart 编号组成, 变更序号
// 取 PLIC 状态变化计数; 任一不符时重新调用 ``plic_pending_mip``.
std::thread_local! {
	static IRQ_CACHE: Cell<CacheEntry<(usize, u32), u64>> =
		const { Cell::new(CacheEntry::new()) };
}

/// 使全部 hart 的中断缓存失效.
///
/// 在影响仲裁结果的写入、claim 与设备中断投递之后调用. 设备线程直接写入
/// pending 与 level 后经 ``kick_harts`` 进入本函数.
pub(crate) fn invalidate_irq_cache() {
	PLIC_STATE_CHANGE.fetch_add(1, Ordering::AcqRel);
}

/// 由设备模型在引擎内同步一个中断源的电平与挂起状态.
///
/// 电平中断的挂起位镜像电平, 与 Python 的 ``PLIC.set_irq`` 语义一致.
/// 写完后使各 hart 的中断仲裁缓存失效, 使同一条执行路径上的后续指令
/// 立即看到新的电平.
pub(crate) fn set_source_level(
	plic: *mut FfiPlicCtx,
	source: u32,
	is_asserted: bool,
) {
	if plic.is_null() {
		return;
	}
	let plic = unsafe { &*plic };
	if source == 0
		|| source > plic.irqs_num
		|| plic.level.is_null()
		|| plic.pending.is_null()
	{
		return;
	}
	let val = if is_asserted { 1u8 } else { 0u8 };
	unsafe {
		*plic.level.add(source as usize) = val;
		*plic.pending.add(source as usize) = val;
	}
	invalidate_irq_cache();
}

/// 返回该 context 中优先级最高的待投递中断源编号, 无符合条件者返回 0.
///
/// 条件: pending[i] 非零且 enable[ctx][i] 置位且 priority[i] > threshold[ctx];
/// 同优先级取编号最小的中断源, 由递增遍历自然满足. 不检查 ``claimed``:
/// pending 按中断源记录, 不按 context 记录, 与 Python 的 ``_find_highest`` 一致.
#[inline]
fn plic_find_highest(plic: &FfiPlicCtx, context: usize) -> u32 {
	if context >= plic.num_contexts as usize {
		return 0;
	}
	// ctypes 数组由 Python 分配, 在本次 FFI 调用期间有效.
	let threshold = unsafe { *plic.threshold.add(context) } as u32;
	let num_words = ((plic.irqs_num as usize) + 31) / 32;
	let mut best = 0u32;
	let mut best_prio = 0u32;
	for src in 1..=plic.irqs_num as usize {
		let word = src / 32;
		// 每个 context 的使能位图只有 num_words 个字, 字号超出该范围的中断源没有使能位.
		// 中断源数恰为 32 的倍数时, 编号最大的中断源即落在这一范围内.
		if word >= num_words {
			continue;
		}
		if unsafe { *plic.pending.add(src) } == 0 {
			continue;
		}
		let bit = 1u32 << (src % 32);
		if unsafe { *plic.enable.add(context * num_words + word) } & bit == 0 {
			continue;
		}
		let pri = unsafe { *plic.priority.add(src) } as u32;
		if pri <= threshold {
			continue;
		}
		if pri > best_prio {
			best_prio = pri;
			best = src as u32;
		}
	}
	best
}

/// 计算某 hart 由 PLIC 驱动的 mip.MEIP 与 mip.SEIP 位.
pub(crate) fn plic_pending_mip(plic: &FfiPlicCtx, hart_id: u32) -> u64 {
	let m_ctx = 2 * hart_id;
	let s_ctx = m_ctx + 1;
	let mut mip: u64 = 0;
	if (m_ctx as usize) < plic.num_contexts as usize
		&& plic_find_highest(plic, m_ctx as usize) > 0
	{
		mip |= 1 << 11; // MEIP
	}
	if (s_ctx as usize) < plic.num_contexts as usize
		&& plic_find_highest(plic, s_ctx as usize) > 0
	{
		mip |= 1 << 9; // SEIP
	}
	mip
}

/// 未接入 IMSIC 时，将某 hart 的 mip.MEIP 与 mip.SEIP 位同步为就地 PLIC 仲裁的结果.
///
/// 仲裁结果按 hart 线程缓存: PLIC 状态变更序号、PLIC 地址与 hart 编号都与
/// 缓存一致时直接复用, 否则重新调用 ``plic_pending_mip``.
#[inline]
fn plic_recompute_mip(state: &mut HartState, plic: &FfiPlicCtx) {
	let cur = state.mip.load(Ordering::Acquire);
	plic_recompute_mip_from(state, plic, cur);
}

/// 以调用方给出的 ``mip`` 读取值为基准重算两位.
fn plic_recompute_mip_from(state: &mut HartState, plic: &FfiPlicCtx, cur: u64) {
	if state.imsic_m.present != 0 || state.imsic_s.present != 0 {
		return;
	}
	let change = PLIC_STATE_CHANGE.load(Ordering::Acquire);
	let addr = plic as *const FfiPlicCtx as usize;
	let hart = state.mhartid as u32;
	let plic_mip = IRQ_CACHE.with(|cell| {
		let mut entry = cell.get();
		if let Some(mip) = entry.lookup(change, (addr, hart)) {
			return mip;
		}
		let mip = plic_pending_mip(plic, hart);
		entry.store(change, (addr, hart), mip);
		cell.set(entry);
		mip
	});
	let ext_mask: u64 = (1 << 11) | (1 << 9);
	let next = (cur & !ext_mask) | plic_mip;
	if next != cur {
		state.mip.store(next, Ordering::Release);
	}
}

/// 供 step_interrupts 在 ext_irq 置位后核对 MEIP 与 SEIP 的同步.
/// 返回 true 表示已执行同步; ``plic`` 为空指针或已接入 IMSIC 时不执行.
/// 以调用方已读取的 ``mip`` 值判断是否需要重算, 省去一次读取.
pub(crate) fn plic_sync_mip_if_legacy_from(
	state: &mut HartState,
	plic: *mut FfiPlicCtx,
	mip: u64,
) -> bool {
	if plic.is_null() {
		return false;
	}
	let plic = unsafe { &*plic };
	if plic.base == 0
		|| state.imsic_m.present != 0
		|| state.imsic_s.present != 0
		|| (mip & ((1 << 11) | (1 << 9))) == 0
	{
		return false;
	}
	plic_recompute_mip_from(state, plic, mip);
	true
}

#[inline]
fn plic_read_pending_word(word_idx: u64, plic: &FfiPlicCtx) -> Option<u64> {
	let mut result: u64 = 0;
	let base = (word_idx << 5) as usize;
	for i in 0..32u64 {
		let src = base + i as usize;
		if src < 1 || (src as u64) > plic.irqs_num as u64 {
			continue;
		}
		if unsafe { *plic.pending.add(src) } != 0 {
			result |= 1 << i;
		}
	}
	Some(result)
}

#[inline]
fn plic_read_enable_word(
	context: u64,
	word_idx: u64,
	plic: &FfiPlicCtx,
) -> Option<u64> {
	if context >= plic.num_contexts as u64 {
		return Some(0);
	}
	let num_words = ((plic.irqs_num as usize) + 31) / 32;
	if (word_idx as usize) >= num_words {
		return Some(0);
	}
	let v = unsafe {
		*plic
			.enable
			.add((context as usize) * num_words + word_idx as usize)
	};
	Some(v as u64)
}

#[inline]
fn plic_write_enable_word(context: u64, word_idx: u64, val: u64, plic: &FfiPlicCtx) {
	if context >= plic.num_contexts as u64 {
		return;
	}
	let num_words = ((plic.irqs_num as usize) + 31) / 32;
	if (word_idx as usize) >= num_words {
		return;
	}
	let src_base = (word_idx as usize) * 32;
	// 有效位覆盖中断源 0 至 irqs_num, 共 irqs_num + 1 个.
	let valid_bits = plic.irqs_num as usize + 1 - src_base;
	let mut mask: u32 = if valid_bits >= 32 {
		0xFFFF_FFFF
	} else {
		(1u32 << valid_bits) - 1
	};
	if word_idx == 0 {
		mask &= !1u32;
	}
	unsafe {
		*plic
			.enable
			.add((context as usize) * num_words + word_idx as usize) = (val as u32) & mask
	};
}

/// 执行 claim: 返回优先级最高的待处理中断源, 清除其 pending 并记录到 claimed.
/// claim 只清除 pending, 不改动 level.
#[inline]
fn plic_do_claim(context: usize, plic: &FfiPlicCtx) -> u32 {
	let src = plic_find_highest(plic, context);
	if src > 0 {
		unsafe { *plic.pending.add(src as usize) = 0 };
		unsafe { *plic.claimed.add(context) = src };
	}
	src
}

/// 执行 complete: ``claimed[ctx]`` 等于 src 时清除 claimed, 设备电平仍高时重新置位 pending.
#[inline]
fn plic_do_complete(context: usize, src: u32, plic: &FfiPlicCtx) {
	if src <= 0 || src > plic.irqs_num {
		return;
	}
	if unsafe { *plic.claimed.add(context) } == src {
		unsafe { *plic.claimed.add(context) = 0 };
		if unsafe { *plic.level.add(src as usize) } != 0 {
			unsafe { *plic.pending.add(src as usize) = 1 };
		}
	}
}

/// 返回 ``Some(val)`` 表示已处理; 返回 ``None`` 表示
/// 地址不在本 PLIC 的 MMIO 范围, 由调用方继续尝试后续就地处理, 或访问宽度不是
/// 2 与 4 字节, 改由 MMIO 退出路径处理.
/// ``plic`` 为空指针表示无 PLIC 设备.
pub(crate) fn try_handle_plic_concurrent(
	pa: u64,
	is_write: bool,
	write_data: u64,
	size: u8,
	state: &mut HartState,
	plic: *mut FfiPlicCtx,
) -> Option<u64> {
	if plic.is_null() {
		return None;
	}
	let plic = unsafe { &*plic };
	if plic.base == 0 || (size != 2 && size != 4) {
		return None;
	}
	let offset = pa.wrapping_sub(plic.base);
	// 地址位于设备区间之外或 context 越界时, 由 is_device_addr 判定为 MMIO 退出.
	let top = PLIC_CONTEXT_BASE + (plic.num_contexts as u64) * PLIC_CONTEXT_STRIDE;
	if offset >= top {
		return None;
	}
	// claim 与写入在同一把锁内完成: 多个 hart 同时领走同一个挂起源会重复投递,
	// 并丢失对 claimed 的更新. 设备线程只写 pending 与 level, 不计入该锁;
	// 电平仍是 complete 时的复核依据, 因此不会丢失新到达的挂起.
	if !is_write {
		let is_claim = offset >= PLIC_CONTEXT_BASE
			&& (offset - PLIC_CONTEXT_BASE) % PLIC_CONTEXT_STRIDE
				== PLIC_CTX_CLAIM_OFF;
		if is_claim {
			let context =
				((offset - PLIC_CONTEXT_BASE) / PLIC_CONTEXT_STRIDE) as usize;
			let val = {
				let _guard = PLIC_OP_LOCK.lock().unwrap();
				plic_do_claim(context, plic)
			};
			invalidate_irq_cache();
			plic_recompute_mip(state, plic);
			return Some(val as u64);
		}
		return Some(plic_mmio_read(offset, plic));
	}
	{
		let _guard = PLIC_OP_LOCK.lock().unwrap();
		plic_mmio_write(offset, write_data, plic);
	}
	invalidate_irq_cache();
	// 使能、阈值、优先级与 complete 都可能改变仲裁结果, 故立即重算 mip;
	// 中断先挂起后使能时也能即时投递.
	plic_recompute_mip(state, plic);
	Some(0)
}

fn plic_mmio_read(offset: u64, plic: &FfiPlicCtx) -> u64 {
	let irqs_num = plic.irqs_num as u64;
	// 中断源优先级区: 0x000000 - 0x000FFC
	if offset < PLIC_PENDING_BASE {
		let src = offset / 4;
		if src >= 1 && src <= irqs_num {
			return (unsafe { *plic.priority.add(src as usize) } & 0x7) as u64;
		}
		return 0;
	}
	// pending 位图: 0x001000 - 0x00107C, 只读
	if offset < PLIC_ENABLE_BASE {
		let word_idx = (offset - PLIC_PENDING_BASE) / 4;
		return plic_read_pending_word(word_idx, plic).unwrap_or(0);
	}
	// 使能位图: 0x002000 + 0x80*ctx + 4*word
	if offset < PLIC_CONTEXT_BASE {
		let rel = offset - PLIC_ENABLE_BASE;
		let context = rel / PLIC_ENABLE_STRIDE;
		let word_idx = (rel % PLIC_ENABLE_STRIDE) / 4;
		return plic_read_enable_word(context, word_idx, plic).unwrap_or(0);
	}
	// context 寄存器区: 0x200000 + 0x1000*ctx
	let rel = offset - PLIC_CONTEXT_BASE;
	let context = rel / PLIC_CONTEXT_STRIDE;
	let ctx_off = rel % PLIC_CONTEXT_STRIDE;
	if context >= plic.num_contexts as u64 {
		return 0;
	}
	match ctx_off {
		PLIC_CTX_THRESHOLD_OFF => {
			(unsafe { *plic.threshold.add(context as usize) } & 0x7) as u64
		}
		PLIC_CTX_CLAIM_OFF => plic_do_claim(context as usize, plic) as u64,
		_ => 0,
	}
}

fn plic_mmio_write(offset: u64, val: u64, plic: &FfiPlicCtx) {
	let irqs_num = plic.irqs_num as u64;
	// 中断源优先级区
	if offset < PLIC_PENDING_BASE {
		let src = offset / 4;
		if src >= 1 && src <= irqs_num {
			unsafe { *plic.priority.add(src as usize) = (val & 0x7) as u8 };
		}
		return;
	}
	// pending 位图只读, 由硬件的 set_irq 控制
	if offset < PLIC_ENABLE_BASE {
		return;
	}
	// 使能位图
	if offset < PLIC_CONTEXT_BASE {
		let rel = offset - PLIC_ENABLE_BASE;
		let context = rel / PLIC_ENABLE_STRIDE;
		let word_idx = (rel % PLIC_ENABLE_STRIDE) / 4;
		plic_write_enable_word(context, word_idx, val, plic);
		return;
	}
	// context 寄存器
	let rel = offset - PLIC_CONTEXT_BASE;
	let context = rel / PLIC_CONTEXT_STRIDE;
	let ctx_off = rel % PLIC_CONTEXT_STRIDE;
	if context >= plic.num_contexts as u64 {
		return;
	}
	match ctx_off {
		PLIC_CTX_THRESHOLD_OFF => {
			unsafe { *plic.threshold.add(context as usize) = (val & 0x7) as u8 };
		}
		PLIC_CTX_CLAIM_OFF => plic_do_complete(context as usize, val as u32, plic),
		_ => {}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// 构造最小的 PLIC FFI 上下文, 内存由测试持有.
	fn make_plic(
		irqs_num: usize,
		num_contexts: usize,
	) -> (
		Box<[u8]>,
		Box<[u8]>,
		Box<[u8]>,
		Box<[u32]>,
		Box<[u8]>,
		Box<[u32]>,
		FfiPlicCtx,
	) {
		let num_words = (irqs_num + 31) / 32;
		let mut priority = vec![0u8; irqs_num + 1].into_boxed_slice();
		let mut pending = vec![0u8; irqs_num + 1].into_boxed_slice();
		let mut level = vec![0u8; irqs_num + 1].into_boxed_slice();
		let mut enable = vec![0u32; num_contexts * num_words].into_boxed_slice();
		let mut threshold = vec![0u8; num_contexts].into_boxed_slice();
		let mut claimed = vec![0u32; num_contexts].into_boxed_slice();
		let plic = FfiPlicCtx {
			base: 0x0C00_0000,
			irqs_num: irqs_num as u32,
			num_contexts: num_contexts as u32,
			priority: priority.as_mut_ptr(),
			pending: pending.as_mut_ptr(),
			level: level.as_mut_ptr(),
			enable: enable.as_mut_ptr(),
			threshold: threshold.as_mut_ptr(),
			claimed: claimed.as_mut_ptr(),
		};
		(priority, pending, level, enable, threshold, claimed, plic)
	}

	fn plic_ptr(plic: &mut FfiPlicCtx) -> *mut FfiPlicCtx {
		plic as *mut FfiPlicCtx
	}

	fn set_prio(plic: &mut FfiPlicCtx, src: usize, pri: u8) {
		unsafe { plic.priority.add(src).write(pri) };
	}

	fn get_claimed(plic: &FfiPlicCtx, ctx: usize) -> u32 {
		unsafe { plic.claimed.add(ctx).read() }
	}

	fn make_state() -> HartState {
		let mut s: HartState = unsafe { std::mem::zeroed() };
		s.mhartid = 0;
		s
	}

	/// claim 清除 pending 并记录 claimed; complete 在电平仍高时重新置位 pending.
	#[test]
	fn claim_complete_re_pend_when_level_high() {
		let (_p, mut pending, mut level, mut enable, _t, _c, mut plic) =
			make_plic(32, 2);
		level[10] = 1;
		pending[10] = 1;
		enable[0] = 1u32 << 10; // 启用 context 0 的中断源 10, 即第 0 个字的 bit 10
		set_prio(&mut plic, 10, 3);

		let mut state = make_state();
		let _ = try_handle_plic_concurrent(
			plic.base + PLIC_CONTEXT_BASE + PLIC_CTX_CLAIM_OFF,
			false,
			0,
			4,
			&mut state,
			plic_ptr(&mut plic),
		);

		assert_eq!(pending[10], 0, "claim 应清除 pending");
		assert_eq!(get_claimed(&plic, 0), 10);

		// complete 中断源 10, context 0; 电平仍高,重新设置 pending 位
		let _ = try_handle_plic_concurrent(
			plic.base + PLIC_CONTEXT_BASE + PLIC_CTX_CLAIM_OFF,
			true,
			10,
			4,
			&mut state,
			plic_ptr(&mut plic),
		);
		assert_eq!(pending[10], 1, "电平仍高时 complete 应重挂 pending");
		assert_eq!(get_claimed(&plic, 0), 0);
	}

	/// complete 时设备电平已经降低, level 为 0, 不重新设置 pending 位.
	#[test]
	fn complete_with_level_low_does_not_repend() {
		let (_p, mut pending, mut level, mut enable, _t, _c, mut plic) =
			make_plic(32, 2);
		level[10] = 0;
		pending[10] = 1;
		enable[0] = 1u32 << 10;
		set_prio(&mut plic, 10, 3);

		let mut state = make_state();
		let _ = try_handle_plic_concurrent(
			plic.base + PLIC_CONTEXT_BASE + PLIC_CTX_CLAIM_OFF,
			false,
			0,
			4,
			&mut state,
			plic_ptr(&mut plic),
		);
		let _ = try_handle_plic_concurrent(
			plic.base + PLIC_CONTEXT_BASE + PLIC_CTX_CLAIM_OFF,
			true,
			10,
			4,
			&mut state,
			plic_ptr(&mut plic),
		);
		assert_eq!(pending[10], 0, "level=0 时 complete 不应重挂 pending");
	}

	/// 使能与阈值过滤: 优先级不高于阈值的中断源不可见; 同优先级取编号最小者.
	#[test]
	fn find_highest_respects_threshold_and_priority() {
		let (_p, mut pending, _l, mut enable, mut threshold, _c, mut plic) =
			make_plic(32, 2);
		pending[5] = 1;
		pending[7] = 1;
		enable[0] = (1u32 << 5) | (1u32 << 7); // 中断源 5 与 7
		set_prio(&mut plic, 5, 1);
		set_prio(&mut plic, 7, 1);
		threshold[0] = 2; // 屏蔽优先级不高于 2 的中断源

		// 阈值过滤后两个中断源都不可见
		assert_eq!(plic_find_highest(&plic, 0), 0);

		threshold[0] = 0;
		assert_eq!(plic_find_highest(&plic, 0), 5, "同优先级取最小 id");

		set_prio(&mut plic, 7, 4);
		assert_eq!(plic_find_highest(&plic, 0), 7, "最高优先级胜出");
	}

	/// 中断源数恰为 32 的倍数时, 编号最大的中断源没有使能位.
	///
	/// 该中断源的字号等于 num_words, 不得按该字号读取下一个 context 的使能字,
	/// 否则 context 1 的使能位会被当作 context 0 对该中断源的使能.
	#[test]
	fn find_highest_skips_source_beyond_enable_words() {
		let (_p, mut pending, _l, mut enable, mut threshold, _c, mut plic) =
			make_plic(32, 2);
		pending[32] = 1;
		// context 1 的第 0 个字; 与中断源 32 在 context 0 中算出的字下标相同
		enable[1] = 1;
		set_prio(&mut plic, 32, 7);
		threshold[0] = 0;
		assert_eq!(plic_find_highest(&plic, 0), 0);
	}

	/// 中断源数不是 32 的倍数时, 编号等于 irqs_num 的中断源仍有一个使能位.
	#[test]
	fn write_enable_word_keeps_last_source_bit() {
		let (_p, _pending, _l, enable, _t, _c, plic) = make_plic(30, 1);
		plic_write_enable_word(0, 0, 0xFFFF_FFFF, &plic);
		// 中断源 0 为保留项; 中断源 1 至 30 对应 bit 1 至 bit 30
		assert_eq!(enable[0], 0x7FFF_FFFE);
	}

	/// mip 同步: claim 清除最后一个 pending 后 MEIP 立即清零.
	#[test]
	fn claim_clears_meip_immediately() {
		let (_p, mut pending, _l, mut enable, _t, _c, mut plic) = make_plic(32, 2);
		pending[3] = 1;
		enable[0] = 1u32 << 3; // context 0 为 hart 0 的 M 模式 context, 启用中断源 3
		set_prio(&mut plic, 3, 1);

		let mut state = make_state();
		state.imsic_m.present = 0;
		state.imsic_s.present = 0;
		state.mip.store(1 << 11, Ordering::Release);

		// 认领
		let _ = try_handle_plic_concurrent(
			plic.base + PLIC_CONTEXT_BASE + PLIC_CTX_CLAIM_OFF,
			false,
			0,
			4,
			&mut state,
			plic_ptr(&mut plic),
		);
		assert_eq!(state.mip.load(Ordering::Acquire) & (1 << 11), 0);

		pending[3] = 1;
		// 设备线程直接写入 pending 后经 kick 使缓存失效; 本用例按同一路径
		// 显式失效, 否则仲裁结果沿用 claim 之后的缓存.
		invalidate_irq_cache();
		state.mip.store(1 << 11, Ordering::Release);
		let mip = state.mip.load(Ordering::Acquire);
		assert!(plic_sync_mip_if_legacy_from(
			&mut state,
			plic_ptr(&mut plic),
			mip
		));
		assert_ne!(state.mip.load(Ordering::Acquire) & (1 << 11), 0);
	}
}

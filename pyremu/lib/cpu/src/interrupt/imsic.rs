//! IMSIC 中断文件在加速执行引擎中的处理.
//!
//! 本文件提供:
//! 1. 跨 hart 置位与清除 eip 位, 并更新对应文件的按字摘要与 hart 的 mip 位;
//! 2. 把 IMSIC 的 MMIO 地址解码为 hart 与文件;
//! 3. 在加速执行引擎中直接处理 seteipnum 与 clreipnum 的写入, 以及 IMSIC 的
//!    MMIO 读取;
//! 4. 经 mireg 与 sireg 访问 IMSIC 寄存器;
//! 5. 读取与清除 topei, 把 eip 与 eie 的状态同步到 mip 的 MEIP 与 SEIP.
//!
//! eip 的写入值是中断编号, 不是中断原因; 写入只作用于被寻址的文件. eidelivery 为 0
//! 时 IPI 由 CLINT MSIP 投递, eip 生命周期由 Python 侧 trap_handler.py 管理.

use crate::consts::CFG_AIA;
use crate::shared::IrqCtx;
use crate::state::HartState;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

/// 单个 IMSIC 中断文件, 每个 hart 各有一个 M 模式文件与一个 S 模式文件.
/// eip 与 eie 各 2048 位, 按每字 32 位存为 64 个 u32,
/// 便于 FFI 传输; RV64 的 CSR 读取把相邻的两个 u32 合并为一个 64 位值.
#[repr(C)]
pub struct ImsicFile {
	pub eip: [AtomicU32; 64],
	pub eie: [AtomicU32; 64],
	pub eidelivery: u8,
	pub eithreshold: u8,
	pub select: u32,
	pub present: u8,
	/// 任一 eip 字为非 0 的缓存, 供调试与兼容路径使用.
	/// 线路电平由 ``pending_words`` 决定, 该字段不参与中断投递判定.
	pub eip_ext_any: AtomicU8,
	/// 按字记录 ``eip & eie`` 中是否存在中断号不小于 6 的位.
	/// 第 i 位对应 eip 与 eie 的第 i 个字.
	pub pending_words: AtomicU64,
	/// Python 侧写入 eip 字后置位对应的位, 由引擎消费并按自己的 eie 重算摘要.
	pub eip_dirty_words: AtomicU64,
}

// AtomicU32 不实现 Clone 与 Copy. 克隆只发生在快照与初始化时,
// 不与跨 hart 的并发访问同时进行, 故逐字段按值复制.
impl Clone for ImsicFile {
	fn clone(&self) -> Self {
		let mut out = Self::empty();
		for i in 0..64 {
			out.eip[i] = AtomicU32::new(self.eip[i].load(Ordering::Relaxed));
			out.eie[i] = AtomicU32::new(self.eie[i].load(Ordering::Relaxed));
		}
		out.eidelivery = self.eidelivery;
		out.eithreshold = self.eithreshold;
		out.select = self.select;
		out.present = self.present;
		out.eip_ext_any = AtomicU8::new(self.eip_ext_any.load(Ordering::Relaxed));
		out.pending_words =
			AtomicU64::new(self.pending_words.load(Ordering::Relaxed));
		out.eip_dirty_words =
			AtomicU64::new(self.eip_dirty_words.load(Ordering::Relaxed));
		out
	}
}
impl ImsicFile {
	pub fn empty() -> Self {
		ImsicFile {
			eip: std::array::from_fn(|_| AtomicU32::new(0)),
			eie: std::array::from_fn(|_| AtomicU32::new(0)),
			eidelivery: 0,
			eithreshold: 0,
			select: 0,
			present: 1,
			eip_ext_any: AtomicU8::new(0),
			pending_words: AtomicU64::new(0),
			eip_dirty_words: AtomicU64::new(0),
		}
	}
}

use std::thread::Thread;

// IPI 使用的中断编号, 即写入 seteipnum 的值. 该编号是外部中断编号, 不是中断原因.
// OpenSBI 以 1 向目标 hart 的 M 文件发送 IPI, 接收方在 M 模式经 MTOPEI 读出后交给
// sbi_ipi_process. 常量 3 只用于 M 文件的 IPI, OpenSBI 不发出该值.
pub(crate) const IID_S_IPI: u32 = 1; // OpenSBI 的 IPI 中断编号
pub(crate) const IID_M_IPI: u32 = 3; // M 文件的 IPI 中断编号

// 单元测试中 ``imsic_topei_peek`` 的调用次数; 线程局部使各用例互不影响.
// 屏蔽状态下的线路同步只读摘要, 用例据此核对它不进入 eip 字扫描.
#[cfg(test)]
std::thread_local! {
	pub(crate) static PEEK_CALLS: core::cell::Cell<u64> = const {
		core::cell::Cell::new(0)
	};
}

//  跨 hart 操作 IMSIC eip

/// 置位目标 hart 的 IMSIC eip 位, 更新对应字的摘要, 并在该中断可投递时
/// 置位 hart 的 mip 位.
///
/// file_off 为 0x0000 时操作 M 文件, 为其他值时操作 S 文件. 外部中断要求 eie
/// 使能该中断号且 eidelivery 非 0; 软件中断号 1 与 3 不受该限制.
/// 指针为空时直接返回; 调用方须保证 hart 小于 hart_states 指向的数组长度; 访问的
/// 字段都是原子字段, 可从其他线程调用.
#[inline]
pub(crate) fn imsic_eip_set(
	hart_states: *const HartState,
	hart: usize,
	file_off: u64,
	eip_num: u32,
) {
	if hart_states.is_null() {
		return;
	}
	// 共享引用: 访问的 eip、eip_ext_any、mip 均为原子字段;
	// 不对其他线程的 HartState 创建 &mut.
	let target = unsafe { &*(hart_states.add(hart) as *const HartState) };
	let file: &ImsicFile = if file_off == 0x0000 {
		&target.imsic_m
	} else {
		&target.imsic_s
	};
	let mip_bit: u64 = if file_off == 0x0000 { 1 << 11 } else { 1 << 9 };
	let word = (eip_num >> 5) as usize;
	if word >= file.eip.len() {
		return;
	}
	let bit = eip_num & 31;
	file.eip[word].fetch_or(1u32 << bit, Ordering::Release);
	// 任一 eip 位非 0 即置位 eip_ext_any, 软件中断位也计入,
	// 与 imsic_update_eip_ext_any 的语义一致.
	file.eip_ext_any.fetch_or(1, Ordering::Release);
	imsic_refresh_word(file, word);
	// 按 AIA 规范, 线路电平为 eip & eie: 该编号被 eie 屏蔽时不置位 mip, 也不
	// 唤醒目标 hart, eie 使能时由 sync_imsic_one 按摘要重新送达. 软件中断号 1
	// 与 3 不要求 eie, 由 imsic_line_asserted 的 IPI 分支计入.
	if imsic_line_asserted(file) {
		target.mip.fetch_or(mip_bit, Ordering::AcqRel);
		crate::shared::kick_hart(hart);
	}
}

/// 清除目标 hart 的 IMSIC eip 位.
///
/// 并发约束与 ``imsic_eip_set`` 相同: 只经共享引用访问原子字段.
#[inline]
pub(crate) fn imsic_eip_clear(
	hart_states: *const HartState,
	hart: usize,
	file_off: u64,
	eip_num: u32,
) {
	if hart_states.is_null() {
		return;
	}
	// 共享引用: 访问的 eip 与 mip 均为原子字段.
	let target = unsafe { &*(hart_states.add(hart) as *const HartState) };
	let file: &ImsicFile = if file_off == 0x0000 {
		&target.imsic_m
	} else {
		&target.imsic_s
	};
	let mip_bit: u64 = if file_off == 0x0000 { 1 << 11 } else { 1 << 9 };
	let word = (eip_num >> 5) as usize;
	if word >= file.eip.len() {
		return;
	}
	let bit = eip_num & 31;
	file.eip[word].fetch_and(!(1u32 << bit), Ordering::Release);
	imsic_refresh_word(file, word);
	imsic_refresh_any(file);
	// 按 AIA 规范, 全部 IMSIC 中断都经 MEIP 与 SEIP 投递. 清除之后重新判定线路
	// 电平, 没有可投递中断时清除 mip 位.
	// imsic_line_asserted 只接收共享引用并读取原子字段, 可从共享引用安全调用.
	if !imsic_line_asserted(file) {
		target.mip.fetch_and(!mip_bit, Ordering::AcqRel);
	}
}

//  地址解码

/// 解码后的 IMSIC MMIO 目标.
pub(crate) struct ImsicAddr {
	pub(crate) hart: usize,
	/// 为 ``true`` 时指向 S 文件, 为 ``false`` 时指向 M 文件.
	pub(crate) is_sfile: bool,
	/// 在 4 KiB 页内的偏移: 0x0000 为 seteipnum, 0x0008 为 clreipnum.
	pub(crate) reg_off: u64,
}

/// 把物理地址解码为 IMSIC 目标.
///
///   ============ ================================ ===================
///   区间         偏移                             每个 hart 的步长
///   ============ ================================ ===================
///   M 文件       [0,          padded*0x1000)      0x1000
///   S 文件       [padded*0x1000, 2*padded*0x1000)  0x1000
///   ============ ================================ ===================
///
/// ``padded`` 是 ``harts_num`` 向上取整到 2 的整数次幂的结果, 必须与 DTB 的
/// ``padded_count`` 和 Python 侧 IMSIC 的 ``_padded_file_count`` 一致, 否则 OpenSBI 的
/// ``imsic_data_check`` 会拒绝未对齐的 ``reg``. M 文件区间与 S 文件区间都按 ``padded``
/// 计算大小. 直接使用 ``harts_num`` 会使 S 文件基址少一个 hart: hart 数不是 2 的整数
/// 次幂时 (例如 hart 取 3 或 5), S 文件 IPI 与设备 MSI 会被投递到错误的 hart.
pub(crate) fn decode_imsic_addr(pa: u64, harts_num: u64) -> Option<ImsicAddr> {
	let base = crate::consts::IMSIC_M_BASE;
	let page_stride: u64 = 0x1000; // IMSIC_MMIO_PAGE_SZ
	let m_range = harts_num.next_power_of_two() * page_stride;

	if pa < base {
		return None;
	}

	let off = pa - base;
	if off < m_range {
		// M 文件区间
		let hart = (off / page_stride) as usize;
		if hart >= harts_num as usize {
			return None;
		}
		return Some(ImsicAddr {
			hart,
			is_sfile: false,
			reg_off: off % page_stride,
		});
	}
	if off < 2 * m_range {
		// S 文件区间
		let s_off = off - m_range;
		let hart = (s_off / page_stride) as usize;
		if hart >= harts_num as usize {
			return None;
		}
		return Some(ImsicAddr {
			hart,
			is_sfile: true,
			reg_off: s_off % page_stride,
		});
	}
	None
}

/// 处理对 seteipnum 的写入.
///
/// 置位被寻址文件的 eip 位, 并唤醒目标 hart 的线程. 写入的值是中断编号, 不是中断
/// 原因, 只作用于被寻址的文件, 不存在跨文件路由. OpenSBI 以编号 1 写目标 hart 的
/// M 文件发送 IPI, 目标 hart 的 M 模式经 MTOPEI 读出后交给 sbi_ipi_process. 返回 true.
#[inline]
pub(crate) fn imsic_handle_seteipnum(
	hart_states: *const HartState,
	hart_threads: *const Thread,
	harts_num: u32,
	target_hart: usize,
	file_tag: u64,
	eip_num: u32,
) -> bool {
	imsic_eip_set(hart_states, target_hart, file_tag, eip_num);
	if !hart_threads.is_null() && target_hart < harts_num as usize {
		unsafe { &*hart_threads.add(target_hart) }.unpark();
	}
	true
}

/// 处理对 clreipnum 的写入.
///
/// 清除被寻址文件的 eip 位, 不存在跨文件路由.
#[inline]
pub(crate) fn imsic_handle_clreipnum(
	hart_states: *const HartState,
	tgt_hart: usize,
	file_tag: u64,
	eip_num: u32,
) {
	imsic_eip_clear(hart_states, tgt_hart, file_tag, eip_num);
}

//  MMIO 写入与读取的处理入口

/// 在加速执行引擎中直接处理一次 IMSIC MMIO 写入.
///
/// 未启用 AIA 时返回 false. 地址解码成功且页内偏移为 0x0000 时按 seteipnum 处理并
/// 返回 true, 为 0x0008 时按 clreipnum 处理并返回 true, 其余偏移返回 false, 由
/// 调用方退出加速执行并按 Python 的 MMIO 路径处理. 处理 seteipnum 时同时置位目标
/// hart 的 mip 位, 使其退出 WFI.
pub(crate) fn try_handle_imsic_concurrent(
	pa: u64,
	val: u64,
	_state: &HartState,
	clint: &IrqCtx,
) -> bool {
	if !CFG_AIA {
		return false;
	}
	let addr = match decode_imsic_addr(pa, clint.harts.harts_num as u64) {
		Some(a) => a,
		None => return false,
	};
	let file_tag: u64 = if addr.is_sfile { 0x1000 } else { 0x0000 };
	let eip_num = val as u32;

	if addr.reg_off == 0x0000 {
		return imsic_handle_seteipnum(
			clint.harts.hart_states.get(),
			clint.harts.hart_threads.get(),
			clint.harts.harts_num,
			addr.hart,
			file_tag,
			eip_num,
		);
	}
	if addr.reg_off == 0x0008 {
		imsic_handle_clreipnum(
			clint.harts.hart_states.get(),
			addr.hart,
			file_tag,
			eip_num,
		);
		return true;
	}
	false
}

/// 在加速执行引擎中直接处理一次 IMSIC MMIO 读取.
///
/// 未启用 AIA 或地址不在 IMSIC 区间内时返回 None; 否则返回 0. IMSIC 的可读寄存器
/// 经 CSR 访问, MMIO 侧只提供 seteipnum 与 clreipnum 的写入, 故读取一律为 0.
#[inline]
pub(crate) fn try_handle_imsic_read_concurrent(
	pa: u64,
	harts_num: u32,
) -> Option<u64> {
	if !CFG_AIA {
		return None;
	}
	decode_imsic_addr(pa, harts_num as u64).map(|_| 0)
}

//  mip 同步

/// 软件中断占用的 eip 第 0 字位.
const IPI_MASK: u32 = (1 << IID_M_IPI) | (1 << IID_S_IPI);

/// 第 ``word`` 个字中属于外部中断的位.
///
/// 中断编号 0 不是有效的中断标识, 不进入摘要: 摘要非 0 用于判定线路电平,
/// 计入编号 0 会使线路置位而 topei 读不出任何标识.
#[inline]
fn ext_mask(word: usize) -> u32 {
	if word == 0 {
		!(IPI_MASK | 1)
	} else {
		u32::MAX
	}
}

/// 按当前 eip 与 eie 重算第 ``word`` 个字对应的摘要位.
#[inline]
pub(crate) fn imsic_refresh_word(file: &ImsicFile, word: usize) {
	let bits = file.eip[word].load(Ordering::Acquire)
		& file.eie[word].load(Ordering::Acquire)
		& ext_mask(word);
	let mask = 1u64 << word;
	if bits != 0 {
		file.pending_words.fetch_or(mask, Ordering::Release);
	} else {
		file.pending_words.fetch_and(!mask, Ordering::Release);
	}
}

/// 重算 eip_ext_any: 任一 eip 字非 0 时为 1.
#[inline]
fn imsic_refresh_any(file: &ImsicFile) {
	let mut any = false;
	for i in 0..file.eip.len() {
		if file.eip[i].load(Ordering::Acquire) != 0 {
			any = true;
			break;
		}
	}
	file.eip_ext_any.store(any as u8, Ordering::Release);
}

/// 按 eip 数组的当前内容重设 eip_ext_any 与全部摘要位.
///
/// eip 或 eie 被批量写入后调用.
pub(crate) fn imsic_update_eip_ext_any(file: &mut ImsicFile) {
	imsic_refresh_any(file);
	for i in 0..file.eip.len() {
		imsic_refresh_word(file, i);
	}
}

/// 消费 Python 侧标记的待重算字, 用本文件的 eie 重算摘要.
///
/// Python 注入 MSI 时只写变化的 eip 字并置位待重算位图; 本函数每次执行一次
/// 原子交换, 没有待重算字时开销固定.
#[inline]
pub(crate) fn imsic_consume_dirty(file: &ImsicFile) {
	if file.eip_dirty_words.load(Ordering::Relaxed) == 0 {
		return;
	}
	let dirty = file.eip_dirty_words.swap(0, Ordering::AcqRel);
	if dirty == 0 {
		return;
	}
	for i in 0..file.eip.len() {
		if dirty & (1u64 << i) != 0 {
			imsic_refresh_word(file, i);
		}
	}
	imsic_refresh_any(file);
}

/// 文件的线路是否为可投递的挂起状态: 有 IPI 挂起, 或 eidelivery 非 0 且外部
/// 中断中存在同时满足 eip 与 eie 的编号.
///
/// eithreshold 为 0 时只读摘要; 非 0 时摘要非 0 也可能全部被阈值滤掉, 此时按
/// topei 的判定取最高优先级中断. 摘要为 0 时不读取任何 eip 字, eie 屏蔽期间
/// 因此不再出现按字扫描.
pub(crate) fn imsic_line_asserted(file: &ImsicFile) -> bool {
	// Python 侧注入 eip 时只写变化的字并置位待重算位图, 摘要须以本文件的 eie
	// 重算: 加速执行期间的 eie 以本侧为准.
	imsic_consume_dirty(file);
	let ipi = (file.eip[0].load(Ordering::Acquire) & IPI_MASK) != 0;
	if ipi {
		return true;
	}
	if file.eidelivery == 0 || file.pending_words.load(Ordering::Acquire) == 0 {
		return false;
	}
	file.eithreshold == 0 || imsic_topei_peek(file).0 != 0
}

/// 把 M 文件与 S 文件的状态同步到 hart 的 mip 位.
///
/// M 文件驱动 MEIP (bit 11), S 文件驱动 SEIP (bit 9). eidelivery 非 0 时按
/// 线路电平置位或清除; eidelivery 为 0 时只在有 IPI 时置位, 从不清除, 对应的
/// 中断线可能同时由 PLIC 驱动. 线路电平经 ``imsic_line_asserted`` 判定, 使
/// eithreshold 与中断编号范围的过滤与 compute_stopi、compute_mtopi 一致.
pub(crate) fn sync_imsic(state: &mut HartState) {
	// ---- M 文件驱动 MEIP (bit 11) ----
	if state.imsic_m.present != 0 {
		let line = imsic_line_asserted(&state.imsic_m);
		if state.imsic_m.eidelivery != 0 {
			// 完整 IMSIC 模式, 按线路电平驱动 MEIP.
			if line {
				state.mip.fetch_or(1 << 11, Ordering::AcqRel);
			} else {
				state.mip.fetch_and(!(1 << 11), Ordering::AcqRel);
			}
		} else if line {
			// eidelivery 为 0 时只有 IPI 计入线路电平. 有 IPI 时置位 MEIP 使
			// hart 退出 WFI; 此处不清除 MEIP, PLIC 可能独立驱动该位.
			state.mip.fetch_or(1 << 11, Ordering::AcqRel);
		}
	}

	// ---- S 文件驱动 SEIP (bit 9) ----
	if state.imsic_s.present != 0 {
		let line = imsic_line_asserted(&state.imsic_s);
		if state.imsic_s.eidelivery != 0 {
			if line {
				state.mip.fetch_or(1 << 9, Ordering::AcqRel);
			} else {
				state.mip.fetch_and(!(1 << 9), Ordering::AcqRel);
			}
		} else if line {
			state.mip.fetch_or(1 << 9, Ordering::AcqRel);
		}
	}
}

/// 把单个 IMSIC 文件同步到它的 mip 位, 供 CSR 写入或跨 hart 操作之后调用.
///
/// mfile 为 true 时更新 M 文件的 MEIP (bit 11), 为 false 时更新 S 文件的 SEIP
/// (bit 9); 文件不存在时直接返回.
#[inline]
pub(crate) fn sync_imsic_one(state: &mut HartState, mfile: bool) {
	let (file, mip_bit): (&ImsicFile, u64) = if mfile {
		(&state.imsic_m, 1 << 11)
	} else {
		(&state.imsic_s, 1 << 9)
	};
	if file.present == 0 {
		return;
	}
	let line = imsic_line_asserted(file);
	// 位与线路电平一致时跳过原子操作.
	let has_bit = (state.mip.load(Ordering::Acquire) & mip_bit) != 0;
	if file.eidelivery != 0 {
		// 完整 IMSIC 模式, 按线路电平驱动 mip 位.
		if line && !has_bit {
			state.mip.fetch_or(mip_bit, Ordering::AcqRel);
		} else if !line && has_bit {
			state.mip.fetch_and(!mip_bit, Ordering::AcqRel);
		}
	} else if line && !has_bit {
		// eidelivery 为 0 时只有 IPI 计入线路电平, 只置位不清除.
		state.mip.fetch_or(mip_bit, Ordering::AcqRel);
	}
}

//  topei 与最高优先级外部中断的辅助函数

/// 中断编号的上界加 1, AIA 规范的最大编号为 2047.
const _MAX_IID: u32 = 2048;
/// 2048 位 eip 与 eie 数组的 u32 字数.
const _EIP_WORDS: usize = 64;

// miselect 与 mireg 访问 IMSIC 间接寄存器的选择号.
// 按 AIA 规范 v1.0: eidelivery 为 0x70, eithreshold 为 0x72, eip 为 0x80-0xBF, eie 为 0xC0-0xFF.
const _SEL_EIDELIVERY: u32 = 0x70;
const _SEL_EITHRESHOLD: u32 = 0x72;
const _SEL_EIP_BASE: u32 = 0x80;
const _SEL_EIP_END: u32 = 0xBF;
const _SEL_EIE_BASE: u32 = 0xC0;
const _SEL_EIE_END: u32 = 0xFF;
/// 经 CSR 间接访问逐位操作 eip 与 eie: siselect 为 0x58 时向 sireg 写入中断编号
/// 置位对应的 eip 位, 0x59 清除该位, 0x5A 与 0x5B 同样操作 eie.
pub(crate) const _SEL_SETEIPNUM: u32 = 0x58;
pub(crate) const _SEL_CLREIPNUM: u32 = 0x59;
pub(crate) const _SEL_SETEIENUM: u32 = 0x5A;
pub(crate) const _SEL_CLREIENUM: u32 = 0x5B;

//  IMSIC CSR 间接寄存器辅助函数, mireg 与 sireg

/// 读取由 miselect 或 siselect 选中的 IMSIC 寄存器.
pub(crate) fn imsic_reg_read(file: &ImsicFile, select: u32) -> (u64, u8) {
	match select {
		_SEL_EIDELIVERY => (file.eidelivery as u64, 0),
		_SEL_EITHRESHOLD => (file.eithreshold as u64, 0),
		_SEL_EIP_BASE..=_SEL_EIP_END => {
			let idx = (select - _SEL_EIP_BASE) as usize;
			let lo = file.eip[idx].load(Ordering::Acquire) as u64;
			let hi = if idx + 1 < _EIP_WORDS {
				file.eip[idx + 1].load(Ordering::Acquire) as u64
			} else {
				0
			};
			(lo | (hi << 32), 0)
		}
		_SEL_EIE_BASE..=_SEL_EIE_END => {
			let idx = (select - _SEL_EIE_BASE) as usize;
			let lo = file.eie[idx].load(Ordering::Acquire) as u64;
			let hi = if idx + 1 < _EIP_WORDS {
				file.eie[idx + 1].load(Ordering::Acquire) as u64
			} else {
				0
			};
			(lo | (hi << 32), 0)
		}
		_ => (0, 0),
	}
}

/// 写入由 miselect 或 siselect 选中的 IMSIC 寄存器, 返回 0.
pub(crate) fn imsic_reg_write(file: &mut ImsicFile, select: u32, val: u64) -> u8 {
	match select {
		_SEL_EIDELIVERY => {
			let new = (val & 1) as u8;
			file.eidelivery = new;
			0
		}
		_SEL_EITHRESHOLD => {
			file.eithreshold = (val & 0x3FF) as u8;
			0
		}
		_SEL_EIP_BASE..=_SEL_EIP_END => {
			let idx = (select - _SEL_EIP_BASE) as usize;
			file.eip[idx].store(val as u32, Ordering::Release);
			if idx + 1 < _EIP_WORDS {
				file.eip[idx + 1].store((val >> 32) as u32, Ordering::Release);
			}
			imsic_update_eip_ext_any(file);
			0
		}
		_SEL_EIE_BASE..=_SEL_EIE_END => {
			let idx = (select - _SEL_EIE_BASE) as usize;
			file.eie[idx].store(val as u32, Ordering::Release);
			if idx + 1 < _EIP_WORDS {
				file.eie[idx + 1].store((val >> 32) as u32, Ordering::Release);
			}
			imsic_update_eip_ext_any(file);
			0
		}
		// 按中断编号，设置或清除对应的 eip 位.
		_SEL_SETEIPNUM => {
			let eip_num = val as u32;
			if eip_num < _MAX_IID {
				let word = (eip_num >> 5) as usize;
				let bit = eip_num & 31;
				file.eip[word].fetch_or(1u32 << bit, Ordering::Release);
				imsic_refresh_word(file, word);
				imsic_refresh_any(file);
			}
			0
		}
		_SEL_CLREIPNUM => {
			let eip_num = val as u32;
			if eip_num < _MAX_IID {
				let word = (eip_num >> 5) as usize;
				let bit = eip_num & 31;
				file.eip[word].fetch_and(!(1u32 << bit), Ordering::Release);
				imsic_refresh_word(file, word);
				imsic_refresh_any(file);
			}
			0
		}
		_SEL_SETEIENUM => {
			let eip_num = val as u32;
			if eip_num < _MAX_IID {
				let word = (eip_num >> 5) as usize;
				let bit = eip_num & 31;
				file.eie[word].fetch_or(1u32 << bit, Ordering::Release);
				imsic_refresh_word(file, word);
			}
			0
		}
		_SEL_CLREIENUM => {
			let eip_num = val as u32;
			if eip_num < _MAX_IID {
				let word = (eip_num >> 5) as usize;
				let bit = eip_num & 31;
				file.eie[word].fetch_and(!(1u32 << bit), Ordering::Release);
				imsic_refresh_word(file, word);
			}
			0
		}
		_ => 0,
	}
}

/// 读取优先级最高的待处理且使能的 IMSIC 中断, 不回写 topei 清除 eip 位.
///
/// 返回 ``(value, ok)``, value 为 ``(中断编号 << 16) | 优先级 `` 或 0, 供 mtopi 与
/// mtopei 的 CSR 读取使用. 软件中断在 eip 置位时即为待处理, 不要求 eie; eie 只
/// 使能外部中断.
pub(crate) fn imsic_topei_peek(file: &ImsicFile) -> (u64, u8) {
	#[cfg(test)]
	PEEK_CALLS.with(|calls| calls.set(calls.get() + 1));

	// Python 侧注入 eip 时只写变化的字并置位待重算位图, 摘要须先按本文件的
	// eie 重算, 否则下面的摘要判定看不到本次注入.
	imsic_consume_dirty(file);

	// eidelivery 只使能外部中断. 先查 IPI 使内核尚未写入 eidelivery 时
	// stopi 与 mtopi 也能看到 IPI, 避免多核启动初期丢失 IPI.
	let eip0 = file.eip[0].load(Ordering::Acquire);
	let ipi_mask: u32 = (1 << IID_M_IPI) | (1 << IID_S_IPI);
	let ipi_pending = eip0 & ipi_mask;
	if ipi_pending != 0 {
		let bit = 31 - ipi_pending.leading_zeros();
		let iid = bit;
		let prio = iid & 0xFF;
		return (((iid as u64) << 16) | (prio as u64), 0);
	}

	// 外部中断要求 eidelivery 非 0.
	if file.eidelivery == 0 {
		return (0, 0);
	}
	// 摘要给出仍有同时满足 eip 与 eie 的字的集合; 只遍历其中非 0 的字.
	// 摘要为 0 时没有可投递的外部中断, 不读取任何 eip 与 eie 字, eie 屏蔽期间
	// 的逐指令同步因此是常数开销.
	let mut words = file.pending_words.load(Ordering::Acquire);
	if words == 0 {
		return (0, 0);
	}
	while words != 0 {
		let i = (63 - words.leading_zeros()) as usize;
		words &= !(1u64 << i);
		let eip_word = file.eip[i].load(Ordering::Acquire);
		// 第 0 个字只取外部位; IPI 位已在上方处理.
		let pending_enabled = if i == 0 {
			eip_word & file.eie[0].load(Ordering::Acquire) & ext_mask(0)
		} else {
			eip_word & file.eie[i].load(Ordering::Acquire)
		};
		if pending_enabled == 0 {
			continue;
		}
		let bit = 31 - pending_enabled.leading_zeros();
		let iid = ((i as u32) << 5) | bit;
		if iid == 0 || iid >= _MAX_IID {
			continue;
		}
		let prio = iid & 0xFF;
		if prio > file.eithreshold as u32 {
			return (((iid as u64) << 16) | (prio as u64), 0);
		}
	}
	(0, 0)
}

/// 清除指定中断编号对应的 eip 位, 不重新扫描最高优先级中断.
///
/// 按编号直接清除, 避免在读取 topei 与清除之间有更高优先级的中断进入时清除
/// 错误的位. 软件中断不要求 eidelivery, 与 ``imsic_topei_peek`` 的 IPI 快速路径
/// 一致; 外部中断要求 eidelivery 非 0.
///
/// 缺少软件中断这条路径时, 待处理的 IPI 会被 ``compute_stopi`` 与
/// ``compute_mtopi`` 反复报告, 形成无限分派循环, 其余中断无法处理.
pub(crate) fn imsic_topei_claim_iid(file: &mut ImsicFile, iid: u32) {
	if iid == 0 || iid >= _MAX_IID {
		return;
	}
	let word = (iid >> 5) as usize;
	let bit = iid & 31;
	let is_sw = iid == IID_M_IPI || iid == IID_S_IPI;

	// 软件中断不要求 eidelivery 即可清除, 与 imsic_topei_peek 的 IPI 快速路径
	// 一致; 外部中断要求 eidelivery 非 0.
	if !is_sw && file.eidelivery == 0 {
		return;
	}

	let is_pending = if is_sw {
		(file.eip[word].load(Ordering::Acquire) & (1 << bit)) != 0
	} else {
		(file.eip[word].load(Ordering::Acquire)
			& file.eie[word].load(Ordering::Acquire)
			& (1 << bit))
			!= 0
	};
	if word < _EIP_WORDS && is_pending {
		file.eip[word].fetch_and(!(1 << bit), Ordering::Release);
		imsic_refresh_word(file, word);
		imsic_refresh_any(file);
	}
}

#[cfg(test)]
mod imsic_file_layout_tests {
	use super::ImsicFile;
	use core::mem::offset_of;
	use std::mem::size_of;

	/// ImsicFile 的字段偏移必须与 Python 侧 ``ImsicFileC`` 的 ctypes 定义
	/// 逐一对应, 否则 marshall 时 Python 会写到错误的偏移而引发执行期间的异常.
	#[test]
	fn imsic_file_offsets_match_python_layout() {
		// eip 与 eie 各 64 个 u32, 各占 256 字节.
		assert_eq!(offset_of!(ImsicFile, eidelivery), 512);
		assert_eq!(offset_of!(ImsicFile, eithreshold), 513);
		assert_eq!(offset_of!(ImsicFile, select), 516);
		assert_eq!(offset_of!(ImsicFile, present), 520);
		assert_eq!(offset_of!(ImsicFile, eip_ext_any), 521);
		assert_eq!(offset_of!(ImsicFile, pending_words), 528);
		assert_eq!(offset_of!(ImsicFile, eip_dirty_words), 536);
		assert_eq!(size_of::<ImsicFile>(), 544);
	}
}

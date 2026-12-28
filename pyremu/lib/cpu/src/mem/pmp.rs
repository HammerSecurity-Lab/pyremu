//! 物理内存保护检查, 全部状态经 FFI 传入, 函数本身只做计算。
//!
//! 依据 RISC-V 特权规范 §3.7, 支持 TOR、NA4、NAPOT 三种地址匹配方式。
//! 有效特权级为 M 时只检查锁定条目: 未锁定条目匹配的访问成功, 锁定条目按
//! R/W/X 检查, 没有条目匹配时访问成功; 数据访问另受 mstatus.MPRV 的影响。
//! 条目按索引由小到大优先匹配。

use crate::consts::HOST_MDID;
use crate::instr::csr::{CSR_ILL, CSR_OK};
use crate::state::HartState;
use crate::utils::cache::CacheEntry;
use core::cell::Cell;
use core::sync::atomic::{AtomicU32, Ordering};

/// PMP 配置, 含条目配置字节、地址数组与条目数。
pub struct PmpCtx {
	pub cfg: *mut u8,
	pub addr: *mut u64,
	pub num: u8,
}

/// 一次访问的地址、宽度与方式; ``kind`` 的位 0 为写, 位 1 为执行.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PmpAccess {
	pub pa: u64,
	pub size: u32,
	pub kind: u8,
}

impl PmpAccess {
	pub const fn read(pa: u64, size: u32) -> PmpAccess {
		PmpAccess { pa, size, kind: 0 }
	}

	pub const fn write(pa: u64, size: u32) -> PmpAccess {
		PmpAccess { pa, size, kind: 1 }
	}

	pub const fn fetch(pa: u64, size: u32) -> PmpAccess {
		PmpAccess { pa, size, kind: 2 }
	}

	#[inline]
	fn is_write(self) -> bool {
		self.kind & 1 != 0
	}

	#[inline]
	fn is_execute(self) -> bool {
		self.kind & 2 != 0
	}
}

/// 决定有效特权模式与飞地分区切分的上下文.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PmpEnv {
	pub mode: u8,
	pub pmpsplit: u8,
	pub mstatus: u64,
	pub mdid: u64,
}

/// 检查对物理地址的访问是否被 PMP 允许。
#[inline]
pub fn pmp_ok(state: &HartState, access: PmpAccess, pmp: &PmpCtx) -> bool {
	// 条目数超过缓存容量时退回逐次解码, 保证语义不变.
	if pmp.num as usize > MAX_PMP_ENTRIES {
		let env = PmpEnv {
			mode: state.exec.mode,
			pmpsplit: state.exec.pmpsplit,
			mstatus: state.mstatus,
			mdid: state.exec.mdid,
		};
		return pmp_check_direct(pmp.cfg, pmp.addr, pmp.num, access, env) != 0;
	}
	pmp_ok_cached(state, access, pmp)
}

//  PMP 配置常量

pub(crate) const PMP_R: u8 = 0b0000_0001;
pub(crate) const PMP_W: u8 = 0b0000_0010;
pub(crate) const PMP_X: u8 = 0b0000_0100;
pub(crate) const PMP_A_MASK: u8 = 0b0001_1000;
pub(crate) const PMP_A_OFF: u8 = 0b0000_0000;
pub(crate) const PMP_A_TOR: u8 = 0b0000_1000;
pub(crate) const PMP_A_NA4: u8 = 0b0001_0000;
pub(crate) const PMP_A_NAPOT: u8 = 0b0001_1000;
pub(crate) const PMP_L: u8 = 0b1000_0000;

pub(crate) const _MODE_M: u8 = 3;

/// 解码 NAPOT 编码的 pmpaddr 值, 返回区域基址与大小。
///
/// 统计 54 位地址字段末尾连续 1 的个数, 得出自然对齐的 2 的幂次区域。
pub(crate) fn decode_napot(pmpaddr_val: u64) -> (u64, u64) {
	let val = pmpaddr_val & 0x003f_ffff_ffff_ffff; // 54 位 PMP 地址字段
	let trailing = val.trailing_ones();
	if trailing >= 54 {
		// 全为 1: 覆盖整个地址空间
		return (0, u64::MAX);
	}
	if trailing == 0 {
		// 末尾无 1: 区域大小为 8 字节
		return (val << 2, 8);
	}
	let size = 1u64 << (trailing + 3);
	let mask = (1u64 << trailing) - 1;
	let base = ((val & !mask) << 2) & 0xffff_ffff_ffff_ffff;
	(base, size)
}

/// 判定区间 [addr, addr+size) 是否完全位于 [base, base+rsize) 之内。
#[inline(always)]
fn addr_in_range(addr: u64, size: u32, base: u64, rsize: u64) -> bool {
	if rsize == 0 {
		return false;
	}
	let end = (addr + (size as u64)).wrapping_sub(1);
	let rend = (base + rsize).wrapping_sub(1);
	addr >= base && end <= rend
}

/// 检查单个条目的权限位: 执行只要求 X; 读要求 R; 写入另要求 W。
/// R 为 0 且 W 为 1 是保留组合, 读与写均被拒绝。
#[inline(always)]
fn check_perm(cfg: u8, is_write: bool, is_execute: bool) -> bool {
	if is_execute {
		return (cfg & PMP_X) != 0;
	}
	if (cfg & PMP_R) == 0 {
		return false;
	}
	if is_write && (cfg & PMP_W) == 0 {
		return false;
	}
	true
}

//  条目解码缓存

/// 缓存容量, 与硬件 PMP 条目数的上界一致.
const MAX_PMP_ENTRIES: usize = 64;

/// 页缓存的槽位数.
const PAGE_CACHE_ENTRIES: usize = 32;

const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE_BYTES: u64 = 1 << PAGE_SHIFT;
const PAGE_MASK: u64 = PAGE_SIZE_BYTES - 1;

/// 页缓存保存的条目索引没有匹配时取该值.
const NO_ENTRY: u8 = u8::MAX;

/// 页缓存的标识: 物理页号、有效特权模式与第一个候选条目索引.
type PageKey = (u64, u8, u8);

/// PMP 配置代际. 每次条目写入与每轮加速执行开始时递增, 使各线程的缓存失效.
static PMP_GENERATION: AtomicU32 = AtomicU32::new(1);

/// 使全部线程的解码缓存失效. 调用方须在修改条目配置或地址之后调用.
pub(crate) fn bump_pmp_generation() {
	PMP_GENERATION.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Copy)]
struct DecodedEntry {
	base: u64,
	size: u64,
	cfg: u8,
	valid: bool,
}

impl DecodedEntry {
	const EMPTY: DecodedEntry = DecodedEntry {
		base: 0,
		size: 0,
		cfg: 0,
		valid: false,
	};
}

/// 一个线程持有的解码结果; 条目配置变化时整体重建.
pub(crate) struct PmpCache {
	generation: u32,
	num: u8,
	cfg_ptr: *const u8,
	addr_ptr: *const u64,
	entries: [DecodedEntry; MAX_PMP_ENTRIES],
	/// 全部有效条目的基址与大小都按 4 KiB 对齐时为真, 此时同一物理页内的访问
	/// 由相同的条目集合匹配, 页缓存可以给出该页的匹配结果.
	pub(crate) is_page_granular: bool,
	/// 存在有效且锁定的条目时为真. 为假时 M 模式匹配的访问一律成功.
	pub(crate) has_locked: bool,
	pages: [CacheEntry<PageKey, u8>; PAGE_CACHE_ENTRIES],
}

impl PmpCache {
	fn new() -> PmpCache {
		PmpCache {
			generation: 0,
			num: 0,
			cfg_ptr: core::ptr::null(),
			addr_ptr: core::ptr::null(),
			entries: [DecodedEntry::EMPTY; MAX_PMP_ENTRIES],
			is_page_granular: false,
			has_locked: false,
			pages: [CacheEntry::new(); PAGE_CACHE_ENTRIES],
		}
	}

	/// 按当前配置重新解码全部条目. 调用方已确认代际或指针发生变化.
	fn rebuild(&mut self, pmp: &PmpCtx, generation: u32) {
		self.generation = generation;
		self.num = pmp.num;
		self.cfg_ptr = pmp.cfg;
		self.addr_ptr = pmp.addr;
		self.is_page_granular = true;
		self.has_locked = false;
		self.pages = [CacheEntry::new(); PAGE_CACHE_ENTRIES];
		let n = (pmp.num as usize).min(MAX_PMP_ENTRIES);
		// 条目数为 0 时两个指针可以为空, 零长度切片同样要求指针非空且对齐,
		// 故不构造切片.
		if n == 0 {
			return;
		}
		// 安全前提: 两个指针由调用方保证在本次调用期间有效.
		let cfg = unsafe { core::slice::from_raw_parts(pmp.cfg, n) };
		let addr = unsafe { core::slice::from_raw_parts(pmp.addr, n) };
		for i in 0..n {
			let c = cfg[i];
			let a_type = c & PMP_A_MASK;
			let (base, size, valid) = match a_type {
				PMP_A_TOR => {
					let lo = if i == 0 { 0 } else { addr[i - 1] << 2 };
					let hi = addr[i] << 2;
					(lo, hi.wrapping_sub(lo), true)
				}
				PMP_A_NA4 => (addr[i] << 2, 4, true),
				PMP_A_NAPOT => {
					let (b, s) = decode_napot(addr[i]);
					(b, s, true)
				}
				_ => (0, 0, false),
			};
			self.entries[i] = DecodedEntry {
				base,
				size,
				cfg: c,
				valid,
			};
			if valid && (c & PMP_L) != 0 {
				self.has_locked = true;
			}
			if valid
				&& size != 0 && size != u64::MAX
				&& ((base & PAGE_MASK) != 0 || (size & PAGE_MASK) != 0)
			{
				self.is_page_granular = false;
			}
		}
	}
}

thread_local! {
	/// 当前线程的解码缓存. 指针由本线程分配并只在本线程解引用; 线程结束时
	/// 不释放, 每个线程至多一份.
	static PMP_CACHE: Cell<*mut PmpCache> =
		const { Cell::new(core::ptr::null_mut()) };
}

#[inline]
pub(crate) fn with_cache<R>(f: impl FnOnce(&mut PmpCache) -> R) -> R {
	PMP_CACHE.with(|cell| {
		let mut ptr = cell.get();
		if ptr.is_null() {
			ptr = Box::into_raw(Box::new(PmpCache::new()));
			cell.set(ptr);
		}
		// 安全前提: 指针由本线程分配, 且只在本线程解引用.
		f(unsafe { &mut *ptr })
	})
}

/// 在解码结果中按条目索引顺序查找第一个匹配的条目.
#[inline]
fn find_entry(
	cache: &PmpCache,
	pa: u64,
	size: u32,
	first: usize,
	is_mmode: bool,
) -> Option<usize> {
	for i in first..cache.num as usize {
		let entry = &cache.entries[i];
		if !entry.valid || is_mmode && (entry.cfg & PMP_L) == 0 {
			continue;
		}
		if addr_in_range(pa, size, entry.base, entry.size) {
			return Some(i);
		}
	}
	None
}

/// 使用解码缓存的检查路径. 有效模式、锁定条目与飞地分区切分的判定与
/// ``pmp_check`` 相同, 只是省去每次访问的 NAPOT 与 TOR 解码.
#[inline(always)]
pub(crate) fn pmp_ok_cached(
	state: &HartState,
	access: PmpAccess,
	pmp: &PmpCtx,
) -> bool {
	let generation = PMP_GENERATION.load(Ordering::Relaxed);
	with_cache(|cache| {
		if cache.generation != generation
			|| cache.num != pmp.num
			|| cache.cfg_ptr != pmp.cfg
			|| cache.addr_ptr != pmp.addr
		{
			cache.rebuild(pmp, generation);
		}

		let mut eff_mode = state.exec.mode;
		if state.exec.mode == _MODE_M && !access.is_execute() {
			let mprv = (state.mstatus >> 17) & 1;
			if mprv != 0 {
				eff_mode = match (state.mstatus >> 11) & 0x3 {
					0 => 0,
					1 => 1,
					_ => 3,
				};
			}
		}
		let is_mmode = eff_mode == _MODE_M;
		if pmp.num == 0 {
			return is_mmode;
		}
		let enclave_mode = state.exec.mdid != HOST_MDID;
		if enclave_mode && state.exec.pmpsplit > 0 && state.exec.pmpsplit >= pmp.num
		{
			return false;
		}
		// 没有有效锁定条目时, M 模式匹配的访问一律成功.
		if is_mmode && !cache.has_locked {
			return true;
		}
		let first = if enclave_mode && state.exec.pmpsplit > 0 {
			state.exec.pmpsplit as usize
		} else {
			0
		};

		// 条目按 4 KiB 对齐时, 同一物理页内的访问由相同的条目集合匹配.
		// 页缓存记录该页匹配到的条目索引, 权限位仍按本次访问方式判定.
		let is_within_page = access.size != 0
			&& (access.pa & PAGE_MASK) + access.size as u64 <= PAGE_SIZE_BYTES;
		if cache.is_page_granular && is_within_page {
			let page = access.pa >> PAGE_SHIFT;
			let slot = (page as usize) & (PAGE_CACHE_ENTRIES - 1);
			let id = (page, eff_mode, first as u8);
			let stamp = cache.generation as u64;
			if let Some(entry) = cache.pages[slot].lookup(stamp, id) {
				return if entry == NO_ENTRY {
					is_mmode
				} else {
					check_perm(
						cache.entries[entry as usize].cfg,
						access.is_write(),
						access.is_execute(),
					)
				};
			}
			let found = find_entry(cache, access.pa, access.size, first, is_mmode);
			cache.pages[slot].store(stamp, id, found.map_or(NO_ENTRY, |i| i as u8));
			return match found {
				Some(i) => check_perm(
					cache.entries[i].cfg,
					access.is_write(),
					access.is_execute(),
				),
				None => is_mmode,
			};
		}

		match find_entry(cache, access.pa, access.size, first, is_mmode) {
			Some(i) => check_perm(
				cache.entries[i].cfg,
				access.is_write(),
				access.is_execute(),
			),
			None => is_mmode,
		}
	})
}

//  主检查函数

/// 第 `n` 个 pmpaddr 的写入是否被锁定条目拒绝.
///
/// 条目 n 自身锁定, 或条目 n+1 锁定且匹配方式为 TOR 时, 该地址寄存器是
/// 已锁定范围的下界, 写入被忽略, 与 RISC-V 特权级规范 §3.7.1 一致.
pub(crate) fn pmpaddr_is_locked(cfg: *const u8, num: u8, n: usize) -> bool {
	if n >= num as usize {
		return false;
	}
	if unsafe { *cfg.add(n) } & PMP_L != 0 {
		return true;
	}
	let next = n + 1;
	if next >= num as usize {
		return false;
	}
	let next_cfg = unsafe { *cfg.add(next) };
	next_cfg & PMP_L != 0 && (next_cfg & PMP_A_MASK) == PMP_A_TOR
}

/// 判定一次物理内存访问是否通过 PMP 规则。
///
/// ``access`` 打包地址、宽度与方式, ``env`` 给出有效特权模式所需的上下文。
/// 返回 0 表示拒绝, 1 表示允许。
#[no_mangle]
pub extern "C" fn pmp_check(
	cfg_ptr: *const u8,
	addr_ptr: *const u64,
	num_entries: u8,
	access: *const PmpAccess,
	env: *const PmpEnv,
) -> u8 {
	if access.is_null() || env.is_null() {
		return 0;
	}
	// 安全前提: 两个指针由调用方保证在调用期间有效。
	let access = unsafe { *access };
	let env = unsafe { *env };
	pmp_check_direct(cfg_ptr, addr_ptr, num_entries, access, env)
}

/// 逐次解码条目的检查路径, 供缓存容量不足时退回。
fn pmp_check_direct(
	cfg_ptr: *const u8,
	addr_ptr: *const u64,
	num_entries: u8,
	access: PmpAccess,
	env: PmpEnv,
) -> u8 {
	let pa = access.pa;
	let size = access.size;
	let is_write = access.is_write();
	let is_execute = access.is_execute();
	let mode_val = env.mode;
	let mstatus_val = env.mstatus;
	let pmpsplit = env.pmpsplit;
	let mdid = env.mdid;

	// ---- 确定有效特权模式 ----
	// MPRV 不作用于取指; M 模式的数据访问在 MPRV=1 且 MPP 不为 M 时按 MPP 检查。
	let mut eff_mode = mode_val;
	if mode_val == _MODE_M && !is_execute {
		let mprv = (mstatus_val >> 17) & 1;
		if mprv != 0 {
			let mpp = (mstatus_val >> 11) & 0x3;
			// MPP 取 0 时为 U 模式, 1 为 S 模式, 其余则按 M 模式处理
			eff_mode = match mpp {
				0 => 0,
				1 => 1,
				_ => 3,
			};
		}
	}
	// 有效模式为 M 时只有锁定的条目参与检查, 未命中条目时放行
	let is_mmode = eff_mode == _MODE_M;

	// ---- 无条目时 M 模式放行, 其余拒绝 ----
	if num_entries == 0 {
		return is_mmode as u8;
	}

	let enclave_mode = mdid != HOST_MDID;
	if enclave_mode && pmpsplit > 0 && pmpsplit >= num_entries {
		return 0;
	}

	// 确保执行安全的前提: 指针由调用方提供, 在调用返回前保持有效。
	let cfg_slice =
		unsafe { core::slice::from_raw_parts(cfg_ptr, num_entries as usize) };
	let addr_slice =
		unsafe { core::slice::from_raw_parts(addr_ptr, num_entries as usize) };

	// ---- 按优先级匹配, 条目索引小者优先 ----
	for i in 0..num_entries as usize {
		if enclave_mode && pmpsplit > 0 && i < (pmpsplit as usize) {
			continue;
		}

		let cfg = cfg_slice[i];
		// M 模式只检查锁定条目
		if is_mmode && (cfg & PMP_L) == 0 {
			continue;
		}
		let a_type = cfg & PMP_A_MASK;
		if a_type == PMP_A_OFF {
			continue;
		}

		let addr_field = addr_slice[i];
		let (base, rsize) = match a_type {
			PMP_A_TOR => {
				let prev = if i > 0 { addr_slice[i - 1] } else { 0 };
				let lo = if i == 0 { 0 } else { prev << 2 };
				let hi = addr_field << 2;
				(lo, hi.wrapping_sub(lo))
			}
			PMP_A_NA4 => (addr_field << 2, 4),
			PMP_A_NAPOT => decode_napot(addr_field),
			_ => {
				continue;
			} // A 字段取值未知, 按 OFF 处理
		};

		if !addr_in_range(pa, size, base, rsize) {
			continue;
		}

		// 命中条目时按该条目的权限位判定
		return check_perm(cfg, is_write, is_execute) as u8;
	}

	// ---- 无条目命中时, M 模式放行, 其余拒绝 ----
	is_mmode as u8
}

/// 读取 PMP 配置或地址 CSR; 非 PMP CSR 返回 None.
pub(crate) fn pmp_csr_read(pmp: &PmpCtx, addr: u16) -> Option<(u64, u8)> {
	// RV64 上编号为奇数的 pmpcfg 寄存器非法.
	if (0x3A1..=0x3AF).contains(&addr) && (addr & 1) != 0 {
		return Some((0, CSR_ILL));
	}
	// 编号为偶数的 pmpcfg: 读取 8 个配置字节, 按小端序装入 u64.
	if (0x3A0..=0x3AE).contains(&addr) && (addr & 1) == 0 {
		let entry_base = ((addr - 0x3A0) / 2) * 8;
		if (entry_base as u8) >= pmp.num {
			return Some((0, CSR_OK));
		}
		let base = entry_base as usize;
		let n = ((pmp.num as usize) - base).min(8);
		let mut val: u64 = 0;
		for i in 0..n {
			let b = unsafe { *pmp.cfg.add(base + i) } as u64;
			val |= b << (i * 8);
		}
		return Some((val, CSR_OK));
	}
	// PMP 地址寄存器 0x3B0-0x3EF: 每个条目一个, 各 8 字节.
	if (0x3B0..=0x3EF).contains(&addr) {
		let n = (addr - 0x3B0) as usize;
		let val = if n < pmp.num as usize {
			unsafe { *pmp.addr.add(n) }
		} else {
			0
		};
		return Some((val, CSR_OK));
	}
	None
}

/// 写入 PMP 配置或地址 CSR; 非 PMP CSR 返回 None.
pub(crate) fn pmp_csr_write(pmp: &PmpCtx, addr: u16, val: u64) -> Option<u8> {
	// RV64 上编号为奇数的 pmpcfg 寄存器非法.
	if (0x3A1..=0x3AF).contains(&addr) && (addr & 1) != 0 {
		return Some(CSR_ILL);
	}
	// 编号为偶数的 pmpcfg 把 u64 拆成 8 个配置字节.
	if (0x3A0..=0x3AE).contains(&addr) && (addr & 1) == 0 {
		let entry_base = ((addr - 0x3A0) as usize / 2) * 8;
		if (entry_base as u8) >= pmp.num {
			bump_pmp_generation();
			return Some(CSR_OK);
		}
		// 仅写入 [entry_base, num) 内的条目.
		// num 小于 entry_base + 8 时截断, 避免越界写入破坏 cfg 的假设.
		let n = ((pmp.num as usize) - entry_base).min(8);
		// 组内任一条目的 L 置位时, 整组写入被忽略.
		let is_group_locked =
			(0..n).any(|i| unsafe { *pmp.cfg.add(entry_base + i) } & PMP_L != 0);
		if is_group_locked {
			bump_pmp_generation();
			return Some(CSR_OK);
		}
		for i in 0..n {
			let b = ((val >> (i * 8)) & 0xFF) as u8;
			unsafe {
				*pmp.cfg.add(entry_base + i) = b;
			}
		}
		bump_pmp_generation();
		return Some(CSR_OK);
	}
	// PMP 地址寄存器 0x3B0-0x3EF: 每个条目一个, 各 8 字节.
	if (0x3B0..=0x3EF).contains(&addr) {
		let n = (addr - 0x3B0) as usize;
		// 条目自身锁定, 或后一条目锁定且为 TOR 时, 地址写入被忽略.
		if n < pmp.num as usize && !pmpaddr_is_locked(pmp.cfg, pmp.num, n) {
			unsafe {
				*pmp.addr.add(n) = val;
			}
		}
		bump_pmp_generation();
		return Some(CSR_OK);
	}
	None
}

//! 跨 Python FFI 边界的 `#[repr(C)]` 状态结构体.

use core::fmt;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

include!("configs_gen.rs");

//  TLB 条目

/// 单个 TLB 条目, 占 40 字节, 8 字节对齐.
/// 布局由 FFI 锁定, 必须与 Python 侧 ``TlbEntry`` 的 ctypes 定义一致.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlbEntry {
	pub vpn: u64,
	pub ppn: u64,
	pub perm: u8,
	pub level: u8,
	pub valid: u8,
	pub mdid: u64,
	pub tlb_epoch: u32,
	pub dirty: u8,
	pub accessed: u8,
	/// 插入条目时取自 satp 的 ASID. 查找时 asid 与条目 asid 均非零且不相等即未命中;
	/// 条目 asid 为 0 时匹配任何地址空间.
	pub asid: u16,
}

impl TlbEntry {
	pub const fn empty() -> Self {
		TlbEntry {
			vpn: 0,
			ppn: 0,
			perm: 0,
			level: 0,
			valid: 0,
			mdid: 0,
			tlb_epoch: 0,
			dirty: 0,
			accessed: 0,
			asid: 0,
		}
	}
}

impl fmt::Debug for TlbEntry {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(
			f,
			"TlbEntry(vpn={:#x} ppn={:#x} perm={} level={} v={})",
			self.vpn, self.ppn, self.perm, self.level, self.valid
		)
	}
}

//  IMSIC 中断文件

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

/// 本 hart 声明的扩展标识.
///
/// 取值同时是扩展在登记表中的下标. 新增扩展只追加到表尾, 已发布的取值不再复用;
/// 删除扩展时保留其位置与位号.
pub enum IsaExt {
	I = 0,
	M = 1,
	A = 2,
	F = 3,
	D = 4,
	C = 5,
	B = 6,
	H = 7,
	V = 8,
	Zicsr = 9,
	Zifencei = 10,
	Zbb = 11,
	Zba = 12,
	Zbs = 13,
	Zfh = 14,
	Zihpm = 15,
	Zicntr = 16,
	Sstc = 17,
	Smaia = 18,
	Ssaia = 19,
	Smepmp = 20,
	Svadu = 21,
}

/// 登记的全部扩展数.
pub const ISA_EXT_COUNT: usize = IsaExt::Svadu as usize + 1;

/// 扩展能力的载荷组数上限, 每组 64 位.
pub const ISA_EXT_MAX_WORDS: usize = 4;

/// 扩展标识到 (组号, 位号) 的登记表, 下标为 `IsaExt` 的取值.
///
/// 组号与位号一经发布不再复用; 删除扩展时保留其位置.
pub const ISA_EXT_PLACEMENT: [(u8, u8); ISA_EXT_COUNT] = [
	(0, 0),  // I
	(0, 1),  // M
	(0, 2),  // A
	(0, 3),  // F
	(0, 4),  // D
	(0, 5),  // C
	(0, 6),  // B
	(0, 7),  // H
	(0, 8),  // V
	(0, 9),  // Zicsr
	(0, 10), // Zifencei
	(0, 11), // Zbb
	(0, 12), // Zba
	(0, 13), // Zbs
	(0, 14), // Zfh
	(0, 15), // Zihpm
	(0, 16), // Zicntr
	(0, 17), // Sstc
	(0, 18), // Smaia
	(0, 19), // Ssaia
	(0, 20), // Smepmp
	(0, 21), // Svadu
];

/// 本 hart 的扩展能力: 按 64 位分组的载荷与使用的组数.
///
/// `len` 为载荷中有效的组数; 组号不小于 `len` 的扩展一律视为未声明.
#[repr(C)]
pub struct IsaExtBits {
	pub words: [u64; ISA_EXT_MAX_WORDS],
	pub len: u32,
}

impl IsaExtBits {
	/// 按登记序号查询一位. 序号越界或组号超出 `len` 时返回假.
	#[inline]
	fn has_index(&self, index: usize) -> bool {
		let Some(&(word, bit)) = ISA_EXT_PLACEMENT.get(index) else {
			return false;
		};
		let word = word as usize;
		word < self.len as usize && (self.words[word] >> bit) & 1 != 0
	}

	/// 该扩展是否已声明.
	#[inline]
	pub fn has(&self, ext: IsaExt) -> bool {
		self.has_index(ext as usize)
	}

	#[cfg(test)]
	pub fn none() -> Self {
		IsaExtBits {
			words: [0; ISA_EXT_MAX_WORDS],
			len: 0,
		}
	}

	#[cfg(test)]
	pub fn all_enabled() -> Self {
		IsaExtBits {
			words: [u64::MAX; ISA_EXT_MAX_WORDS],
			len: ISA_EXT_MAX_WORDS as u32,
		}
	}

	#[cfg(test)]
	pub fn enable(&mut self, ext: IsaExt) {
		let (word, bit) = ISA_EXT_PLACEMENT[ext as usize];
		self.words[word as usize] |= 1 << bit;
		if self.len <= word as u32 {
			self.len = word as u32 + 1;
		}
	}
}

/// 查询扩展能力载荷中的一位, 供 Python 侧核对编组结果.
///
/// `index` 为扩展的登记序号; 越界时返回 0.
#[no_mangle]
pub extern "C" fn isa_ext_bits_has(bits: *const IsaExtBits, index: u32) -> u32 {
	if bits.is_null() {
		return 0;
	}
	u32::from(unsafe { &*bits }.has_index(index as usize))
}

//  每个 hart 的状态

#[repr(C)]
pub struct HartState {
	// ---- 通用寄存器 ----
	pub gprs: [u64; 32],

	// ---- 关键 CSR ----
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
	pub mie: u64,
	pub mip: AtomicU64,
	pub medeleg: u64,
	pub mideleg: u64,

	// ---- 程序计数器 ----
	pub pc: u64,

	// ---- 预留 LR/SC ----
	pub reservation_addr: u64,
	/// LR 读入的值, 作为 SC 判定是否写入的期望值.
	/// 若 SC 在比较时重新读取, 读到的总是当前值, 另一个 hart 的并发写入
	/// 不会使 SC 失败, 两个 hart 可同时进入同一临界区.
	pub reservation_value: u64,

	// ---- 单字节字段 ----
	pub reservation_valid: u8,
	pub mode: u8,
	pub mmu_mode: u8,
	pub waiting: u8,
	pub wfi_woken: u8,
	pub halted: u8,
	pub mdid: u64,
	pub pmpsplit: u8,
	pub _pad: [u8; 7],

	// TLB 条目
	pub itlb: [TlbEntry; TLB_ENTRIES],
	pub dtlb: [TlbEntry; TLB_ENTRIES],

	// 其余 CSR
	pub mscratch: u64,
	pub sscratch: u64,
	pub mhartid: u64,
	pub mcounteren: u64,
	pub scounteren: u64,

	// ---- Sstc 的 stimecmp ----
	pub stimecmp: u64,

	// 中断缓存
	pub _mmu_mode_pad: u64,

	// 每 hart 指令计数
	/// 该 hart 已执行完成的指令总数, 每轮加速执行结束后累加, 从不清零.
	/// 用于提供该 hart 的 ``minstret`` 与调试器显示.
	pub total_instrs: u64,

	// F/D 浮点 ----
	/// 32 个浮点寄存器, 保存原始位模式而非 f64, 以保留 sNaN 与 qNaN
	/// 的载荷以及单精度数的 NaN 语义.
	pub fprs: [u64; 32],
	/// 浮点控制状态寄存器: 位 [7:5] 为 frm, 位 [4:0] 为 fflags.
	pub fcsr: u32,
	pub _fpad: [u8; 4],

	// AIA IMSIC 寄存器文件, 每 hart 一个 M 文件与一个 S 文件
	pub imsic_m: ImsicFile,
	pub imsic_s: ImsicFile,

	pub stip_deadline: u64,
	pub mtip_deadline: u64,

	pub itlb_hits: u64,
	pub itlb_misses: u64,
	pub dtlb_hits: u64,
	pub dtlb_misses: u64,

	// 逐轮编组不重复写入, 引擎也不回写.
	pub isa_exts: IsaExtBits,

	// 位 9 的读出值是本字段与外部中断线的或. ``mip`` 的位 9 保存外部中断线的
	// 取值, 由 IMSIC、PLIC 与 ext_irq 的同步路径更新; 写入 mip 不改变该线.
	// 追加在末尾, 不移动上面各字段的偏移.
	pub software_seip: u8,
}

impl HartState {
	/// mip 的读出值: 硬件驱动的位与软件位 SEIP 的或.
	#[inline]
	pub fn mip_value(&self) -> u64 {
		self.mip.load(Ordering::Acquire) | (((self.software_seip as u64) & 1) << 9)
	}
}

//  常量

#[allow(dead_code)]
pub mod exit_reason {
	pub const NORMAL: u8 = 0;
	pub const TRAP: u8 = 1;
	pub const MMIO: u8 = 2;
	pub const ECALL: u8 = 3;
	pub const EBREAK: u8 = 4;
	pub const WFI_WAIT: u8 = 5;
	/// 取指的目标物理地址不属于主存, 引擎只从主存读取指令字节, 故本轮退出.
	/// 由 Python 取指: 目标属于设备 MMIO 时读取设备的寄存器, 属于未定义物理地址范围时投递访问故障.
	pub const NOT_MAINRAM: u8 = 6;
	pub const BREAKPOINT: u8 = 7;
	pub const TIMEOUT: u8 = 8;
}

#[allow(dead_code)]
pub mod riscv_mode {
	pub const U: u8 = 0;
	pub const S: u8 = 1;
	pub const H: u8 = 2;
	pub const M: u8 = 3;
	pub const D: u8 = 8;
}

//  测试

#[cfg(test)]
mod tests {
	use super::*;
	use crate::ffi::InstrToBeExec;
	use core::mem::offset_of;
	use std::mem::{align_of, size_of};

	#[test]
	fn tlb_entry_size() {
		assert_eq!(size_of::<TlbEntry>(), 40);
		assert_eq!(align_of::<TlbEntry>(), 8);
	}

	#[test]
	fn hart_state_alignment() {
		assert_eq!(align_of::<HartState>(), 8);
	}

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

	/// 扩展能力的载荷与组数必须与 Python 侧 ctypes 定义逐一对应; 两侧的
	/// 组数、载荷宽度与位序任一不符, 引擎读到的开关就会落到其他扩展上.
	#[test]
	fn isa_ext_bits_layout() {
		assert_eq!(size_of::<IsaExtBits>(), 40);
		assert_eq!(align_of::<IsaExtBits>(), 8);
		assert_eq!(offset_of!(IsaExtBits, words), 0);
		assert_eq!(offset_of!(IsaExtBits, len), 32);
	}

	/// 登记表的组号与位号不得重复, 且必须落在载荷容量之内.
	#[test]
	fn isa_ext_placement_is_valid() {
		let mut seen = [false; ISA_EXT_MAX_WORDS * 64];
		for (word, bit) in ISA_EXT_PLACEMENT {
			let index = word as usize * 64 + bit as usize;
			assert!(index < seen.len(), "placement {word}:{bit} out of capacity");
			assert!(!seen[index], "placement {word}:{bit} duplicated");
			seen[index] = true;
		}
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
		let mut hs = HartState {
			gprs: [0u64; 32],
			mstatus: 0,
			mtvec: 0,
			stvec: 0,
			mepc: 0,
			sepc: 0,
			mcause: 0,
			scause: 0,
			mtval: 0,
			stval: 0,
			satp: 0,
			mie: 0,
			mip: AtomicU64::new(0),
			medeleg: 0,
			mideleg: 0,
			pc: 0,
			reservation_addr: 0,
			reservation_value: 0,
			reservation_valid: 0,
			mode: riscv_mode::M,
			mmu_mode: 0,
			waiting: 0,
			wfi_woken: 0,
			halted: 0,
			mdid: 0,
			pmpsplit: 0,
			_pad: [0; 7],
			itlb: [TlbEntry::empty(); TLB_ENTRIES],
			dtlb: [TlbEntry::empty(); TLB_ENTRIES],
			mscratch: 0,
			sscratch: 0,
			mhartid: 0,
			mcounteren: 0,
			scounteren: 0,
			stimecmp: 0,
			_mmu_mode_pad: 0,
			total_instrs: 0,
			fprs: [0u64; 32],
			fcsr: 0,
			_fpad: [0; 4],
			imsic_m: ImsicFile::empty(),
			imsic_s: ImsicFile::empty(),
			stip_deadline: 0,
			mtip_deadline: 0,
			itlb_hits: 0,
			itlb_misses: 0,
			dtlb_hits: 0,
			dtlb_misses: 0,
			isa_exts: IsaExtBits::none(),
			software_seip: 0,
		};
		if crate::CFG_AIA {
			// AIA 使能时标记 IMSIC 状态可用,
			// 使 sync_imsic() 与 imsic_topei_peek()
			// 能读到 eip 与 eie 状态.
			hs.imsic_m.present = 1;
			hs.imsic_s.present = 1;
		}
		assert_eq!(hs.gprs[0], 0);
		assert_eq!(hs.mode, riscv_mode::M);
	}
}

#[inline]
pub(crate) fn read_gpr(state: &HartState, rs: u8) -> u64 {
	if rs == 0 {
		0
	} else {
		state.gprs[rs as usize]
	}
}

#[inline]
pub(crate) fn write_gpr(state: &mut HartState, rd: u8, val: u64) {
	if rd != 0 {
		state.gprs[rd as usize] = val;
	}
}

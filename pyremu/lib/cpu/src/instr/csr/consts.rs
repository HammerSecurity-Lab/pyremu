//! CSR 地址、字段掩码与返回码.

use crate::consts::CPU_FREQ_HZ;
use crate::interrupt::clock::NS_PER_INSTR;

//  CSR 地址常量

// 机器级
pub const MSTATUS: u16 = 0x300;
pub const MISA: u16 = 0x301;
pub const MEDELEG: u16 = 0x302;
pub const MIDELEG: u16 = 0x303;
pub const MIE: u16 = 0x304;
pub const MTVEC: u16 = 0x305;
pub const MCOUNTEREN: u16 = 0x306;
pub const MSCRATCH: u16 = 0x340;
pub const MEPC: u16 = 0x341;
pub const MCAUSE: u16 = 0x342;
pub const MTVAL: u16 = 0x343;
pub const MIP: u16 = 0x344;

// 机器信息
pub const MVENDORID: u16 = 0xF11;
pub const MARCHID: u16 = 0xF12;
pub const MIMPID: u16 = 0xF13;
pub const MHARTID: u16 = 0xF14;

// S 模式
pub const SSTATUS: u16 = 0x100;
pub const SIE: u16 = 0x104;
pub const STVEC: u16 = 0x105;
pub const SCOUNTEREN: u16 = 0x106;
pub const SSCRATCH: u16 = 0x140;
pub const SEPC: u16 = 0x141;
pub const SCAUSE: u16 = 0x142;
pub const STVAL: u16 = 0x143;
pub const SIP: u16 = 0x144;
pub const SATP: u16 = 0x180; // 地址翻译与保护
pub const STIMECMP: u16 = 0x14D;

// AIA 的 IMSIC CSR
pub const MISELECT: u16 = 0x350;
pub const MIREG: u16 = 0x351;
pub const SISELECT: u16 = 0x150;
pub const SIREG: u16 = 0x151;
pub const MTOPEI: u16 = 0x35C;
pub const STOPEI: u16 = 0x15C;

// 用户级浮点 CSR, 由 F/D 扩展提供
pub const FFLAGS: u16 = 0x001;
pub const FRM: u16 = 0x002;
pub const FCSR: u16 = 0x003;

// 机器级计数器
pub const MCYCLE: u16 = 0xB00;
pub const MINSTRET: u16 = 0xB02;
pub const MCYCLEH: u16 = 0xB80;
pub const MINSTRETH: u16 = 0xB82;

// 用户级计数器
pub const CYCLE: u16 = 0xC00;
pub const TIME: u16 = 0xC01;
pub const INSTRET: u16 = 0xC02;
pub const CYCLEH: u16 = 0xC80;
pub const TIMEH: u16 = 0xC81;
pub const INSTRETH: u16 = 0xC82;

/// 每条已执行完成的指令对应的时钟周期数.
///
/// 时钟周期数由指令计数与 NS_PER_INSTR, CPU_FREQ_HZ 两个生成常量换算:
///
///     cycles = instrs * NS_PER_INSTR * CPU_FREQ_HZ / 1e9
pub const CYCLES_PER_INSTR: u64 = NS_PER_INSTR * CPU_FREQ_HZ / 1_000_000_000;

pub(crate) const MSTATUS_SIE: u64 = 1 << 1; // S 模式中断使能
pub(crate) const MSTATUS_SPIE: u64 = 1 << 5; // S 模式中断的先前使能值
pub(crate) const MSTATUS_UBE: u64 = 1 << 6; // 用户级大端模式
pub(crate) const MSTATUS_SPP: u64 = 1 << 8; // 陷入 S 模式前的特权级
pub(crate) const MSTATUS_VS: u64 = 0b11 << 9; // 向量状态, 由 H 扩展使用
pub(crate) const MSTATUS_FS: u64 = 0b11 << 13; // 浮点单元状态
pub(crate) const MSTATUS_XS: u64 = 0b11 << 15; // 用户扩展状态
pub(crate) const MSTATUS_MPRV: u64 = 1 << 17; // 修改访存特权级
pub(crate) const MSTATUS_SUM: u64 = 1 << 18; // 允许 S 模式访问用户级内存
pub(crate) const MSTATUS_MXR: u64 = 1 << 19; // 把可执行页读作可读
pub(crate) const MSTATUS_UXL: u64 = 0b11 << 32; // 用户级 XLEN 字段, RV64 上只读
pub(crate) const MSTATUS_UXL_64: u64 = 0b10 << 32; // mstatus.UXL 的读出值
pub(crate) const MSTATUS_SD: u64 = 1 << 63; // 状态为脏, 由 FS、VS、XS 是否为 3 算出

// sstatus 是 mstatus 的受限视图, 见 RISC-V 特权规范 4.1.1 节.
// 读取 sstatus 只返回当前 S 模式程序可访问的那部分 mstatus 位; MPRV 不在其中,
// UXL 与 SD 为只读派生位.
pub(crate) const SSTATUS_READ_MASK: u64 = MSTATUS_SIE
	| MSTATUS_SPIE
	| MSTATUS_UBE
	| MSTATUS_SPP
	| MSTATUS_VS
	| MSTATUS_FS
	| MSTATUS_XS
	| MSTATUS_SUM
	| MSTATUS_MXR
	| MSTATUS_UXL
	| MSTATUS_SD;

// 写入 sstatus 只更新可写的那部分位, VS、UXL 与 SD 为只读
pub(crate) const SSTATUS_WRITE_MASK: u64 =
	SSTATUS_READ_MASK & !(MSTATUS_VS | MSTATUS_UXL | MSTATUS_SD);

/// 返回状态: 0 为成功, 处理函数返回前进 4 字节; 1 为 IllInstr 陷态;
/// 2 为退出到 Python, 对未知 CSR 的读取或写入需要 Python 侧处理.
pub const CSR_OK: u8 = 0;
pub const CSR_ILL: u8 = 1;
pub const CSR_EXIT: u8 = 2;

/// 处理函数返回该值表示请求退出到 Python.
pub const EXIT_SENTINEL: u64 = u64::MAX;

//! 跨模块共用的语义常量与配置常量.
//!
//! 只收录被两个以上模块引用的语义常量; 单个模块内部使用的位掩码与偏移量
//! 留在该模块内. 构建期注入的常量见 ``configs_gen.rs``, 一并在此包含;
//! 退出原因与特权级编号以子模块形式给出.

include!("configs_gen.rs");

/// 表示宿主上下文ID
pub const HOST_MDID: u64 = 0;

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

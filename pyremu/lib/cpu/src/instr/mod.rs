//! 指令执行: 取指解码、扩展判定、分派与本机实现的运算.

pub mod alu;
pub mod atom_instr;
pub mod check_ext_isa;
pub mod decode;
pub mod exec;
pub mod fetch;
pub mod fpu;
pub mod handlers;
pub mod op_dispatcher;

use crate::mem::pmp::PmpCtx;
use crate::mem::translate::WalkCtx;
use crate::peripheral::bus::BusCtx;
use crate::shared::ModuleState;

/// 一条指令所需的执行上下文.
///
/// 访存、原子、系统与压缩指令只额外接收本结构; 纯计算指令仍为
/// ``(state, f, instr)``.
pub(crate) struct ExecCtx<'a> {
	pub walk: &'a WalkCtx,
	pub pmp: &'a PmpCtx,
	pub bus: &'a BusCtx<'a>,
	pub module: &'a ModuleState,
	pub hart_id: u8,
}

/// 单条指令执行完毕后由工作线程采取的下一步动作.
pub(crate) enum Step {
	/// 进入下一个流水线阶段.
	Next,
	/// 回到主循环开头.
	Continue,
	/// 立即退出工作函数.
	Exit,
}

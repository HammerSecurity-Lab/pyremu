//! 指令执行: 取指解码、扩展判定、分派与本机实现的运算.

pub mod alu;
pub mod atom_instr;
pub mod check_ext_isa;
pub mod csr;
pub mod decode;
pub mod exec;
pub mod fetch;
pub mod fpu;
pub mod handlers;
pub mod isa_ext;
pub mod op_dispatcher;

use std::sync::atomic::AtomicU64;

use crate::ffi::FfiExtIrqCtx;
#[cfg(feature = "trace")]
use crate::hook::ExecHooks;
use crate::interrupt::IrqCtx;
use crate::mem::pmp::PmpCtx;
use crate::mem::translate::WalkCtx;
use crate::peripheral::bus::BusCtx;
use crate::peripheral::DevCtx;
use crate::smp::{ModuleState, SharedDevCtx, SharedMemCtx, SharedPmpCtx};

/// 一个 hart 工作线程持有的执行上下文.
pub(crate) struct WorkerContexts<'a> {
	pub(crate) pmp: PmpCtx,
	pub(crate) bus: BusCtx<'a>,
	pub(crate) walk: WalkCtx,
}

impl<'a> WorkerContexts<'a> {
	/// 由可跨线程传递的 FFI 包装结构构造执行上下文.
	pub(crate) fn new(
		mem: SharedMemCtx,
		pmp: SharedPmpCtx,
		dev: SharedDevCtx,
		irq: &'a IrqCtx,
		module: &ModuleState,
		ext_irq: *mut FfiExtIrqCtx,
	) -> Self {
		let pmp = PmpCtx {
			cfg: pmp.cfg,
			addr: pmp.addr,
			num: pmp.num,
		};
		let mut bus = BusCtx::new(
			DevCtx {
				addrs: dev.addrs,
				num: dev.addrs_num,
			},
			irq,
			&dev,
		);
		bus.set_ext_irq(ext_irq);
		let walk = WalkCtx {
			ram: mem.ram,
			ram_size: mem.ram_size,
			ram_base: mem.ram_base,
			shadow_base: mem.shadow_base,
			shadow_size: mem.shadow_size,
			tlb_flush_cnt: &module.tlb_flush_cnt as *const AtomicU64,
			lr_reserved: mem.lr_reserved,
			harts_num: module.wfi_flags.len() as u32,
		};
		Self { pmp, bus, walk }
	}
}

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
	#[cfg(feature = "trace")]
	pub hooks: Option<&'a ExecHooks>,
}

/// 单条指令执行完毕后由工作线程采取的下一步动作.
pub(crate) enum Step {
	/// 回到主循环开头.
	Continue,
	/// 立即退出工作函数.
	Exit,
}

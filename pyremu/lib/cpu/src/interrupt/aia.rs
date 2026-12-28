//! AIA 顶层中断寄存器 (MTOPI 与 STOPI) 的计算.

use crate::consts::CFG_AIA;
use crate::instr::csr::{
	CsrContext, CSR_ILL, CSR_OK, MIREG, MISELECT, MTOPEI, SIREG, SISELECT, STOPEI,
};
use crate::state::HartState;
use std::sync::atomic::Ordering;

use super::imsic::{
	imsic_reg_read, imsic_reg_write, imsic_topei_claim_iid, imsic_topei_peek,
	sync_imsic_one, IID_M_IPI, IID_S_IPI,
};

/// 计算 AIA 路径的 MTOPI 值.
///
/// 返回 ``(value, 0)``, value 为 ``(IID << 16) | priority`` 或 0. 优先级依次为 MEI、
/// MSI、MTI, 对应 IID 11、3、7. 外部中断取自 IMSIC M 文件的 ``imsic_topei_peek``,
/// 不使用 ``mip.MEIP``, 该位要到下一条指令边界执行 ``sync_imsic`` 才更新. 返回
/// IID 3 时清除 ``mip.MSIP``, 使下一次读取 MTOPI 得不到同一 IPI.
pub(crate) fn compute_mtopi(state: &mut HartState, _mtime: u64) -> (u64, u8) {
	let mip_mie = state.mip_value() & state.mie;

	// 1. IMSIC M 文件有挂起的中断时返回 IID=11, 即 MEI; 此处不区分 IPI 与外部中断,
	//    具体原因码在读取 MTOPEI 时给出.
	let (raw, _) = imsic_topei_peek(&state.imsic.m);
	if raw != 0 {
		// IPI 与外部中断在此都返回 IID=11, 即 MEI.
		let prio = raw & 0xFF;
		return ((11u64 << 16) | prio, 0);
	}
	// 2. MSIP 对应 IID=3, 即 IRQ_M_SOFT.
	if (mip_mie & (1 << 3)) != 0 {
		let val = 3u64 << 16 | 1;
		// 读取 MTOPI 返回 IID=3 即认为该 IPI 已得到响应, 随即清除 mip.MSIP;
		// 不清除时下一次读取 MTOPI 仍返回同一 IPI.
		state.mip.fetch_and(!(1 << 3), Ordering::AcqRel);
		return (val, 0);
	}
	// 3. MTIP 对应 IID=7, 即 IRQ_M_TIMER.
	if (mip_mie & (1 << 7)) != 0 {
		let val = 7u64 << 16 | 1;
		return (val, 0);
	}
	(0, 0)
}

/// 计算 AIA 路径的 STOPI 值.
///
/// 返回 ``(value, 0)``, value 为 ``(IID << 16) | priority`` 或 0. 优先级依次为 SEI、
/// SSI、STI, 对应 IID 9、1、5. 外部中断取自 IMSIC S 文件的 ``imsic_topei_peek``.
pub(crate) fn compute_stopi(state: &mut HartState, mtime: u64) -> (u64, u8) {
	let mip_mie = state.mip_value() & state.mie;

	// 1. IMSIC S 文件有挂起的中断时返回 IID=9, 即 SEI; 此处不区分 IPI 与外部中断,
	//    具体原因码在读取 STOPEI 时给出.
	let (raw, _) = imsic_topei_peek(&state.imsic.s);
	if raw != 0 {
		// IPI 与外部中断在此都返回 IID=9, 即 SEI.
		let prio = raw & 0xFF;
		return ((9u64 << 16) | prio, 0);
	}
	// 2. SSIP 对应 IID=1, 即 IRQ_S_SOFT.
	if (mip_mie & (1 << 1)) != 0 {
		let val = 1u64 << 16 | 1;
		// 读取 STOPI 返回 IID=1 即认为该 IPI 已得到响应, 随即清除 mip.SSIP;
		// 不清除时下一次读取 STOPI 仍返回同一 IPI. 该位也可由 sip 写入置位.
		state.mip.fetch_and(!(1 << 1), Ordering::AcqRel);
		return (val, 0);
	}
	// 3. STIP 对应 IID=5, 即 IRQ_S_TIMER.
	//
	// 1. stimecmp 为 0 表示本 hart 未使用 sstc 定时器, 例如设备树未声明 sstc 时固件
	//    以 mtimecmp 承担 S 模式定时器并经 ``csrw mip`` 置位 mip.STIP, 挂起状态取该位.
	// 2. stimecmp 不为 0 时挂起状态只取共享 mtime 与 stimecmp 的比较结果. 该条件与
	//    ``sync_mtip`` 置位 mip.STIP 的条件一致; 按本 hart 的指令计数换算的 deadline
	//    在全部 hart 停止等待、共享 mtime 按宿主时间推进之后落后于 mtime, 不能用于
	//    判定挂起状态, 否则陷态投递后 TOPI 报告 0, 陷态处理函数不排空该中断.
	// 3. 陷态处理函数清除 mip.STIP, 并在 stimecmp 不晚于当前 mtime 时把它上调为
	//    当前 mtime 加 4, 因此再次读取 STOPI 得到 0.
	let sti_pending = if state.timer.stimecmp == 0 {
		(state.mip.load(Ordering::Acquire) & (1 << 5)) != 0
	} else {
		mtime >= state.timer.stimecmp
	};
	if (state.mie & (1 << 5)) != 0 && sti_pending {
		let val = 5u64 << 16 | 1;
		return (val, 0);
	}
	(0, 0)
}

/// 处理 AIA 相关的 CSR 读取; 非 AIA CSR 返回 None.
pub(crate) fn aia_csr_read(ctx: &mut CsrContext, addr: u16) -> Option<(u64, u8)> {
	match addr {
		MISELECT => Some(if CFG_AIA {
			(ctx.state.imsic.m.select as u64, CSR_OK)
		} else {
			(0, CSR_ILL)
		}),
		MIREG => Some(if CFG_AIA {
			imsic_reg_read(&ctx.state.imsic.m, ctx.state.imsic.m.select)
		} else {
			(0, CSR_ILL)
		}),
		SISELECT => Some(if CFG_AIA {
			(ctx.state.imsic.s.select as u64, CSR_OK)
		} else {
			(0, CSR_ILL)
		}),
		SIREG => Some(if CFG_AIA {
			imsic_reg_read(&ctx.state.imsic.s, ctx.state.imsic.s.select)
		} else {
			(0, CSR_ILL)
		}),
		MTOPEI => Some({
			if !CFG_AIA {
				return Some((0, CSR_ILL));
			}
			// mtopei 读取 IMSIC M 文件中优先级最高的外部中断并得到响应其 eip 位.
			// 按 AIA 规范, 该 CSR 只看到 IMSIC M 文件中的中断: 外部中断的
			// IID 不小于 6, 软件中断经 seteipnum 路由时 IID 为 1 或 3.
			// CLINT 的 MSIP 与 MTIP 不在此可见, 分发器读取 0xFB0 的 mtopi
			// 取得合并视图.
			let (raw, _) = imsic_topei_peek(&ctx.state.imsic.m);
			if raw != 0 {
				let iid = (raw >> 16) as u32;
				imsic_topei_claim_iid(&mut ctx.state.imsic.m, iid);
				sync_imsic_one(ctx.state, true);
			}
			(raw, CSR_OK)
		}),
		STOPEI => Some({
			if !CFG_AIA {
				return Some((0, CSR_ILL));
			}
			// stopei 是 mtopei 的 S 模式对应: 只涉及 IMSIC S 文件,
			// 包含外部中断与 IPI, 不含经 0xDB0 的 stopi 分发的
			// 传统 SSIP 与 STIP.
			let (raw, _) = imsic_topei_peek(&ctx.state.imsic.s);
			if raw != 0 {
				let iid = (raw >> 16) as u32;
				imsic_topei_claim_iid(&mut ctx.state.imsic.s, iid);
				sync_imsic_one(ctx.state, false);
			}
			(raw, CSR_OK)
		}),
		0xFB0 /* mtopi */ => Some(if CFG_AIA {
			compute_mtopi(ctx.state, ctx.mtime())
		} else {
			(0, CSR_ILL)
		}),
		0xDB0 /* stopi */ => Some(if CFG_AIA {
			compute_stopi(ctx.state, ctx.mtime())
		} else {
			(0, CSR_ILL)
		}),
		// 其余 AIA CSR, 如 mvien 与 mvip.
		0x308 /* mvien */ | 0x309 /* mvip */ => Some((0, CSR_OK)),
		_ => None,
	}
}

/// 处理 AIA 相关的 CSR 写入; 非 AIA CSR 返回 None.
pub(crate) fn aia_csr_write(
	ctx: &mut CsrContext,
	addr: u16,
	val: u64,
) -> Option<u8> {
	match addr {
		MISELECT => Some(if CFG_AIA {
			ctx.state.imsic.m.select = val as u32;
			CSR_OK
		} else {
			CSR_ILL
		}),
		MIREG => Some(if CFG_AIA {
			let select = ctx.state.imsic.m.select;
			let rc = imsic_reg_write(&mut ctx.state.imsic.m, select, val);
			// MIREG 的写入可能改动 eip, eie, eidelivery 与 eithreshold,
			// 需要据此更新 MEIP 与 SEIP; 否则下一次 check_pending_interrupts
			// 会读到过时的 mip.
			sync_imsic_one(ctx.state, true);
			rc
		} else {
			CSR_ILL
		}),
		SISELECT => Some(if CFG_AIA {
			ctx.state.imsic.s.select = val as u32;
			CSR_OK
		} else {
			CSR_ILL
		}),
		SIREG => Some(if CFG_AIA {
			let select = ctx.state.imsic.s.select;
			let rc = imsic_reg_write(&mut ctx.state.imsic.s, select, val);
			sync_imsic_one(ctx.state, false);
			rc
		} else {
			CSR_ILL
		}),
		MTOPEI | STOPEI => Some({
			if !CFG_AIA {
				return Some(CSR_ILL);
			}
			// 按 RISC-V AIA 规范, 写入 mtopei 或 stopei 会得到响应写入值中编码的 IID.
			let iid = ((val >> 16) & 0x7FF) as u32;
			if iid == 0 {
				return Some(CSR_OK);
			}
			let file = if addr == MTOPEI {
				&mut ctx.state.imsic.m
			} else {
				&mut ctx.state.imsic.s
			};
			imsic_topei_claim_iid(file, iid);
			sync_imsic_one(ctx.state, addr == MTOPEI);
			// IPI 的 IID 还需清除 MSIP 或 SSIP.
			if addr == MTOPEI && iid == IID_M_IPI {
				ctx.state.mip.fetch_and(!(1 << 3), Ordering::AcqRel);
			} else if addr == STOPEI && iid == IID_S_IPI {
				ctx.state.mip.fetch_and(!(1 << 1), Ordering::AcqRel);
			}
			CSR_OK
		}),
		0xFB0 /* mtopi */ => Some({
			if !CFG_AIA {
				return Some(CSR_ILL);
			}
			let iid = ((val >> 16) & 0x7FF) as u32;
			if iid == 0 {
				return Some(CSR_OK);
			} else if iid == IID_M_IPI {
				// 机器级 IPI, 即 MSIP: 得到响应 IMSIC M 文件的 eip 并清除 MSIP.
				imsic_topei_claim_iid(&mut ctx.state.imsic.m, iid);
				sync_imsic_one(ctx.state, true);
				ctx.state.mip.fetch_and(!(1 << 3), Ordering::AcqRel);
			} else if iid == 7 {
				// IRQ_M_TIMER, 即 MTIP: 清除 mip 中对应位.
				// 仅当 mtimecmp 仍已到期时才推进, 固件侧 sbi_timer_process()
				// 可能已经设定了更远的期限; 无条件 bump_mtimecmp(4)
				// 会覆盖该期限, 使 MTIP 每 4 条指令再次触发,
				// 反复进入机器级陷态处理函数中.
				ctx.state.mip.fetch_and(!(1 << 7), Ordering::AcqRel);
				let cur = ctx.mtime();
				let cmp = unsafe {
					&*ctx.irq.timer.mtimecmp.add(ctx.extern_hart_id as usize)
				}
				.load(Ordering::Acquire);
				if cmp <= cur {
					ctx.bump_mtimecmp(4);
				}
			} else if iid == 11 {
				// IID 为 11 表示 MEI, 即机器级外部中断的主标识.
				// 此处不执行任何操作: 外部中断只能经 MTOPEI 得到响应,
				// 否则 ``csrr mtopi`` 的读改写会提前清除最高的 eip,
				// 使 OpenSBI 的 csr_swap(MTOPEI) 读到空值.
			} else {
				// IMSIC 次要 IID: 得到响应对应的 eip 位并同步 MEIP.
				imsic_topei_claim_iid(&mut ctx.state.imsic.m, iid);
				sync_imsic_one(ctx.state, true);
			}
			CSR_OK
		}),
		0xDB0 /* stopi */ => Some({
			if !CFG_AIA {
				return Some(CSR_ILL);
			}
			let iid = ((val >> 16) & 0x7FF) as u32;
			if iid == 0 {
				return Some(CSR_OK);
			} else if iid == IID_S_IPI {
				// S 模式 IPI, 即 SSIP: 得到响应 IMSIC S 文件的 eip 并清除 SSIP.
				imsic_topei_claim_iid(&mut ctx.state.imsic.s, iid);
				sync_imsic_one(ctx.state, false);
				ctx.state.mip.fetch_and(!(1 << 1), Ordering::AcqRel);
			} else if iid == 5 {
				// IRQ_S_TIMER, 即 STIP: 清除 mip.STIP. stimecmp 不为 0 且已到期时
				// 更新为当前 mtime 加 4, 使该中断不会立即再次触发. stimecmp 为 0 表示
				// 本 hart 未使用 sstc 定时器, 该位由 M 模式软件经 mip 写入维护.
				ctx.state.mip.fetch_and(!(1 << 5), Ordering::AcqRel);
				let now = ctx.mtime();
				if ctx.state.timer.stimecmp > 0 && ctx.state.timer.stimecmp <= now {
					ctx.state.timer.stimecmp = now + 4;
					// 推进 stimecmp; 若不设定, sync_mtip 的活跃分支
					// 退化为共享 mtime 的比较, 会被其它活跃 hart 的进度提前置位.
					crate::interrupt::clint::write_stimecmp(
						ctx.state,
						now,
						ctx.state.timer.stimecmp,
						ctx.irq.timer.timebase_hz,
					);
				}
			} else if iid == 9 {
				// IID 为 9 表示 SEI, 即 S 模式外部中断的主标识.
				// 回写原值不执行任何操作: 外部中断只能通过 STOPEI 得到响应.
				// 若在此处提前得到响应最高的 eip, 内核 imsic_handle_irq 的
				// csr_swap(STOPEI) 将读到空值, IPI 握手无法完成.
			} else {
				// IMSIC 次要 IID: 得到响应对应的 eip 位并同步 SEIP.
				imsic_topei_claim_iid(&mut ctx.state.imsic.s, iid);
				sync_imsic_one(ctx.state, false);
			}
			CSR_OK
		}),
		// 其余 AIA CSR 不涉及 IMSIC, 写入被忽略.
		0x308 /* mvien */ | 0x309 /* mvip */ => Some(CSR_OK),
		_ => None,
	}
}

/// 处理 CSR 指令对 MTOPEI 与 STOPEI 的特殊写入; 非这两个 CSR 时返回 None.
pub(crate) fn handle_topei_write(
	ctx: &mut CsrContext,
	csr_addr: u16,
	old_val: u64,
	rd: u8,
) -> Option<u64> {
	if csr_addr != MTOPEI && csr_addr != STOPEI {
		return None;
	}
	// mtopei 与 stopei 得到响应读取时查到的 IID, 而不是当前最高优先级的 IID.
	// 接收方 A 查看与得到响应之间, 发送方 B 可能置位新的 eip; 若按最高优先级
	// 重新扫描, 会得到响应 B 的中断而丢失 A 的确认.
	let is_mfile = csr_addr == MTOPEI;
	let file = if is_mfile {
		&mut ctx.state.imsic.m
	} else {
		&mut ctx.state.imsic.s
	};
	let iid = (old_val >> 16) as u32;
	imsic_topei_claim_iid(file, iid);
	// 软件中断还需清除对应的 mip 位: M 文件的 IID 为 3 时清除 MSIP,
	// S 文件的 IID 为 1 时清除 SSIP. 纯 AIA 模式下这些位为 0,
	// IPI 经 MEIP 与 SEIP 路由; CLINT 与 IMSIC 混用时需要显式清除.
	if is_mfile && iid == 3 {
		ctx.state.mip.fetch_and(!(1 << 3), Ordering::AcqRel); // MSIP
	} else if !is_mfile && iid == 1 {
		ctx.state.mip.fetch_and(!(1 << 1), Ordering::AcqRel); // SSIP
	}
	// 定时器中断的 IID 为 5 与 7; 它们经 mtopi 与 stopi 路径得到响应,
	// 不经过 IMSIC. 若内核以定时器 IID 写入 STOPEI 或 MTOPEI,
	// 则清除对应的 mip 位并推进比较寄存器, 使中断不会立即再次触发.
	if !is_mfile && iid == 5 {
		ctx.state.mip.fetch_and(!(1 << 5), Ordering::AcqRel);
		if ctx.state.timer.stimecmp > 0 && ctx.state.timer.stimecmp <= ctx.mtime() {
			ctx.state.timer.stimecmp = ctx.mtime() + 4;
		}
	}
	if is_mfile && iid == 7 {
		ctx.state.mip.fetch_and(!(1 << 7), Ordering::AcqRel);
		// 仅当 mtimecmp 仍已到期时才推进, 避免覆盖 sbi_timer_process()
		// 已经设定的未来期限.
		let cur = ctx.mtime();
		let cmp =
			unsafe { &*ctx.irq.timer.mtimecmp.add(ctx.extern_hart_id as usize) }
				.load(Ordering::Acquire);
		if cmp <= cur {
			ctx.bump_mtimecmp(4);
		}
	}
	// 得到响应后重新同步该 IMSIC 文件, 更新 mip 中的 MEIP 与 SEIP;
	// 否则下一次 check_pending_interrupts 会读到过时的位并产生多余的陷态.
	sync_imsic_one(ctx.state, is_mfile);
	if rd != 0 {
		ctx.state.write_gpr(rd, old_val);
	}
	Some(4)
}

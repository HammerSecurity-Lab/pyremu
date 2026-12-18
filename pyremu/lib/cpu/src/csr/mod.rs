//! 对 CSR 寄存器组的读取与写入.
//!
//! 在 ``HartState`` 中存在定义的 CSR 可直接由本模块处理. 而未知的 CSR 与写入
//! 需退出到 Python, 交由 ``registers.py`` 处理.

mod consts;
mod context;

pub use self::consts::*;
pub use self::context::CsrContext;

use std::sync::atomic::Ordering;

use crate::consts::exit_reason;
use crate::consts::riscv_mode;
use crate::consts::CFG_AIA;
use crate::ffi::InstrToBeExec;
use crate::instr::isa_ext::{IsaExt, IsaExtBits};
use crate::interrupt::clint::write_stimecmp;
use crate::interrupt::{
	compute_mtopi, compute_stopi, imsic_reg_read, imsic_reg_write,
	imsic_topei_claim_iid, imsic_topei_peek, sync_imsic_one, IID_M_IPI, IID_S_IPI,
};
use crate::mem::pmp::{bump_pmp_generation, pmpaddr_is_locked, PMP_L};
use crate::state::{read_gpr, write_gpr, HartState};
use crate::trap::deliver_illegal_instruction;

/// 按 FS、VS、XS 三个字段是否为 3 算出 SD 位.
fn derive_sd(mstatus: u64) -> u64 {
	let is_dirty = (mstatus & MSTATUS_FS) == MSTATUS_FS
		|| (mstatus & MSTATUS_VS) == MSTATUS_VS
		|| (mstatus & MSTATUS_XS) == MSTATUS_XS;
	if is_dirty {
		MSTATUS_SD
	} else {
		0
	}
}

/// mstatus 的读出值: SD 由 FS、VS、XS 算出, UXL 在 RV64 上恒为 2.
fn mstatus_view(mstatus: u64) -> u64 {
	(mstatus & !MSTATUS_SD) | MSTATUS_UXL_64 | derive_sd(mstatus)
}

/// 本 hart 的 `mcycle` 值, 由该 hart 已执行完成的指令数换算得出.
///
/// 计数按 hart 独立推进, 故同一个 hart 上两次采样之差只包含该 hart 自身
/// 执行的指令, 与其它 hart 是否运行无关.
#[inline]
pub fn cycles_of(state: &HartState) -> u64 {
	state.total_instrs.wrapping_mul(CYCLES_PER_INSTR)
}

/// misa 的取值: MXL 取 RV64, 单字母扩展按该字母在字母表中的序号占一个位.
///
/// S 与 U 两个特权级位恒为 1, 因为模拟器无条件实现这两个特权级, 其取值不来自
/// 扩展开关. 多字母扩展不在 misa 中表达. 取值与 Python 侧
/// ``utils.isa.encode_misa`` 一致.
pub fn misa_value(exts: &IsaExtBits) -> u64 {
	let mut value: u64 = (2 << 62) | (1 << 18) | (1 << 20);
	for (letter, ext) in [
		(b'i', IsaExt::I),
		(b'm', IsaExt::M),
		(b'a', IsaExt::A),
		(b'f', IsaExt::F),
		(b'd', IsaExt::D),
		(b'c', IsaExt::C),
		(b'b', IsaExt::B),
		(b'h', IsaExt::H),
		(b'v', IsaExt::V),
	] {
		if exts.has(ext) {
			value |= 1 << (letter - b'a');
		}
	}
	value
}

//  公开接口

/// 用户级计数器 CSR 在 counteren 寄存器中对应的位; 非此类 CSR 返回 ``None``.
///
/// 0xC00-0xC1F 为 cycle, time, instret 与 hpmcounter3-31,
/// 0xC80-0xC9F 为这些计数器的高位部分.
/// 仅 RV32 存在的 CSR. RV64 上读写这些地址均触发 IllInstr.
fn is_rv32_only_csr(addr: u16) -> bool {
	match addr {
		// 机器级与用户级计数器的高半部分
		0xB80..=0xB9F | 0xC80..=0xC9F => true,
		0x114 | 0x154 | 0x15D | 0x193 => true,
		0x214 | 0x254 | 0x25D => true,
		0x310 | 0x312 | 0x313 | 0x314 | 0x318 | 0x319 | 0x31A | 0x354 => true,
		0x612 | 0x613 | 0x618 | 0x61A | 0x655 | 0x656 | 0x657 => true,
		0x721 | 0x722 => true,
		_ => false,
	}
}

fn counter_enable_bit(addr: u16) -> Option<u64> {
	match addr {
		0xC00..=0xC1F => Some(1 << (addr - 0xC00)),
		0xC80..=0xC9F => Some(1 << (addr - 0xC80)),
		_ => None,
	}
}

/// 读取一个 CSR 的值, 返回 ``(value, status)``.
/// status 为 CSR_OK 时 value 有效, 调用方写入 rd.
/// status 为 CSR_ILL 时产生 IllInstr 陷态.
/// status 为 CSR_EXIT 时退出到 Python.
pub fn csr_read(ctx: &mut CsrContext, addr: u16) -> (u64, u8) {
	// 检查特权级
	let priv_req = (addr >> 8) as u8 & 0x3; // 位 [9:8]
	if !csr_priv_ok(ctx.state.mode, priv_req) {
		return (0, CSR_ILL);
	}

	// 仅 RV32 存在的 CSR 在 RV64 上不存在
	if is_rv32_only_csr(addr) {
		return (0, CSR_ILL);
	}

	// 计数器使能检查. 用户级计数器 CSR 0xC00-0xC1F 与 0xC80-0xC9F 的特权
	// 编码为 0, 上一步的特权检查不会拒绝这些 CSR, 可读性由 counteren 寄存器决定:
	//   S 模式: mcounteren 的对应位
	//   U 模式: mcounteren 与 scounteren 的对应位同时置位
	// 高半 CSR 与低半共用同一位.
	if let Some(bit) = counter_enable_bit(addr) {
		match ctx.state.mode {
			riscv_mode::S => {
				if ctx.state.mcounteren & bit == 0 {
					return (0, CSR_ILL);
				}
			}
			riscv_mode::U => {
				if ctx.state.mcounteren & bit == 0 || ctx.state.scounteren & bit == 0
				{
					return (0, CSR_ILL);
				}
			}
			_ => {}
		}
	}

	match addr {
        // 存放在 HartState 中的机器级 CSR
        MSTATUS => (mstatus_view(ctx.state.mstatus), CSR_OK),
        MEDELEG => (ctx.state.medeleg, CSR_OK),
        MIDELEG => (ctx.state.mideleg, CSR_OK),
        MIE     => (ctx.state.mie, CSR_OK),
        MTVEC   => (ctx.state.mtvec, CSR_OK),
        MSCRATCH => (ctx.state.mscratch, CSR_OK),
        MEPC    => (ctx.state.mepc, CSR_OK),
        MCAUSE  => (ctx.state.mcause, CSR_OK),
        MTVAL   => (ctx.state.mtval, CSR_OK),
        MIP     => (ctx.state.mip_value(), CSR_OK),
        MCOUNTEREN => (ctx.state.mcounteren, CSR_OK),

        // 存放在 HartState 中的 S 模式 CSR
        SSTATUS => (mstatus_view(ctx.state.mstatus) & SSTATUS_READ_MASK, CSR_OK),
        SIE     => (ctx.state.mie & ctx.state.mideleg, CSR_OK),
        SIP     => (ctx.state.mip_value() & ctx.state.mideleg, CSR_OK),
        STVEC   => (ctx.state.stvec, CSR_OK),
        SSCRATCH => (ctx.state.sscratch, CSR_OK),
        SEPC    => (ctx.state.sepc, CSR_OK),
        SCAUSE  => (ctx.state.scause, CSR_OK),
        STVAL   => (ctx.state.stval, CSR_OK),
        SATP    => {
            // mstatus.TVM=1 时 S 模式读写 satp 触发 IllInstr
            if ctx.state.mode == riscv_mode::S && ((ctx.state.mstatus >> 20) & 1) != 0 {
                (0, CSR_ILL)
            } else {
                (ctx.state.satp, CSR_OK)
            }
        }
        SCOUNTEREN => (ctx.state.scounteren, CSR_OK),
        // 平台未声明 sstc 时该 CSR 不存在, 读取产生 IllInstr, 与 Python 侧
        // validate_csr 的判定一致.
        STIMECMP => {
            if ctx.state.isa_exts.has(IsaExt::Sstc) { (ctx.state.stimecmp, CSR_OK) }
            else { (0, CSR_ILL) }
        }

        // 浮点 CSR, 要求 mstatus.FS 不为 Off
        FFLAGS => if fp_off(ctx.state) { (0, CSR_ILL) } else { ((ctx.state.fcsr & 0x1F) as u64, CSR_OK) },
        FRM    => if fp_off(ctx.state) { (0, CSR_ILL) } else { (((ctx.state.fcsr >> 5) & 0x7) as u64, CSR_OK) },
        FCSR   => if fp_off(ctx.state) { (0, CSR_ILL) } else { ((ctx.state.fcsr & 0xFF) as u64, CSR_OK) },

        // 机器信息寄存器
        MVENDORID => (0, CSR_OK),
        MARCHID   => (0, CSR_OK),
        MIMPID    => (0, CSR_OK),
        MHARTID   => (ctx.state.mhartid as u64, CSR_OK),

        // MISA: 由平台声明的扩展给出
        MISA => (misa_value(&ctx.state.isa_exts), CSR_OK),

        // time, 取自 CLINT 的 mtime
        TIME => (ctx.mtime(), CSR_OK),

        // 机器级与用户级周期计数按本 hart 已执行完成的指令数换算.
        MCYCLE | CYCLE => (cycles_of(ctx.state), CSR_OK),
        // minstret 可由软件写入, instret 需反映该写入; 二者退回 Python 侧
        // 维护, 引擎内的指令数不包含软件写入到 minstret 的偏移.
        MINSTRET | INSTRET => (0, CSR_EXIT),

        0x5C0 => (ctx.state.mdid, CSR_OK),
        0x5C1 => (ctx.state.pmpsplit as u64, CSR_OK),

        // ---- AIA IMSIC CSR, 是否可用由 CFG_AIA 判定 ----
        MISELECT => {
            if CFG_AIA { (ctx.state.imsic_m.select as u64, CSR_OK) }
            else { (0, CSR_ILL) }
        }
        MIREG => {
            if CFG_AIA { imsic_reg_read(&ctx.state.imsic_m, ctx.state.imsic_m.select) }
            else { (0, CSR_ILL) }
        }
        SISELECT => {
            if CFG_AIA { (ctx.state.imsic_s.select as u64, CSR_OK) }
            else { (0, CSR_ILL) }
        }
        SIREG => {
            if CFG_AIA { imsic_reg_read(&ctx.state.imsic_s, ctx.state.imsic_s.select) }
            else { (0, CSR_ILL) }
        }
        MTOPEI => {
            if !CFG_AIA {
                return (0, CSR_ILL);
            }
            // mtopei 读取 IMSIC M 文件中优先级最高的外部中断并得到响应其 eip 位.
            // 按 AIA 规范, 该 CSR 只看到 IMSIC M 文件中的中断: 外部中断的
            // IID 不小于 6, 软件中断经 seteipnum 路由时 IID 为 1 或 3.
            // CLINT 的 MSIP 与 MTIP 不在此可见, 分发器读取 0xFB0 的 mtopi
            // 取得合并视图.
            let (raw, _) = imsic_topei_peek(&ctx.state.imsic_m);
            if raw != 0 {
                let iid = (raw >> 16) as u32;
                imsic_topei_claim_iid(&mut ctx.state.imsic_m, iid);
                sync_imsic_one(ctx.state, true);
            }
            return (raw, CSR_OK);
        }
        STOPEI => {
            if !CFG_AIA {
                return (0, CSR_ILL);
            }
            // stopei 是 mtopei 的 S 模式对应: 只涉及 IMSIC S 文件,
            // 包含外部中断与 IPI, 不含经 0xDB0 的 stopi 分发的
            // 传统 SSIP 与 STIP.
            let (raw, _) = imsic_topei_peek(&ctx.state.imsic_s);

            if raw != 0 {
                let iid = (raw >> 16) as u32;
                imsic_topei_claim_iid(&mut ctx.state.imsic_s, iid);
                sync_imsic_one(ctx.state, false);
            }
            return (raw, CSR_OK);
        }
        0xFB0 /* mtopi */ => {
            if CFG_AIA { compute_mtopi(ctx.state, ctx.mtime()) }
            else { (0, CSR_ILL) }
        }
        0xDB0 /* stopi */ => {
            if CFG_AIA { compute_stopi(ctx.state, ctx.mtime()) }
            else { (0, CSR_ILL) }
        }
        // 其余 AIA CSR, 如 mvien 与 mvip
        0x308 /* mvien */ | 0x309 /* mvip */ => (0, CSR_OK),

        // 调试与跟踪触发 CSR 0x7A0-0x7AF 未实现. 返回 0 而非 IllInstr:
        // OpenSBI 不把 IllInstr 陷态处理逻辑委派给 S 模式, S 模式的探测会陷入机器级,
        // 其处理函数调用 sbi_trap_error 后进入 WFI, 使内核停止推进.
        // 返回 0 让内核可以探测这些 CSR 而不陷态. 具备 Sdext 的硬件在
        // 机器级可访问它们; 不具备时视为未实现并读作 0.
        0x7A0..=0x7AF => (0, CSR_OK),

        // ---- PMP CSR, 用于 RV64 ----
        // RV64 上编号为奇数的 pmpcfg 寄存器非法.
        a if (0x3A1..=0x3AF).contains(&a) && (a & 1) != 0 => (0, CSR_ILL),
        // 编号为偶数的 pmpcfg: 读取 8 个配置字节, 按小端序装入 u64.
        a if (0x3A0..=0x3AE).contains(&a) && (a & 1) == 0 => {
            let entry_base = ((a - 0x3A0) / 2) * 8;
            if (entry_base as u8) >= ctx.pmp.num {
                return (0, CSR_OK); // 对未实现的 PMP 寄存器操作，取值恒为 0
            }
            let mut val: u64 = 0;
            let base = entry_base as usize;
            let n = ((ctx.pmp.num as usize) - base).min(8);
            for i in 0..n {
                let b = unsafe { *ctx.pmp.cfg.add(base + i) } as u64;
                val |= b << (i * 8);
            }
            return (val, CSR_OK);
        }
        // PMP 地址寄存器 0x3B0-0x3EF: 每个条目一个, 各 8 字节.
        a if (0x3B0..=0x3EF).contains(&a) => {
            let n = (a - 0x3B0) as usize;
            if n < ctx.pmp.num as usize {
                (unsafe { *ctx.pmp.addr.add(n) }, CSR_OK)
            } else {
                (0, CSR_OK)
            }
        }

        // 其余情形则退出到 Python
        _ => (0, CSR_EXIT),
    }
}

/// 写入一个 CSR 的值, 返回 ``status``.
/// status 为 CSR_OK 时写入成功.
/// status 为 CSR_ILL 时产生 IllInstr 陷态.
/// status 为 CSR_EXIT 时退出到 Python 处理.
pub fn csr_write(ctx: &mut CsrContext, addr: u16, val: u64) -> u8 {
	csr_write_masked(ctx, addr, val, u64::MAX)
}

/// 按写入掩码写入 CSR 的值, 返回 ``status``.
/// write_mask 为指令实际改写的位: CSRRW 为全部位, CSRRS 与 CSRRC 为 rs1.
pub fn csr_write_masked(
	ctx: &mut CsrContext,
	addr: u16,
	val: u64,
	write_mask: u64,
) -> u8 {
	let priv_req = (addr >> 8) as u8 & 0x3;
	if !csr_priv_ok(ctx.state.mode, priv_req) {
		return CSR_ILL;
	}

	// 仅 RV32 存在的 CSR 在 RV64 上不存在
	if is_rv32_only_csr(addr) {
		return CSR_ILL;
	}

	// CSR 地址位 [11:10] 为 11 的是只读寄存器, 实际写入触发 IllInstr.
	if write_mask != 0 && ((addr >> 10) & 0b11) == 0b11 {
		return CSR_ILL;
	}

	match addr {
        MSTATUS => {
            // SD 与 UXL 为只读派生位: SD 按写入后的 FS、VS、XS 算出, UXL 恒为 2.
            let wr = val & !(MSTATUS_SD | MSTATUS_UXL);
            ctx.state.mstatus = wr | derive_sd(wr);
            CSR_OK
        }
        MEDELEG => { ctx.state.medeleg = val; CSR_OK }
        MIDELEG => { ctx.state.mideleg = val; CSR_OK }
        MIE     => { ctx.state.mie = val; CSR_OK }
        MTVEC   => {
            // MODE 只有 0 (direct) 与 1 (vectored) 两种编码, 保留编码的写入被忽略
            if (val & 0b11) < 2 {
                ctx.state.mtvec = val;
            }
            CSR_OK
        }
        MSCRATCH => { ctx.state.mscratch = val; CSR_OK }
        MEPC    => {
            // 低位按 IALIGN 取零: 有 C 扩展时只清 bit 0, 否则清 bit 1
            let mask = if ctx.state.isa_exts.has(IsaExt::C) { !1u64 } else { !3u64 };
            ctx.state.mepc = val & mask;
            CSR_OK
        }
        MCAUSE  => { ctx.state.mcause = val; CSR_OK }
        MTVAL   => { ctx.state.mtval = val; CSR_OK }
        MIP     => {
            // 只有 SSIP 与 STIP 的存储值可被软件写入, 其余位只读: USIP、MSIP、
            // UTIP、MTIP、UEIP 与 MEIP 由 CLINT 或外部中断控制器驱动.
            // STIP 可写: 设备树未声明 sstc 时, M 模式固件以 mtimecmp 承担
            // S 模式定时器, 到期经 ``csrw mip`` 置位 STIP, 重新装定 mtimecmp
            // 时清除该位.
            //
            // SEIP 的写入只改变软件位: 读出的 SEIP 是软件位与外部中断线的或,
            // 存储值中的位 9 属于外部中断线, 写入时保留原值.
            //
            // 写入掩码不含位 9 时软件位保持不变: CSRRS 与 CSRRC 的写入值由读出值
            // 算出, 其位 9 含外部中断线的当前取值. 掩码含位 9 时软件位取 val 的位 9.
            let mut writable_mask: u64 = (1 << 1) | (1 << 5);
            writable_mask &= write_mask;
            if write_mask & (1 << 9) != 0 {
                ctx.state.software_seip = ((val >> 9) & 1) as u8;
            }
            ctx.state.mip.store((ctx.state.mip.load(Ordering::Acquire) & !writable_mask) | (val & writable_mask), Ordering::Release);
            CSR_OK
        }
        MCOUNTEREN => { ctx.state.mcounteren = val; CSR_OK }

        SSTATUS => {
            let mask = SSTATUS_WRITE_MASK;
            let wr = (ctx.state.mstatus & !mask) | (val & mask);
            ctx.state.mstatus = (wr & !MSTATUS_SD) | derive_sd(wr);
            CSR_OK
        }
        SIE => {
            // sie 是 mie 的受限视图, 只有 mideleg 委派给 S 模式的位可写
            let mask = ctx.state.mideleg;
            ctx.state.mie = (ctx.state.mie & !mask) | (val & mask);
            CSR_OK
        }
        SIP => {
            // sip 是 mip 的只读视图, 唯一可写位是 SSIP, 即位 1. 与 sie 不同,
            // sip 并非对所有 mideleg 委派位都可写: STIP 由 SSTC 定时器驱动,
            // SEIP 由 PLIC 驱动, 均不得被受调试程序的 ``csrw sip`` 覆写.
            // 飞地上下文切换写回陈旧 sip 时, 若覆写这些位会丢失挂起中断.
            let wr_mask: u64 = 1 << 1; // SSIP 是唯一软件可写位
            ctx.state.mip.store((ctx.state.mip.load(Ordering::Acquire) & !wr_mask) | (val & wr_mask), Ordering::Release);
            CSR_OK
        }
        STVEC   => {
            // MODE 只有 0 (direct) 与 1 (vectored) 两种编码, 保留编码的写入被忽略
            if (val & 0b11) < 2 {
                ctx.state.stvec = val;
            }
            CSR_OK
        }
        SSCRATCH => { ctx.state.sscratch = val; CSR_OK }
        SEPC    => {
            // 低位按 IALIGN 取零: 有 C 扩展时只清 bit 0, 否则清 bit 1
            let mask = if ctx.state.isa_exts.has(IsaExt::C) { !1u64 } else { !3u64 };
            ctx.state.sepc = val & mask;
            CSR_OK
        }
        SCAUSE  => { ctx.state.scause = val; CSR_OK }
        STVAL   => { ctx.state.stval = val; CSR_OK }
        SCOUNTEREN => { ctx.state.scounteren = val; CSR_OK }
        SATP    => {
            // mstatus.TVM=1 时 S 模式读写 satp 触发 IllInstr
            if ctx.state.mode == riscv_mode::S && ((ctx.state.mstatus >> 20) & 1) != 0 {
                return CSR_ILL;
            }
            // ASID 即位 [59:44] 固定为 0, 属于 WARL: 加速执行引擎的 TLB
            // 与 Python 侧的 TLB 都不用 ASID 标记条目. 写入时清除 ASID 位,
            // MODE 与 PPN 按写入值保存, 随后刷新两个 TLB.
            let val = val & !(0xFFFFu64 << 44);
            let new_mode = (val >> 60) as u8;
            ctx.state.satp = val;
            ctx.state.mmu_mode = new_mode;
            tlb_flush_inline(ctx.state);
            CSR_OK
        }

        // 机器信息寄存器只读, 写入被忽略
        MISA | MVENDORID | MARCHID | MIMPID | MHARTID     => CSR_OK,

        // time 位于 0xC01.
        // ``csrrs rd, time, x0`` 会把读到的值回写到该 CSR, 故写操作静默
        // 忽略并返回成功. 若返回 CSR_EXIT, 每条 rdtime 都会退出到 Python,
        // 引起内核性能下降并使得内核因意外的时钟输入而阻塞在对定时中断的响应上.
        TIME => CSR_OK,

        // 模拟器一侧，mcycle, minstret 及其时间 CSR 寄存器的计数由本 hart 的指令数换算
        // 将忽略任何写入.
        MCYCLE | MINSTRET => CSR_OK,

        // cycle 与 instret 为只读计数器
        CYCLE | INSTRET => CSR_OK,

        // 平台未声明 sstc 时该 CSR 不存在, 写入产生 IllInstr, 与 Python 侧
        // validate_csr 的判定一致.
        STIMECMP => {
            if !ctx.state.isa_exts.has(IsaExt::Sstc) {
                return CSR_ILL;
            }
            ctx.state.stimecmp = val;
            write_stimecmp(ctx.state, ctx.mtime(), val, ctx.clint.timer.timebase_hz);
            crate::shared::kick_clock();
            CSR_OK
        }

        // 浮点 CSR: 写入把 mstatus.FS 置为 Dirty 并置位 SD.
        FFLAGS => {
            if fp_off(ctx.state) { return CSR_ILL; }
            ctx.state.fcsr = (ctx.state.fcsr & !0x1F) | (val as u32 & 0x1F);
            ctx.state.mstatus |= MSTATUS_FS | MSTATUS_SD;
            CSR_OK
        }
        FRM => {
            if fp_off(ctx.state) { return CSR_ILL; }
            ctx.state.fcsr = (ctx.state.fcsr & !0xE0) | ((val as u32 & 0x7) << 5);
            ctx.state.mstatus |= MSTATUS_FS | MSTATUS_SD;
            CSR_OK
        }
        FCSR => {
            if fp_off(ctx.state) { return CSR_ILL; }
            ctx.state.fcsr = val as u32 & 0xFF;
            ctx.state.mstatus |= MSTATUS_FS | MSTATUS_SD;
            CSR_OK
        }

        0x5C0 => { ctx.state.mdid = val; CSR_OK }
        0x5C1 => { ctx.state.pmpsplit = val as u8; CSR_OK }

        // 调试与跟踪触发 CSR 0x7A0-0x7AF 未实现, 写入被静默忽略.
        // 不具备 Sdext 时这些 CSR 按 WARL 处理, 取值固定为 0.
        0x7A0..=0x7AF => CSR_OK,

        // ---- AIA IMSIC CSR, 是否可用由 CFG_AIA 判定 ----
        MISELECT => {
            if CFG_AIA { ctx.state.imsic_m.select = val as u32; CSR_OK }
            else { CSR_ILL }
        }
        MIREG => {
            if CFG_AIA {
                let select = ctx.state.imsic_m.select;
                let rc = imsic_reg_write(&mut ctx.state.imsic_m, select, val);
                // MIREG 的写入可能改动 eip, eie, eidelivery 与 eithreshold,
                // 需要据此更新 MEIP 与 SEIP; 否则下一次 check_pending_interrupts
                // 会读到过时的 mip.
                sync_imsic_one(ctx.state, true);
                rc
            } else { CSR_ILL }
        }
        SISELECT => {
            if CFG_AIA { ctx.state.imsic_s.select = val as u32; CSR_OK }
            else { CSR_ILL }
        }
        SIREG => {
            if CFG_AIA {
                let select = ctx.state.imsic_s.select;
                let rc = imsic_reg_write(&mut ctx.state.imsic_s, select, val);
                sync_imsic_one(ctx.state, false);
                rc
            } else { CSR_ILL }
        }
        MTOPEI | STOPEI => {
            if !CFG_AIA {
                return CSR_ILL;
            }
            // 按 RISC-V AIA 规范, 写入 mtopei 或 stopei 会得到响应写入值中编码的 IID.
            let iid = ((val >> 16) & 0x7FF) as u32;
            if iid == 0 {
                return CSR_OK;
            }
            let file = if addr == MTOPEI { &mut ctx.state.imsic_m } else { &mut ctx.state.imsic_s };
            imsic_topei_claim_iid(file, iid);
            sync_imsic_one(ctx.state, addr == MTOPEI);
            // IPI 的 IID 还需清除 MSIP 或 SSIP.
            if addr == MTOPEI && iid == IID_M_IPI {
                ctx.state.mip.fetch_and(!(1 << 3), Ordering::AcqRel);
            } else if addr == STOPEI && iid == IID_S_IPI {
                ctx.state.mip.fetch_and(!(1 << 1), Ordering::AcqRel);
            }
            return CSR_OK;
        }
        0xFB0 /* mtopi */ => {
            if !CFG_AIA {
                return CSR_ILL;
            }
            let iid = ((val >> 16) & 0x7FF) as u32;
            if iid == 0 {
                return CSR_OK;
            } else if iid == IID_M_IPI {
                // 机器级 IPI, 即 MSIP: 得到响应 IMSIC M 文件的 eip 并清除 MSIP.
                imsic_topei_claim_iid(&mut ctx.state.imsic_m, iid);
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
                    &*ctx.clint.timer.mtimecmp.add(ctx.extern_hart_id as usize)
                }.load(Ordering::Acquire);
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
                imsic_topei_claim_iid(&mut ctx.state.imsic_m, iid);
                sync_imsic_one(ctx.state, true);
            }
            return CSR_OK;
        }
        0xDB0 /* stopi */ => {
            if !CFG_AIA {
                return CSR_ILL;
            }
            let iid = ((val >> 16) & 0x7FF) as u32;
            if iid == 0 {
                return CSR_OK;
            } else if iid == IID_S_IPI {
                // S 模式 IPI, 即 SSIP: 得到响应 IMSIC S 文件的 eip 并清除 SSIP.
                imsic_topei_claim_iid(&mut ctx.state.imsic_s, iid);
                sync_imsic_one(ctx.state, false);
                ctx.state.mip.fetch_and(!(1 << 1), Ordering::AcqRel);
            } else if iid == 5 {
                // IRQ_S_TIMER, 即 STIP: 清除 mip.STIP. stimecmp 不为 0 且已到期时
                // 更新为当前 mtime 加 4, 使该中断不会立即再次触发. stimecmp 为 0 表示
                // 本 hart 未使用 sstc 定时器, 该位由 M 模式软件经 mip 写入维护.
                ctx.state.mip.fetch_and(!(1 << 5), Ordering::AcqRel);
                let now = ctx.mtime();
                if ctx.state.stimecmp > 0 && ctx.state.stimecmp <= now {
                    ctx.state.stimecmp = now + 4;
                    // 推进 stimecmp; 若不设定, sync_mtip 的活跃分支
                    // 退化为共享 mtime 的比较, 会被其它活跃 hart 的进度提前置位.
                    write_stimecmp(ctx.state, now, ctx.state.stimecmp, ctx.clint.timer.timebase_hz);
                }
            } else if iid == 9 {
                // IID 为 9 表示 SEI, 即 S 模式外部中断的主标识.
                // 回写原值不执行任何操作: 外部中断只能通过 STOPEI 得到响应.
                // 若在此处提前得到响应最高的 eip, 内核 imsic_handle_irq 的
                // csr_swap(STOPEI) 将读到空值, IPI 握手无法完成.
            } else {
                // IMSIC 次要 IID: 得到响应对应的 eip 位并同步 SEIP.
                imsic_topei_claim_iid(&mut ctx.state.imsic_s, iid);
                sync_imsic_one(ctx.state, false);
            }
            return CSR_OK;
        }
        // 其余 AIA CSR 不涉及 IMSIC, 写入被忽略.
        0x308 /* mvien */ | 0x309 /* mvip */ => CSR_OK,

        // ---- PMP CSR, 用于 RV64 ----
        // RV64 上编号为奇数的 pmpcfg 寄存器非法.
        a if (0x3A1..=0x3AF).contains(&a) && (a & 1) != 0 => CSR_ILL,
        // 编号为偶数的 pmpcfg 把 u64 拆成 8 个配置字节.
        a if (0x3A0..=0x3AE).contains(&a) && (a & 1) == 0 => {
            let entry_base = ((a - 0x3A0) as usize / 2) * 8;
            if (entry_base as u8) >= ctx.pmp.num {
                // 配置字节可能已改变, 使各线程的解码缓存失效.
				bump_pmp_generation();
				return CSR_OK;
            }
			// 仅写入 [entry_base, num) 内的条目.
			// num 小于 entry_base + 8 时截断, 避免越界写入破坏 cfg 的假设.
			let n = ((ctx.pmp.num as usize) - entry_base).min(8);
			// 组内任一条目的 L 置位时, 整组写入被忽略
			let is_group_locked = (0..n)
				.any(|i| unsafe { *ctx.pmp.cfg.add(entry_base + i) } & PMP_L != 0);
			if is_group_locked {
				bump_pmp_generation();
				return CSR_OK;
			}
			for i in 0..n {
				let b = ((val >> (i * 8)) & 0xFF) as u8;
				unsafe { *ctx.pmp.cfg.add(entry_base + i) = b; }
			}
			bump_pmp_generation();
			CSR_OK
        }
        // PMP 地址寄存器 0x3B0-0x3EF: 每个条目一个, 各 8 字节.
        a if (0x3B0..=0x3EF).contains(&a) => {
            let n = (a - 0x3B0) as usize;
            // 条目自身锁定, 或后一条目锁定且为 TOR 时, 地址写入被忽略
            if n < ctx.pmp.num as usize
                && !pmpaddr_is_locked(ctx.pmp.cfg, ctx.pmp.num, n)
            {
                unsafe { *ctx.pmp.addr.add(n) = val; }
            }
            bump_pmp_generation();
            CSR_OK
        }

        // 其余情形退出到 Python
        _ => CSR_EXIT,
    }
}

/// 刷新两个 TLB, 不引入 translate 模块.
#[inline]
fn tlb_flush_inline(state: &mut HartState) {
	for e in state.itlb.iter_mut() {
		e.valid = 0;
	}
	for e in state.dtlb.iter_mut() {
		e.valid = 0;
	}
}

/// 浮点单元是否被禁用, 即 mstatus.FS 是否为 Off. 访问浮点 CSR 要求 FS 不为 0.
#[inline]
fn fp_off(state: &HartState) -> bool {
	(state.mstatus & MSTATUS_FS) == 0
}

/// 判定当前模式是否有权访问特权级为 priv_req 的 CSR.
#[inline]
pub(crate) fn csr_priv_ok(mode: u8, priv_req: u8) -> bool {
	match priv_req {
		0 => true,                  // 用户级可读
		1 => mode >= riscv_mode::S, // S 模式
		2 => mode >= riscv_mode::H, // 虚拟化 S 模式, 未使用
		3 => mode >= riscv_mode::M, // 机器级
		_ => false,
	}
}

/// 处理一条 CSR 指令, 包括 CSRRW, CSRRS, CSRRC, CSRRWI, CSRRSI 与 CSRRCI.
pub fn handle_csr(
	ctx: &mut CsrContext,
	rd: u8,
	rs1: u8,
	csr_addr: u16,
	funct3: u8,
	instr: u32,
	instr_group: &mut InstrToBeExec,
) -> u64 {
	// 读取 CSR 的旧值
	let (old_val, status) = csr_read(ctx, csr_addr);
	if status == CSR_ILL {
		deliver_illegal_instruction(ctx.state, instr as u64);
		return 0;
	}
	if status == CSR_EXIT {
		instr_group.exit_reason = exit_reason::ECALL;
		instr_group.exit_instr = instr;
		return EXIT_SENTINEL;
	}

	// 按 funct3 计算新值
	let rs1_val = if funct3 >= 4 {
		// CSRRWI, CSRRSI 与 CSRRCI 使用零扩展的 5 位无符号 rs1 字段.
		rs1 as u64
	} else {
		read_gpr(ctx.state, rs1)
	};

	// 写入掩码为指令实际改写的位: CSRRW 为全部位, CSRRS 与 CSRRC 为 rs1.
	let (new_val, write_mask): (u64, u64) = match funct3 & 0x3 {
		1 => (rs1_val, u64::MAX),           // CSRRW 与 CSRRWI
		2 => (old_val | rs1_val, rs1_val),  // CSRRS 与 CSRRSI
		3 => (old_val & !rs1_val, rs1_val), // CSRRC 与 CSRRCI
		_ => {
			deliver_illegal_instruction(ctx.state, instr as u64);
			return 0;
		}
	};

	// mtopei 与 stopei 得到响应读取时查到的 IID, 而不是当前最高优先级的 IID.
	// 接收方 A 查看与得到响应之间, 发送方 B 可能置位新的 eip; 若按最高优先级
	// 重新扫描, 会得到响应 B 的中断而丢失 A 的确认.
	if csr_addr == MTOPEI || csr_addr == STOPEI {
		let is_mfile = csr_addr == MTOPEI;
		let file = if is_mfile {
			&mut ctx.state.imsic_m
		} else {
			&mut ctx.state.imsic_s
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
			if ctx.state.stimecmp > 0 && ctx.state.stimecmp <= ctx.mtime() {
				ctx.state.stimecmp = ctx.mtime() + 4;
			}
		}
		if is_mfile && iid == 7 {
			ctx.state.mip.fetch_and(!(1 << 7), Ordering::AcqRel);
			// 仅当 mtimecmp 仍已到期时才推进, 避免覆盖 sbi_timer_process()
			// 已经设定的未来期限.
			let cur = ctx.mtime();
			let cmp = unsafe {
				&*ctx.clint.timer.mtimecmp.add(ctx.extern_hart_id as usize)
			}
			.load(Ordering::Acquire);
			if cmp <= cur {
				ctx.bump_mtimecmp(4);
			}
		}
		// 得到响应后重新同步该 IMSIC 文件, 更新 mip 中的 MEIP 与 SEIP;
		// 否则下一次 check_pending_interrupts 会读到过时的位并产生多余的陷态.
		sync_imsic_one(ctx.state, is_mfile);
		if rd != 0 {
			write_gpr(ctx.state, rd, old_val);
		}
		return 4;
	}

	// 即使 rd 为 0 也必须写入 CSR, rd 为 0 时只是跳过把旧值写入 rd.
	let wstatus = csr_write_masked(ctx, csr_addr, new_val, write_mask);
	if wstatus == CSR_ILL {
		deliver_illegal_instruction(ctx.state, instr as u64);
		return 0;
	}
	if wstatus == CSR_EXIT {
		instr_group.exit_reason = exit_reason::ECALL;
		instr_group.exit_instr = instr;
		return EXIT_SENTINEL;
	}

	// STIMECMP 的写路径立即更新 mip.STIP,
	// 此处不再基于共享 mtime 重新比较. sync_mtip 仍在下一指令边界运行,
	// 在此之前 stopi 读到的 mip.STIP 已是最新值.

	if rd != 0 {
		write_gpr(ctx.state, rd, old_val);
	}
	4
}

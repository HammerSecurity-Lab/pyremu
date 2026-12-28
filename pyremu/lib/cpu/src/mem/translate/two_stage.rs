//! Sv39 两阶段地址翻译: VS-stage 与 G-stage.

use super::sv39::{is_pte_walkable, PTE_A, PTE_D, PTE_R, PTE_U, PTE_W, PTE_X};
use super::*;
use crate::instr::isa_ext::IsaExt;
use crate::mem::mmu::{pte_assemble_pa, pte_parse, sv39_decompose_va, PteFields};
use crate::mem::pmp::{pmp_ok, PmpAccess};
use crate::state::HartState;

const SATP_MODE_BARE: u64 = 0;
const SATP_MODE_SV39: u64 = 8;
const IMPLICIT_LOAD_PSEUDOINSTR_RV64: u64 = 0x3000;
const IMPLICIT_STORE_PSEUDOINSTR_RV64: u64 = 0x3020;
const BARE_PERM: u8 = (PTE_R | PTE_W | PTE_X | PTE_U | PTE_A | PTE_D) as u8;

struct GStageLeaf {
	pa: u64,
	perm: u8,
	level: u8,
}

/// 一次两阶段遍历所需的共享状态.
struct TwoStageWalk<'a> {
	state: &'a mut HartState,
	ctx: &'a WalkCtx,
	pmp: &'a PmpCtx,
	g_mode: u64,
	g_root: u64,
	vs_root: u64,
	is_g_mxr: bool,
	rwx: u8,
	eff_mode: u8,
}

impl<'a> TwoStageWalk<'a> {
	fn new(
		state: &'a mut HartState,
		ctx: &'a WalkCtx,
		pmp: &'a PmpCtx,
		rwx: u8,
		eff_mode: u8,
	) -> Self {
		let g_mode = (state.h.hgatp >> 60) & 0xf;
		let g_root = state.h.hgatp & 0xf_ffff_ffff;
		let vs_root = state.h.vsatp & 0xf_ffff_ffff;
		let is_g_mxr = ((state.mstatus | state.h.vsstatus) & (1 << 19)) != 0;
		TwoStageWalk {
			state,
			ctx,
			pmp,
			g_mode,
			g_root,
			vs_root,
			is_g_mxr,
			rwx,
			eff_mode,
		}
	}

	fn is_write(&self) -> bool {
		has_write(self.rwx)
	}

	fn is_execute(&self) -> bool {
		has_exec(self.rwx)
	}

	fn guest_fault_code(&self) -> u64 {
		if self.is_execute() {
			20
		} else if self.is_write() {
			23
		} else {
			21
		}
	}

	fn vs_fault_code(&self) -> u64 {
		if self.is_execute() {
			12
		} else if self.is_write() {
			15
		} else {
			13
		}
	}

	fn guest_fault(&mut self, gpa: u64, tinst: u64) -> TranslateFault {
		self.state.h.fault_guest_gpa = gpa;
		self.state.h.fault_tinst = tinst;
		self.state.h.fault_is_gva = 1;
		self.state.h.fault_is_guest = 1;
		TranslateFault::PageFault(self.guest_fault_code())
	}

	fn vs_fault(&mut self) -> TranslateFault {
		self.state.h.fault_guest_gpa = 0;
		self.state.h.fault_tinst = 0;
		self.state.h.fault_is_gva = 1;
		self.state.h.fault_is_guest = 0;
		TranslateFault::PageFault(self.vs_fault_code())
	}

	fn pte_read_checked(&self, pa: u64) -> Result<u64, TranslateFault> {
		if !pmp_ok(self.state, PmpAccess::read(pa, 8), self.pmp) {
			return Err(TranslateFault::AccessFault);
		}
		Ok(self.ctx.read_pte(pa))
	}

	fn pte_write_cas_checked(
		&self,
		pa: u64,
		expected: u64,
		new_val: u64,
	) -> Result<bool, TranslateFault> {
		if new_val == expected {
			return Ok(true);
		}
		if !pmp_ok(self.state, PmpAccess::write(pa, 8), self.pmp) {
			return Err(TranslateFault::AccessFault);
		}
		Ok(self.ctx.write_pte_cas(pa, expected, new_val))
	}

	fn has_svadu(&self) -> bool {
		self.state.exec.isa_exts.has(IsaExt::Svadu)
	}

	fn leaf_ppn(ppn: u64, gpa: u64, level: u8) -> u64 {
		match level {
			2 => (ppn & 0xffff_ffff_fffc_0000) | ((gpa >> 12) & 0x3_ffff),
			1 => (ppn & 0xffff_ffff_ffff_fe00) | ((gpa >> 12) & 0x1ff),
			_ => ppn,
		}
	}

	fn g_leaf_with_ad(
		&self,
		pte_pa: u64,
		raw: u64,
		pte: PteFields,
		is_write_ad: bool,
	) -> Result<Option<(u64, u8)>, TranslateFault> {
		let need_a = raw & PTE_A == 0;
		let need_d = is_write_ad && raw & PTE_D == 0;
		if !self.has_svadu() {
			if need_a || need_d {
				return Ok(None);
			}
			return Ok(Some((pte.ppn, pte.perm | ((raw & (PTE_A | PTE_D)) as u8))));
		}
		if !need_a && !need_d {
			return Ok(Some((pte.ppn, pte.perm | ((raw & (PTE_A | PTE_D)) as u8))));
		}
		let mut new_raw = raw | PTE_A;
		if need_d {
			new_raw |= PTE_D;
		}
		if self.pte_write_cas_checked(pte_pa, raw, new_raw)? {
			let perm = pte.perm | ((new_raw & (PTE_A | PTE_D)) as u8);
			return Ok(Some((pte.ppn, perm)));
		}
		let raw2 = self.pte_read_checked(pte_pa)?;
		if !is_pte_walkable(raw2) {
			return Ok(None);
		}
		let pte2 = pte_parse(raw2);
		if pte2.is_leaf == 0 {
			return Ok(None);
		}
		let need_a2 = raw2 & PTE_A == 0;
		let need_d2 = is_write_ad && raw2 & PTE_D == 0;
		if need_a2 || need_d2 {
			return Ok(None);
		}
		let perm = pte2.perm | ((raw2 & (PTE_A | PTE_D)) as u8);
		Ok(Some((pte2.ppn, perm)))
	}

	fn g_stage_walk(
		&self,
		gpa: u64,
		is_write_ad: bool,
	) -> Result<Option<GStageLeaf>, TranslateFault> {
		let mut table_ppn = self.g_root;
		let indices = [
			(gpa >> 30) & 0x7ff,
			(gpa >> 21) & 0x1ff,
			(gpa >> 12) & 0x1ff,
		];
		for level_idx in 0..3 {
			let level = 2 - level_idx as u8;
			let pte_pa = (table_ppn << 12).wrapping_add(indices[level_idx] * 8);
			let raw = self.pte_read_checked(pte_pa)?;
			if !is_pte_walkable(raw) {
				return Ok(None);
			}
			let pte = pte_parse(raw);
			if pte.is_leaf != 0 {
				if (level == 2 && (pte.ppn & 0x3_ffff) != 0)
					|| (level == 1 && (pte.ppn & 0x1ff) != 0)
				{
					return Ok(None);
				}
				let Some((ppn, perm)) =
					self.g_leaf_with_ad(pte_pa, raw, pte, is_write_ad)?
				else {
					return Ok(None);
				};
				let pa = ((Self::leaf_ppn(ppn, gpa, level) << 12) | (gpa & 0xfff))
					& 0xffff_ffff_ffff_ffff;
				return Ok(Some(GStageLeaf { pa, perm, level }));
			}
			if pte.is_ptr == 0 {
				return Ok(None);
			}
			table_ppn = pte.ppn;
		}
		Ok(None)
	}

	fn translate_vs_pte(
		&self,
		gpa_pte: u64,
		is_write_pte: bool,
	) -> Result<Option<u64>, TranslateFault> {
		match self.g_mode {
			SATP_MODE_BARE => Ok(Some(gpa_pte & 0xffff_ffff_ffff_ffff)),
			SATP_MODE_SV39 => {
				let Some(leaf) = self.g_stage_walk(gpa_pte, is_write_pte)? else {
					return Ok(None);
				};
				let is_allowed = if is_write_pte {
					(leaf.perm as u64 & PTE_R) != 0
						&& (leaf.perm as u64 & PTE_W) != 0
				} else {
					(leaf.perm as u64 & PTE_R) != 0
						|| (self.is_g_mxr && (leaf.perm as u64 & PTE_X) != 0)
				};
				Ok(is_allowed.then_some(leaf.pa))
			}
			_ => Ok(None),
		}
	}

	fn resolve_vs_pte_pa(
		&mut self,
		gpa_pte: u64,
		is_write_pte: bool,
	) -> Result<u64, TranslateFault> {
		match self.translate_vs_pte(gpa_pte, is_write_pte)? {
			Some(pa) => Ok(pa),
			None => {
				let tinst = if is_write_pte {
					IMPLICIT_STORE_PSEUDOINSTR_RV64
				} else {
					IMPLICIT_LOAD_PSEUDOINSTR_RV64
				};
				Err(self.guest_fault(gpa_pte, tinst))
			}
		}
	}

	fn vs_leaf_with_ad(
		&mut self,
		va: u64,
		gpa_pte: u64,
		pte_pa: u64,
		raw: u64,
		pte: PteFields,
		level: u8,
	) -> Result<(u64, u8), TranslateFault> {
		let need_a = raw & PTE_A == 0;
		let need_d = self.is_write() && raw & PTE_D == 0;
		let effective_raw = if need_a || need_d {
			if !self.has_svadu() {
				return Err(self.vs_fault());
			}
			let write_pa = self.resolve_vs_pte_pa(gpa_pte, true)?;
			let mut new_raw = raw | PTE_A;
			if need_d {
				new_raw |= PTE_D;
			}
			if self.pte_write_cas_checked(write_pa, raw, new_raw)? {
				new_raw
			} else {
				let raw2 = self.pte_read_checked(pte_pa)?;
				if !is_pte_walkable(raw2) {
					return Err(self.vs_fault());
				}
				raw2
			}
		} else {
			raw
		};
		let perm = pte.perm | ((effective_raw & (PTE_A | PTE_D)) as u8);
		Ok((pte_assemble_pa(pte.ppn, va, level), perm))
	}

	fn walk_vs_stage(&mut self, va: u64) -> Result<(u64, u8, u8), TranslateFault> {
		let vpn = sv39_decompose_va(va);
		let mut table_ppn = self.vs_root;
		for level_idx in 0..3 {
			let level = 2 - level_idx as u8;
			let index = match level_idx {
				0 => vpn.vpn2,
				1 => vpn.vpn1,
				_ => vpn.vpn0,
			};
			let gpa_pte = (table_ppn << 12).wrapping_add(index * 8);
			let pte_pa = self.resolve_vs_pte_pa(gpa_pte, false)?;
			let raw = self.pte_read_checked(pte_pa)?;
			if !is_pte_walkable(raw) {
				return Err(self.vs_fault());
			}
			let pte = pte_parse(raw);
			if pte.is_leaf != 0 {
				if (level == 2 && (pte.ppn & 0x3_ffff) != 0)
					|| (level == 1 && (pte.ppn & 0x1ff) != 0)
				{
					return Err(self.vs_fault());
				}
				let (gpa, perm) =
					self.vs_leaf_with_ad(va, gpa_pte, pte_pa, raw, pte, level)?;
				return Ok((gpa, perm, level));
			}
			if pte.is_ptr == 0 {
				return Err(self.vs_fault());
			}
			table_ppn = pte.ppn;
		}
		Err(self.vs_fault())
	}

	fn translate(&mut self, va: u64) -> Result<TranslateResult, TranslateFault> {
		let vs_mode = (self.state.h.vsatp >> 60) & 0xf;
		let (gpa, vs_perm, vs_level) = match vs_mode {
			SATP_MODE_BARE => (va & 0xffff_ffff_ffff_ffff, BARE_PERM, 2u8),
			SATP_MODE_SV39 => self.walk_vs_stage(va)?,
			_ => return Err(self.vs_fault()),
		};

		if vs_mode != SATP_MODE_BARE {
			let status = self.state.h.vsstatus | (self.state.mstatus & (1 << 19));
			let perm_check = PermCheck {
				eff_mode: self.eff_mode,
				mstatus: status,
				rwx: self.rwx,
			};
			if !check_pte_perm(vs_perm, &perm_check) {
				return Err(self.vs_fault());
			}
		}

		let (pa, g_perm, g_level) = match self.g_mode {
			SATP_MODE_BARE => (gpa & 0xffff_ffff_ffff_ffff, BARE_PERM, 2u8),
			SATP_MODE_SV39 => {
				let Some(leaf) = self.g_stage_walk(gpa, self.is_write())? else {
					return Err(self.guest_fault(gpa, 0));
				};
				let is_allowed = if self.is_execute() {
					(leaf.perm as u64 & PTE_X) != 0
				} else if self.is_write() {
					(leaf.perm as u64 & PTE_R) != 0
						&& (leaf.perm as u64 & PTE_W) != 0
				} else {
					(leaf.perm as u64 & PTE_R) != 0
						|| (self.is_g_mxr && (leaf.perm as u64 & PTE_X) != 0)
				};
				if !is_allowed {
					return Err(self.guest_fault(gpa, 0));
				}
				(leaf.pa, leaf.perm, leaf.level)
			}
			_ => return Err(self.guest_fault(gpa, 0)),
		};

		let perm = ((vs_perm & g_perm) & !(PTE_U as u8)) | (vs_perm & PTE_U as u8);
		let level = vs_level.min(g_level);
		Ok(TranslateResult { pa, perm, level })
	}
}

/// 执行一次 VS-stage 与 G-stage 两阶段翻译.
pub(crate) fn translate_two_stage(
	state: &mut HartState,
	ctx: &WalkCtx,
	pmp: &PmpCtx,
	va: u64,
	rwx: u8,
	eff_mode: u8,
) -> Result<TranslateResult, TranslateFault> {
	TwoStageWalk::new(state, ctx, pmp, rwx, eff_mode).translate(va)
}

//! paging 模块树在主机目标上的单元测试入口。
//!
//! 本 crate 是 RISC-V 裸机目标上的可执行程序, 其中的 bin 目标只能在目标上构建, 故
//! paging 模块由本入口按源码包含, 由主机上的测试工具链编译。树内引用的平台符号由本
//! 文件声明。
//!
//! 页表的安装与遍历需要真实的页表根与 S 模式页池。主机上没有二者, 本入口以进程内的
//! 静态内存充当: 页表根由各用例自行构造并经 set_root 登记, 页池由下方 mem 桩交付。
//! 未覆盖的是依赖 satp 换算的部分 —— csr 桩使 read_satp 恒返回 0, 中间页表一律按物理
//! 地址解引用, 线性别名窗口 (LINEAR_MAP_OFFSET) 不参与。

#![allow(dead_code)]

#[path = "../src/consts.rs"]
mod consts;

/// 主机上没有进程上下文, 页表根取 0。
mod context {
	pub fn root_pa() -> u64 {
		0
	}
}

/// 主机上没有 satp 寄存器, 读回 0, 写入只记录。
mod csr {
	pub fn read_satp() -> u64 {
		0
	}

	pub fn write_satp(_v: u64) {}
}

/// 主机上没有 S 模式页池。以进程内一块 4 KiB 对齐的静态内存充当: 页表页只要求按
/// 4 KiB 对齐、且能经页表项给出的物理地址寻址, 这两点静态数组同样满足。
mod mem {
	use std::sync::atomic::{AtomicUsize, Ordering};

	const POOL_PAGES: usize = 64;

	#[derive(Clone, Copy)]
	#[repr(align(4096))]
	struct Page([u8; 4096]);

	static mut POOL: [Page; POOL_PAGES] = [Page([0; 4096]); POOL_PAGES];
	static PAGES_USED: AtomicUsize = AtomicUsize::new(0);

	/// 交付池中连续的 n 页, 返回首页地址; 余量不足时返回 `!0`。
	///
	/// 页表页由调用方自行清零, 故此处不写入内容。已用页数只前进不回退, 与目标侧的
	/// 池分配器一致; 各用例按各自取得的页写入, 无共享。
	pub fn try_alloc_smode_page(n: u64) -> u64 {
		let first = PAGES_USED.fetch_add(n as usize, Ordering::SeqCst);
		if first + n as usize > POOL_PAGES {
			return !0u64;
		}
		core::ptr::addr_of_mut!(POOL) as u64 + (first as u64) * 4096
	}

	/// 主机上不申请 M 模式分区: 分区块由 M 模式按 2 MiB 交付, 主机上没有该通路, 故
	/// 复制目标页的路径在申请处终止。
	pub fn alloc_adjacent_pages(_pages: u64, _attr: u64) -> u64 {
		!0u64
	}

	/// 主机上不向 M 模式发起类别改判: 类别改判只经 510 号调用对飞地内存生效。
	pub fn set_partition_attr(_pa: u64, _bytes: u64, _attr: u64) -> bool {
		false
	}

	/// 主机上两个类别的来源都不交付, 类别只用于选择来源, 故一律取数据类。
	pub fn attr_of_pte_flags(_flags: u64) -> u64 {
		crate::consts::ENCLAVE_MEM_ATTR_DATA
	}
}

#[path = "../src/prim/mod.rs"]
mod prim;

#[path = "../src/mm/paging.rs"]
mod paging;

#[cfg(test)]
mod tests {
	use crate::consts::*;
	use crate::paging::{self, *};

	/// 用例内构造的页表页: 页表项给出的物理地址即本数组的地址。
	#[repr(align(4096))]
	struct Table([Pte; 512]);

	/// 在 root 的 VPN[2] 槽写入指向 next 的指针项 (只置 V, 故不是叶子)。
	fn link_root(root: &mut Table, va: u64, next: &Table) {
		let idx = paging::get_vpn(va, 0);
		root.0[idx].set_ppn((next.0.as_ptr() as u64) >> PAGE_SHIFT);
		root.0[idx].0 |= PTE_V;
	}

	/// 取 4 KiB 叶子项: 沿中间表的 VPN[1] 项进入末级表, 再取 VPN[0] 项。
	unsafe fn leaf_pte(mid: &Table, va: u64) -> Pte {
		let l3 = (mid.0[paging::get_vpn(va, 1)].ppn() << PAGE_SHIFT) as *const Pte;
		unsafe { *l3.add(paging::get_vpn(va, 2)) }
	}

	#[test]
	fn test_entry_without_access_permission_is_leaf() {
		assert!(Pte((PTE_V | PTE_U) as u64).is_leaf());
	}

	#[test]
	fn test_pointer_entry_is_not_leaf() {
		assert!(!Pte(PTE_V).is_leaf());
	}

	#[test]
	fn test_empty_entry_is_not_leaf() {
		assert!(!Pte(0).is_leaf());
	}

	#[test]
	fn test_entry_with_access_permission_is_leaf() {
		for flags in [PTE_R, PTE_W, PTE_X, PTE_R | PTE_W | PTE_X] {
			assert!(Pte((PTE_V | flags) as u64).is_leaf(), "flags={flags:#04x}");
		}
	}

	#[test]
	fn test_leaf_page_size_matches_level() {
		assert_eq!(leaf_page_size(LEVEL_GIGA), 1 << 30);
		assert_eq!(leaf_page_size(LEVEL_MEGA), CHUNK_2M_SIZE);
		assert_eq!(leaf_page_size(LEVEL_PAGE), PAGE_SIZE);
	}

	/// 以 2 MiB 叶子页安装三项映射, 每一项都必须落在各自的 PTE 上且物理基址正确。
	///
	/// 修复前 `map_page_in_range` 恒以 4 KiB 步进, 三项写入命中同一张叶子表的同一条
	/// PTE: 只有第三项留下, 其物理基址带上 8 KiB 的偏移, 另外两项没有映射项。
	/// pyremu 的页表遍历按 VA 的 vpn0 重建大页 PPN 的低 9 位, 该偏移被静默吸收,
	/// 故缺陷只表现为后两块始终未映射, 在首次写入时触发存储页错误。
	#[test]
	fn test_mega_page_in_range_installs_each_leaf() {
		let mut root = Table([Pte(0); 512]);
		let leaf = Table([Pte(0); 512]);

		// 中间表由本用例给出, 安装后的断言因此直接从该表读回。
		link_root(&mut root, ENCLAVE_MODULE_LOAD_VA_INIT, &leaf);
		set_root(root.0.as_ptr() as u64);

		let pbase = 0x8000_0000_u64;
		let cfg = SetPageConfig {
			vbase: ENCLAVE_MODULE_LOAD_VA_INIT,
			pbase,
			flags: PTE_R | PTE_W | PTE_X,
			level: LEVEL_MEGA,
		};
		assert_eq!(map_page_in_range(&cfg, 3), 3);

		let leaf_idx = paging::get_vpn(ENCLAVE_MODULE_LOAD_VA_INIT, 1);
		for k in 0..3_usize {
			let pte = leaf.0[leaf_idx + k];
			assert!((pte.0 & PTE_V) != 0, "第 {k} 块没有映射项");
			assert_eq!(
				pte.ppn() << PAGE_SHIFT,
				pbase + (k as u64) * CHUNK_2M_SIZE,
				"第 {k} 块的物理基址不对"
			);
		}

		set_root(0);
	}

	/// mprotect 改写叶子项的标志位时, RSW 与物理地址都必须留下。
	///
	/// RSW 记录映射的共享属性而不表示访问权限。修复前该函数清空页表项后只写回权限位
	/// 与 PPN, MAP_SHARED 映射经一次 mprotect 即退化为私有映射, fork 出的子进程自此
	/// 得到副本而非与父进程共用同一批物理页。
	#[test]
	fn test_set_leaf_flags_preserves_rsw_and_ppn() {
		let va = 0x1000_0000_u64;
		let pa = 0x8000_0000_u64;

		let mid = Table([Pte(0); 512]);
		let mut root = Table([Pte(0); 512]);
		link_root(&mut root, va, &mid);
		set_root(root.0.as_ptr() as u64);

		// 末级表由 map_page 经 tests/paging_host.rs 的页池桩分配。
		assert!(
			map_page(va, pa, PTE_U | PTE_R | PTE_W | PTE_RSW_SHARED, LEVEL_PAGE)
				.is_ok()
		);
		assert!(set_leaf_flags(va, PTE_U | PTE_R));

		let pte = unsafe { leaf_pte(&mid, va) };
		assert_eq!(pte.ppn() << PAGE_SHIFT, pa, "");
		assert!((pte.0 & PTE_RSW_SHARED) != 0, "");
		assert!((pte.0 & PTE_W) == 0, "");
		assert!((pte.0 & PTE_R) != 0, "");
		// mremap 搬移共享映射时经该函数取源映射的标志位, 该处同样要给出 RSW。
		assert!((leaf_pte_flags(va).expect("") & PTE_RSW_SHARED) != 0, "");

		set_root(0);
	}

	/// 解除线性别名只清除 2 MiB 叶子, 不触及 1 GiB 超级页.
	#[test]
	fn test_unmap_linear_range_clears_only_mega_alias() {
		let pa = 0x8300_0000_u64;
		let va = pa.wrapping_add(LINEAR_MAP_OFFSET);
		let mid = Table([Pte(0); 512]);
		let mut root = Table([Pte(0); 512]);
		link_root(&mut root, va, &mid);
		set_root(root.0.as_ptr() as u64);

		assert!(map_linear_range(pa, pa + CHUNK_2M_SIZE));
		assert_eq!(va_real_page_level(va), Some(LEVEL_MEGA));
		assert!(unmap_linear_range(pa, pa + CHUNK_2M_SIZE));
		assert_eq!(va_real_page_level(va), None);

		let giga = 1_u64 << 30;
		let giga_pa = LINEAR_MAP_START;
		let giga_va = giga_pa.wrapping_add(LINEAR_MAP_OFFSET);
		assert!(map_page(giga_va, giga_pa, PTE_R | PTE_W, LEVEL_GIGA).is_ok());
		assert!(unmap_linear_range(giga_pa, giga_pa + giga));
		assert_eq!(va_real_page_level(giga_va), Some(LEVEL_GIGA));
		set_root(0);
	}

	#[test]
	fn test_identity_map_trampoline_accepts_linear_superpage() {
		let root = Table([Pte(0); 512]);
		set_root(root.0.as_ptr() as u64);

		let giga = 1_u64 << 30;
		let image_base = LINEAR_MAP_START + CHUNK_2M_SIZE;
		// 模拟 setup_linear_map 已为整个线性窗口建立 1 GiB 超级页.
		for index in 0..LINEAR_MAP_SIZE.div_ceil(giga) {
			let pa = LINEAR_MAP_START + index * giga;
			assert!(
				map_page(
					pa.wrapping_add(LINEAR_MAP_OFFSET),
					pa,
					PTE_R | PTE_W,
					LEVEL_GIGA
				)
				.is_ok()
			);
		}
		assert!(
			identity_map_trampoline(image_base, 2).is_ok(),
			"linear superpage must cover the trampoline alias"
		);
		set_root(0);
	}

	#[test]
	fn test_split_mega_leaf_preserves_rsw() {
		// VA 取在 2 MiB 区间内的第 7 页, 使拆分不依赖 VA 恰好落在区间起点。
		let va = 0x2000_7000_u64;
		let pa = 0x8000_0000_u64;

		let mid = Table([Pte(0); 512]);
		let mut root = Table([Pte(0); 512]);
		link_root(&mut root, va, &mid);
		set_root(root.0.as_ptr() as u64);

		let flags = PTE_U | PTE_R | PTE_W | PTE_RSW_SHARED;
		assert!(map_page(va, pa, flags, LEVEL_MEGA).is_ok());
		assert!(split_mega_leaf(va));

		let slot = mid.0[paging::get_vpn(va, 1)];
		assert!((slot.0 & PTE_V) != 0, "");
		assert!(!slot.is_leaf(), "");

		let l3 = (slot.ppn() << PAGE_SHIFT) as *const Pte;
		for i in 0..512_usize {
			let pte = unsafe { *l3.add(i) };
			assert!((pte.0 & PTE_V) != 0, "{i} does not set shared pte");
			assert!(
				(pte.0 & PTE_RSW_SHARED) != 0,
				"{i} lossed shared attributes"
			);
			assert_eq!(
				pte.0 & (PTE_U | PTE_R | PTE_W),
				flags & (PTE_U | PTE_R | PTE_W),
				"{i} sets wrong rwx-bits"
			);
			assert_eq!(
				pte.ppn() << PAGE_SHIFT,
				pa + (i as u64) * PAGE_SIZE,
				"{i} sets a wrong pa"
			);
		}

		set_root(0);
	}

	/// 规范形式之外的 VA 一律被拒绝, 且不在与它共用根表索引的槽位上留下页表项。
	///
	/// VA 2^38 的 VPN[2] 为 0x100, 与线性窗口基址 LINEAR_MAP_OFFSET 的 VPN[2] 相同。
	/// 修复前按该 VA 建立映射会在根表的 0x100 槽位上写入指向新页表页的指针项, 管理器
	/// 随后的线性窗口访问与页表访问在该槽位上读到的是这张新表, 两处同时失效。
	#[test]
	fn test_non_canonical_va_leaves_the_shared_root_slot_alone() {
		let va = 1_u64 << 38;
		let root = Table([Pte(0); 512]);
		set_root(root.0.as_ptr() as u64);

		assert_eq!(
			map_page(va, 0x8000_0000, PTE_U | PTE_R | PTE_W, LEVEL_PAGE),
			Err(MapError::NonCanonical),
			"a non-canonical va must be refused"
		);

		let index = paging::get_vpn(LINEAR_MAP_OFFSET, 0);
		assert_eq!(
			index,
			paging::get_vpn(va, 0),
			"the two vas must share a root slot"
		);
		assert_eq!(
			root.0[index].0, 0,
			"the root slot shared with the linear window must stay empty"
		);

		assert_eq!(
			va_real_page_level(va),
			None,
			"no level for a non-canonical va"
		);
		assert_eq!(leaf_pte_flags(va), None, "no flags for a non-canonical va");
		assert_eq!(get_pa(va), None, "no pa for a non-canonical va");
		assert!(!unmap_page(va, LEVEL_PAGE), "nothing to unmap");

		set_root(0);
	}

	/// 线性窗口的 VA 取规范形式, 其上的映射与遍历不受规范形式判定影响。
	#[test]
	fn test_linear_window_va_still_maps() {
		let va = LINEAR_MAP_OFFSET + 0x8000_0000;
		let root = Table([Pte(0); 512]);
		set_root(root.0.as_ptr() as u64);

		assert!(
			map_page(va, 0x8000_0000, PTE_R | PTE_W, LEVEL_GIGA).is_ok(),
			"the linear window is canonical"
		);
		assert_eq!(va_real_page_level(va), Some(LEVEL_GIGA), "");
		assert_eq!(get_pa(va + 0x1234), Some(0x8000_1234), "");

		set_root(0);
	}

	#[test]
	fn test_fork_seal_chunk_retires_the_instr_cursor() {
		unsafe {
			paging::FORK_CHUNK_PA = [0x8000_0000, 0x4000_0000];
			paging::FORK_CHUNK_LEFT = [7, 512];
		}
		paging::fork_seal_chunk();

		unsafe {
			assert_eq!(paging::FORK_CHUNK_PA[ENCLAVE_MEM_ATTR_INSTR as usize], 0);
			assert_eq!(paging::FORK_CHUNK_LEFT[ENCLAVE_MEM_ATTR_INSTR as usize], 0);
			assert_eq!(
				paging::FORK_CHUNK_PA[ENCLAVE_MEM_ATTR_DATA as usize],
				0x8000_0000
			);
			assert_eq!(paging::FORK_CHUNK_LEFT[ENCLAVE_MEM_ATTR_DATA as usize], 7);
		}
	}
}

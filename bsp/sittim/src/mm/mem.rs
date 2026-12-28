//! 页池分配器与内存管理。 memory.c + page_pool.c 逻辑。
//!
//! 设计：
//! - 用相对偏移量而非绝对地址。
//! - S-mode 页表与内核栈落在当前 sittim 的数据分区内, 自 sittim 映像末尾页对齐处起,
//!   与当前 sittim 的数据段和 BSS 段共用该分区。
//! - U 模式的栈、argv 页与较小载荷的暂存区落在飞地数据分区内:M 模式把
//!   [载荷暂存][argv 页][U 模式栈] 放在数据分区尾部; 更大的载荷单独授予数据分区.
//!   堆与 mmap 区经 `enclave_call_mem_alloc` 逐个分区申请。

use crate::consts::*;
use crate::context::{self, PoolDesc};
use crate::ecall_aux;
use crate::paging;
use crate::prim::arith::{align_down, align_up};
use crate::trap::hang;

//  页池初始化

#[inline]
pub fn init_smode_pool(pa: u64, va: u64, size: u64) {
	context::ctx_mut().smode_pool = PoolDesc {
		pa,
		va,
		size,
		used_pages: 0,
	};
}

//  页池分配

/// 从 S-mode 页池分配 `n` 个物理页，返回物理地址；池耗尽返回 `!0u64`。
///
/// 不再在此处 hang：由调用方决定是向上层报 OOM 还是视为致命错误
fn pool_alloc(n: u64) -> u64 {
	let ctx = context::ctx();
	let expected = ctx.smode_pool.used_pages + n;
	if expected * PAGE_SIZE > ctx.smode_pool.size {
		return !0u64;
	}
	let pa = ctx.smode_pool.pa + ctx.smode_pool.used_pages * PAGE_SIZE;
	context::ctx_mut().smode_pool.used_pages = expected;
	pa
}

/// S-mode 页池分配: 池耗尽属启动期致命错误, fail-stop.
pub fn alloc_smode_page(n: u64) -> u64 {
	let pa = pool_alloc(n);
	if pa == !0u64 {
		hang::fault_halt("alloc_smode_page: out of pages\n");
	}
	pa
}

/// S-mode 页池分配: 池耗尽返回 `!0u64`, 由调用方决定向上报错还是视为致命。
///
/// 载荷可控的路径必须走本函数: 这些请求不得让
/// 可信管理程序自身停止服务, 否则载荷一次越界的内存请求即可使整个飞地失联,
/// 对宿主表现为, 与载荷仍在计算无法区分。
#[inline]
pub fn try_alloc_smode_page(n: u64) -> u64 {
	pool_alloc(n)
}

/// 向 M 模式申请一段可容纳 `pages` 个 4 KiB 页的连续分区, 分区类别取 `attr`
/// 正常返回该段分区的物理基址, 池中无足够的连续分区时
/// 否则返回 `!0u64`, 此时不占用任何分区。
///
/// 供需要把整段虚拟区间落在连续物理区的调用方使用: 一次申请即保证区间内各处连续,
/// 不必逐页申请再拼接。分区数向上取整到 2 MiB, 故所得区间不小于请求的字节数。
pub fn alloc_adjacent_pages(pages: u64, attr: u64) -> u64 {
	let partitions = align_up(pages * PAGE_SIZE, CHUNK_2M_SIZE) >> CHUNK_2M_SHIFT;
	if partitions == 0 {
		return !0u64;
	}
	let (granted, pa) = ecall_aux::enclave_call_mem_alloc(partitions, attr);
	if granted < partitions {
		return !0u64;
	}
	pa
}

/// `paddr` 所在分区是否属于管理器自身占用, 不可由单段映射整块改判.
///
/// 数据分区承载 sittim 的数据段、BSS 段、S 模式页池与用户数据, 始终受保护.
/// 启动代码分区在 513 号调用释放之前承载启动代码, 同样受保护; 释放之后只承载
/// 本 TA 的代码段, 可由装载流程改判类别.
pub fn is_managed_partition(
	boot_pa: u64,
	data_pa: u64,
	granted_end_pa: u64,
	is_boot_code_released: bool,
	paddr: u64,
) -> bool {
	if paddr >= data_pa && paddr < granted_end_pa {
		return true;
	}
	paddr == boot_pa && !is_boot_code_released
}

/// `pa` 所在的分区是否仅归某一段映射独占, 因而可整块改判类别.
pub fn is_dedicated_partition(pa: u64) -> bool {
	let ctx = context::ctx();
	let paddr = pa & !(CHUNK_2M_SIZE - 1);
	!is_managed_partition(
		ctx.boot_pa,
		ctx.data_pa,
		ctx.granted_end_pa,
		ctx.is_boot_code_released,
		paddr,
	)
}

/// 把覆盖 [pa, pa + bytes) 的整数个 2 MiB 分区改判为 `attr`, 成功返回 true。
///
/// 类别是分区的属性, 故 `pa` 须按分区对齐, 区间涉及的每个分区整块改判。该区间由
/// 调用方独占, 区间之外的分区不受影响; 与飞地管理器镜像共用的分区一律拒绝。
/// 由数据类改判为指令类之后, 分区只登记读与执行权限,写入将被拒绝。
pub fn set_partition_attr(pa: u64, bytes: u64, attr: u64) -> bool {
	if (pa & (CHUNK_2M_SIZE - 1)) != 0 {
		return false;
	}
	let partitions = align_up(bytes, CHUNK_2M_SIZE) >> CHUNK_2M_SHIFT;
	if partitions == 0 {
		return false;
	}
	for i in 0..partitions {
		if !is_dedicated_partition(pa + i * CHUNK_2M_SIZE) {
			return false;
		}
	}
	ecall_aux::enclave_call_set_mem_attr(pa, partitions, attr) == 0
}

//  段映射

/// 用链接器符号将 enclave-man 自身各段映射到 VA 空间。
/// 链接器符号已由 entry.s 中的 PIE 重定位调整至运行时地址,
/// 无需再加 load_offset, 否则会 double-count base_pa.
///
/// 只读段组的末尾取 `_instr_class_end`, 不取 `_rodata_end`: 该组在 `.rodata` 之后
/// 还有 `.eh_frame`、`.dynsym`、`.dynstr`、哈希表与 `.rela.dyn`, 运行时都要读取。
/// 可写段组的起点取 `_data_class_start`, 不取 `_data_start`: 紧随类别分界的还有
/// `.dynamic` 与 `.got`, 二者由启动期的重定位写入。
pub fn map_sections() {
	let ctx = context::ctx();
	let code_va_ofs = ctx.code_va_offset();
	let data_va_ofs = ctx.data_va_offset();
	// 启动期符号的运行时地址落在完整映像 (boot_pa) 中; 代码段改映到共享代码段,
	// 数据段仍位于映像内的原物理位置.
	let code_delta = ctx.code_pa.wrapping_sub(ctx.boot_pa);
	let data_delta = 0u64;

	unsafe extern "C" {
		static _text_start: u8;
		static _text_end: u8;
		static _rodata_start: u8;
		static _instr_class_end: u8;
		static _data_class_start: u8;
		static _data_end: u8;
		static _bss_start: u8;
		static _bss_end: u8;
	}

	// 逐个映射各段，避免 Rust 2024 下 macro token pasting 的限制
	unsafe {
		map_one_section(
			(&raw const _text_start as u64).wrapping_add(code_delta),
			(&raw const _text_end as u64).wrapping_add(code_delta),
			code_va_ofs,
			PTE_X,
		);
		map_one_section(
			(&raw const _rodata_start as u64).wrapping_add(code_delta),
			(&raw const _instr_class_end as u64).wrapping_add(code_delta),
			code_va_ofs,
			PTE_R,
		);
		map_one_section(
			(&raw const _data_class_start as u64).wrapping_add(data_delta),
			(&raw const _data_end as u64).wrapping_add(data_delta),
			data_va_ofs,
			PTE_R | PTE_W,
		);
		map_one_section(
			(&raw const _bss_start as u64).wrapping_add(data_delta),
			(&raw const _bss_end as u64).wrapping_add(data_delta),
			data_va_ofs,
			PTE_R | PTE_W,
		);
	}
}

/// 映射单个段：start_pa / end_pa -> VA = PA + va_offset。
unsafe fn map_one_section(sec_start: u64, sec_end: u64, va_offset: u64, flags: u64) {
	if sec_start >= sec_end {
		return;
	}
	let size = sec_end.wrapping_sub(sec_start);
	// VA = PA + va_offset (sec_start 是 PIE 重定位后的运行时 PA)
	let va = sec_start.wrapping_add(va_offset);
	for i in 0..align_up(size, PAGE_SIZE) >> PAGE_SHIFT {
		map_or_halt(
			va + i * PAGE_SIZE,
			align_down(sec_start, PAGE_SIZE) + i * PAGE_SIZE,
			flags,
			LEVEL_PAGE,
			"map_sections: page table\n",
		);
	}
}

/// 将 S-mode 页池映射到 VA 空间。
pub fn map_smode_page_pool() {
	let pool = context::ctx().smode_pool;

	for i in 0..pool.size >> PAGE_SHIFT {
		let pa = pool.pa + i * PAGE_SIZE;
		map_or_halt(
			pool.va + i * PAGE_SIZE,
			pa,
			PTE_R | PTE_W,
			LEVEL_PAGE,
			"map_smode_page_pool: page table\n",
		);
	}
}

/// 启动期建立映射。失败则打印消息, 重新打开全局中断后挂起当前 hart, 不再返回。
fn map_or_halt(va: u64, pa: u64, flags: u64, level: u8, msg: &str) {
	if paging::map_page(va, pa, flags, level).is_err() {
		hang::fault_halt(msg);
	}
}

//  栈分配

#[unsafe(no_mangle)]
pub unsafe extern "C" fn alloc_smode_stack() -> u64 {
	let pool = context::ctx().smode_pool;
	let pa = alloc_smode_page(SMODE_STACK_SIZE >> PAGE_SHIFT);
	pool.va + (pa - pool.pa) + SMODE_STACK_SIZE
}

/// 从 S-mode 页池分配一块线程内核栈 (不挂起), 返回栈顶 VA; 池耗尽返回 0。
///
/// 页面由启动期的 map_smode_page_pool 预映射, 本分配只向前推进 used_pages。
/// 调用方 (thread::clone_handler) 在池耗尽时返回 ENOMEM 而非挂死内核。
pub fn try_alloc_thread_kstack(kstack_size: u64) -> u64 {
	let pool = context::ctx().smode_pool;
	let pa = pool_alloc(kstack_size >> PAGE_SHIFT);
	if pa == !0u64 {
		return 0;
	}
	pool.va + (pa - pool.pa) + kstack_size
}

/// 单载荷与批成员额外申请的载荷暂存分区范围 `(基址, 分区数)`.
///
/// 载荷暂存在本飞地数据分区内时不归还; 超出数据分区余量而单独占用的分区
/// 在 ELF 装载完成后归还. 区间须按分区对齐, 不满足时返回 None.
pub fn payload_staging_span(
	payload_pa: u64,
	payload_size: u64,
	data_pa: u64,
	granted_end_pa: u64,
) -> Option<(u64, u64)> {
	if payload_pa == 0 || payload_size == 0 {
		return None;
	}
	if payload_pa >= data_pa && payload_pa < granted_end_pa {
		return None;
	}
	if (payload_pa & (CHUNK_2M_SIZE - 1)) != 0 {
		return None;
	}
	let parts = align_up(payload_size, CHUNK_2M_SIZE) >> CHUNK_2M_SHIFT;
	if parts == 0 {
		return None;
	}
	Some((payload_pa, parts))
}

/// 多载荷单项暂存分段中只含载荷的前若干分区 `(基址, 分区数)`.
///
/// 每项分段末尾的一个分区固定承载 argv 页与 U 模式栈; 前面的分区只存放载荷,
/// 在该项装载完成后归还. 分段仅占一个分区时无需归还.
pub fn as_one_payload_staging_span(
	payload_pa: u64,
	payload_size: u64,
) -> Option<(u64, u64)> {
	if payload_pa == 0 || payload_size == 0 {
		return None;
	}
	if (payload_pa & (CHUNK_2M_SIZE - 1)) != 0 {
		return None;
	}
	let total = payload_size.checked_add(ENCLAVE_PAYLOAD_TAIL_SIZE)?;
	let total_parts = align_up(total, CHUNK_2M_SIZE) >> CHUNK_2M_SHIFT;
	if total_parts <= 1 {
		return None;
	}
	Some((payload_pa, total_parts - 1))
}

/// 归还装载完成后不再需要的载荷暂存分区, 并解除其线性别名映射.
///
/// 单载荷与批成员仅归还超出数据分区的暂存分区; 多载荷项仅归还单项分段中
/// 不承载 argv 与 U 模式栈的前若干个分区. 暂存在数据分区内或无额外分区时
/// 不做处理.
pub fn release_payload_staging(payload_pa: u64, payload_size: u64, is_as_one: bool) {
	let ctx = context::ctx();
	let span = if is_as_one {
		as_one_payload_staging_span(payload_pa, payload_size)
	} else {
		payload_staging_span(
			payload_pa,
			payload_size,
			ctx.data_pa,
			ctx.granted_end_pa,
		)
	};
	let Some((pa, parts)) = span else {
		return;
	};
	let end = pa + parts * CHUNK_2M_SIZE;
	if !paging::unmap_linear_range(pa, end) {
		hang::fault_halt("unmap_linear_range: page table\n");
	}
	if ecall_aux::enclave_call_mem_free(pa, parts) != 0 {
		hang::fault_halt("release payload staging failed\n");
	}
}

/// 把 argv 页之后的 `UMODE_STACK_SIZE_TOTAL` 字节映射为 U 模式栈.
///
/// `argv_pa` 指向执行环境尾部的 argv 页; 该页之后的物理页连续存放 U 模式栈,
/// 因此栈底页与 argv 页是不同的物理页. 执行环境尾部位于数据分区或单项分段的末尾,
/// 高地址端对齐到 2 MiB.
pub fn alloc_map_umode_stack(argv_pa: u64) -> u64 {
	let pages = UMODE_STACK_SIZE_TOTAL >> PAGE_SHIFT;
	let bottom_pa = argv_pa + PAGE_SIZE;
	let bottom_va = UMODE_STACK_TOP_VA - UMODE_STACK_SIZE_TOTAL;

	for i in 0..pages {
		map_or_halt(
			bottom_va + i * PAGE_SIZE,
			bottom_pa + i * PAGE_SIZE,
			PTE_U | PTE_R | PTE_W,
			LEVEL_PAGE,
			"alloc_map_umode_stack: page table\n",
		);
	}
	UMODE_STACK_TOP_VA
}

/// 把共享代码段末页映射为信号处理函数返回时执行的 rt_sigreturn 入口页.
///
/// 该页在 M 模式建立共享代码段时写入 `addi a7, x0, 139` 与 `ecall` 两条指令.
/// 用户在信号处理函数返回时跳转到固定虚拟地址 `RT_SIGRETURN_ENTRY_VA`, 执行
/// rt_sigreturn 系统调用恢复被信号中断的现场. 该页只读可执行并带共享位, 进程式
/// clone 时父子进程共用共享代码段末页的同一物理页.
pub fn install_rt_sigreturn_entry(code_pa: u64, code_len: u64) -> bool {
	if code_len <= PAGE_SIZE {
		return false;
	}
	let entry_pa = code_pa + code_len - PAGE_SIZE;
	let flags = PTE_U | PTE_R | PTE_X | PTE_RSW_SHARED;
	if paging::map_page(RT_SIGRETURN_ENTRY_VA, entry_pa, flags, LEVEL_PAGE).is_err()
	{
		return false;
	}
	paging::fence_i();
	true
}

/// 将用户 argv 从 argv 页的物理地址映射到 U-mode VA.
///
/// argv 数据位于 `argv_pa` 指向的单个 4 KiB 页内, 故只映射这一页; M 模式在
/// 创建或交付时已核对总字节数不超过 `PAGE_SIZE`. 各指针改写为页内偏移与
/// argv 页 VA 之和, 与线性映射视图中的字符串一一对应.
pub fn map_user_argv(argv_pa: u64, argc: u64) {
	let va_argv = UMODE_STACK_TOP_VA;
	let argv_ptr = argv_pa.wrapping_add(LINEAR_MAP_OFFSET) as *mut u64;

	for i in 0..argc as usize {
		unsafe {
			let val = argv_ptr.add(i).read_volatile();
			let off = val % PAGE_SIZE;
			argv_ptr.add(i).write_volatile(va_argv + off);
		}
	}
	map_or_halt(
		va_argv,
		argv_pa,
		PTE_U | PTE_R | PTE_W,
		LEVEL_PAGE,
		"map_user_argv: page table\n",
	);
}

//  brk, 即 U-mode 堆扩展

/// 按 2 MiB 块把 U-mode VA 区间 [from, to) 建成映射, 返回实际映射到的 VA 上界。
///
/// 每个块经一次 M-mode 分区申请取得, 整块由本次映射占用。块内按 2 MiB 超页覆盖:
/// 超页之下不存在下一级页表, 块内不能再落 4 KiB 页, 故同一 VA 块只能由单一粒度
/// 覆盖, 同一 VA 一经映射即不再二次映射。
///
/// 取得的分区类别由 `flags` 的可执行位决定。
pub fn grow_umode_va(from: u64, to: u64, flags: u64) -> u64 {
	// 用户空间的映射止于 UMODE_VA_LIMIT: 越界的块与低半区共用根表项, 建立映射会改写
	// 另一个 VA 的页表项。上界之下按块推进, 故返回的上界可能略低于请求的上界。
	let to = if to > UMODE_VA_LIMIT {
		UMODE_VA_LIMIT
	} else {
		to
	};
	let mut va = from;
	let attr = attr_of_pte_flags(flags);

	while va < to {
		let (granted, pa) =
			ecall_aux::enclave_call_mem_alloc(MEM_ALLOC_BLOCKS_PER_CALL, attr);
		if granted == 0 {
			return va;
		}
		for i in 0..granted {
			let r = paging::map_page(
				va + i * CHUNK_2M_SIZE,
				pa + i * CHUNK_2M_SIZE,
				flags,
				LEVEL_MEGA,
			);
			if r.is_err() {
				return va + i * CHUNK_2M_SIZE;
			}
		}
		va += granted * CHUNK_2M_SIZE;
	}

	va
}

/// 一段映射为 4 KiB 页时所归属的分区类别: 带可执行位 (PTE_X) 的映射从指令类
/// 取得内存, 其余从数据类取得。
///
/// 类别是整块 2 MiB 分区的属性, 故由映射的可执行位唯一决定: 同一段映射的各页
/// 同属一类, 一个分区也因此不会被同一次分配拆给两类映射。
pub fn attr_of_pte_flags(flags: u64) -> u64 {
	if (flags & PTE_X) != 0 {
		ENCLAVE_MEM_ATTR_INSTR
	} else {
		ENCLAVE_MEM_ATTR_DATA
	}
}

/// 在指定 VA 处按 4 KiB 粒度映射 `pages` 页, 供 MAP_FIXED 使用。
///
/// 该区间不经过映射区的页计数, 故不做块独占: 每次调用申请一段连续分区, 段内未
/// 用到的页不建立映射。申请失败或该处已被超页覆盖时返回 false, 由调用方回 ENOMEM。
///
/// 指令类映射的物理区先按数据类申请并映射为可写, 供调用方写入内容; 写入完成后由
/// 调用方把分区改判为指令类, 并把叶子项恢复为 `flags`。
pub fn map_umode_pages(va: u64, pages: u64, flags: u64) -> bool {
	if !is_umode_page_range(va, pages) {
		return false;
	}
	let pa = alloc_adjacent_pages(pages, ENCLAVE_MEM_ATTR_DATA);
	if pa == !0u64 {
		return false;
	}
	let leaf_flags = if attr_of_pte_flags(flags) == ENCLAVE_MEM_ATTR_INSTR {
		flags | PTE_R | PTE_W
	} else {
		flags
	};
	map_pages_at(va, pa, pages, leaf_flags)
}

/// 让 [dst_va, dst_va + pages * PAGE_SIZE) 指向 [src_va, ...) 已映射的同一批物理页。
///
/// 供 mremap 搬移共享映射使用: 共享映射的目的区间必须与源区间共用物理页, 逐字节
/// 复制会使两个地址各自持有副本, 与共享语义相反。源区间有未映射的页时返回 false。
pub fn alias_umode_pages(src_va: u64, dst_va: u64, pages: u64, flags: u64) -> bool {
	if !is_umode_page_range(dst_va, pages) {
		return false;
	}
	for i in 0..pages {
		let Some(pa) = paging::get_pa(src_va + i * PAGE_SIZE) else {
			return false;
		};
		if paging::map_page(dst_va + i * PAGE_SIZE, pa, flags, LEVEL_PAGE).is_err() {
			return false;
		}
	}
	true
}

//  mmap 匿名映射区

/// 在 [va, va + pages * PAGE_SIZE) 建立 4 KiB 映射, 物理页自 `pa` 起连续。
///
/// 只用于后备物理内存由调用方保管的场景 (按块切分的 mmap 区): 页的物理地址由
/// 块的物理基址加块内偏移算出, 故不能走 map_umode_pages。
pub fn map_pages_at(va: u64, pa: u64, pages: u64, flags: u64) -> bool {
	for i in 0..pages {
		if paging::map_page(
			va + i * PAGE_SIZE,
			pa + i * PAGE_SIZE,
			flags,
			LEVEL_PAGE,
		)
		.is_err()
		{
			return false;
		}
	}
	true
}

/// 映射区中第 *page_index* 页的 VA。
fn mmap_page_va(page_index: u64) -> u64 {
	UMODE_MMAP_BASE + page_index * PAGE_SIZE
}

/// VA *va* 在映射区中的页号。
fn mmap_page_index_of(va: u64) -> u64 {
	(va - UMODE_MMAP_BASE) >> PAGE_SHIFT
}

/// 映射区已交付部分的末端 VA, 即下一次交付的起始地址。
fn mmap_region_end() -> u64 {
	mmap_page_va(context::ctx().umode_mmap_pages_used)
}

/// mmap 匿名映射区可交付的页数: 自 UMODE_MMAP_BASE 起至用户空间上界。
const MMAP_REGION_PAGES: u64 = (UMODE_VA_LIMIT - UMODE_MMAP_BASE) >> PAGE_SHIFT;

/// 虚拟地址区间 [start, start + bytes) 是否整体落在用户空间内。
///
/// Sv39 按 VPN 的 9 位字段查表, 不小于 `UMODE_VA_LIMIT` 的 VA 与低半区的某个 VA 共用
/// 同一组页表项, 在该区间建立映射会改写另一个 VA 的页表项。上方溢出同样视为越界。
pub fn is_umode_va_range(start: u64, bytes: u64) -> bool {
	match start.checked_add(bytes) {
		Some(end) => end <= UMODE_VA_LIMIT,
		None => false,
	}
}

/// 自 *st_va* 起 *page_num* 个 4 KiB 页是否整体落在用户空间内。
fn is_umode_page_range(st_va: u64, page_num: u64) -> bool {
	let Some(bytes) = page_num.checked_mul(PAGE_SIZE) else {
		return false;
	};
	page_num != 0 && is_umode_va_range(st_va, bytes)
}

/// 自页计数 *st_page* 起 *page_num* 个 4 KiB 页是否仍在 mmap 映射区内。
fn is_mmap_pages_in_region(st_page: u64, page_num: u64) -> bool {
	match st_page.checked_add(page_num) {
		Some(end) => end <= MMAP_REGION_PAGES,
		None => false,
	}
}

/// 从 mmap 匿名映射区取一段 VA 并建成映射, 返回起始 VA; 失败返回 0。
///
/// 映射区按 4 KiB 页计数推进 (umode_mmap_pages_used), 映射 VA 与块边界都由该
/// 计数导出。请求大小只决定交付多少页, 不改变块的划分: 长度非 4 KiB 对齐时向上
/// 取整到页, 任意长度的请求都可能跨块, 跨块时为下一个块取后备
/// 内存后继续。
///
/// 数据类的请求可与其他数据类请求共用同一块的后备物理内存: 一个 2 MiB 块最多拆成
/// 512 次 4 KiB 页使用。指令类的请求整块独占, 不参与块内切分。
pub fn take_mmap_region(bytes: u64, pte_flags: u64) -> u64 {
	// 长度不小于用户空间上界时, 按页与按块的取整都会向上溢出而出小值, 后续算式因此
	// 接受一个远大于映射区的区间。提前拒绝使算式只在无溢出的区间内求值。
	if bytes == 0 || bytes > UMODE_VA_LIMIT {
		return 0;
	}
	let pages = align_up(bytes, PAGE_SIZE) >> PAGE_SHIFT;

	// 指令类的请求整块独占, 不参与块内切分: 交付的物理区随后整块改判为指令类,
	// 块内若有其它映射会随之失去原有权限。物理区按数据类取得并映射为可写, 供调用方
	// 写入内容; 写入完成后由调用方改判并把叶子项恢复为请求的权限。
	if attr_of_pte_flags(pte_flags) == ENCLAVE_MEM_ATTR_INSTR {
		let aligned = align_up(context::ctx().umode_mmap_pages_used, CHUNK_2M_PAGES);
		let blocks = align_up(pages * PAGE_SIZE, CHUNK_2M_SIZE) >> CHUNK_2M_SHIFT;
		if !is_mmap_pages_in_region(aligned, blocks * CHUNK_2M_PAGES) {
			return 0;
		}
		let va = mmap_page_va(aligned);
		let pa =
			alloc_adjacent_pages(blocks * CHUNK_2M_PAGES, ENCLAVE_MEM_ATTR_DATA);
		if pa == !0u64 {
			return 0;
		}
		if !map_pages_at(va, pa, pages, pte_flags | PTE_R | PTE_W) {
			return 0;
		}
		// 已交付页计数越过块边界, 原正在切分的块不再交付, 其后备物理内存随之作废。
		context::ctx_mut().umode_curr_mmap_pa = 0;
		context::ctx_mut().umode_mmap_pages_used = aligned + blocks * CHUNK_2M_PAGES;
		return va;
	}

	if pages >= CHUNK_2M_PAGES {
		// 达到一整块及以上: 用 2 MiB 超页覆盖。超页叶子之下不存在下一级页表,
		// 块内不能再落 4 KiB 页, 故页计数不在块边界时先推进到块边界。
		let used = context::ctx().umode_mmap_pages_used;
		let aligned = align_up(used, CHUNK_2M_PAGES);
		let blocks = align_up(pages * PAGE_SIZE, CHUNK_2M_SIZE) >> CHUNK_2M_SHIFT;
		if !is_mmap_pages_in_region(aligned, blocks * CHUNK_2M_PAGES) {
			return 0;
		}
		let va = mmap_page_va(aligned);
		let end = va + blocks * CHUNK_2M_SIZE;
		if grow_umode_va(va, end, pte_flags) < end {
			return 0;
		}
		// 交付之后的页计数落在块边界, 正在切分的块不再被交付, 其后的不足一块的请求
		// 另行取得后备内存。
		context::ctx_mut().umode_curr_mmap_pa = 0;
		context::ctx_mut().umode_mmap_pages_used = aligned + blocks * CHUNK_2M_PAGES;
		return va;
	}

	// 不足一整块: 在块内按 4 KiB 页交付, 页计数每跨过块边界就为新的块取后备内存。
	if !is_mmap_pages_in_region(context::ctx().umode_mmap_pages_used, pages) {
		return 0;
	}
	let va = mmap_region_end();
	let mut done = 0u64;
	// 正在切分的块的后备物理内存基址。交付失败时该值不写回, 使它始终描述末页所在的
	// 块, 供 mremap 的原地长度变化判定页计数是否仍落在同一个块内。
	let mut split_pa = context::ctx().umode_curr_mmap_pa;
	while done < pages {
		let in_block = context::ctx().umode_mmap_pages_used & (CHUNK_2M_PAGES - 1);
		if in_block == 0 {
			let pa = alloc_adjacent_pages(CHUNK_2M_PAGES, ENCLAVE_MEM_ATTR_DATA);
			if pa == !0u64 {
				break;
			}
			split_pa = pa;
		}
		let room = CHUNK_2M_PAGES - in_block;
		let n = if pages - done < room {
			pages - done
		} else {
			room
		};
		let pa = split_pa + in_block * PAGE_SIZE;
		if !map_pages_at(va + done * PAGE_SIZE, pa, n, pte_flags) {
			break;
		}
		context::ctx_mut().umode_curr_mmap_pa = split_pa;
		context::ctx_mut().umode_mmap_pages_used += n;
		done += n;
	}

	//  已交付的部分保留，返回 0 由调用方回 ENOMEM。
	if done < pages {
		return 0;
	}
	va
}

/// 正在切分的块所描述的 2 MiB 块的起始 VA; 后备物理内存基址
/// (umode_curr_mmap_pa) 为 0, 或页计数为 0 时为 None。
///
/// 该值由页计数导出, 页计数落在块边界时是刚填满的块的起点。
fn mmap_split_block_start() -> Option<u64> {
	let pages = context::ctx().umode_mmap_pages_used;
	if context::ctx().umode_curr_mmap_pa == 0 || pages == 0 {
		return None;
	}
	let last_page = mmap_page_va(pages - 1);
	Some(align_down(last_page, CHUNK_2M_SIZE))
}

/// 收缩能否原地完成: 该映射须是映射区的最后一段, 且收缩后的末页须与原末页落在同一个
/// 2 MiB 块内。
fn is_mmap_shrink_in_place_allowed(old_end: u64, new_end: u64) -> bool {
	// 该映射须是映射区的最后一段。
	if mmap_region_end() != old_end {
		return false;
	}
	// 收缩到块边界时块内偏移为 0, 下一次不足一块的请求重新取得后备物理内存, 原块不再
	// 被交付。
	if new_end % CHUNK_2M_SIZE == 0 {
		return true;
	}
	// 收缩后仍落在块内时, 块内交付按后备物理内存基址加块内偏移算出物理地址, 故收缩后的
	// 末页须与收缩前的末页同块 —— 跨越块边界的收缩会让两个不同的块共用同一片后备物理
	// 内存。
	mmap_split_block_start() == Some(align_down(new_end - PAGE_SIZE, CHUNK_2M_SIZE))
}

/// 扩容能否原地完成: 该映射须是映射区的最后一段, 且新增的末页须与原末页落在同一个
/// 2 MiB 块内。
fn is_mmap_grow_in_place_allowed(old_end: u64, new_end: u64) -> bool {
	// 该映射须是映射区的最后一段。
	if mmap_region_end() != old_end {
		return false;
	}
	// 新增页的物理地址按后备物理内存基址加块内偏移算出, 故新增的末页须与原末页同块 ——
	// 换块须先取得新的后备内存, 那属于 mremap 的搬移路径。
	match mmap_split_block_start() {
		Some(block_start) => {
			align_down(new_end - PAGE_SIZE, CHUNK_2M_SIZE) == block_start
		}
		None => false,
	}
}

/// mremap 的原地扩容/收缩: 成功返回 true, 调用方沿用原地址。
///
/// 仅当该映射是映射区的最后一段, 即其末页是映射区已交付的最后一页时才成立: 块内切分
/// 之后, 同一块内的后继映射也满足「末页已映射」这一较弱的条件, 按它扩容会覆盖后继
/// 映射。mremap 不带 prot, 新增页沿用原映射末页的权限位。
pub fn grow_mmap_in_place(addr: u64, old_size: u64, new_size: u64) -> bool {
	// 末址越过用户空间上界, 或两者的加法向上溢出时, 页计数与块边界都不再成立。
	let (Some(old_raw), Some(new_raw)) =
		(addr.checked_add(old_size), addr.checked_add(new_size))
	else {
		return false;
	};
	if new_raw > UMODE_VA_LIMIT {
		return false;
	}
	let old_end = align_up(old_raw, PAGE_SIZE);
	let new_end = align_up(new_raw, PAGE_SIZE);

	// 收缩: 只回退页计数, 页表项与物理内存保留 (与 munmap 一致, 不回收物理页)。
	if new_end <= old_end {
		if !is_mmap_shrink_in_place_allowed(old_end, new_end) {
			return false;
		}
		// 收缩后的页计数落在块边界时, 正在切分的块不再是末页所在的块, 其后的不足一块的
		// 请求另行取得后备内存。
		if new_end % CHUNK_2M_SIZE == 0 {
			context::ctx_mut().umode_curr_mmap_pa = 0;
		}
		context::ctx_mut().umode_mmap_pages_used = mmap_page_index_of(new_end);
		return true;
	}

	if !is_mmap_grow_in_place_allowed(old_end, new_end) {
		return false;
	}
	let flags = match paging::leaf_pte_flags(old_end - PAGE_SIZE) {
		Some(f) => f,
		None => {
			return false;
		}
	};
	let pa = context::ctx().umode_curr_mmap_pa
		+ (old_end - align_down(old_end, CHUNK_2M_SIZE));
	let pages = (new_end - old_end) >> PAGE_SHIFT;
	if !map_pages_at(old_end, pa, pages, flags) {
		return false;
	}
	context::ctx_mut().umode_mmap_pages_used = mmap_page_index_of(new_end);
	true
}

pub fn sys_brk_handler(new_brk: u64) -> u64 {
	let old_top = context::ctx().umode_heap_top;
	if new_brk == 0 {
		return old_top; // 仅查询
	}
	// 越过用户空间上界的堆顶无法建立映射, 按增长失败返回旧值。
	if new_brk > UMODE_VA_LIMIT {
		return old_top;
	}

	if new_brk <= old_top {
		// 收缩或不变: 只回退 brk。已映射的物理页不回收 —— 堆的分区只增不减,
		// 由 M-mode 在飞地终止时整块回收。
		context::ctx_mut().umode_heap_top = new_brk;
		return new_brk;
	}

	// 向上扩展: 堆的已映射上界按 2 MiB 块推进, 与 brk 值解耦。
	let need_end = align_up(align_up(new_brk, PAGE_SIZE), CHUNK_2M_SIZE);
	let mapped_end = context::ctx().umode_heap_mapped_end;

	if need_end > mapped_end {
		let got = grow_umode_va(mapped_end, need_end, PTE_U | PTE_R | PTE_W);
		context::ctx_mut().umode_heap_mapped_end = got;
		if got < need_end {
			// 增长未完全满足 (M-mode 拒绝或池耗尽): 返回旧 brk, 让 musl 判定失败
			// (malloc 返回 NULL), 而不是返回未映射的 new_brk 造成后续缺页。
			return old_top;
		}
	}

	context::ctx_mut().umode_heap_top = new_brk;
	new_brk
}

//  S 模式页池边界

/// 求数据分区内 S 模式页池的物理上界 (不含).
///
/// `argv_pa` 为 0 表示本飞地没有随启动参数交付的 argv 尾部, 页池使用数据分区
/// 全部剩余空间. 否则 argv 页与 U 模式栈占据数据分区末尾, 页池止于 argv 页;
/// 载荷暂存位于数据分区内时, 页池进一步止于载荷暂存区起点.
pub fn smode_pool_end(
	data_pa: u64,
	data_end_pa: u64,
	payload_pa: u64,
	argv_pa: u64,
) -> u64 {
	if argv_pa == 0 {
		return data_end_pa;
	}
	if payload_pa >= data_pa && payload_pa < argv_pa {
		return payload_pa;
	}
	argv_pa
}

//  镜像布局核对

/// 核对飞地管理器镜像的布局, 返回第一个不满足的不变式。
///
/// 授予的区间以 2 MiB 分区为单位划分类别:
/// - 指令类越过分区 0 时会侵入按数据类登记的分区, 该分区只登记读与写权限,
///   其上的取指被拒绝;
/// - 该飞地的 S 模式页池自 sittim 映像末尾起落在同一个数据分区内, 故映像末尾
///   必须按页对齐, 且授予区间在映像末尾之后须给页池留下至少一块初始内核栈的空间;
/// - 授予的分区数不足时 sittim 映像被截断, `.bss` 之后的段不可访问.
///
/// `image_base_pa` 是镜像的物理起始地址, 也是起始代码分区的基点;
/// `instr_class_end` 是只读段组的末尾, `end_pa` 是镜像的末尾 (含 `.bss`),
/// `partition_num` 是 CREATE 授予本飞地的分区数。
pub fn check_img_layout(
	image_base_pa: u64,
	instr_class_end: u64,
	end_pa: u64,
	partition_num: u64,
) -> Result<(), &'static str> {
	if instr_class_end.wrapping_sub(image_base_pa) > CHUNK_2M_SIZE {
		return Err("sittim: RO sections overflow the code class\n");
	}
	let image_size = end_pa.wrapping_sub(image_base_pa);
	if image_size % PAGE_SIZE != 0 {
		return Err("sittim: image end is not page aligned\n");
	}
	let granted = partition_num * CHUNK_2M_SIZE;
	if granted < image_size {
		return Err("sittim: granted partitions do not cover the image\n");
	}
	// 该飞地的 S 模式页池与 sittim 映像数据段、
	// BSS 共用数据分区, 剩余空间至少要容纳初始 S 模式内核栈.
	if granted - image_size < SMODE_STACK_SIZE {
		return Err("sittim: no space left for the S-mode page pool\n");
	}

	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn test_chunk_page_ratio() {
		assert_eq!(CHUNK_2M_SIZE % PAGE_SIZE, 0);
		assert_eq!(CHUNK_2M_SIZE >> PAGE_SHIFT, 512);
	}
}

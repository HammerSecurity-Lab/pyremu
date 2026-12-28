//! ELF64 加载

use crate::consts::*;
use crate::ecall_aux;
use crate::mem;
use crate::paging::{self, SetPageConfig};
use crate::prim::arith::{align_down, align_up};
use crate::println;

/// 载荷被拒绝时的退出码。
const PAYLOAD_REJECT_EXIT_CODE: u64 = 125;

/// 载荷无法执行: 向宿主报告原因并终止本飞地。
///
/// 本路径在 U 模式入口之前执行, 飞地内没有可执行的载荷, 也没有恢复路径。宿主经
/// ENTER 或 RESUME 的返回值取到运行状态 exited-err 与本退出码
pub fn reject_payload(reason: &str) -> ! {
	println!("{reason}\n");
	ecall_aux::enclave_call_exit(PAYLOAD_REJECT_EXIT_CODE)
}

/// 检查 ELF 格式 —— 对应 smode_entry 的 check_elf_format。
fn check_elf_format(
	elf_header: &elf::file::FileHeader<elf::endian::LittleEndian>,
	elf_size: u64,
) -> bool {
	if elf_header.class != elf::file::Class::ELF64
		|| elf_header.e_type != ET_EXEC
		|| elf_header.e_machine != EM_RISCV
	{
		return true;
	}

	let prog_head_end = elf_header.e_phoff
		+ (elf_header.e_phentsize as u64) * (elf_header.e_phnum as u64);
	if elf_size < prog_head_end || prog_head_end < elf_header.e_phoff {
		return true;
	}

	let sect_head_end = elf_header.e_shoff
		+ (elf_header.e_shentsize as u64) * (elf_header.e_shnum as u64);
	if elf_size < sect_head_end || sect_head_end < elf_header.e_shoff {
		return true;
	}

	false
}

/// Elf64_Word -> PTE flags —— 对应 set_pte_flag_via_elf64word。
fn set_pte_flag_via_elf64word(word: u32) -> u64 {
	let mut ret = PTE_V | PTE_U;
	if (PF_R & word) != 0 {
		ret |= PTE_R;
	}
	if (PF_W & word) != 0 {
		ret |= PTE_W;
	}
	if (PF_X & word) != 0 {
		ret |= PTE_X;
	}
	ret
}

/// 按 config 连续映射 `n_pages` 页, 未全部建成即无法继续加载本载荷。
fn map_range_or_reject(cfg: &SetPageConfig, n_pages: u64) {
	if paging::map_page_in_range(cfg, n_pages) < n_pages {
		reject_payload("elf: out of memory");
	}
}

/// 段的虚拟区间按页取整后的跨度, 即该段在地址空间内占用的字节数。
fn segment_mapped_size(prog_header: &elf::segment::ProgramHeader) -> u64 {
	let va_start = align_down(prog_header.p_vaddr, PAGE_SIZE);
	align_up(prog_header.p_vaddr + prog_header.p_memsz, PAGE_SIZE) - va_start
}

/// 核对各 PT_LOAD 段按页取整后的虚拟区间两两不相交。
///
/// 每段的内存取自各自申请的分区, 段的页区间相交时, 后装入的段会改写同一张页的叶子
/// 项, 先装入的段落在该页内的字节随即失去映射: 两个段各有自己的一份文件内容, 一张
/// 页只承载其中一个。故相交的布局在装入前即拒收, 不留下列入内存却无映射的字节。
///
/// 段的声明对齐只保证 p_vaddr 与 p_offset 对 p_align 同余, p_align 大于页大小时
/// 段与段可以相接于页内, 故此处按页取整后比较。
fn check_segments_page_disjoint(
	segments: elf::segment::SegmentTable<'_, elf::endian::LittleEndian>,
) -> bool {
	for (i, first) in segments.iter().enumerate() {
		if first.p_type != PT_LOAD || first.p_memsz == 0 {
			continue;
		}
		let first_start = align_down(first.p_vaddr, PAGE_SIZE);
		let first_end = first_start + segment_mapped_size(&first);
		for second in segments.iter().skip(i + 1) {
			if second.p_type != PT_LOAD || second.p_memsz == 0 {
				continue;
			}
			let second_start = align_down(second.p_vaddr, PAGE_SIZE);
			let second_end = second_start + segment_mapped_size(&second);
			if first_start < second_end && second_start < first_end {
				return false;
			}
		}
	}
	true
}

/// 指令类段的暂存区分配器: 把同属指令类的段依次装入共享的 2 MiB 分区.
///
/// 写入期间分区为数据类, 以便拷入文件内容; 一个分区用满之后或全部段写入完毕之后,
/// 整块改判为指令类. 超过一个分区的段单独申请连续分区, 写入完成后立即改判.
struct CodeArena {
	cur_pa: u64,
	used_pages: u64,
}

impl CodeArena {
	const fn new() -> Self {
		Self {
			cur_pa: 0,
			used_pages: 0,
		}
	}

	/// 结束当前分区: 把已写入指令类段的 2 MiB 分区整块改判为指令类.
	fn seal_current(&mut self) -> bool {
		if self.cur_pa == 0 {
			return true;
		}
		let pa = self.cur_pa;
		self.cur_pa = 0;
		self.used_pages = 0;
		mem::set_partition_attr(pa, CHUNK_2M_SIZE, ENCLAVE_MEM_ATTR_INSTR)
	}

	fn ensure_chunk(&mut self, recycled_code_pa: &mut Option<u64>) -> bool {
		if self.cur_pa != 0 {
			return true;
		}
		// 首个指令类分区优先复用已释放的启动代码分区; 之后才另向 M 模式申请.
		self.cur_pa = match recycled_code_pa.take() {
			Some(pa) => pa,
			None => mem::alloc_adjacent_pages(CHUNK_2M_PAGES, ENCLAVE_MEM_ATTR_DATA),
		};
		self.used_pages = 0;
		self.cur_pa != !0u64
	}

	/// 为指令类段分配 `pages` 个连续物理页, 返回 `(pa, 需单独改判的字节数)`.
	///
	/// 需单独改判的字节数为 0 时, 物理页属于当前的共享分区, 由 [`Self::seal_current`]
	/// 在分区用满或装载结束时整块改判. 非 0 时该段单独占用若干连续 2 MiB 分区,
	/// 调用方写入并设置最终页表项后按该字节数改判. 失败返回 `(!0, 0)`.
	fn alloc_pages(
		&mut self,
		pages: u64,
		recycled_code_pa: &mut Option<u64>,
	) -> (u64, u64) {
		if pages > CHUNK_2M_PAGES {
			let seal_bytes = page_count_blocks(pages) * CHUNK_2M_SIZE;
			let pa = mem::alloc_adjacent_pages(pages, ENCLAVE_MEM_ATTR_DATA);
			if pa == !0u64 {
				return (!0u64, 0);
			}
			return (pa, seal_bytes);
		}
		if self.cur_pa != 0
			&& self.used_pages + pages > CHUNK_2M_PAGES
			&& !self.seal_current()
		{
			return (!0u64, 0);
		}
		if !self.ensure_chunk(recycled_code_pa) {
			return (!0u64, 0);
		}
		let pa = self.cur_pa + self.used_pages * PAGE_SIZE;
		self.used_pages += pages;
		(pa, 0)
	}
}

/// 覆盖 `pages` 个 4 KiB 页所需的 2 MiB 分区数.
fn page_count_blocks(pages: u64) -> u64 {
	(pages + CHUNK_2M_PAGES - 1) / CHUNK_2M_PAGES
}

/// 把一段的文件内容拷入其物理页, 清零 BSS 部分并设置最终页表项.
///
/// 写入期间页表项带写权限; 段的最终权限由 `final_flags` 给出. 段的物理页由调用方
/// 提供且连续, `va_start` 为段虚拟区间按页对齐后的起点.
unsafe fn fill_segment(
	elf_va_base: u64,
	prog_header: elf::segment::ProgramHeader,
	flags: u64,
	final_flags: u64,
	pa: u64,
) {
	let va_start = align_down(prog_header.p_vaddr, PAGE_SIZE);
	let pages = segment_mapped_size(&prog_header) >> PAGE_SHIFT;
	map_range_or_reject(
		&(SetPageConfig {
			vbase: va_start,
			pbase: pa,
			flags: flags | PTE_R | PTE_W,
			level: LEVEL_PAGE,
		}),
		pages,
	);

	// 文件内容按整页拷入: 段的文件数据自 p_offset 起算, 与 p_vaddr 对页大小同余
	// (链接器保证), 故两侧同按页对齐后逐字节对应。
	let file_end_va =
		align_up(prog_header.p_vaddr + prog_header.p_filesz, PAGE_SIZE);
	if file_end_va > va_start {
		let src_va =
			elf_va_base.wrapping_add(align_down(prog_header.p_offset, PAGE_SIZE));
		unsafe {
			core::ptr::copy_nonoverlapping(
				src_va as *const u8,
				va_start as *mut u8,
				(file_end_va - va_start) as usize,
			);
		}
	}

	// BSS 部分清零。本段的物理页由本段独占, 清零不会改动其它段或文件内容。
	if prog_header.p_memsz > prog_header.p_filesz {
		unsafe {
			core::ptr::write_bytes(
				(prog_header.p_vaddr + prog_header.p_filesz) as *mut u8,
				0,
				(prog_header.p_memsz - prog_header.p_filesz) as usize,
			);
		}
	}

	for i in 0..pages {
		if !paging::set_leaf_flags(va_start + (i << PAGE_SHIFT), final_flags) {
			reject_payload("elf: protect segment failed");
		}
	}
}

/// 加载单个 PT_LOAD 段.
///
/// 段按是否可写分组: 指令类与只读段写入指令类暂存区, 共用 2 MiB 分区; 可写段优先
/// 从 S 模式页池分配连续页, 页池不足时另申请数据类分区. 写入完成后指令类分区整块
/// 改判为只读可执行; 可写段保留在数据类分区内.
///
/// `elf_va_base` 是载荷映像经线性别名 (PA + `LINEAR_MAP_OFFSET`) 的起始地址,
/// 文件内容自该处读取。
unsafe fn map_one_segment(
	elf_va_base: u64,
	prog_header: elf::segment::ProgramHeader,
	arena: &mut CodeArena,
	recycled_code_pa: &mut Option<u64>,
) {
	if prog_header.p_type != PT_LOAD || prog_header.p_memsz == 0 {
		return;
	}

	let is_instr_class =
		(prog_header.p_flags & PF_X) != 0 || (prog_header.p_flags & PF_W) == 0;
	let flags = set_pte_flag_via_elf64word(prog_header.p_flags);
	// 指令类的分区只登记读与执行权限, 故指令类段的最终页表项不保留写权限。
	let final_flags = if is_instr_class {
		flags & !PTE_W
	} else {
		flags
	};

	let pages = segment_mapped_size(&prog_header) >> PAGE_SHIFT;
	if is_instr_class {
		let (pa, seal_bytes) = arena.alloc_pages(pages, recycled_code_pa);
		if pa == !0u64 {
			reject_payload("elf: out of memory");
		}
		unsafe {
			fill_segment(elf_va_base, prog_header, flags, final_flags, pa);
		}
		if seal_bytes != 0
			&& !mem::set_partition_attr(pa, seal_bytes, ENCLAVE_MEM_ATTR_INSTR)
		{
			reject_payload("elf: classify segment failed");
		}
		return;
	}

	// 可写段优先使用数据分区内的 S 模式页池, 页池不足时另申请数据类分区。
	let mut pa = mem::try_alloc_smode_page(pages);
	if pa == !0u64 {
		pa = mem::alloc_adjacent_pages(pages, ENCLAVE_MEM_ATTR_DATA);
	}
	if pa == !0u64 {
		reject_payload("elf: out of memory");
	}
	unsafe {
		fill_segment(elf_va_base, prog_header, flags, final_flags, pa);
	}
}

/// 载荷加载结果。除入口地址外, 还携带程序头表在载荷地址空间中的位置,
/// 供调用方填写 auxv 的 AT_PHDR / AT_PHENT / AT_PHNUM。
///
/// musl 静态链接版的 dl_iterate_phdr
/// 直接以 auxv 的三项为唯一数据源遍历程序头; libunwind 又经它定位
/// PT_GNU_EH_FRAME (.eh_frame_hdr) 以取得展开表。auxv 缺这三项时遍历条目数为 0,
/// libunwind 找不到任何 FDE, _Unwind_RaiseException 判定已到栈底,
/// __cxa_throw 随即调用 std::terminate —— 载荷内任何一个 C++ 异常都无法被捕获。
pub struct PayloadInfo {
	pub entry: u64,
	/// 程序头表首地址, 为载荷地址空间中的 VA。
	pub phdr_va: u64,
	/// 单个程序头条目字节数。
	pub phentsize: u64,
	/// 程序头条目数。
	pub phnum: u64,
}

/// 求程序头表自身的 VA。程序头表位于文件的 [e_phoff, e_phoff + phnum*phentsize)
/// 区间, 该区间必含于某个 PT_LOAD 段内; 按该段的 p_vaddr 与 p_offset 平移即得
/// 它在载荷地址空间中的地址。载荷按链接地址原样加载且未做重定位, 故该平移成立。
/// 未找到覆盖段时返回 0, 调用方据此跳过 AT_PHDR 的填写。
fn phdr_va_of(elf_bytes: &elf::ElfBytes<elf::endian::LittleEndian>) -> u64 {
	let e_phoff = elf_bytes.ehdr.e_phoff;
	let Some(segments) = elf_bytes.segments() else {
		return 0;
	};
	for prog_header in segments.iter() {
		if prog_header.p_type != PT_LOAD || e_phoff < prog_header.p_offset {
			continue;
		}
		if e_phoff >= prog_header.p_offset + prog_header.p_filesz {
			continue;
		}
		return prog_header.p_vaddr + (e_phoff - prog_header.p_offset);
	}
	0
}

/// 加载 ELF 到 U-mode。成功返回入口地址与程序头表信息。
///
/// `recycled_code_pa` 为可复用的已释放启动代码分区; 首个需要指令类物理页的项取走
/// 该分区并把它置为 `None`, 后续项或分区用满后另向 M 模式申请.
pub fn load_elf(
	elf_pa: u64,
	elf_size: u64,
	recycled_code_pa: &mut Option<u64>,
) -> PayloadInfo {
	let elf_va = elf_pa.wrapping_add(LINEAR_MAP_OFFSET);
	let data = unsafe {
		core::slice::from_raw_parts(elf_va as *const u8, elf_size as usize)
	};

	let elf_bytes = elf::ElfBytes::<elf::endian::LittleEndian>::minimal_parse(data)
		.unwrap_or_else(|_| reject_payload("elf: parse failed"));

	if check_elf_format(&elf_bytes.ehdr, elf_size) {
		reject_payload("elf: check failed");
	}

	if let Some(segments) = elf_bytes.segments() {
		if !check_segments_page_disjoint(segments) {
			reject_payload("elf: segments share a page");
		}
		// 各段的页区间互不相交, 装入顺序不影响结果。
		let mut arena = CodeArena::new();
		for prog_header in segments {
			unsafe {
				map_one_segment(elf_va, prog_header, &mut arena, recycled_code_pa);
			}
		}
		if !arena.seal_current() {
			reject_payload("elf: classify segment failed");
		}
		paging::fence_i();
	}

	PayloadInfo {
		entry: elf_bytes.ehdr.e_entry,
		phdr_va: phdr_va_of(&elf_bytes),
		phentsize: elf_bytes.ehdr.e_phentsize as u64,
		phnum: elf_bytes.ehdr.e_phnum as u64,
	}
}

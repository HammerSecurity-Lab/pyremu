//! 启动入口。以 MMU 是否使能为界分为两阶段。
#![no_std]
#![no_main]

mod attest;
mod boot;
mod constants;
mod context;
mod csr;
mod diag;
mod ecall_aux;
mod ext_mod;
mod mm;
mod prim;
mod println;
mod probe_feats;
mod syscall;
mod ta;
mod trap;

use core::panic::PanicInfo;

use crate::boot::BootArgs;
use crate::constants::*;
pub(crate) use crate::mm::{mem, paging};
use crate::probe_feats::PlatformFeatures;
use crate::syscall::concurrency::proc;
use crate::syscall::concurrency::thread;
use crate::ta::elf;
use crate::trap::hang;

unsafe extern "C" {
	static _end: u8;
	static _instr_class_end: u8;
}

core::arch::global_asm!(include_str!("entry.S"));

// 线程切换的浮点现场保存与恢复. 未启用 fpu 特性时不汇编进映像.
#[cfg(all(feature = "fpu", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("fpu_hw.S"));

/// 阶段一返回给 entry.s 的启动信息。
#[repr(C)]
pub struct BootInfo {
	/// 存储于a0
	pub satp: u64,
	/// 存储于a1
	pub smode_sp: u64,
	/// 存储于a2
	pub va_offset: u64,
}

/// 未启用mmu时的阶段一入口。
/// 启动参数由boot_args所指向的内存地址所提供。
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main_before_mmu(
	ret_boot_info: *mut BootInfo,
	boot_args: *const BootArgs,
) {
	let args = unsafe { &*boot_args };

	// 批成员的身份与不可恢复故障的处置由批处理实现给出.
	crate::ta::note_boot_args(args);

	probe_feats::init(args.features);

	// 启动期的代码与数据都在完整映像内, 符号的 PC 相对地址为映像基址加链接地址.
	let end_pa = &raw const _end as u64;
	let instr_class_end = &raw const _instr_class_end as u64;
	let image_size = end_pa - args.image_base_pa;

	// 平台没有可用的时钟源读数时, 本内核无法确定时刻, 调度与定时等待都无法执行,
	// 故在建立页表之前终止.
	if !PlatformFeatures::load().has_time_csr() {
		hang::fault_halt_boot(args, end_pa, "sittim: time source unavailable\n");
	}

	if instr_class_end - args.image_base_pa > args.code_len {
		hang::fault_halt_boot(
			args,
			end_pa,
			"sittim: code exceeds the shared code segment\n",
		);
	}
	// 授予的区间以 2 MiB 分区为单位划分类别, 故映像必须落在整数个分区内.
	if let Err(msg) = mem::check_img_layout(
		args.image_base_pa,
		instr_class_end,
		end_pa,
		args.partition_num,
	) {
		hang::fault_halt_boot(args, end_pa, msg);
	}

	// 页表建立后, 代码段映射到共享代码段, 数据段留在本飞地的数据分区.
	// 起始的代码分区承载启动副本的指令类, 其后的数据分区承载数据类.
	context::init_context(
		args.code_pa,
		args.image_base_pa,
		args.granted_end_pa(),
		ENCLAVE_MODULE_LOAD_VA_INIT,
	);
	context::set_console_quiet(args.flags & SITTIM_BOOT_FLAG_QUIET_CONSOLE != 0);

	// 页池占用映像之后的第一个分区, 与启动副本不共用分区
	// 页池分配页时会将该页清零.
	let pool_pa = args.image_base_pa + image_size;
	let pool_va = ENCLAVE_MAN_VA_START + image_size;
	let pool_size = args.granted_end_pa() - pool_pa;
	mem::init_smode_pool(pool_pa, pool_va, pool_size);
	mem::map_smode_page_pool();
	mem::map_sections();
	// 设备窗口在任何 clone 之前建立。该映射落在根表高半区, 各进程地址空间共用。
	if !paging::map_device_region(NET_BASE, NET_SIZE) {
		hang::fault_halt_boot(
			args,
			end_pa,
			"map_device_region is unable to map page table\n",
		);
	}
	if !paging::setup_linear_map() {
		hang::fault_halt_boot(
			args,
			end_pa,
			"setup_linear_map is unable to setup page table\n",
		);
	}
	if let Err(e) =
		paging::identity_map_trampoline(args.image_base_pa, args.partition_num)
	{
		hang::fault_halt_boot(args, end_pa, e.name());
	}
	let root_pa = context::root_pa();
	let satp_val = paging::init_satp(root_pa);
	let smode_sp = unsafe { mem::alloc_smode_stack() };
	// 记录主线程 thread 0 的内核栈顶, 供 MMU 使能后 init_main_thread 使用.
	thread::note_boot_kstack_top(smode_sp);
	// 启动期代码的物理地址换算到共享代码段的虚拟地址.
	let va_offset = ENCLAVE_MAN_VA_START.wrapping_sub(args.image_base_pa);

	unsafe {
		ret_boot_info.write(BootInfo {
			satp: satp_val,
			smode_sp,
			va_offset,
		});
	}
}

///  MMU 使能后加载 ELF，sret 返回至 U-mode
#[unsafe(no_mangle)]
pub unsafe extern "C" fn main_after_mmu(boot_args: *const BootArgs) {
	let args = unsafe { &*boot_args };
	let _ = ecall_aux::enclave_call_suspend(ENCLAVE_SUSPEND_VOLUNTARY);
	/*
		载荷与执行参数在创建时确定, 由启动参数给出. manifest_pa 非 0 表示本飞地是
		批量可信应用的一名成员: 先按共享清单核对本项, 通过后按单载荷流程运行.
		payload_pa 为 0 表示载荷经 514 与 515 暂存, 由 ta 模块逐项校验; 全部通过
		时各载荷分区改判为指令类.
	*/
	let mut items = [ta::Item::empty(); ta::MAX_ITEMS];
	let count = if args.manifest_pa != 0 {
		items[0] = ta::Item {
			pa: args.payload_pa,
			size: args.payload_size,
			argv_pa: args.argv_pa,
			argc: args.argc,
		};
		ta::verify_member(
			args.manifest_pa,
			args.manifest_len,
			args.item_index,
			&items[0],
		);
		1
	} else if args.payload_pa == 0 {
		ta::verify_all(&mut items)
	} else {
		items[0] = ta::Item {
			pa: args.payload_pa,
			size: args.payload_size,
			argv_pa: args.argv_pa,
			argc: args.argc,
		};
		1
	};

	/*
		建立飞地文件系统与 fd 表, 供载荷的
		open/read/close 等系统调用使用。
		文件系统属本飞地, 由全部应用共用, 故只在装载之前建立一次。
	*/
	syscall::fs::mount_init();
	syscall::fs::vfs_init();

	// 启动进程的登记须先于任何地址空间切换: 它按当前 satp 记录启动地址空间的根.
	proc::init_main_process();
	let boot_root = paging::current_root_pa();

	/*
		第 2 项起每项各建一份独立地址空间. 此刻启动地址空间中尚无用户映射,
		各份因此都从同一初始布局复制; 第 1 项留在启动地址空间中.
	*/
	let mut roots = [0u64; ta::MAX_ITEMS];
	roots[0] = boot_root;
	for i in 1..count {
		let forked = paging::fork_address_space();
		if forked == !0u64 {
			ta::load_failed(i);
		}
		roots[i] = forked;
	}

	// 逐项在各自的地址空间内装载, 记下入口地址与初始用户栈顶.
	let mut entries = [0u64; ta::MAX_ITEMS];
	let mut usps = [0u64; ta::MAX_ITEMS];
	for i in 0..count {
		paging::switch_address_space(roots[i]);
		let (entry, usp) = load_ta_item(&items[i]);
		entries[i] = entry;
		usps[i] = usp;
	}
	paging::switch_address_space(boot_root);

	/*
		堆从 UMODE_HEAP_START_ALIGNED 向上增长, 与 mmap 区
		及栈内存区域互不重叠。已映射上界从同一起点开始, 由 brk 按 2 MiB 块推进。
	*/
	context::ctx_mut().umode_heap_top = UMODE_HEAP_START_ALIGNED;
	context::ctx_mut().umode_heap_mapped_end = UMODE_HEAP_START_ALIGNED;
	let mut sstatus = csr::read_sstatus();
	/*
		首次 sret 进入 U-mode 时, 硬件以 sstatus.SPIE 恢复 SIE. 这里必须把
		SPIE 置位, 否则载荷全程运行在全局中断关闭状态, S 定时器
		与 host 经 IPI 注入的软件终止消息中断都被屏蔽
		未自行退出的长任务将独占当前 hart
	*/
	sstatus |= csr::SSTATUS_SPIE;
	sstatus |= csr::SSTATUS_SUM;
	sstatus &= !csr::SSTATUS_SPP;
	/*
		解决方式: 关闭全局中断使能SIE.
		待进入 U 模式的现场必须在本函数末尾写入后直达 sret, 中间不可被 S 级中断打断.
		若 sstatus.SIE 仍为 1, 一旦末尾
		csrw sie 打开 STIE, 该定时器中断立即在之后的指令处被取走. 陷态入口的
		而 handler 的 sret 返回后按 xRET 规则把 SPP 清 0. 于是首次 sret 便以
		U 模式在运行时自身的物理地址取指, 恒等映射页无 U 权限, 立即触发取指页
		错误. 清 SIE 后现场写入与 sret 之间不可被 S 级中断
		打断, 且 SIE 将经 sret 由 SPIE=1 恢复, 载荷运行时的中断不受影响.
	*/
	sstatus &= !csr::SSTATUS_SIE;
	let now: u64;
	unsafe {
		core::arch::asm!("csrr {0}, time", out(reg) now);
	}
	ecall_aux::set_smode_timer(now + TICKS_PER_SCHED_TICK);

	/*
		第 2 项起的应用登记为独立进程并建立首个线程; 第 1 项留在启动进程中,
		由 init_main_thread 登记其首个线程.
	*/
	for i in 1..count {
		let slot = match proc::install_ta_process(roots[i]) {
			Some(slot) => slot,
			None => ta::load_failed(i),
		};
		if thread::spawn_exec_thread(slot, entries[i], usps[i], sstatus).is_none() {
			ta::load_failed(i);
		}
	}
	// 登记启动进程的主线程并建立调度状态. 用户现场经参数传入, 不依赖 CSR 的写入时机.
	thread::init_main_thread(entries[0], sstatus);
	/*
		末尾写入 U 模式现场. 此时 sstatus.SIE 已清 0, 因此从 csrw sstatus
		到 sret 之间不会再有 S 级中断取走, sepc / sscratch / SPP 得以原样送达 sret.
		csrw sie 仅设置中断使能掩码, 在 SIE=0 时不触发任何中断.
	*/
	csr::write_sstatus(sstatus);
	csr::write_sepc(entries[0]);
	csr::write_sscratch(usps[0]);
	csr::write_sie(csr::STI | csr::SSI);
}

/// 在当前地址空间中装载一项, 返回入口地址与初始用户栈顶。
///
/// 载荷与 argv 的物理区先补建线性别名: M-mode 移交的物理区不在 setup_linear_map 的
/// [5 GiB, 18 GiB) 全局线性窗口内, 而读取该区间的 inject_manifest、load_elf、
/// map_user_argv 与 setup_musl_stack 一律经 PA + LINEAR_MAP_OFFSET 读取。
/// 该别名落在页表的高半区, 各进程的地址空间共用。
fn load_ta_item(item: &ta::Item) -> (u64, u64) {
	/*
		M-mode 为 argv 与 U 模式栈另授一个分区, 即载荷之后的分区: argv 数据落在
		该分区的首地址, U 模式栈落在该分区的末尾.
		上界取 argv 分区的末尾: argv 数据的字节数取决于各字符串的长度, 此处只知道
		argc; 取分区末尾即覆盖 argv 指针数组所在的页与该分区内的其余页.
	*/
	let argv_end = item.argv_pa + CHUNK_2M_SIZE;
	if !paging::map_linear_range(item.pa, argv_end) {
		hang::fault_halt("map_linear_range: page table\n");
	}

	// 从载荷镜像末尾解析宿主预置的文件清单, 逐条注入文件系统.
	syscall::inject_manifest(item.pa, item.size);

	let umode_sp = mem::alloc_map_umode_stack(item.argv_pa);
	if !mem::install_signal_trampoline() {
		hang::fault_halt("install_signal_trampoline: page table\n");
	}
	mem::map_user_argv(item.argv_pa, item.argc);
	let payload = elf::load_elf(item.pa, item.size);

	// musl _start 要求 sp 指向 argc 的栈布局 (argc/argv/envp/auxv)
	let umode_sp = setup_musl_stack(umode_sp, item.argv_pa, item.argc, &payload);
	(payload.entry, umode_sp)
}

/*
	musl 栈布局:
	sp ->  argc
		  ------
		  argv[]
		  ------
		   NULL
		  ------
		  envp[]
		  ------
		   NULL
		  ------
		  auvx[]
		  ------

*/
const AT_NULL: u64 = 0;
const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_UID: u64 = 11;
const AT_GID: u64 = 13;

unsafe fn push_u64(sp: &mut u64, val: u64) {
	*sp = sp.wrapping_sub(8);
	unsafe {
		core::ptr::write_volatile(*sp as *mut u64, val);
	}
}

/// 向 U-mode 栈写入 musl _start 期望的 argc/argv/envp/auxv 布局。
/// argv[i] 取 map_user_argv 改写后的 U-mode VA (线性映射视图), 与 M-mode
/// 拷贝的字符串一一对应。返回新的 sp (指向 argc)。
///
/// auxv 必须完整给出程序头表的三项 (AT_PHDR / AT_PHENT / AT_PHNUM): musl 静态
/// 链接版的 dl_iterate_phdr 以此为唯一数据源, libunwind 经它定位 .eh_frame_hdr
/// 才能取到展开表。缺失时 C++ 异常一律退化为 std::terminate
fn setup_musl_stack(
	sp_top: u64,
	argv_pa: u64,
	argc: u64,
	payload: &elf::PayloadInfo,
) -> u64 {
	let mut sp = sp_top;

	/*
		argv 终止 NULL 先于 argv 数组压入;
		argv[argc-1] .. argv[0] 逆序压入使 argc 最终落在最低地址.
		此处 sstatus.SUM 尚未置位, 不能经 U-mode VA 读 argv 页; 改从 argv_pa 的
		S-mode 线性映射别名读取 map_user_argv 已改写为 U-mode VA 的指针.
	*/
	let argv_arr = argv_pa.wrapping_add(LINEAR_MAP_OFFSET) as *const u64;

	// auxv 先写入, 位于栈底. 内存中自低向高按类型与值成对排布, 故先压值后压类型。
	unsafe {
		push_u64(&mut sp, 0);
		push_u64(&mut sp, AT_NULL);
		push_u64(&mut sp, 0);
		push_u64(&mut sp, AT_GID);
		push_u64(&mut sp, 0);
		push_u64(&mut sp, AT_UID);
		push_u64(&mut sp, 0);
		push_u64(&mut sp, AT_BASE);
		push_u64(&mut sp, payload.entry);
		push_u64(&mut sp, AT_ENTRY);
		push_u64(&mut sp, payload.phnum);
		push_u64(&mut sp, AT_PHNUM);
		push_u64(&mut sp, payload.phentsize);
		push_u64(&mut sp, AT_PHENT);
		push_u64(&mut sp, payload.phdr_va);
		push_u64(&mut sp, AT_PHDR);
		push_u64(&mut sp, 0x1000);
		push_u64(&mut sp, AT_PAGESZ);
		// envp
		push_u64(&mut sp, 0); // envp[0] = NULL
		// argv 终止 NULL
		push_u64(&mut sp, 0);
		// argv[argc-1] .. argv[0]
		for i in (0..argc as usize).rev() {
			let arg_ptr = argv_arr.add(i).read_volatile();
			push_u64(&mut sp, arg_ptr);
		}
		// argc
		push_u64(&mut sp, argc);
	}
	sp
}

/// panic处理函数
#[panic_handler]
fn panic_handler(info: &PanicInfo) -> ! {
	if let Some(loc) = info.location() {
		println!(
			"panic at {}:{}, {}\n",
			loc.file(),
			loc.line(),
			info.message()
		);
	} else {
		println!("panic: {}\n", info.message());
	}
	hang::fault_halt("Sittim S-mode runtime panic, waiting for ceasing")
}

//! 全局 EnclaveContext 启动阶段一次写入，此后任意读取。

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;

use crate::consts::{CHUNK_2M_SIZE, ENCLAVE_MAN_VA_START};
use crate::paging::Pte;

#[derive(Debug, Clone, Copy)]
pub struct PoolDesc {
	/// 池的物理起始地址.
	pub pa: u64,
	/// 池的第一个页在管理程序虚拟地址空间中的地址.
	pub va: u64,
	pub size: u64,
	pub used_pages: u64,
}

impl PoolDesc {
	#[allow(dead_code)]
	pub const fn empty() -> Self {
		Self {
			pa: 0,
			va: 0,
			size: 0,
			used_pages: 0,
		}
	}
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct SharedBuf {
	pub pa: u64,
	pub va: u64,
}

//  页表根 — 独立 static 强制 4 KiB 对齐

/// 页表根, 512 项, 必须 4 KiB 对齐。
///
/// 独立 wrapper 结构体以 `#[repr(align(4096))]` 强制对齐,
/// 不依赖 BSS 布局: BSS 中其他零初始化静态可能破坏
/// `EnclaveContext` 内嵌字段的 4 KiB 对齐约束, 导致
/// satp.PPN 指向错误物理页, MMU 开启后全部取指页错误,
/// trap loop, hart halt.
#[repr(align(4096))]
#[allow(dead_code)]
pub struct PageTableRoot([Pte; 512]);

static mut PAGE_TABLE_ROOT: PageTableRoot = PageTableRoot([Pte(0); 512]);

//  EnclaveContext

pub struct EnclaveContext {
	/// 共享代码段的物理基址, 全部飞地相同.
	pub code_pa: u64,

	/// 启动期完整映像的物理基址. 代码段与数据段在启动期连续.
	pub boot_pa: u64,

	/// 本飞地数据段 (映像的数据类部分) 的物理基址.
	pub data_pa: u64,

	/// 授予的数据分区上界, 不含上界.
	pub granted_end_pa: u64,

	/// 启动代码分区是否已释放为数据类并由本运行时复用为代码段装载区.
	pub is_boot_code_released: bool,

	/// 屏蔽载荷经控制台写出的字节; 运行时自身的诊断输出不受影响.
	pub console_quiet: bool,

	/// 扩展模块虚拟地址空间内下一个空闲 VA, 即下一个模块映像的加载地址。
	///
	/// 自 `ENCLAVE_MODULE_LOAD_VA_INIT` 起单调推进, 已交付的 VA 不回收; 加上下一个模块
	/// 所需的一个槽位之后越过该虚拟地址空间的上界时, 取入失败。
	pub enclave_module_load_va: u64,

	/// U-mode 堆顶 (brk 返回值, 字节粒度)。
	pub umode_heap_top: u64,

	/// U-mode 堆已映射到的 VA 上界, 恒为 2 MiB 对齐。
	pub umode_heap_mapped_end: u64,

	/// mmap 匿名映射已交付的 4 KiB 页计数。
	/// 以 CHUNK_2M_PAGES 为除数作整除, 商为已彻底写满的 2 MiB 块数, 即该计数落在的
	/// 块的序号; 以 CHUNK_2M_PAGES 为取模对象, 余数为同一个块内已交付的页数。
	/// 例: 511 表示 0 块写满、当前块已用 511 页, 下一页仍在本块内; 512 表示 1 块
	/// 写满、当前块自 0 起用。映射 VA 与块边界都由该计数导出
	pub umode_mmap_pages_used: u64,

	/// 当前 2 MiB 块的物理基址; 它非零时描述的必是末页所在的块, 块内
	/// 交付按它加块内偏移算出物理地址。0 表示没有正在切分的块, 下一个不足一块的请求
	/// 为它所在的块另行取得后备内存。
	/// 每块的后备物理内存是独立一次 M-mode 分区申请, 块间不保证连续,
	/// 无法由页计数导出; 已交付页的物理地址另有页表记录, 故只保留当前块。
	pub umode_curr_mmap_pa: u64,

	/// S-mode 页表与内核栈: 自 sittim 映像末尾起, 与当前 sittim 的数据段和 BSS 段同处一个数据分区。
	pub smode_pool: PoolDesc,

	#[allow(dead_code)]
	pub shared_buffer: Option<SharedBuf>,

	/// 飞地时间配额, 0=不限.
	pub time_quota: u64,

	/// 当前时间片内已消耗的 timer interrupt 次数.
	pub ticks_consumed: u64,
}

//  OnceCell —— 单次写入，多次读取
struct OnceCell<T> {
	value: UnsafeCell<MaybeUninit<T>>,
	ready: UnsafeCell<bool>,
}

unsafe impl<T> Sync for OnceCell<T> {}

impl<T> OnceCell<T> {
	const fn new() -> Self {
		Self {
			value: UnsafeCell::new(MaybeUninit::uninit()),
			ready: UnsafeCell::new(false),
		}
	}

	/// 逐字段初始化 — 完全避免大结构体的 memcpy。
	///
	/// `f` 接收一个指向未初始化内存的 `*mut T` 裸指针,
	/// 调用方负责逐字段写入。适用于 CTX 已在 BSS 中全零、
	/// 仅需设置少量非零字段的场景。
	fn init_direct(&self, f: impl FnOnce(*mut T)) {
		let ready = unsafe { &mut *self.ready.get() };
		if *ready {
			panic!("EnclaveContext::init_direct called twice");
		}
		f(self.value.get() as *mut T);
		*ready = true;
	}

	#[allow(dead_code)]
	fn set(&self, val: T) {
		self.init_direct(|ptr| unsafe {
			// ptr::write 会逐字段移动, 对 [Pte; 512] 零值数组
			// 编译器应生成简单的循环而非 memcpy.
			core::ptr::write(ptr, val);
		});
	}

	fn get(&self) -> &T {
		assert!(
			*unsafe { &*self.ready.get() },
			"EnclaveContext not initialised"
		);
		unsafe { (*self.value.get()).assume_init_ref() }
	}

	#[allow(clippy::mut_from_ref)]
	fn get_mut(&self) -> &mut T {
		assert!(
			*unsafe { &*self.ready.get() },
			"EnclaveContext not initialised"
		);
		unsafe { (*self.value.get()).assume_init_mut() }
	}
}

static CTX: OnceCell<EnclaveContext> = OnceCell::new();

/// 初始化 CTX — 逐字段写入, 不依赖任何 memcpy.
/// CTX 位于 BSS 段, 启动时已全零, 故仅需设置非零字段.
/// PAGE_TABLE_ROOT 独立于 CTX 以 `#[repr(align(4096))]` 强制对齐.
pub fn init_context(
	code_pa: u64,
	boot_pa: u64,
	granted_end_pa: u64,
	enclave_module_load_va: u64,
) {
	CTX.init_direct(|ptr| unsafe {
		(*ptr).code_pa = code_pa;
		(*ptr).boot_pa = boot_pa;
		(*ptr).data_pa = boot_pa + CHUNK_2M_SIZE;
		(*ptr).granted_end_pa = granted_end_pa;
		(*ptr).is_boot_code_released = false;
		(*ptr).enclave_module_load_va = enclave_module_load_va;
		(*ptr).time_quota = crate::consts::TIME_QUOTA;
		// 其余字段 = 0 (umode_heap_top, smode_pool, ticks_consumed, shared_buffer, ...)
		// BSS 已保证全零, 无需显式清零
	});
}

#[inline]
pub fn ctx() -> &'static EnclaveContext {
	CTX.get()
}

/// 设置是否屏蔽载荷的控制台输出. 须在 init_context 之后调用.
#[inline]
pub fn set_console_quiet(is_quiet: bool) {
	ctx_mut().console_quiet = is_quiet;
}

impl EnclaveContext {
	/// 共享代码段物理地址到管理程序虚拟地址的偏移.
	#[inline]
	pub fn code_va_offset(&self) -> u64 {
		ENCLAVE_MAN_VA_START.wrapping_sub(self.code_pa)
	}

	/// 数据分区物理地址到管理程序数据段虚拟地址的偏移.
	///
	/// 数据段的虚拟基址固定为代码段虚拟基址加一个 2 MiB 分区.
	#[inline]
	pub fn data_va_offset(&self) -> u64 {
		(ENCLAVE_MAN_VA_START + CHUNK_2M_SIZE).wrapping_sub(self.data_pa)
	}
}

/// 返回页表根的当前映射地址 (始终 4 KiB 对齐).
///
/// 运行时按 PIE 链接, 代码以 PC 相对方式引用 `PAGE_TABLE_ROOT`:
/// 物理恒等主流程 (MMU 关闭阶段与 MMU 开启后的 after_mmu) 取到 PA,
/// 虚拟映射的陷态处理 (stvec = VA) 取到 VA, 两者指向同一物理页且
/// 均已被映射, 可直接解引用
///
/// 需要真正物理地址的调用方 (如 `init_satp` 计算 PPN) 只能在物理恒等
/// 主流程调用, 此刻返回的即为 PA。
#[inline]
pub fn root_pa() -> u64 {
	&raw const PAGE_TABLE_ROOT as u64
}

#[inline]
pub fn ctx_mut() -> &'static mut EnclaveContext {
	CTX.get_mut()
}

/// 记录启动代码分区已由 513 号调用释放, 可供本 TA 装载代码段.
#[inline]
pub fn mark_boot_code_released() {
	ctx_mut().is_boot_code_released = true;
}

//! hart 线程、看门狗线程与时钟线程的唤醒.

use std::sync::{
	atomic::{AtomicPtr, AtomicU32, Ordering},
	Mutex,
};
use std::thread::Thread;

/// 一轮加速执行的唤醒目标: 每个 hart 的线程句柄切片与 WFI eventfd.
///
/// ``fds`` 在 hart 线程创建之前固定, 使唤醒计数先于等待到达也不丢失;
/// ``threads`` 在线程全部创建后写入, 供未登记 eventfd 时回退到线程 unpark.
pub(crate) struct WakeTable {
	threads: AtomicPtr<Thread>,
	fds: *const i32,
	/// 本批活动的 hart 数; 线程池扩容时由 ``set_wake_num`` 更新.
	num: AtomicU32,
}

unsafe impl Send for WakeTable {}
unsafe impl Sync for WakeTable {}

/// 当前一轮的唤醒目标表. 由 ``run_harts`` 持有, 在全部线程 join 之后清除;
/// 其它线程只在本轮存续期间读取.
static WAKE_TABLE: AtomicPtr<WakeTable> = AtomicPtr::new(std::ptr::null_mut());

/// 看门狗线程的句柄, 停止与设备事件时一并唤醒.
static KICK_WATCHDOG: Mutex<Option<Thread>> = Mutex::new(None);
/// 系统时钟线程的句柄. 定时器比较值变化与停止请求时唤醒它重新计算截止.
static KICK_CLOCK: Mutex<Option<Thread>> = Mutex::new(None);

impl WakeTable {
	/// 登记本批活动的 hart 数; 扩容后由调用方在派发前更新.
	pub(crate) fn set_num(&self, num: u32) {
		self.num.store(num, Ordering::Release);
	}

	/// 在线程全部创建后登记线程句柄切片.
	pub(crate) fn set_threads(&self, ptr: *const Thread) {
		self.threads.store(ptr as *mut Thread, Ordering::Release);
	}

	/// 清除本轮登记并释放表; 须在全部线程 join 之后调用.
	pub(crate) fn unpublish(self: Box<Self>) {
		let ptr = &*self as *const WakeTable as *mut WakeTable;
		let _ = WAKE_TABLE.compare_exchange(
			ptr,
			std::ptr::null_mut(),
			Ordering::AcqRel,
			Ordering::Acquire,
		);
		*KICK_WATCHDOG.lock().unwrap() = None;
		*KICK_CLOCK.lock().unwrap() = None;
	}
}

/// 登记本轮的 WFI eventfd 表, 返回须在 join 之后交给
/// ``WakeTable::unpublish`` 的表指针.
pub(crate) fn publish_wake_table(fds: *const i32, num: u32) -> *mut WakeTable {
	let table = Box::into_raw(Box::new(WakeTable {
		threads: AtomicPtr::new(std::ptr::null_mut()),
		fds,
		num: AtomicU32::new(num),
	}));
	WAKE_TABLE.store(table, Ordering::Release);
	table
}

/// 返回当前登记的唤醒目标表.
fn wake_table() -> Option<&'static WakeTable> {
	let p = WAKE_TABLE.load(Ordering::Acquire);
	if p.is_null() {
		return None;
	}
	Some(unsafe { &*p })
}

/// 返回指定 hart 的 eventfd; 编号越界或未登记时返回 None.
fn wake_fd(hart: usize) -> Option<i32> {
	let table = wake_table()?;
	if hart >= (table.num.load(Ordering::Acquire) as usize) || table.fds.is_null() {
		return None;
	}
	let fd = unsafe { *table.fds.add(hart) };
	if fd < 0 {
		return None;
	}
	Some(fd)
}

/// 向指定 hart 的 eventfd 写入一次唤醒计数; 未登记时返回 false.
pub(crate) fn write_wake_fd(hart: usize) -> bool {
	let Some(fd) = wake_fd(hart) else {
		return false;
	};
	let one: u64 = 1;
	unsafe {
		libc::write(fd, &one as *const u64 as *const libc::c_void, 8);
	}
	true
}

/// 唤醒指定 hart 的 WFI 等待. eventfd 的计数在写入后保留, 因此唤醒在 hart
/// 进入等待之前到达也不会丢失; 未登记 eventfd 时回退到线程 unpark.
pub(crate) fn kick_hart(hart: usize) {
	if write_wake_fd(hart) {
		return;
	}
	let Some(table) = wake_table() else {
		return;
	};
	let num = table.num.load(Ordering::Acquire) as usize;
	let ptr = table.threads.load(Ordering::Acquire);
	if ptr.is_null() || hart >= num {
		return;
	}
	let slice = unsafe { std::slice::from_raw_parts(ptr, num) };
	slice[hart].unpark();
}

/// 等待指定 hart 的 WFI eventfd; 未登记时回退到线程 park.
pub(crate) fn wait_wake(hart: usize) {
	match wake_fd(hart) {
		Some(fd) => wait_fd(fd),
		None => std::thread::park(),
	}
}

/// 在 eventfd 上阻塞并读出一次唤醒计数.
fn wait_fd(fd: i32) {
	let mut pfd = libc::pollfd {
		fd,
		events: libc::POLLIN,
		revents: 0,
	};
	loop {
		let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
		let is_interrupted =
			std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR);
		if rc >= 0 || !is_interrupted {
			break;
		}
	}
	let mut count = 0u64;
	unsafe {
		libc::read(fd, &mut count as *mut u64 as *mut libc::c_void, 8);
	}
}

/// 唤醒全部 hart 与看门狗线程.
///
/// 每个 hart 同时写 eventfd 与 unpark: WFI 在 eventfd 上阻塞, 而其它线程可能
/// 仍以 park 等待; 两种唤醒方式都不改变中断状态, 多余的唤醒只引起一次重查.
pub(crate) fn kick_all() {
	if let Some(table) = wake_table() {
		let ptr = table.threads.load(Ordering::Acquire);
		let num = table.num.load(Ordering::Acquire) as usize;
		for hid in 0..num {
			write_wake_fd(hid);
			if !ptr.is_null() {
				let slice = unsafe { std::slice::from_raw_parts(ptr, num) };
				slice[hid].unpark();
			}
		}
	}
	if let Some(t) = KICK_WATCHDOG.lock().unwrap().as_ref() {
		t.unpark();
	}
	kick_clock();
}

/// 登记看门狗线程.
pub(crate) fn set_kick_watchdog(handle: Thread) {
	*KICK_WATCHDOG.lock().unwrap() = Some(handle);
}

/// 登记系统时钟线程.
pub(crate) fn set_clock_thread(handle: Thread) {
	*KICK_CLOCK.lock().unwrap() = Some(handle);
}

/// 唤醒系统时钟线程, 使其重新计算定时器截止.
pub(crate) fn kick_clock() {
	if let Some(t) = KICK_CLOCK.lock().unwrap().as_ref() {
		t.unpark();
	}
}

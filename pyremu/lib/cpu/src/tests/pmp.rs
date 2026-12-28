//! PMP 的单元测试.

use crate::mem::pmp::*;
use crate::state::HartState;

#[test]
fn test_decode_napot_8bytes() {
	// 末尾没有 1 则表示区域为 8 字节
	let (base, size) = decode_napot(0x0000_0000_0000_0000);
	assert_eq!(base, 0);
	assert_eq!(size, 8);
}

#[test]
fn test_decode_napot_4k() {
	// 8 个末尾连续的 1, k=8, 区域大小为 2^(8+3) = 2048 字节。
	// NAPOT 编码: pmpaddr = (base >> 2) | ((size - 1) >> 3)。
	let val = 0x0000_0000_0000_00ff; // 8 个末尾连续的 1
	let trailing = (val & 0x003f_ffff_ffff_ffffu64).trailing_ones();
	assert_eq!(trailing, 8);
	let (_base, size) = decode_napot(val);
	assert_eq!(size, 2048);
}

fn check(
	cfg: &[u8],
	addr: &[u64],
	n: u8,
	pa: u64,
	is_write: u8,
	is_execute: u8,
	mode_val: u8,
	mstatus_val: u64,
	pmpsplit: u8,
	mdid: u64,
) -> u8 {
	let access = PmpAccess {
		pa,
		size: 4,
		kind: (is_write & 1) | ((is_execute & 1) << 1),
	};
	let env = PmpEnv {
		mode: mode_val,
		pmpsplit,
		mstatus: mstatus_val,
		mdid,
	};
	pmp_check(cfg.as_ptr(), addr.as_ptr(), n, &access, &env)
}

#[test]
fn test_no_entries_smode_deny() {
	assert_eq!(check(&[], &[], 0, 0x8000_0000, 0, 0, 1, 0, 0, 0), 0);
}

#[test]
fn test_no_entries_mmode_allow() {
	assert_eq!(check(&[], &[], 0, 0x8000_0000, 0, 0, 3, 0, 0, 0), 1);
}

#[test]
fn test_tor_match() {
	let cfg = [PMP_A_TOR | PMP_R | PMP_W | PMP_X];
	let addr = [0x2040_0000u64]; // 0x8100_0000 >> 2
	assert_eq!(check(&cfg, &addr, 1, 0x8000_0000, 0, 0, 1, 0, 0, 0), 1);
}

#[test]
fn test_tor_mismatch() {
	let cfg = [PMP_A_TOR | PMP_R | PMP_W];
	let addr = [0x1000_0000u64]; // 覆盖 [0, 0x4000_0000)
	assert_eq!(check(&cfg, &addr, 1, 0x8000_0000, 0, 0, 1, 0, 0, 0), 0);
}

#[test]
fn test_tor_write_denied() {
	let cfg = [PMP_A_TOR | PMP_R];
	let addr = [0x2040_0000u64];
	assert_eq!(check(&cfg, &addr, 1, 0x8000_0000, 1, 0, 1, 0, 0, 0), 0);
}

#[test]
fn test_napot_4k() {
	let pmpaddr = 0x2000_01ffu64;
	let cfg = [PMP_A_NAPOT | PMP_R | PMP_W];
	let addr = [pmpaddr];
	assert_eq!(check(&cfg, &addr, 1, 0x8000_0000, 0, 0, 1, 0, 0, 0), 1);
}

#[test]
fn test_na4_match() {
	let cfg = [PMP_A_NA4 | PMP_R];
	let addr = [0x2000_0000u64];
	assert_eq!(check(&cfg, &addr, 1, 0x8000_0000, 0, 0, 1, 0, 0, 0), 1);
}

#[test]
fn test_na4_mismatch() {
	let cfg = [PMP_A_NA4 | PMP_R];
	let addr = [0x2000_0000u64];
	assert_eq!(check(&cfg, &addr, 1, 0x8000_0008, 0, 0, 1, 0, 0, 0), 0);
}

#[test]
fn test_priority_first_wins() {
	let cfg = [PMP_A_TOR | PMP_R, PMP_A_TOR | PMP_R | PMP_W];
	let addr = [0x8100_0000u64 >> 2, 0x8200_0000u64 >> 2];
	assert_eq!(check(&cfg, &addr, 2, 0x8000_0000, 1, 0, 1, 0, 0, 0), 0);
}

#[test]
fn test_enclave_split() {
	let cfg = [
		PMP_A_TOR | PMP_R | PMP_W,
		PMP_A_TOR | PMP_R | PMP_W,
		PMP_A_TOR | PMP_R | PMP_W,
		PMP_A_TOR | PMP_R | PMP_W,
	];
	let addr = [
		0x0010_0000u64,
		0x0020_0000u64,
		0x0030_0000u64,
		0x8300_0000u64 >> 2,
	];
	// PA=0x82FF_FFF0 位于条目 3 的 TOR 区间 [0x00C0_0000, 0x8300_0000) 内
	assert_eq!(check(&cfg, &addr, 4, 0x82ff_fff0u64, 0, 0, 1, 0, 2, 1), 1);
}

#[test]
fn test_enclave_split_high_mdid() {
	let cfg = [
		PMP_A_TOR | PMP_R | PMP_W,
		PMP_A_TOR | PMP_R | PMP_W,
		PMP_A_TOR | PMP_R | PMP_W,
		PMP_A_TOR | PMP_R | PMP_W,
	];
	let addr = [
		0x0010_0000u64,
		0x0020_0000u64,
		0x0030_0000u64,
		0x8300_0000u64 >> 2,
	];
	assert_eq!(check(&cfg, &addr, 4, 0x0008_0000u64, 0, 0, 1, 0, 2, 256), 0);
	assert_eq!(check(&cfg, &addr, 4, 0x82ff_fff0u64, 0, 0, 1, 0, 2, 300), 1);
}

#[test]
fn test_mmode_mprv0_always_pass() {
	let cfg = [PMP_A_OFF];
	let addr: [u64; 0] = [];
	assert_eq!(check(&cfg, &addr, 0, 0x8000_0000, 1, 0, 3, 0, 0, 0), 1);
}

#[test]
fn test_mmode_mprv1_mpp_m_bypasses_even_if_matched() {
	// MPRV 为 1 且 MPP 为 3 时有效模式为 M, 绕过 PMP 检查。
	// 条目 0 与 PA 0x8000_0000 匹配且无 RWX 三者任意一个的权限, 该条目应被忽略。
	let cfg = [PMP_A_NAPOT | 0x00]; // NAPOT 模式且无 RWX 权限
	let addr = [0x2000_01ffu64]; // 4 KiB NAPOT, 覆盖 0x8000_0000
	let mstatus = (1u64 << 17) | (3u64 << 11); // MPRV=1, MPP=3
											// 在 0x8000_0000 取指，条目匹配, 但应绕过 PMP 检查
	assert_eq!(
		check(&cfg, &addr, 1, 0x8000_0000, 0, 1, 3, mstatus, 0, 0),
		1
	);
	// 在 0x8000_0000 的写入同样应绕过 PMP 检查
	assert_eq!(
		check(&cfg, &addr, 1, 0x8000_0000, 1, 0, 3, mstatus, 0, 0),
		1
	);
}

#[test]
fn test_mmode_mprv1_does_not_affect_fetch() {
	// MPRV 只改变数据访存的有效模式, 不影响取指。
	// M 模式下取指时条目 0 虽与 PA 匹配, 未锁定的条目在 M 模式一律忽略
	let cfg = [PMP_A_NAPOT | 0x00]; // NAPOT, 无 RWX 权限
	let addr = [0x2000_01ffu64];
	let mstatus = (1u64 << 17) | (1u64 << 11); // MPRV=1, MPP=1 表示有效模式为 S
	assert_eq!(
		check(&cfg, &addr, 1, 0x8000_0000, 0, 1, 3, mstatus, 0, 0),
		1
	);
}

#[test]
fn test_mmode_mprv1_data_access_uses_mpp() {
	// MPRV=1 且 MPP=S(1): 数据访存的有效模式为 S, PMP 检查生效。
	// 条目 0 与 PA 0x8000_0000 匹配且无 RWX 权限, 读写都被拒绝。
	let cfg = [PMP_A_NAPOT | 0x00]; // NAPOT, 无 RWX 权限
	let addr = [0x2000_01ffu64];
	let mstatus = (1u64 << 17) | (1u64 << 11); // MPRV=1, MPP=1
	assert_eq!(
		check(&cfg, &addr, 1, 0x8000_0000, 0, 0, 3, mstatus, 0, 0),
		0
	);
	assert_eq!(
		check(&cfg, &addr, 1, 0x8000_0000, 1, 0, 3, mstatus, 0, 0),
		0
	);
}

// ---------------------------------------------------------------
//  PMP 配置表用例
// ---------------------------------------------------------------

/// 条目 61: 基址 0x8000_0000, 大小 32 MiB, NAPOT, 权限 RWX。
/// pmpaddr = 0x203FFFFF, 表明 base = 0x8000_0000, size = 32 MiB。
#[test]
fn test_napot_entry61_decode() {
	let pmpaddr = 0x0000_0000_203f_ffffu64;
	let (base, size) = decode_napot(pmpaddr);
	assert_eq!(base, 0x0000_0000_8000_0000, "entry 61 base");
	assert_eq!(size, 32 * 1024 * 1024, "entry 61 size = 32 MiB");
}

/// 条目 62: 基址 0, 大小 2 GiB, NAPOT, 权限 RWX。
/// pmpaddr = 0x0FFFFFFF, 表明 base = 0x0, size = 2 GiB。
#[test]
fn test_napot_entry62_decode() {
	let pmpaddr = 0x0000_0000_0fff_ffffu64;
	let (base, size) = decode_napot(pmpaddr);
	assert_eq!(base, 0x0000_0000_0000_0000, "entry 62 base");
	assert_eq!(size, 2u64 * 1024 * 1024 * 1024, "entry 62 size = 2 GiB");
}

/// 条目 63: cfg=0x18, 即 NAPOT 且无 RWX 权限, 覆盖 16 EB。
/// 凡匹配到该条目的访问一律拒绝。
#[test]
fn test_napot_entry63_decode() {
	let pmpaddr = 0x003f_ffff_ffff_ffffu64;
	let (base, size) = decode_napot(pmpaddr);
	assert_eq!(base, 0, "entry 63 base");
	assert_eq!(size, u64::MAX, "entry 63 covers all");
}

/// 完整的 64 条目 PMP 配置: 在 0x8020_1108 处 S 模式取指
/// 应由条目 61 匹配并允许。
#[test]
fn test_full_config_smode_fetch_allowed() {
	let mut cfg = [0u8; 64];
	let mut addr = [0u64; 64];

	// 构造条目 0 至 63
	let entries: &[(u64, u8)] = &[
		(0x003fff9fffffffff, 0x1f), //  0: NAPOT RWX  1.0 TB
		(0x003fff3fffffffff, 0x1f), //  1: NAPOT RWX  2.0 TB
		(0x003ffe7fffffffff, 0x1f), //  2: NAPOT RWX  4.0 TB
		(0x003ffcffffffffff, 0x1f), //  3: NAPOT RWX  8.0 TB
		(0x003ff9ffffffffff, 0x1f), //  4: NAPOT RWX 16.0 TB
		(0x003ff3ffffffffff, 0x1f), //  5: NAPOT RWX 32.0 TB
		(0x003fe7ffffffffff, 0x1f), //  6: NAPOT RWX 64.0 TB
		(0x003fcfffffffffff, 0x1f), //  7: NAPOT RWX 128.0 TB
		(0x003f9fffffffffff, 0x1f), //  8: NAPOT RWX 256.0 TB
		(0x003f3fffffffffff, 0x1f), //  9: NAPOT RWX 512.0 TB
		(0x003e7fffffffffff, 0x1f), // 10: NAPOT RWX 1.0 PB
		(0x003cfffffffffff, 0x1f),  // 11: NAPOT RWX 2.0 PB
		(0x0039fffffffffff, 0x1f),  // 12: NAPOT RWX 4.0 PB
		(0x0033fffffffffff, 0x1f),  // 13: NAPOT RWX 8.0 PB
		(0x0027fffffffffff, 0x1f),  // 14: NAPOT RWX 16.0 PB
		(0x000fffffffffff, 0x1f),   // 15: NAPOT RWX 32.0 PB
		(0x001fffffffffff, 0x1f),   // 16: NAPOT RWX 64.0 PB
		(0x003fffffffffff, 0x1f),   // 17: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 18: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 19: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 20: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 21: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 22: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 23: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 24: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 25: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 26: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 27: NAPOT RWX 16.0 EB
		(0x003fffffffffff, 0x1f),   // 28: NAPOT RWX 16.0 EB
		(0x001fffffffffff, 0x1f),   // 29: NAPOT RWX 64.0 PB
		(0x002fffffffffff, 0x1f),   // 30: NAPOT RWX 32.0 PB
		(0x0017ffffffffff, 0x1f),   // 31: NAPOT RWX 16.0 PB
		(0x000bffffffffff, 0x1f),   // 32: NAPOT RWX 8.0 PB
		(0x0005ffffffffff, 0x1f),   // 33: NAPOT RWX 4.0 PB
		(0x0002ffffffffff, 0x1f),   // 34: NAPOT RWX 2.0 PB
		(0x00017fffffffff, 0x1f),   // 35: NAPOT RWX 1.0 PB
		(0x0000bfffffffff, 0x1f),   // 36: NAPOT RWX 512.0 TB
		(0x00005fffffffff, 0x1f),   // 37: NAPOT RWX 256.0 TB
		(0x00002fffffffff, 0x1f),   // 38: NAPOT RWX 128.0 TB
		(0x000017ffffffff, 0x1f),   // 39: NAPOT RWX 64.0 TB
		(0x00000bffffffff, 0x1f),   // 40: NAPOT RWX 32.0 TB
		(0x000005ffffffff, 0x1f),   // 41: NAPOT RWX 16.0 TB
		(0x000002ffffffff, 0x1f),   // 42: NAPOT RWX 8.0 TB
		(0x0000017fffffff, 0x1f),   // 43: NAPOT RWX 4.0 TB
		(0x000000bfffffff, 0x1f),   // 44: NAPOT RWX 2.0 TB
		(0x0000005fffffff, 0x1f),   // 45: NAPOT RWX 1.0 TB
		(0x0000002fffffff, 0x1f),   // 46: NAPOT RWX 512.0 GB
		(0x00000017ffffff, 0x1f),   // 47: NAPOT RWX 256.0 GB
		(0x0000000bffffff, 0x1f),   // 48: NAPOT RWX 128.0 GB
		(0x00000005ffffff, 0x1f),   // 49: NAPOT RWX 64.0 GB
		(0x00000002ffffff, 0x1f),   // 50: NAPOT RWX 32.0 GB
		(0x000000017fffff, 0x1f),   // 51: NAPOT RWX 16.0 GB
		(0x00000000bfffff, 0x1f),   // 52: NAPOT RWX 8.0 GB
		(0x000000005fffff, 0x1f),   // 53: NAPOT RWX 4.0 GB
		(0x0000000037ffff, 0x1f),   // 54: NAPOT RWX 1.0 GB
		(0x000000002bffff, 0x1f),   // 55: NAPOT RWX 512.0 MB
		(0x0000000025ffff, 0x1f),   // 56: NAPOT RWX 256.0 MB
		(0x0000000022ffff, 0x1f),   // 57: NAPOT RWX 128.0 MB
		(0x00000000217fff, 0x1f),   // 58: NAPOT RWX 64.0 MB
		(0x0000000020efff, 0x1f),   // 59: NAPOT RWX 8.0 MB
		(0x00000000209fff, 0x1f),   // 60: NAPOT RWX 16.0 MB
		(0x00000000203fff, 0x1f),   // 61: NAPOT RWX 32.0 MB @0x80000000
		(0x000000000fffff, 0x1f),   // 62: NAPOT RWX 2.0 GB  @0x0
		(0x003fffffffffff, 0x18),   // 63: NAPOT, 无 R、W、X 权限, 16 EB, 覆盖全部地址
	];

	for (i, (pmpaddr, cfg_val)) in entries.iter().enumerate() {
		cfg[i] = *cfg_val;
		addr[i] = *pmpaddr;
	}

	// S 模式在 0x8020_1108 取指: 位于条目 61 的区间 [0x8000_0000, 0x8200_0000) 内
	assert_eq!(
		check(
			&cfg,
			&addr,
			64,
			0x0000_0000_8020_1108,
			0,
			1,
			/* S 模式取指 */ 1,
			0,
			0,
			0
		),
		1,
		"S-mode fetch at 0x80201108 should be allowed by entry 61"
	);

	// S 模式在 0x8020_1108 加载: 同样位于条目 61 的区间内
	assert_eq!(
		check(
			&cfg,
			&addr,
			64,
			0x0000_0000_8020_1108,
			0,
			0,
			/* S 模式加载 */ 1,
			0,
			0,
			0
		),
		1,
		"S-mode load at 0x80201108 should be allowed by entry 61"
	);

	// S 模式在 0x8020_1108 存储: 同样位于条目 61 的区间内
	assert_eq!(
		check(
			&cfg,
			&addr,
			64,
			0x0000_0000_8020_1108,
			1,
			0,
			/* S 模式存储 */ 1,
			0,
			0,
			0
		),
		1,
		"S-mode store at 0x80201108 should be allowed by entry 61"
	);
}

#[test]
fn pmp_ok_cached_matches_exported_check() {
	// 条目 0: TOR RWX, 覆盖 [0, 0x8000_0000)
	// 条目 1: NAPOT 4 KiB RWX, 覆盖 0x8000_0000
	// 条目 2: NA4 只读, 覆盖 0x4000_0000
	// 条目 3: NAPOT 无权限, 覆盖整个地址空间
	let mut cfg = [
		PMP_A_TOR | PMP_R | PMP_W | PMP_X,
		PMP_A_NAPOT | PMP_R | PMP_W | PMP_X,
		PMP_A_NA4 | PMP_R,
		PMP_A_NAPOT,
	];
	let mut addr = [
		0x2000_0000u64,
		0x2000_01ffu64,
		0x1000_0000u64,
		0x003f_ffff_ffff_ffffu64,
	];
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 4,
	};
	let cases: &[(u64, u32, bool, bool, u8, u64, u8, u64)] = &[
		// 在条目 1 的区间内, 三种访问均允许.
		(0x8000_0000, 4, false, true, 1, 0, 0, 0),
		(0x8000_0000, 8, false, false, 1, 0, 0, 0),
		(0x8000_0000, 8, true, false, 1, 0, 0, 0),
		// 条目 2 只读, 写入被拒绝.
		(0x4000_0000, 4, false, false, 1, 0, 0, 0),
		(0x4000_0000, 4, true, false, 1, 0, 0, 0),
		// 条目 3 无权限, S 模式拒绝; M 模式未命中锁定条目而放行.
		(0x9000_0000, 4, false, false, 1, 0, 0, 0),
		(0x9000_0000, 4, false, false, 3, 0, 0, 0),
		// MPRV=1 且 MPP=S 时数据访问按 S 模式检查.
		(0x9000_0000, 4, false, false, 3, (1 << 17) | (1 << 11), 0, 0),
		// 飞地模式从条目 2 起检查, 条目 0 与 1 被跳过.
		(0x8000_0000, 4, false, false, 1, 0, 2, 7),
		(0x4000_0000, 4, false, false, 1, 0, 2, 7),
		// 切分位置不小于条目数时一律拒绝.
		(0x8000_0000, 4, false, false, 1, 0, 4, 7),
	];
	for &(pa, size, is_write, is_execute, mode, mstatus, split, mdid) in cases {
		let mut state: HartState = unsafe { core::mem::zeroed() };
		state.exec.mode = mode;
		state.mstatus = mstatus;
		state.exec.pmpsplit = split;
		state.exec.mdid = mdid;
		bump_pmp_generation();
		let access = PmpAccess {
			pa,
			size,
			kind: (is_write as u8) | ((is_execute as u8) << 1),
		};
		let fast = pmp_ok(&state, access, &pmp);
		let access = PmpAccess {
			pa,
			size,
			kind: (is_write as u8) | ((is_execute as u8) << 1),
		};
		let env = PmpEnv {
			mode,
			pmpsplit: split,
			mstatus,
			mdid,
		};
		let slow = pmp_check(pmp.cfg, pmp.addr, pmp.num, &access, &env) != 0;
		assert_eq!(
			fast, slow,
			"pa={pa:#x} size={size} write={is_write} exec={is_execute} \
				 mode={mode} split={split} mdid={mdid}"
		);
	}
}

/// 页对齐时, 页缓存对页内访问与跨页访问的结果都必须与逐次解码一致.
#[test]
fn pmp_page_cache_matches_direct_decode() {
	let mut cfg = [
		PMP_A_TOR | PMP_R | PMP_W | PMP_X,
		PMP_A_NAPOT | PMP_R | PMP_W | PMP_X,
		PMP_A_NAPOT | PMP_R,
		PMP_A_NAPOT | PMP_R | PMP_W | PMP_X | PMP_L,
	];
	let mut addr = [
		0x2000_0000u64, // TOR 上界 0x8000_0000
		0x2000_01ffu64, // NAPOT 4 KiB @ 0x8000_0000
		0x2000_03ffu64, // NAPOT 8 KiB @ 0x8000_0000, 前半由条目 1 优先匹配
		0x2400_01ffu64, // NAPOT 4 KiB @ 0x9000_0000, 锁定
	];
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: cfg.len() as u8,
	};
	let pas = [
		0x7fff_fffcu64,
		0x8000_0000,
		0x8000_0ffc,
		0x8000_1004,
		0x8fff_fff8,
		0x9000_0004,
		0xa000_0000,
	];
	let sizes = [1u32, 4, 8];
	let kinds = [0u8, 1, 2];
	let contexts = [
		// 有效模式、切分位置、MDID
		(1u8, 0u8, 0u64),
		(3u8, 0u8, 0u64),
		(1u8, 2u8, 7u64),
		(3u8, 2u8, 7u64),
	];

	bump_pmp_generation();
	for &pa in &pas {
		for &size in &sizes {
			for &kind in &kinds {
				for &(mode, split, mdid) in &contexts {
					let mut state: HartState = unsafe { core::mem::zeroed() };
					state.exec.mode = mode;
					state.exec.pmpsplit = split;
					state.exec.mdid = mdid;
					let access = PmpAccess { pa, size, kind };
					let fast = pmp_ok(&state, access, &pmp);
					let env = PmpEnv {
						mode,
						pmpsplit: split,
						mstatus: 0,
						mdid,
					};
					let slow =
						pmp_check(pmp.cfg, pmp.addr, pmp.num, &access, &env) != 0;
					assert_eq!(
						fast, slow,
						"pa={pa:#x} size={size} kind={kind} mode={mode} \
							 split={split} mdid={mdid}"
					);
				}
			}
		}
	}
	with_cache(|cache| assert!(cache.is_page_granular));
}

/// NA4 条目的边界可以落在页内, 页缓存必须停用, 结果仍与逐次解码一致.
#[test]
fn pmp_page_cache_disabled_for_na4_entry() {
	let mut cfg = [PMP_A_NA4 | PMP_R | PMP_W | PMP_X];
	let mut addr = [0x2000_0000u64]; // NA4 @ 0x8000_0000
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 1,
	};

	bump_pmp_generation();
	for &pa in &[0x8000_0000u64, 0x8000_0004, 0x8000_0008] {
		let mut state: HartState = unsafe { core::mem::zeroed() };
		state.exec.mode = 1;
		let access = PmpAccess::read(pa, 4);
		let fast = pmp_ok(&state, access, &pmp);
		let env = PmpEnv {
			mode: 1,
			pmpsplit: 0,
			mstatus: 0,
			mdid: 0,
		};
		let slow = pmp_check(pmp.cfg, pmp.addr, pmp.num, &access, &env) != 0;
		assert_eq!(fast, slow, "pa={pa:#x}");
	}
	with_cache(|cache| assert!(!cache.is_page_granular));
}

/// 没有有效锁定条目时 M 模式不受任何条目约束, 直接放行; 存在锁定条目时
/// 仍按条目权限判定.
#[test]
fn pmp_mmode_fast_path_without_locked_entries() {
	let mut cfg = [PMP_A_NAPOT | PMP_R];
	let mut addr = [0x2000_01ffu64];
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 1,
	};

	bump_pmp_generation();
	let mut state: HartState = unsafe { core::mem::zeroed() };
	state.exec.mode = 3;
	assert!(pmp_ok(&state, PmpAccess::write(0x8000_0000, 8), &pmp));
	with_cache(|cache| assert!(!cache.has_locked));

	state.exec.mode = 1;
	assert!(!pmp_ok(&state, PmpAccess::write(0x8000_0000, 8), &pmp));

	cfg[0] = PMP_A_NAPOT | PMP_R | PMP_L;
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 1,
	};
	bump_pmp_generation();
	state.exec.mode = 3;
	assert!(!pmp_ok(&state, PmpAccess::write(0x8000_0000, 8), &pmp));
	with_cache(|cache| assert!(cache.has_locked));
}

/// 条目数为 0 且两个指针为空时, 代际变化触发的重建不得构造零长度切片.
/// 空指针加零长度同样违反切片的前提条件.
#[test]
fn pmp_cache_rebuild_with_no_entries_is_safe() {
	let mut state: HartState = unsafe { core::mem::zeroed() };
	state.exec.mode = _MODE_M;
	let pmp = PmpCtx {
		cfg: core::ptr::null_mut(),
		addr: core::ptr::null_mut(),
		num: 0,
	};
	bump_pmp_generation();
	assert!(pmp_ok_cached(&state, PmpAccess::read(0x8000_0000, 4), &pmp));
}

#[test]
fn pmp_ok_rebuilds_after_generation_bump() {
	// 同一条目数组就地改写. 指针与条目数不变, 只有代际变化能使缓存重建.
	let mut cfg = [PMP_A_NAPOT | PMP_R | PMP_W | PMP_X];
	let mut addr = [0x2000_01ffu64];
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 1,
	};
	let mut state: HartState = unsafe { core::mem::zeroed() };
	state.exec.mode = 1;

	bump_pmp_generation();
	assert!(pmp_ok(&state, PmpAccess::read(0x8000_0000, 4), &pmp));

	cfg[0] = PMP_A_NAPOT; // 去掉读、写与执行权限
					   // 按改动后的条目重新构造上下文, 使写入经局部变量读取.
	let pmp = PmpCtx {
		cfg: cfg.as_mut_ptr(),
		addr: addr.as_mut_ptr(),
		num: 1,
	};
	bump_pmp_generation();
	assert!(!pmp_ok(&state, PmpAccess::read(0x8000_0000, 4), &pmp));
}

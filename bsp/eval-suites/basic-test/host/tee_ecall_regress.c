/* tee_ecall_regress.c - TEE 飞地 ecall handler 修复的功能回归测试
 *
 * 用法: ./tee_ecall_regress [--quiet] <payload_dir> [modules_dir]
 *
 * --quiet 屏蔽载荷经控制台写出的字节, 保留 regress-check 结果与固件统计行.
 * 编译: riscv64-linux-gnu-gcc -static -O2 -I../common host/tee_ecall_regress.c \
 *           ../common/mod_loader.c -o bin/tee_ecall_regress
 *
 * SPDX-License-Identifier: MIT
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "enclave_abi.h"
#include "host_util.h"
#include "mod_loader.h"
#include "tee_host.h"

#define HOST_MDID		  0
#define MAX_ENCLAVE_SLOTS 2048

#define ENCLAVE_PARTITION_SIZE (2ULL << 20)
#define ENCLAVE_PAGE_SIZE	   4096ULL
/* 与固件 enclave_types.h 的执行环境尾部和管理器数据保留区一致. */
#define ENCLAVE_UMODE_STACK_SIZE	   (1ULL << 20)
#define ENCLAVE_PAYLOAD_TAIL_SIZE	   (ENCLAVE_UMODE_STACK_SIZE + ENCLAVE_PAGE_SIZE)
#define ENCLAVE_MAN_DATA_RESERVED_SIZE (0x20000ULL)

#ifndef ENCLAVE_POOL_SIZE_BYTES
#error "tee_ecall_regress 编译须由 Makefile 传入 ENCLAVE_POOL_SIZE_BYTES"
#endif

/* 内存池容量取自编译期配置 RESERVED_MEM 的 pool 区间; 池内前两个分区为共享
 * 代码段与辅助管理区, 不参与分配. */
#define ENCLAVE_POOL_TOTAL_PARTS (ENCLAVE_POOL_SIZE_BYTES / ENCLAVE_PARTITION_SIZE)
#define ENCLAVE_POOL_RESERVED_PARTS 2ULL

#define MAX_PAYLOADS 64
#define PATH_MAX_LEN 512

// 判定"内存池已耗尽"所需的连续 CREATE 失败次数
#define POOL_EXHAUST_CONSEC_FAILS 32

/* trailer 魔数与布局, 与 syscall::inject_manifest 逐字节一致。 */
#define VFS_MANIFEST_MAGIC	 "VSFMANIF"
#define VFS_MANIFEST_TRAILER 24

/* 注入到飞地文件系统的路径。 */
#define CHIBICC_SRC_VPATH "/test/inp_src.c"
#define CHIBICC_OUT_VPATH "/test/out.s"

/* cfrac 的测试入参: 1000000007 * 1000000009 的合数 (约 60 bit).
 * cfrac 是 mimalloc-bench 的内存压力基准, 其默认内置合数 (41 位) 需完整分解
 * 才 return 0; 本回归判定的是"转入飞地执行后自行退出", 用小合数即可覆盖,
 * 无需等待大合数分解完毕. */
#define CFRAC_SMOKE_N "1000000016000000063"

static int fd	   = -1;
static int g_fail  = 0;
static int g_quiet = 0;

/* 模块目录由 main 经第二个参数给出; 未给出时 g_has_modules 为假, 应答流程不启用. */
static struct mod_loader_table g_modules;
static int g_has_modules = 0;

static void regress_log(
	const char *name,
	int ok
) {
	host_report(name, ok);
	if (!ok) {
		g_fail = 1;
	}
}

/* 运行状态枚举的名称映射, 供报告标签区分载荷的终止形态. */
static const char *run_state_name(int rc) {
	switch (rc) {
	case TEE_RUN_SUSPENDED:
		return "suspended";
	case TEE_RUN_EXITED:
		return "exited";
	case TEE_RUN_EXITED_ERR:
		return "exited-err";
	case TEE_RUN_ABORTED:
		return "aborted";
	case TEE_RUN_HOST_KILL:
		return "host-kill";
	case TEE_RUN_TIMEOUT:
		return "timeout";
	default:
		return "unknown";
	}
}

static long do_resume(
	uint64_t enclave_id,
	uint64_t token,
	uint64_t *out_exit_code
) {
	/* TEE_IOC_RESUME 为 _IOWR, 驱动经 copy_from_user 读取 struct
	 * tee_run_args, 并在 exit_code 字段回写载荷退出码. */
	struct tee_run_args args = {
		.enclave_id	 = enclave_id,
		.token		 = token,
		.max_seconds = 0,
		.exit_code	 = 0,
	};
	long rc = host_tee_resume(fd, &args);

	if (rc >= 0 && out_exit_code != NULL) {
		*out_exit_code = args.exit_code;
	}
	return rc;
}

/* 创建飞地: 载荷与执行参数在此时提交, *enclave_id 接收新编号.
 * 令牌存入飞地 meta, 后续 ENTER/RESUME/SUSPEND/SHUTDOWN 必须携带同一令牌,
 * 否则被 M 模式拒绝 (-EACCES). */
static long do_create(
	uint64_t token,
	const void *payload,
	size_t payload_size,
	int argc,
	char *const *argv,
	uint64_t *enclave_id
) {
	struct tee_create_args args = {
		.token		  = token,
		.payload_ptr  = (uint64_t)(uintptr_t)payload,
		.payload_size = (uint64_t)payload_size,
		.flags		  = g_quiet ? TEE_CREATE_FLAG_QUIET_CONSOLE : 0,
		.argc		  = (uint64_t)argc,
		.argv_ptr	  = (uint64_t)(uintptr_t)argv,
	};
	long rc = host_tee_create(fd, &args);

	if (rc < 0) {
		return rc;
	}
	*enclave_id = args.enclave_id;
	return 0;
}

static long do_shutdown(
	uint64_t enclave_id,
	uint64_t token
) {
	return host_tee_shutdown(fd, enclave_id, token);
}

static long do_get_mem(struct tee_mem_info *info) {
	return host_tee_get_mem(fd, info);
}

static long do_enter(struct tee_run_args *args) {
	return host_tee_enter(fd, args);
}

/* 运行载荷直到它正常结束, 或终止于抛出的错误、hang、host请求终止这几种异常形态:
 * 调用方仅在返回 TEE_RUN_EXITED 时判定载荷正常跑完.
*/
static long run_till_norm_done(
	struct tee_run_args *args,
	uint64_t enclave_id
) {
	long rc = do_enter(args);
	for (;;) {
		if (rc != TEE_RUN_SUSPENDED) {
			break;
		}
		if (g_has_modules) {
			mod_loader_serve(fd, &g_modules, enclave_id, args->token);
		}
		//复用 ENTER 时使用过的同一令牌.
		rc = do_resume(enclave_id, args->token, &args->exit_code);
	}
	return rc;
}

/* 载荷读取与目录扫描 */

static int cmp_path(
	const void *a,
	const void *b
) {
	/* paths 是 char[512] 数组, qsort 传入的是元素地址,
	 * 直接按字符串比较即可; 若按 char* 数组解引用会把首 8 字节当指针。 */
	return strncmp((const char *)a, (const char *)b, PATH_MAX_LEN);
}

/* 读取首 4 字节, 判定普通文件是否带 ELF 头. */
static int is_elf_payload(const char *path) {
	int fd = open(path, O_RDONLY);
	if (fd < 0) {
		return 0;
	}
	unsigned char magic[4];
	ssize_t n = read(fd, magic, sizeof(magic));
	close(fd);
	return n == (ssize_t)sizeof(magic) &&
		   magic[0] == 0x7f &&
		   magic[1] == 'E' &&
		   magic[2] == 'L' &&
		   magic[3] == 'F';
}

/* 扫描目录收集 ELF 载荷, 排序保证输出顺序确定. */
static int scan_payloads(
	const char *dir,
	char (*paths)[PATH_MAX_LEN]
) {
	DIR *d = opendir(dir);
	if (!d) {
		return -1;
	}
	int count = 0;
	struct dirent *ent;
	while ((ent = readdir(d)) != NULL && count < MAX_PAYLOADS) {
		if (ent->d_name[0] == '.') {
			continue;
		}
		char full[PATH_MAX_LEN];
		snprintf(full, sizeof(full), "%s/%s", dir, ent->d_name);
		struct stat st;
		if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
			continue;
		}
		if (!is_elf_payload(full)) {
			printf("[regress] skipped non-ELF file: %s\n", full);
			continue;
		}
		snprintf(paths[count], PATH_MAX_LEN, "%s", full);
		count++;
	}
	closedir(d);
	qsort(paths, (size_t)count, sizeof(paths[0]), cmp_path);
	return count;
}

/* ---- 测试用例 ---- */

/* suspend-from-host: 宿主以不存在的编号调用 SUSPEND 应被拒绝. */
static void test_suspend_from_host(void) {
	struct tee_token_args args = {
		.enclave_id = 0,
		.token		= 0,
	};
	regress_log("suspend-from-host", ioctl(fd, TEE_IOC_SUSPEND, &args) < 0);
}

static void test_first_create_boot(void) {
	uint64_t id = 0;
	int ok		= (do_create(0, NULL, 0, 0, NULL, &id) == 0);
	if (ok) {
		ok = (do_shutdown(id, 0) == 0);
	}
	regress_log("create-first-boot", ok);
}

/*
 * 拒绝型测试项:
 *   1. 宿主id
 *   2. 越界 eid
 *   3. 已经释放的eid
 */
static void test_resume_validation(void) {
	// 测试1
	regress_log("resume-hostmdid", do_resume(HOST_MDID, 0, NULL) != 0);
	// 测试2
	regress_log("resume-out-of-range", do_resume(MAX_ENCLAVE_SLOTS, 0, NULL) != 0);
	// 测试2-增强
	srand(0x20221222);
	int all_rejected = 1;
	for (int i = 0; i < 64; i++) {
		uint64_t goal = MAX_ENCLAVE_SLOTS + (rand() & 0x7FFF);
		if (do_resume(goal, 0, NULL) == 0) {
			all_rejected = 0;
			break;
		}
	}
	regress_log("resume-random-scan", all_rejected);
	// 测试3
	int all_not_found = 1;
	for (int i = 0; i < 8; i++) {
		uint64_t recycled_id = 0;
		if (do_create(0, NULL, 0, 0, NULL, &recycled_id) != 0 ||
			do_shutdown(recycled_id, 0) != 0) {
			all_not_found = 0;
			break;
		}
		if (do_resume(recycled_id, 0, NULL) == 0) {
			all_not_found = 0;
			break;
		}
	}
	regress_log("resume-not-found", all_not_found);
}

/*
 * 类似于resume的shutdown测试项.
 *   1. 宿主
 *   2. 随机越界id
 *   3. 存在且活跃的可信应用
 *   4. 不存在的可信应用
 */
static void test_shutdown_validation(void) {
	// 测试1
	regress_log("shutdown-hostmdid", do_shutdown(HOST_MDID, 0) != 0);

	// 测试2
	srand(0x20221222);
	int all_rejected = 1;
	for (int i = 0; i < 64; i++) {
		uint64_t goal = MAX_ENCLAVE_SLOTS + (rand() & 0x7FFF);
		if (do_shutdown(goal, 0) == 0) {
			all_rejected = 0;
			break;
		}
	}
	regress_log("shutdown-random-scan", all_rejected);

	// 测试3、4
	int all_lifetime_ok = 1;
	for (int i = 0; i < 8; i++) {
		uint64_t id = 0;
		if (do_create(0, NULL, 0, 0, NULL, &id) != 0) {
			all_lifetime_ok = 0;
			break;
		}
		/* 存在，应当成功. */
		if (do_shutdown(id, 0) != 0) {
			all_lifetime_ok = 0;
			break;
		}
		/* 不存在，应当失败 */
		if (do_shutdown(id, 0) == 0) {
			all_lifetime_ok = 0;
			break;
		}
	}
	regress_log("shutdown-lifetime", all_lifetime_ok);
}

static int pick_smallest_payload(
	const char (*paths)[PATH_MAX_LEN],
	int count,
	char *out_path
) {
	long smallest = -1;
	for (int i = 0; i < count; i++) {
		struct stat st;
		if (stat(paths[i], &st) != 0 || !S_ISREG(st.st_mode)) {
			continue;
		}
		if (smallest < 0 || (long)st.st_size < smallest) {
			smallest = (long)st.st_size;
			snprintf(out_path, PATH_MAX_LEN, "%.*s", PATH_MAX_LEN - 1, paths[i]);
		}
	}
	return smallest < 0 ? -1 : 0;
}

static void test_token_validation(
	const char (*paths)[PATH_MAX_LEN],
	int count
) {
	const uint64_t right_token = 0x5A5A1234ULL;
	const uint64_t wrong_token = 0xDEADBEEFULL;

	char probe_path[PATH_MAX_LEN];
	size_t size	   = 0;
	uint8_t *bytes = NULL;
	if (pick_smallest_payload(paths, count, probe_path) == 0) {
		bytes = host_read_file(probe_path, &size);
	}
	if (!bytes) {
		/* 载荷不可读属测试环境故障, 本项无法判定. */
		regress_log("token-shutdown-rejected", 0);
		regress_log("token-resume-rejected", 0);
		regress_log("token-enter-rejected", 0);
		regress_log("token-accepted", 0);
		return;
	}

	uint64_t id = 0;
	if (do_create(right_token, bytes, size, 0, NULL, &id) != 0) {
		free(bytes);
		regress_log("token-shutdown-rejected", 0);
		regress_log("token-resume-rejected", 0);
		regress_log("token-enter-rejected", 0);
		regress_log("token-accepted", 0);
		return;
	}

	regress_log("token-shutdown-rejected", do_shutdown(id, wrong_token) == -EACCES);
	regress_log(
		"token-resume-rejected", do_resume(id, wrong_token, NULL) == -EACCES
	);

	struct tee_run_args args = {
		.enclave_id	 = id,
		.token		 = wrong_token,
		.max_seconds = 0,
		.exit_code	 = 0,
	};
	regress_log("token-enter-rejected", do_enter(&args) == -EACCES);
	free(bytes);

	regress_log("token-accepted", do_shutdown(id, right_token) == 0);
}

static void exec_payload_expect(
	const char *path,
	const char *label_prefix,
	int argc,
	char *const *argv,
	int expect_fail
) {
	size_t size		 = 0;
	uint8_t *payload = host_read_file(path, &size);
	if (!payload) {
		regress_log(label_prefix, 0);
		return;
	}

	uint64_t enclave_id = 0;
	if (do_create(0, payload, size, argc, argv, &enclave_id) != 0) {
		fprintf(stderr, "CREATE failed for '%s'\n", path);
		free(payload);
		regress_log(label_prefix, 0);
		return;
	}

	struct tee_run_args args = {
		.enclave_id	 = enclave_id,
		.token		 = 0,
		.max_seconds = 0,
		.exit_code	 = 0,
	};

	long rc = run_till_norm_done(&args, enclave_id);

	/* 运行状态由 ioctl 返回值给出, 退出码在 args.exit_code. */
	int run_state;
	const char *term;
	char term_buf[64];
	if (rc < 0) {
		run_state = -1;
		term	  = "enter-failed";
	} else {
		run_state = TEE_RUN_STATE(rc);
		term	  = run_state_name(run_state);
		if (run_state == TEE_RUN_EXITED_ERR) {
			snprintf(
				term_buf, sizeof(term_buf), "exited-err code=%llu",
				(unsigned long long)args.exit_code
			);
			term = term_buf;
		}
	}

	if (rc < 0 || run_state == TEE_RUN_SUSPENDED) {
		do_shutdown(enclave_id, 0);
	}

	char label[PATH_MAX_LEN];
	int ok;

	// 预期失败的用例以“载荷自行以非 0 退出码终止”为通过条件, 用于 OOM 等
	// 受控失败. 调用期失败 (rc < 0) 与非 0 退出码均须显式检查.
	if (expect_fail) {
		ok = (rc >= 0 && run_state == TEE_RUN_EXITED_ERR && args.exit_code != 0);
	} else {
		ok = (run_state == TEE_RUN_EXITED);
	}
	snprintf(label, sizeof(label), "%s (%s)", label_prefix, term);
	regress_log(label, ok);

	free(payload);
}

static void exec_payload(
	const char *path,
	const char *label_prefix,
	int argc,
	char *const *argv
) {
	exec_payload_expect(path, label_prefix, argc, argv, 0);
}

static void exec_payload_bytes(
	const uint8_t *payload,
	size_t size,
	const char *label_prefix,
	int argc,
	char *const *argv
) {
	uint64_t enclave_id = 0;
	if (do_create(0, payload, size, argc, argv, &enclave_id) != 0) {
		fprintf(stderr, "CREATE failed for '%s'\n", label_prefix);
		regress_log(label_prefix, 0);
		return;
	}
	struct tee_run_args args = {
		.enclave_id	 = enclave_id,
		.token		 = 0,
		.max_seconds = 0,
		.exit_code	 = 0,
	};

	long rc = run_till_norm_done(&args, enclave_id);

	int run_state;
	const char *term;
	char term_buf[64];
	if (rc < 0) {
		run_state = -1;
		term	  = "enter-failed";
	} else {
		run_state = TEE_RUN_STATE(rc);
		term	  = run_state_name(run_state);
		if (run_state == TEE_RUN_EXITED_ERR) {
			snprintf(
				term_buf, sizeof(term_buf), "exited-err code=%llu",
				(unsigned long long)args.exit_code
			);
			term = term_buf;
		}
	}

	if (rc < 0 || run_state == TEE_RUN_SUSPENDED) {
		do_shutdown(enclave_id, 0);
	}

	char label[PATH_MAX_LEN];
	snprintf(label, sizeof(label), "%s (%s)", label_prefix, term);
	regress_log(label, run_state == TEE_RUN_EXITED);
}

static void test_chibicc(const char *path) {
	/* 源文件路径: <payload_dir>/test/inp_src.c (payload_dir 即 chibicc 所在目录)。 */
	char src_path[PATH_MAX_LEN];
	const char *slash = strrchr(path, '/');
	size_t dir_len	  = slash ? (size_t)(slash - path) : 0;
	snprintf(src_path, sizeof(src_path), "%.*s/test/inp_src.c", (int)dir_len, path);

	size_t src_size = 0;
	uint8_t *src	= host_read_file(src_path, &src_size);
	if (!src) {
		regress_log("load chibicc (src-missing)", 0);
		return;
	}

	size_t elf_size = 0;
	uint8_t *elf	= host_read_file(path, &elf_size);
	if (!elf) {
		regress_log("load chibicc (elf-missing)", 0);
		free(src);
		return;
	}

	/* compound payload: [ELF][注入路径][源数据][24 字节 trailer]。 */
	uint32_t vpath_len	 = (uint32_t)strlen(CHIBICC_SRC_VPATH);
	size_t compound_size = elf_size + vpath_len + src_size + VFS_MANIFEST_TRAILER;
	uint8_t *compound	 = malloc(compound_size);
	if (!compound) {
		regress_log("load chibicc (oom)", 0);
		free(src);
		free(elf);
		return;
	}

	uint8_t *p = compound;
	memcpy(p, elf, elf_size);
	p += elf_size;
	uint32_t path_off = (uint32_t)elf_size;
	memcpy(p, CHIBICC_SRC_VPATH, vpath_len);
	p += vpath_len;
	uint32_t data_off = (uint32_t)(elf_size + vpath_len);
	memcpy(p, src, src_size);
	p += src_size;

	/* trailer: magic + 四个小端 u32 (riscv64 为小端, 原生 memcpy 即 LE)。 */
	memcpy(p, VFS_MANIFEST_MAGIC, 8);
	p += 8;
	uint32_t trailer[4] = {path_off, vpath_len, data_off, (uint32_t)src_size};
	memcpy(p, trailer, sizeof(trailer));

	char *argv_cc1[] = {
		"chibicc",		   "-cc1",		  "-cc1-input",
		CHIBICC_SRC_VPATH, "-cc1-output", CHIBICC_OUT_VPATH,
	};

	exec_payload_bytes(compound, compound_size, "load chibicc", 6, argv_cc1);

	free(compound);
	free(src);
	free(elf);
}

static void test_malloc_churn(const char *path) {
	/* argv[0] 仅占位; t-test1 自 argv[1] 起解析:
	 * <n-total> <n-parallel> <n-allocs> <size-max> <bins>. */
	char *const argv_par1[] = {"malloc_churn", "8", "1", "4000", "10000", "32"};
	char *const argv_par2[] = {"malloc_churn", "8", "2", "4000", "10000", "32"};
	exec_payload(path, "malloc_churn-p1", 6, argv_par1);
	exec_payload(path, "malloc_churn-p2", 6, argv_par2);
}

/* 把 stress_ng 的 --vm-bytes 写法换算为字节数, 支持 K/M/G 后缀. */
static uint64_t stress_vm_bytes(const char *text) {
	char *end	   = NULL;
	uint64_t value = strtoull(text, &end, 10);

	if (end != NULL && end != text) {
		switch (*end) {
		case 'K':
		case 'k':
			value <<= 10;
			break;
		case 'M':
		case 'm':
			value <<= 20;
			break;
		case 'G':
		case 'g':
			value <<= 30;
			break;
		default:
			break;
		}
	}
	return value;
}

/* 档位的映射分区数超过编译期内存池可用分区数时, 预期以资源耗尽失败.
 * 管理器与被授予的数据分区另占分区, 测试应避开与池容量的紧邻边界. */
static int stress_tier_expect_fail(const char *vm_bytes) {
	uint64_t bytes	= stress_vm_bytes(vm_bytes);
	uint64_t blocks = (bytes + ENCLAVE_PARTITION_SIZE - 1) / ENCLAVE_PARTITION_SIZE;
	uint64_t usable = ENCLAVE_POOL_TOTAL_PARTS - ENCLAVE_POOL_RESERVED_PARTS;

	return blocks > usable;
}

static const struct {
	const char *vm_bytes;
	const char *timeout;
	const char *label;
} STRESS_VM_TIERS[] = {
	{"256M", "3s", "stress_ng 256M"},
	{"512M", "3s", "stress_ng 512M"},
	{"3G", "1s", "stress_ng 3G"},
};

/* 逐个载荷加载并判定终止形态. */
static void test_load_payload(const char *path) {
	const char *base_name = strrchr(path, '/');
	base_name			  = base_name ? base_name + 1 : path;

	size_t t;

	/* malloc_churn 是多线程并发载荷, 需真实并发参数, 由 test_malloc_churn 以
	 * n-parallel=1/2 分别驱动. */
	if (strcmp(base_name, "malloc_churn") == 0) {
		test_malloc_churn(path);
		return;
	}

	/* chibicc 是编译器载荷, 走 -cc1 模式 fopen 真实源文件; 源经 compound payload
	 * 注入文件系统, 与下方通用固定 argv (atoi 得 0) 语义不同。 */
	if (strcmp(base_name, "chibicc") == 0) {
		test_chibicc(path);
		return;
	}

	/* stress_ng 是压力测试工具: 未给出 --timeout 时每个压力源默认运行 1 天
	 * (stress-ng.c 的默认取值), 且它无条件调用 fork() 派生工作进程. 若落到下方
	 * 通用 argv, 该工具会因无法识别 "regress_arg" 而以非 0 退出码返回
	 * ("unrecognised option" 与 "no stress workers invoked"). 此处按内存档位
	 * 逐档驱动, 入参形态与 bsp/eval-suites/fn_apps/Makefile 的 check 目标一致.
	 *
	 * 可容纳档位加 --vm-keep: 运行时的 munmap 只解除页表映射, 物理分区随飞地
	 * 终止一并回收, 反复 mmap/munmap 会在数轮之内占满内存池. 保持映射后每轮
	 * 只重复触碰同一段缓冲区. 超出池容量的档位不加 --vm-keep, 依靠反复分配
	 * 耗尽内存池. */
	if (strcmp(base_name, "stress_ng") == 0) {
		for (t = 0; t < sizeof(STRESS_VM_TIERS) / sizeof(STRESS_VM_TIERS[0]); t++) {
			char *argv_stress[9];
			char label[PATH_MAX_LEN];
			int stress_argc = 0;
			int expect_fail = stress_tier_expect_fail(STRESS_VM_TIERS[t].vm_bytes);

			if (expect_fail) {
				snprintf(
					label, sizeof(label), "%s (expect OOM)", STRESS_VM_TIERS[t].label
				);
			} else {
				snprintf(label, sizeof(label), "%s", STRESS_VM_TIERS[t].label);
			}
			argv_stress[stress_argc++] = "stress_ng";
			argv_stress[stress_argc++] = "--vm";
			argv_stress[stress_argc++] = "1";
			argv_stress[stress_argc++] = "--vm-bytes";
			argv_stress[stress_argc++] = (char *)STRESS_VM_TIERS[t].vm_bytes;
			argv_stress[stress_argc++] = "--timeout";
			argv_stress[stress_argc++] = (char *)STRESS_VM_TIERS[t].timeout;
			/* OOM 之后不再派生子进程, 使失败在本次运行内收敛. */
			argv_stress[stress_argc++] = "--oomable";
			if (!expect_fail) {
				argv_stress[stress_argc++] = "--vm-keep";
			}
			exec_payload_expect(path, label, stress_argc, argv_stress, expect_fail);
		}
		return;
	}

	/* 其余载荷: 固定两个参数的 argv, 覆盖 M-mode measure_argv_total 预扫描路径.
	 * cfrac 例外: 其内置合数 (41 位) 需完整分解才 return 0, 耗时远长于其余载荷;
	 * 把 argv[1] 换成 CFRAC_SMOKE_N 小合数, 使载荷自行分解并以 0 退出. */
	char *payload_argv[] = {"payload", "regress_arg"};
	if (strcmp(base_name, "cfrac") == 0) {
		payload_argv[1] = CFRAC_SMOKE_N;
	}

	char label[PATH_MAX_LEN];
	/* label 需容纳 "load " 前缀, 文件名以 strnlen 截断. */
	int name_len = (int)strnlen(base_name, (size_t)sizeof(label) - 16);
	snprintf(label, sizeof(label), "load %.*s", name_len, base_name);
	exec_payload(path, label, 2, payload_argv);
}

/* 填充阶段不选用的载荷, 按文件名匹配.
 * linalg 及其矩阵尺寸变体不复用: 分解的计算量随矩阵维数的三次方增长, 填充阶段会反复
 * 重跑同一批载荷. */
static const char *const MEM_FILL_SKIP[] = {
	"ising", "linalg", "cfrac",
	// "json_calc", "json_cpp",
	"Lfunc", "modular_form", "chibicc", "stress_ng", "linalg_2m", "linalg_4m",
	"linalg_8m", "linalg_16m"
};

/* 向上取整到 size 的整数倍, 与 M-mode 侧的 ROUNDUP 宏同义. */
static uint64_t round_up(
	uint64_t value,
	uint64_t size
) {
	return (value + size - 1) / size * size;
}

/* CREATE 为载荷暂存另行授予的分区数.
 *
 * 基础布局下, 载荷放得进数据分区预留区之后、argv 页之前的空间时不另占分区;
 * 放不下时另授 ceil(载荷字节数 / 2 MiB) 个数据类分区. 管理器代码分区与数据
 * 分区由 man_parts 给出; 当前配置中代码分区为 1 个. */
static uint64_t enter_partitions(
	uint64_t payload_size,
	uint64_t man_parts
) {
	uint64_t data_span;
	uint64_t capacity;
	uint64_t inline_bytes;

	if (payload_size == 0 || man_parts <= 1) {
		return 0;
	}
	data_span	 = (man_parts - 1) * ENCLAVE_PARTITION_SIZE;
	inline_bytes = round_up(
		ENCLAVE_MAN_DATA_RESERVED_SIZE + ENCLAVE_PAYLOAD_TAIL_SIZE, ENCLAVE_PAGE_SIZE
	);
	capacity = data_span > inline_bytes ? data_span - inline_bytes : 0;
	if (payload_size <= capacity) {
		return 0;
	}
	return round_up(
			   round_up(payload_size, ENCLAVE_PAGE_SIZE), ENCLAVE_PARTITION_SIZE
		   ) /
		   ENCLAVE_PARTITION_SIZE;
}

/* 实测 CREATE 为管理器分区占用的数量: 以零载荷创建并比对前后的空闲分区.
 * 该数量由固件的管理器代码与数据分区配置决定, 回归不在编译期复制该配置. */
static uint64_t measure_man_partitions(void) {
	struct tee_mem_info before, after;
	uint64_t id = 0;
	uint64_t used;

	if (do_get_mem(&before) != 0 || do_create(0, NULL, 0, 0, NULL, &id) != 0) {
		return 0;
	}
	if (do_get_mem(&after) != 0) {
		do_shutdown(id, 0);
		return 0;
	}
	if (do_shutdown(id, 0) != 0) {
		return 0;
	}
	used = before.free_total - after.free_total;
	return used;
}

static void test_mem_pool(
	const char (*paths)[PATH_MAX_LEN],
	int count
) {
	struct tee_mem_info base;
	if (do_get_mem(&base) != 0) {
		regress_log("mem-pool-setup", 0);
		return;
	}
	uint64_t man_parts = measure_man_partitions();
	if (man_parts == 0) {
		regress_log("mem-pool-setup", 0);
		return;
	}
	printf(
		"[regress] mem baseline avail_total=%lu manager_parts=%lu\n",
		base.free_total, man_parts
	);

	// 从扫描结果中剔除执行时间过长的载荷, 填充阶段只在其余载荷间循环.
	char fill_paths[MAX_PAYLOADS][PATH_MAX_LEN];
	int fill_count = 0;
	for (int i = 0; i < count; i++) {
		const char *base_name = strrchr(paths[i], '/');
		base_name			  = base_name ? base_name + 1 : paths[i];
		int skip			  = 0;
		for (
			size_t j = 0; j < sizeof(MEM_FILL_SKIP) / sizeof(MEM_FILL_SKIP[0]); j++
		) {
			if (strcmp(base_name, MEM_FILL_SKIP[j]) == 0) {
				skip = 1;
				break;
			}
		}
		if (!skip) {
			// 用显式精度而非 %s: 源与目标同为 PATH_MAX_LEN, 编译器无法据此判定
			// 输出有界, 会就截断风险告警.
			snprintf(
				fill_paths[fill_count], PATH_MAX_LEN, "%.*s", PATH_MAX_LEN - 1,
				paths[i]
			);
			fill_count++;
		}
	}
	if (fill_count == 0) {
		// 填充名单为空属于测试环境故障, 池耗尽无法判定.
		regress_log("mem-pool-setup", 0);
		return;
	}
	printf("regress mem fill payloads: %d\n", fill_count);

	// 反复 CREATE + ENTER 直到连续 POOL_EXHAUST_CONSEC_FAILS 次 CREATE 失败.
	// 槽位数上限 256 (MAX_ENCLAVE_SLOTS-1) 作循环界限, 正常情况下池会在远小于
	// 256 个飞地时耗尽.
	uint64_t ids[256];
	int n					= 0;
	int consec_fail			= 0;
	int oom_rejected_cnt	= 0;
	int contiguity_violated = 0;
	int payload_read_failed = 0;
	int is_fill_err_exit	= 0;
	while (n < 256) {
		uint64_t id = 0;

		// 载荷在创建时提交, 分区随 CREATE 一并分配.
		const char *path = fill_paths[n % fill_count];
		size_t size		 = 0;
		uint8_t *payload = host_read_file(path, &size);
		if (!payload) {
			// 载荷不可读属于测试环境故障, 既非池耗尽也非连续性破坏.
			// 此处必须跳出: 若 continue 而不推进 n, 而 consec_fail 已被本次成功的
			// CREATE 清零, 则循环既不耗尽也不终止.
			payload_read_failed = 1;
			break;
		}

		uint64_t need		= enter_partitions((uint64_t)size, man_parts);
		uint64_t total_need = need + man_parts;
		struct tee_mem_info cur;
		long got	   = do_get_mem(&cur);
		long create_rc = do_create(0, payload, size, 0, NULL, &id);
		if (create_rc != 0) {
			// 池耗尽时 CREATE 返回 -ENOMEM; 拒绝次数反映池满之后的 CREATE 规模.
			// 管理器分区段须落在同一段连续空闲区间内, 载荷暂存另需连续分区;
			// 以 max_contiguous 判定是否存在足够空间, 而不是只看空闲分区总数.
			if (got == 0 &&
				create_rc == -ENOMEM &&
				cur.max_contiguous >= total_need) {
				if (!contiguity_violated) {
					printf(
						"[regress] mem-contiguity: free=%lu max_contiguous=%lu "
						"need=%lu\n",
						(unsigned long)cur.free_total,
						(unsigned long)cur.max_contiguous, (unsigned long)total_need
					);
				}
				contiguity_violated = 1;
			}
			if (create_rc == -ENOMEM) {
				oom_rejected_cnt++;
			}
			free(payload);
			if (++consec_fail >= POOL_EXHAUST_CONSEC_FAILS) {
				break;
			}
			continue;
		}
		consec_fail = 0;

		// ENTER 使飞地运行填充载荷, 并保持在线占用分区.
		struct tee_run_args args = {
			.enclave_id	 = id,
			.token		 = 0,
			.max_seconds = 0,
			.exit_code	 = 0,
		};
		long enter_rc = do_enter(&args);

		if (enter_rc >= 0 && TEE_RUN_STATE(enter_rc) == TEE_RUN_EXITED_ERR) {
			if (!is_fill_err_exit) {
				fprintf(
					stderr, "fill payload '%s' exited with error code=%llu\n", path,
					(unsigned long long)args.exit_code
				);
			}
			is_fill_err_exit = 1;
		}
		free(payload);
		ids[n++] = id;
	}

	// 池耗尽属本测试的预期状态, 不判通过与否; 报告拒绝次数与已创建的飞地数.
	printf("[regress] mem oom_rejected_cnt: %d (created=%d)\n", oom_rejected_cnt, n);
	regress_log("mem-contiguity", !contiguity_violated);
	regress_log("mem-payload-read", !payload_read_failed);
	regress_log("mem-fill-no-error", !is_fill_err_exit);
	for (int i = 0; i < n; i++) {
		// 逐个通过 SHUTDOWN 回收
		do_shutdown(ids[i], 0);
	}
	struct tee_mem_info after;
	if (do_get_mem(&after) != 0) {
		regress_log("mem-shutdown-freed", 0);
		return;
	}
	if (after.free_total != base.free_total) {
		printf(
			"[regress] mem-shutdown-freed: before=%lu after=%lu\n", base.free_total,
			after.free_total
		);
	}
	regress_log("mem-shutdown-freed", after.free_total == base.free_total);

	// 回收后槽位可复用: 再 CREATE 一次成功并 SHUTDOWN.
	uint64_t id2 = 0;
	int reusable =
		(do_create(0, NULL, 0, 0, NULL, &id2) == 0 && do_shutdown(id2, 0) == 0);
	regress_log("mem-reusable", reusable);
}

// 入口
int main(
	int argc,
	char **argv
) {
	int argi = 1;
	if (argi < argc && strcmp(argv[argi], "--quiet") == 0) {
		g_quiet = 1;
		argi++;
	}
	const char *dir = (argi < argc) ? argv[argi] : "bsp/eval-suites/fn_apps/bin";
	argi++;
	const char *modules_dir = (argi < argc) ? argv[argi] : NULL;

	puts("=== TEE Ecall Handler Regression ===\n");

	fd = open(TEE_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "open " TEE_DEVICE_PATH " failed (errno=%d)\n", errno);
		return 1;
	}
	printf("[regress] opened %s\n", TEE_DEVICE_PATH);

	/* 目录路径过长即退出: 此时表内各项的路径无法表示, 载荷的模块取入必然失败, 而
	 * 失败原因会与取入逻辑本身的缺陷混在一起, 难以区分. */
	if (modules_dir != NULL) {
		int n = mod_loader_table_init(&g_modules, modules_dir);
		if (n < 0) {
			fprintf(stderr, "module table for '%s' failed (%d)\n", modules_dir, n);
			close(fd);
			return 1;
		}
		g_has_modules = 1;
		printf(
			"[regress] module dir '%s' (%d modules, images are read on request)\n",
			modules_dir, n
		);
		for (int i = 0; i < g_modules.count; i++) {
			printf(
				"[regress]   module id=%u path=%s\n", g_modules.entries[i].module_id,
				g_modules.entries[i].path
			);
		}
	} else {
		printf(
			"[regress] module dir not given; module requests are left unanswered\n"
		);
	}

	test_first_create_boot();
	test_suspend_from_host();
	test_resume_validation();
	test_shutdown_validation();

	char paths[MAX_PAYLOADS][PATH_MAX_LEN];
	int count = scan_payloads(dir, paths);
	if (count <= 0) {
		fprintf(stderr, "no payloads found in '%s'\n", dir);
		close(fd);
		return 1;
	}
	printf("[regress] payload dir '%s' (%d payloads)\n", dir, count);

	// 放在载荷名录扫描之后, 又先于载荷加载与内存池填充.
	test_token_validation(paths, count);

	for (int i = 0; i < count; i++) {
		test_load_payload(paths[i]);
	}

	// 放在载荷加载之后执行
	test_mem_pool(paths, count);

	close(fd);
	printf("\n[regress] summary: %s\n", g_fail ? "FAILED" : "ALL PASS");
	return g_fail ? 1 : 0;
}

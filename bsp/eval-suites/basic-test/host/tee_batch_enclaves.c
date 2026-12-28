/* tee_batch_enclaves.c - 一个批次创建多个飞地
 *
 * 用法: tee_batch_enclaves [--harts N] [--repeat N] [--label NAME]
 *                          [--expect-reject] [--expect-fail]
 *                          <manifest> <payload>[@tag]...
 *
 * 每项装载为独立飞地. 清单之后可给出多个载荷, 第 i 个成员使用第 i 个载荷,
 * 成员数多于载荷数时按顺序循环使用. --repeat 指定成员数, 便于按 3、10、100、
 * 500、1000 的规模运行; --harts 指定参与调度的 hart 数, 主进程调用 544 等待
 * 整批完成, 其余 hart 各由一个子进程调用 547 运行就绪成员.
 *
 * --expect-reject 表示本次提交应被固件拒绝; 此时检查空闲分区与槽位未发生变化.
 * --expect-fail 表示整批应在至少一项被取消的情况下完成; 用于宿主可见让出与
 * 不可恢复故障的载荷, 这类成员没有宿主为其恢复.
 *
 * 在线 hart 少于 --harts, 或非 --expect-reject 的提交因内存池/槽位不足失败时,
 * 以退出码 77 跳过, 不当作功能失败. 每组结束时打印 "<label> completed: pass|fail".
 *
 * 编译: riscv64-linux-gnu-gcc -static -O2 tee_batch_enclaves.c host_util.c \
 *       -o bin/tee_batch_enclaves
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "enclave_abi.h"
#include "host_util.h"

/* --repeat 的上限. 固件一次最多接收 256 名成员; 更大的规模用于验证 540 的原子
 * 拒绝, 由固件按空闲分区数判定, 工具不预先拒绝. */
#define MAX_REPEAT 4096

/* 一次批次可给出的不同载荷数. 成员数超过载荷数时按顺序循环使用. */
#define MAX_BATCH_PAYLOADS 16

/* 一份已读入内存的载荷, 以及交给成员的 argv[1]. */
struct batch_payload {
	uint8_t *data;
	size_t size;
	char *tag;
};

/* 命令行给定的批次参数. */
struct batch_options {
	int harts;
	int repeat;
	int is_reject_expected;
	int is_failure_expected;
	const char *label_opt;
};

/* 资源或测试前提不满足时的退出码, 由回归脚本记为 skip 而不是失败. */
#define EXIT_SKIP 77

/* 主进程与子进程共享的完成标志. */
struct shared_ctl {
	volatile int is_done;
	volatile int failed;
};

static void die(const char *msg) {
	host_die("tee_batch_enclaves", msg);
}

/* 内存池或槽位不足属于测试前提限制, 不是功能失败. */
static int is_resource_errno(int err) {
	return err == ENOMEM || err == ENOSPC;
}

static void print_usage(const char *prog) {
	fprintf(
		stderr,
		"Usage: %s [--harts N] [--repeat N] [--label NAME] "
		"[--expect-reject] [--expect-fail] <manifest> <payload>[@tag]...\n",
		prog
	);
}

/* 解析选项与位置参数的起点. 成功时返回 0, 并把第一个位置参数的索引写入 argi. */
static int parse_args(
	int argc,
	char **argv,
	struct batch_options *opts,
	int *argi
) {
	struct host_arg_spec specs[] = {
		{"--harts", HOST_ARG_INT, &opts->harts},
		{"--repeat", HOST_ARG_INT, &opts->repeat},
		{"--label", HOST_ARG_STRING, &opts->label_opt},
		{"--expect-reject", HOST_ARG_FLAG, &opts->is_reject_expected},
		{"--expect-fail", HOST_ARG_FLAG, &opts->is_failure_expected},
	};
	int i;

	opts->harts				  = 1;
	opts->repeat			  = 1;
	opts->is_reject_expected  = 0;
	opts->is_failure_expected = 0;
	opts->label_opt			  = NULL;

	i = host_parse_args(argc, argv, specs, sizeof(specs) / sizeof(specs[0]));
	if (i < 0) {
		print_usage(argv[0]);
		return 1;
	}
	if (argc - i < 2) {
		print_usage(argv[0]);
		return 1;
	}
	if (opts->harts < 1 || opts->harts > HOST_MAX_HARTS) {
		fprintf(stderr, "tee_batch_enclaves: invalid hart count %d\n", opts->harts);
		return 1;
	}
	if (opts->repeat < 1 || opts->repeat > MAX_REPEAT) {
		fprintf(stderr, "tee_batch_enclaves: invalid repeat %d\n", opts->repeat);
		return 1;
	}
	*argi = i;
	return 0;
}

static void build_label(
	char *label,
	size_t size,
	const struct batch_options *opts
) {
	if (opts->label_opt) {
		snprintf(label, size, "%s", opts->label_opt);
	} else {
		snprintf(label, size, "batch-enclaves-%d-h%d", opts->repeat, opts->harts);
	}
}

/* 核对在线 hart 数. 不足时打印跳过原因并返回 -1, 否则返回在线数. */
static int require_online_harts(
	int *online,
	const struct batch_options *opts,
	const char *label
) {
	int online_count = host_online_harts(online, HOST_MAX_HARTS);

	if (online_count < opts->harts) {
		printf(
			"%s skipped: harts requested=%d online=%d\n", label, opts->harts,
			online_count
		);
		return -1;
	}
	return online_count;
}

/* 核对清单结构: 魔数、项数, 以及字节数足以容纳项表与签名.
 * 不通过时直接退出, 避免把损坏的清单交给固件. */
static void check_manifest(
	const uint8_t *raw,
	size_t len
) {
	static const uint8_t magic[4] = {'T', 'A', 'B', 'M'};
	uint32_t count;

	if (len < 8 || memcmp(raw, magic, sizeof(magic)) != 0) {
		fprintf(
			stderr, "tee_batch_enclaves: manifest header invalid (%zu bytes)\n", len
		);
		exit(1);
	}
	memcpy(&count, raw + 4, sizeof(count));
	if (count == 0 || len < 8 + (size_t)count * 40 + 64) {
		fprintf(
			stderr, "tee_batch_enclaves: manifest count %u exceeds %zu bytes\n",
			count, len
		);
		exit(1);
	}
}

static uint8_t *read_manifest(
	const char *path,
	size_t *len
) {
	uint8_t *manifest = host_read_file(path, len);

	if (!manifest) {
		die("read manifest");
	}
	check_manifest(manifest, *len);
	return manifest;
}

/* 读入清单之后的全部载荷, 返回载荷数; 超过上限时返回 -1. */
static int read_payloads(
	int argc,
	char **argv,
	int argi,
	struct batch_payload *payloads
) {
	int count = 0;

	for (int i = argi + 1; i < argc; i++) {
		if (count >= MAX_BATCH_PAYLOADS) {
			fprintf(
				stderr, "tee_batch_enclaves: at most %d payloads per batch\n",
				MAX_BATCH_PAYLOADS
			);
			return -1;
		}
		host_split_tag(argv[i], &payloads[count].tag);
		payloads[count].data = host_read_file(argv[i], &payloads[count].size);
		if (!payloads[count].data) {
			die("read payload");
		}
		count++;
	}
	return count;
}

static int open_device(void) {
	int fd = open(TEE_DEVICE_PATH, O_RDWR);

	if (fd < 0) {
		die("open " TEE_DEVICE_PATH);
	}
	return fd;
}

static void read_usage(
	int fd,
	struct tee_mem_info *mem,
	struct tee_capacity *cap
) {
	if (ioctl(fd, TEE_IOC_GET_AVAILABLE_MEM, mem) < 0) {
		die("GET_MEM");
	}
	if (ioctl(fd, TEE_IOC_GET_CAPACITY, cap) < 0) {
		die("GET_CAPACITY");
	}
}

/* 子进程: 反复调用 547, 直到主进程置位完成标志. */
static void run_worker(
	int fd,
	struct shared_ctl *ctl
) {
	while (!ctl->is_done) {
		long rc = ioctl(fd, TEE_IOC_ENCLAVE_RUN, 0);
		if (rc < 0) {
			/* 547 只在就绪集合为空时返回 0, 出错时记录并退出. */
			ctl->failed = 1;
			return;
		}
		/* 没有就绪成员时让出 CPU, 避免多个子进程空转. */
		usleep(1000);
	}
}

/* 按 hart 各建立一个子进程运行就绪成员, 返回子进程数. */
static int fork_workers(
	int fd,
	struct shared_ctl *ctl,
	const int *online,
	int harts,
	pid_t *children
) {
	int child_count = 0;

	for (int i = 1; i < harts; i++) {
		pid_t pid = fork();
		if (pid < 0) {
			die("fork");
		}
		if (pid == 0) {
			if (host_pin_to_hart(online[i]) < 0) {
				_exit(2);
			}
			run_worker(fd, ctl);
			_exit(ctl->failed ? 1 : 0);
		}
		children[child_count++] = pid;
	}
	return child_count;
}

/* 提交应被拒绝时的结果核对: 提交须失败, 空闲分区与槽位须保持不变. */
static int report_reject_outcome(
	int fd,
	int rc,
	int begin_errno,
	const char *label,
	const struct tee_mem_info *mem_before,
	const struct tee_capacity *cap_before
) {
	int is_ok = (rc < 0);
	struct tee_mem_info mem_after;
	struct tee_capacity cap_after;

	if (ioctl(fd, TEE_IOC_GET_AVAILABLE_MEM, &mem_after) == 0 &&
		ioctl(fd, TEE_IOC_GET_CAPACITY, &cap_after) == 0) {
		is_ok = is_ok &&
				(mem_after.free_total == mem_before->free_total) &&
				(cap_after.free_slots == cap_before->free_slots);
	} else {
		is_ok = 0;
	}
	printf(
		"[info] %s: begin %s (errno=%d: %s), avail partitions %llu\n", label,
		rc < 0 ? "rejected" : "accepted", begin_errno,
		begin_errno != 0 ? strerror(begin_errno) : "ok",
		(unsigned long long)mem_after.free_total
	);
	host_report(label, is_ok);
	printf("[info] %s completed: %s\n", label, is_ok ? "pass" : "fail");
	return is_ok ? 0 : 1;
}

/* 逐项交付成员并提交批次. 返回 0 表示已提交, EXIT_SKIP 表示资源不足. */
static int submit_members(
	int fd,
	uint64_t batch_id,
	const struct batch_payload *payloads,
	int payload_count,
	const struct batch_options *opts,
	const char *label
) {
	for (int i = 0; i < opts->repeat; i++) {
		const struct batch_payload *pl = &payloads[i % payload_count];
		char *uarg					   = pl->tag;
		struct tee_batch_add_args add  = {
			.batch_id	  = batch_id,
			.payload_ptr  = (uint64_t)(uintptr_t)pl->data,
			.payload_size = pl->size,
			.argv_ptr	  = pl->tag ? (uint64_t)(uintptr_t)&uarg : 0,
			.argc		  = pl->tag ? 1 : 0,
		};

		if (ioctl(fd, TEE_IOC_BATCH_ADD, &add) < 0) {
			int add_errno					 = errno;
			struct tee_batch_id_args release = {.batch_id = batch_id};

			ioctl(fd, TEE_IOC_BATCH_RELEASE, &release);
			if (is_resource_errno(add_errno)) {
				printf("%s skipped: insufficient enclave resources\n", label);
				return EXIT_SKIP;
			}
			errno = add_errno;
			printf(
				"[info] %s: item %d (%s) BATCH_ADD failed errno=%d\n", label, i,
				pl->tag ? pl->tag : "untagged", add_errno
			);
			die("BATCH_ADD");
		}
	}

	struct tee_batch_id_args commit = {.batch_id = batch_id};
	int rc							= ioctl(fd, TEE_IOC_BATCH_COMMIT, &commit);

	if (rc < 0) {
		int commit_errno = errno;

		ioctl(fd, TEE_IOC_BATCH_RELEASE, &commit);
		if (is_resource_errno(commit_errno)) {
			printf("%s skipped: insufficient enclave resources\n", label);
			return EXIT_SKIP;
		}
		errno = commit_errno;
		die("BATCH_COMMIT");
	}
	printf("%s: submitted %d members\n", label, rc);
	return 0;
}

/* 等待整批完成并回收子进程. 返回 1 表示等待与全部子进程都成功. */
static int wait_batch_and_join(
	int fd,
	uint64_t batch_id,
	struct shared_ctl *ctl,
	pid_t *children,
	int child_count
) {
	struct tee_batch_id_args wait = {.batch_id = batch_id};
	int rc						  = ioctl(fd, TEE_IOC_BATCH_WAIT, &wait);
	int is_ok					  = (rc >= 0);

	ctl->is_done = 1;
	for (int i = 0; i < child_count; i++) {
		int status = 0;

		waitpid(children[i], &status, 0);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			is_ok = 0;
		}
	}
	return is_ok;
}

/* 逐项查询结果: 正常批次要求全部完成且退出码为 0; --expect-fail 要求至少
 * 一项被取消, 其余项仍须完成且退出码为 0. */
static int collect_results(
	int fd,
	uint64_t batch_id,
	const struct batch_options *opts,
	const char *label,
	const struct batch_payload *payloads,
	int payload_count
) {
	int is_ok	  = 1;
	int cancelled = 0;

	for (int i = 0; i < opts->repeat; i++) {
		const char *tag						= payloads[i % payload_count].tag;
		struct tee_batch_result_args result = {
			.batch_id = batch_id,
			.index	  = (uint64_t)i,
		};

		if (ioctl(fd, TEE_IOC_BATCH_RESULT, &result) < 0) {
			printf(
				"[info] %s: item %d (%s) BATCH_RESULT failed errno=%d\n", label, i,
				tag ? tag : "untagged", errno
			);
			is_ok = 0;
			break;
		}
		if (result.state == TEE_BATCH_ITEM_CANCELLED && opts->is_failure_expected) {
			cancelled++;
			continue;
		}
		if (result.state != TEE_BATCH_ITEM_DONE || result.exit_code != 0) {
			printf(
				"[info] %s: item %d (%s) state=%llu exit=%llu\n", label, i,
				tag ? tag : "untagged", (unsigned long long)result.state,
				(unsigned long long)result.exit_code
			);
			is_ok = 0;
			break;
		}
	}
	if (opts->is_failure_expected && cancelled == 0) {
		printf("[info] %s: no item cancelled\n", label);
		is_ok = 0;
	}
	return is_ok;
}

static int release_batch(
	int fd,
	uint64_t batch_id
) {
	struct tee_batch_id_args release = {.batch_id = batch_id};

	return ioctl(fd, TEE_IOC_BATCH_RELEASE, &release) >= 0;
}

/* 批次结束后核对空闲分区与槽位已复位. */
static int report_usage_reset(
	int fd,
	const char *label,
	const struct tee_mem_info *mem_before,
	const struct tee_capacity *cap_before
) {
	struct tee_mem_info mem_after;
	struct tee_capacity cap_after;

	if (ioctl(fd, TEE_IOC_GET_AVAILABLE_MEM, &mem_after) < 0 ||
		ioctl(fd, TEE_IOC_GET_CAPACITY, &cap_after) < 0) {
		return 0;
	}
	printf(
		"[info] %s: avail partitions %llu -> %llu, avail slots %llu -> %llu\n",
		label, (unsigned long long)mem_before->free_total,
		(unsigned long long)mem_after.free_total,
		(unsigned long long)cap_before->free_slots,
		(unsigned long long)cap_after.free_slots
	);
	return (mem_after.free_total == mem_before->free_total) &&
		   (cap_after.free_slots == cap_before->free_slots);
}

/* 运行已提交的批次并汇总结果. 返回进程退出码. */
static int run_batch(
	int fd,
	uint64_t batch_id,
	const int *online,
	const struct batch_options *opts,
	const char *label,
	const struct batch_payload *payloads,
	int payload_count,
	const struct tee_mem_info *mem_before,
	const struct tee_capacity *cap_before
) {
	int rc = submit_members(fd, batch_id, payloads, payload_count, opts, label);
	if (rc != 0) {
		return rc;
	}

	struct shared_ctl *ctl = mmap(
		NULL, sizeof(*ctl), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0
	);
	if (ctl == MAP_FAILED) {
		die("mmap");
	}
	ctl->is_done = 0;
	ctl->failed	 = 0;

	pid_t *children = calloc((size_t)(opts->harts - 1), sizeof(pid_t));
	if (!children) {
		die("calloc");
	}
	int child_count = fork_workers(fd, ctl, online, opts->harts, children);
	int is_ok		= wait_batch_and_join(fd, batch_id, ctl, children, child_count);
	free(children);

	if (!collect_results(fd, batch_id, opts, label, payloads, payload_count)) {
		is_ok = 0;
	}
	if (!release_batch(fd, batch_id)) {
		is_ok = 0;
	}
	if (!report_usage_reset(fd, label, mem_before, cap_before)) {
		is_ok = 0;
	}
	host_report(label, is_ok);
	printf("[info] %s completed: %s\n", label, is_ok ? "pass" : "fail");
	return is_ok ? 0 : 1;
}

int main(
	int argc,
	char **argv
) {
	struct batch_options opts;
	int argi = 1;
	int online[HOST_MAX_HARTS];

	if (parse_args(argc, argv, &opts, &argi) != 0) {
		return 1;
	}

	char label[64];
	build_label(label, sizeof(label), &opts);

	if (require_online_harts(online, &opts, label) < 0) {
		return EXIT_SKIP;
	}

	size_t manifest_len = 0;
	uint8_t *manifest	= read_manifest(argv[argi], &manifest_len);

	struct batch_payload payloads[MAX_BATCH_PAYLOADS];
	int payload_count = read_payloads(argc, argv, argi, payloads);
	if (payload_count < 0) {
		return 1;
	}

	int fd = open_device();
	struct tee_mem_info mem_before;
	struct tee_capacity cap_before;
	read_usage(fd, &mem_before, &cap_before);

	struct tee_batch_create_args begin = {
		.count		  = (uint64_t)opts.repeat,
		.manifest_ptr = (uint64_t)(uintptr_t)manifest,
		.manifest_len = manifest_len,
		.flags		  = TEE_CREATE_FLAG_QUIET_CONSOLE,
	};
	int rc			= ioctl(fd, TEE_IOC_BATCH_BEGIN, &begin);
	int begin_errno = rc < 0 ? errno : 0;
	int exit_code;

	if (opts.is_reject_expected) {
		if (rc >= 0) {
			struct tee_batch_id_args release = {.batch_id = begin.batch_id};

			if (ioctl(fd, TEE_IOC_BATCH_RELEASE, &release) < 0) {
				printf(
					"[info] %s: BATCH_RELEASE failed errno=%d: %s\n", label, errno,
					strerror(errno)
				);
			}
		}
		exit_code = report_reject_outcome(
			fd, rc, begin_errno, label, &mem_before, &cap_before
		);
		close(fd);
		return exit_code;
	}
	if (rc < 0) {
		if (is_resource_errno(errno)) {
			printf("%s skipped: insufficient enclave resources\n", label);
			close(fd);
			return EXIT_SKIP;
		}
		die("BATCH_BEGIN");
	}

	uint64_t batch_id = begin.batch_id;
	printf("[info] %s: batch id=%llu\n", label, (unsigned long long)batch_id);
	exit_code = run_batch(
		fd, batch_id, online, &opts, label, payloads, payload_count, &mem_before,
		&cap_before
	);
	close(fd);
	return exit_code;
}

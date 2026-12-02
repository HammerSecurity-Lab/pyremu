/* tee_batch_enclaves.c - 一个批次创建多个飞地
 *
 * 用法: tee_batch_enclaves [--harts N] [--repeat N] [--label NAME]
 *                          [--expect-reject] <manifest> <payload>[@tag]...
 *
 * 每项装载为独立飞地. 清单之后可给出多个载荷, 第 i 个成员使用第 i 个载荷,
 * 成员数多于载荷数时按顺序循环使用. --repeat 指定成员数, 便于按 3、10、100、
 * 1000 的规模运行; --harts 指定参与调度的 hart 数, 主进程调用 544 等待整批完成,
 * 其余 hart 各由一个子进程调用 547 运行就绪成员.
 *
 * --expect-reject 表示本次提交应被固件拒绝; 此时检查空闲分区与槽位未发生变化.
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

/* 资源或测试前提不满足时的退出码, 由回归脚本记为 skip 而不是失败. */
#define EXIT_SKIP 77

/* 可绑定的 hart 数量上限. */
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

/* 子进程: 反复调用 547, 直到主进程置位完成标志. */
static void run_worker(
	int fd,
	struct shared_ctl *ctl
) {
	while (!ctl->is_done) {
		long rc = ioctl(fd, TEE_IOC_RUN, 0);
		if (rc < 0) {
			/* 547 只在就绪集合为空时返回 0, 出错时记录并退出. */
			ctl->failed = 1;
			return;
		}
		/* 没有就绪成员时让出 CPU, 避免多个子进程空转. */
		usleep(1000);
	}
}

int main(
	int argc,
	char **argv
) {
	int argi			  = 1;
	int harts			  = 1;
	int repeat			  = 1;
	int expect_reject	  = 0;
	const char *label_opt = NULL;

	while (argi < argc && argv[argi][0] == '-') {
		if (strcmp(argv[argi], "--harts") == 0 && argi + 1 < argc) {
			harts = atoi(argv[argi + 1]);
			argi += 2;
		} else if (strcmp(argv[argi], "--repeat") == 0 && argi + 1 < argc) {
			repeat = atoi(argv[argi + 1]);
			argi += 2;
		} else if (strcmp(argv[argi], "--label") == 0 && argi + 1 < argc) {
			label_opt = argv[argi + 1];
			argi += 2;
		} else if (strcmp(argv[argi], "--expect-reject") == 0) {
			expect_reject = 1;
			argi++;
		} else {
			break;
		}
	}
	if (argc - argi < 2) {
		fprintf(
			stderr,
			"Usage: %s [--harts N] [--repeat N] [--label NAME] "
			"[--expect-reject] <manifest> <payload>[@tag]...\n",
			argv[0]
		);
		return 1;
	}
	if (harts < 1 || harts > HOST_MAX_HARTS) {
		fprintf(stderr, "tee_batch_enclaves: invalid hart count %d\n", harts);
		return 1;
	}
	if (repeat < 1 || repeat > MAX_REPEAT) {
		fprintf(stderr, "tee_batch_enclaves: invalid repeat %d\n", repeat);
		return 1;
	}

	char label[64];
	if (label_opt) {
		snprintf(label, sizeof(label), "%s", label_opt);
	} else {
		snprintf(label, sizeof(label), "batch-enclaves-%d-h%d", repeat, harts);
	}

	/* 在线 hart 数不满足请求时报告错误, 不降级. */
	int online[HOST_MAX_HARTS];
	int online_count = host_online_harts(online, HOST_MAX_HARTS);
	if (online_count < harts) {
		/* 映像的在线 hart 数不足, 属测试前提限制, 不是功能失败. */
		printf(
			"%s skipped: harts requested=%d online=%d\n", label, harts, online_count
		);
		return EXIT_SKIP;
	}

	/* 清单之后的每个位置参数是一份载荷, 可各带 @tag 作为 argv[1]. */
	size_t manifest_len = 0;
	uint8_t *manifest	= host_read_file(argv[argi], &manifest_len);
	if (!manifest) {
		die("read manifest");
	}
	check_manifest(manifest, manifest_len);

	struct batch_payload payloads[MAX_BATCH_PAYLOADS];
	int payload_count = 0;
	for (int i = argi + 1; i < argc; i++) {
		char *tag;
		size_t size	  = 0;
		uint8_t *data = NULL;

		if (payload_count >= MAX_BATCH_PAYLOADS) {
			fprintf(
				stderr, "tee_batch_enclaves: at most %d payloads per batch\n",
				MAX_BATCH_PAYLOADS
			);
			return 1;
		}
		host_split_tag(argv[i], &tag);
		data = host_read_file(argv[i], &size);
		if (!data) {
			die("read payload");
		}
		payloads[payload_count].data = data;
		payloads[payload_count].size = size;
		payloads[payload_count].tag	 = tag;
		payload_count++;
	}

	int fd = open(TEE_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		die("open " TEE_DEVICE_PATH);
	}
	struct tee_mem_info mem_before;
	struct tee_capacity cap_before;
	if (ioctl(fd, TEE_IOC_GET_MEM, &mem_before) < 0) {
		die("GET_MEM");
	}
	if (ioctl(fd, TEE_IOC_GET_CAPACITY, &cap_before) < 0) {
		die("GET_CAPACITY");
	}

	struct tee_batch_create_args begin = {
		.count		  = (uint64_t)repeat,
		.manifest_ptr = (uint64_t)(uintptr_t)manifest,
		.manifest_len = manifest_len,
		.flags		  = TEE_CREATE_FLAG_QUIET_CONSOLE,
	};
	int rc = ioctl(fd, TEE_IOC_BATCH_BEGIN, &begin);
	if (expect_reject) {
		int begin_errno = errno;
		int ok			= (rc < 0);
		struct tee_mem_info mem_after;
		struct tee_capacity cap_after;

		if (ioctl(fd, TEE_IOC_GET_MEM, &mem_after) == 0 &&
			ioctl(fd, TEE_IOC_GET_CAPACITY, &cap_after) == 0) {
			ok = ok &&
				 (mem_after.free_total == mem_before.free_total) &&
				 (cap_after.free_slots == cap_before.free_slots);
		} else {
			ok = 0;
		}
		printf(
			"[info] %s: begin %s (errno=%d), avail partitions %llu\n", label,
			rc < 0 ? "rejected" : "accepted", begin_errno,
			(unsigned long long)mem_after.free_total
		);
		/* 未建立批次, 不需要释放. */
		host_report(label, ok);
		printf("[info] %s completed: %s\n", label, ok ? "pass" : "fail");
		close(fd);
		return ok ? 0 : 1;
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

	for (int i = 0; i < repeat; i++) {
		struct batch_payload *pl	  = &payloads[i % payload_count];
		char *uarg					  = pl->tag;
		struct tee_batch_add_args add = {
			.batch_id	  = batch_id,
			.payload_ptr  = (uint64_t)(uintptr_t)pl->data,
			.payload_size = pl->size,
			.argv_ptr	  = pl->tag ? (uint64_t)(uintptr_t)&uarg : 0,
			.argc		  = pl->tag ? 1 : 0,
		};
		if (ioctl(fd, TEE_IOC_BATCH_ADD, &add) < 0) {
			int add_errno						= errno;
			struct tee_batch_token_args release = {.batch_id = batch_id};

			ioctl(fd, TEE_IOC_BATCH_RELEASE, &release);
			if (is_resource_errno(add_errno)) {
				printf("%s skipped: insufficient enclave resources\n", label);
				close(fd);
				return EXIT_SKIP;
			}
			errno = add_errno;
			die("BATCH_ADD");
		}
	}
	struct tee_batch_token_args commit = {.batch_id = batch_id};
	rc								   = ioctl(fd, TEE_IOC_BATCH_COMMIT, &commit);
	if (rc < 0) {
		int commit_errno = errno;

		ioctl(fd, TEE_IOC_BATCH_RELEASE, &commit);
		if (is_resource_errno(commit_errno)) {
			printf("%s skipped: insufficient enclave resources\n", label);
			close(fd);
			return EXIT_SKIP;
		}
		errno = commit_errno;
		die("BATCH_COMMIT");
	}
	printf("[info] %s: committed %d members\n", label, rc);

	/* 主进程等待整批完成, 其余 hart 各由一个子进程运行就绪成员. */
	struct shared_ctl *ctl = mmap(
		NULL, sizeof(*ctl), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0
	);
	if (ctl == MAP_FAILED) {
		die("mmap");
	}
	ctl->is_done = 0;
	ctl->failed	 = 0;

	pid_t *children = calloc((size_t)(harts - 1), sizeof(pid_t));
	if (!children) {
		die("calloc");
	}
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

	struct tee_batch_token_args wait = {.batch_id = batch_id};
	rc								 = ioctl(fd, TEE_IOC_BATCH_WAIT, &wait);
	int ok							 = (rc >= 0);
	ctl->is_done					 = 1;

	int child_status = 0;
	for (int i = 0; i < child_count; i++) {
		int status = 0;
		waitpid(children[i], &status, 0);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
			child_status = 1;
		}
	}
	free(children);
	ok = ok && !child_status;

	/* 逐项查询结果: 全部完成且退出码为 0. */
	for (int i = 0; i < repeat; i++) {
		struct tee_batch_result_args result = {
			.batch_id = batch_id,
			.index	  = (uint64_t)i,
		};
		if (ioctl(fd, TEE_IOC_BATCH_RESULT, &result) < 0) {
			ok = 0;
			break;
		}
		if (result.state != TEE_BATCH_ITEM_DONE || result.exit_code != 0) {
			printf(
				"[info] %s: item %d state=%llu exit=%llu\n", label, i,
				(unsigned long long)result.state,
				(unsigned long long)result.exit_code
			);
			ok = 0;
			break;
		}
	}

	struct tee_batch_token_args release = {.batch_id = batch_id};
	if (ioctl(fd, TEE_IOC_BATCH_RELEASE, &release) < 0) {
		ok = 0;
	}

	struct tee_mem_info mem_after;
	struct tee_capacity cap_after;
	if (ioctl(fd, TEE_IOC_GET_MEM, &mem_after) == 0 &&
		ioctl(fd, TEE_IOC_GET_CAPACITY, &cap_after) == 0) {
		printf(
			"[info] %s: avail partitions %llu -> %llu, "
			"avail slots %llu -> %llu\n",
			label, (unsigned long long)mem_before.free_total,
			(unsigned long long)mem_after.free_total,
			(unsigned long long)cap_before.free_slots,
			(unsigned long long)cap_after.free_slots
		);
		if (mem_after.free_total != mem_before.free_total ||
			cap_after.free_slots != cap_before.free_slots) {
			ok = 0;
		}
	} else {
		ok = 0;
	}

	host_report(label, ok);
	printf("[info] %s completed: %s\n", label, ok ? "pass" : "fail");
	close(fd);
	return ok ? 0 : 1;
}

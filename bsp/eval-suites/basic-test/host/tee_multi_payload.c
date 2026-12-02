/* tee_multi_payload.c - 一个飞地装载多个载荷并并发运行
 *
 * 用法: tee_multi_payload [--expect-fail] [--tamper <index>] <manifest> <payload>[@tag]...
 *
 * --tamper 翻转指定项载荷的一个字节, 使该项的摘要与清单不符; --expect-fail
 * 表示本次运行应以整次装载取消结束. 两者合用于回归清单校验的拒绝路径.
 *
 * 宿主按清单逐项交付载荷: 清单是经 attestation 私钥签名的字节块, 每项给出对应
 * 载荷的字节数与 SHA-256. 每个 payload 后可用 @tag 给出交给该应用的唯一参数
 * (argv[1]), 省略时不传参数. 交付的项数须与清单中的项数相同.
 *
 * 流程: CREATE -> TA_BATCH_BEGIN -> TA_ADD ×N -> TA_QUERY ×N -> ENTER_BATCH.
 * 飞地内的 S 模式逐项核对摘要, 全部通过后把各载荷装载为独立进程并发运行;
 * 任一项不符则整次装载取消, 飞地以非零码终止.
 *
 * 编译: riscv64-linux-gnu-gcc -static -O2 tee_multi_payload.c host_util.c -o bin/tee_multi_payload
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "enclave_abi.h"
#include "host_util.h"
#include "tee_host.h"

/* 一次装载可容纳的项数.
 *
 * 飞地内每项装载为一个进程, 运行时的进程表容量为 8; 固件与运行时的定长项表按
 * 同一上界取值, 工具在此先行拒绝超出的项数. */
#define MAX_ITEMS 8

/* 一项待交付的载荷. */
struct delivery_item {
	uint8_t *payload;
	size_t payload_size;
	const char *tag;
};

static void die(const char *msg) {
	host_die("tee_multi_payload", msg);
}

/* 终止本批次创建的飞地; 未进入飞地时同样可用. */
static void shutdown_enclave(
	int fd,
	uint64_t enclave_id
) {
	host_tee_shutdown(fd, enclave_id, 0);
}

int main(
	int argc,
	char **argv
) {
	int argi		= 1;
	int expect_fail = 0;
	int tamper		= -1;
	int quiet		= 0;

	while (argi < argc && argv[argi][0] == '-') {
		if (strcmp(argv[argi], "--expect-fail") == 0) {
			expect_fail = 1;
			argi++;
		} else if (strcmp(argv[argi], "--quiet") == 0) {
			quiet = 1;
			argi++;
		} else if (strcmp(argv[argi], "--tamper") == 0 && argi + 1 < argc) {
			tamper = atoi(argv[argi + 1]);
			argi += 2;
		} else {
			break;
		}
	}
	if (argc - argi < 2) {
		fprintf(
			stderr,
			"Usage: %s [--expect-fail] [--tamper <index>] "
			"<manifest> <payload>[@tag]...\n",
			argv[0]
		);
		return 1;
	}
	int count = argc - argi - 1;
	if (count > MAX_ITEMS) {
		fprintf(
			stderr, "tee_multi_payload: %d items, at most %d\n", count, MAX_ITEMS
		);
		return 1;
	}
	if (tamper >= count) {
		fprintf(stderr, "tee_multi_payload: tamper index %d out of range\n", tamper);
		return 1;
	}

	size_t manifest_len = 0;
	uint8_t *manifest	= host_read_file(argv[argi], &manifest_len);
	if (!manifest) {
		die("read manifest");
	}

	struct delivery_item items[MAX_ITEMS];
	for (int i = 0; i < count; i++) {
		char *spec = argv[argi + 1 + i];
		char *tag;

		host_split_tag(spec, &tag);
		items[i].tag	 = tag;
		items[i].payload = host_read_file(spec, &items[i].payload_size);
		if (!items[i].payload) {
			die("read payload");
		}
	}

	if (tamper >= 0) {
		if (items[tamper].payload_size == 0) {
			fprintf(
				stderr, "tee_multi_payload: item %d is empty, cannot tamper\n",
				tamper
			);
			return 1;
		}
		uint8_t *byte = &items[tamper].payload[items[tamper].payload_size / 2];
		*byte ^= 0xFF;
		printf(
			"[info] item %d tampered at payload byte %zu\n", tamper,
			items[tamper].payload_size / 2
		);
	}

	int fd = open(TEE_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		die("open " TEE_DEVICE_PATH);
	}

	struct tee_capacity capacity;
	int have_capacity = (ioctl(fd, TEE_IOC_GET_CAPACITY, &capacity) == 0);
	if (have_capacity) {
		printf(
			"[info] enclave slots: avail=%llu total=%llu\n",
			(unsigned long long)capacity.free_slots,
			(unsigned long long)capacity.total_slots
		);
	}
	struct tee_shared_code shared;
	if (ioctl(fd, TEE_IOC_GET_SHARED_CODE, &shared) == 0) {
		printf(
			"[info] shared code: pa=0x%llx len=0x%llx\n",
			(unsigned long long)shared.pa, (unsigned long long)shared.len
		);
	}

	/* 载荷经 514 与 515 暂存, 创建时不带载荷. */
	struct tee_create_args cargs = {
		.token		  = 0,
		.payload_size = 0,
		.flags		  = quiet ? TEE_CREATE_FLAG_QUIET_CONSOLE : 0,
	};
	if (ioctl(fd, TEE_IOC_CREATE, &cargs) < 0) {
		die("CREATE");
	}
	uint64_t enclave_id = cargs.enclave_id;

	struct tee_ta_batch_args begin = {
		.enclave_id	  = enclave_id,
		.token		  = 0,
		.count		  = (uint64_t)count,
		.manifest_ptr = (uint64_t)manifest,
		.manifest_len = manifest_len,
	};
	if (ioctl(fd, TEE_IOC_TA_BATCH_BEGIN, &begin) < 0) {
		shutdown_enclave(fd, enclave_id);
		die("TA_BATCH_BEGIN");
	}

	for (int i = 0; i < count; i++) {
		char *uargv[1]			   = {(char *)items[i].tag};
		struct tee_ta_add_args add = {
			.enclave_id	  = enclave_id,
			.token		  = 0,
			.payload_ptr  = (uint64_t)items[i].payload,
			.payload_size = items[i].payload_size,
			.argv_ptr	  = items[i].tag ? (uint64_t)uargv : 0,
			.argc		  = items[i].tag ? 1 : 0,
		};
		if (ioctl(fd, TEE_IOC_TA_ADD, &add) < 0) {
			shutdown_enclave(fd, enclave_id);
			die("TA_ADD");
		}
		printf(
			"[info] item %d (%zu bytes) staged at index %llu\n", i,
			items[i].payload_size, (unsigned long long)add.index
		);
	}

	for (int i = 0; i < count; i++) {
		struct tee_ta_query_args query = {
			.enclave_id = enclave_id,
			.index		= (uint64_t)i,
		};
		if (ioctl(fd, TEE_IOC_TA_QUERY, &query) < 0) {
			shutdown_enclave(fd, enclave_id);
			die("TA_QUERY");
		}
		printf(
			"[info] item %d: state=%llu pa=0x%llx\n", i,
			(unsigned long long)query.state, (unsigned long long)query.pa
		);
		if (query.state != TEE_TA_ITEM_STAGED && query.state != TEE_TA_ITEM_PASSED) {
			fprintf(stderr, "tee_multi_payload: item %d was not staged\n", i);
			shutdown_enclave(fd, enclave_id);
			return 1;
		}
	}

	struct tee_enclave_token_args enter = {
		.enclave_id = enclave_id,
		.token		= 0,
	};
	long rc = ioctl(fd, TEE_IOC_ENTER_BATCH, &enter);
	if (rc < 0) {
		perror("tee_multi_payload: ENTER_BATCH");
		shutdown_enclave(fd, enclave_id);
		return 1;
	}

	int state	  = TEE_RUN_STATE(rc);
	uint64_t code = TEE_EXIT_CODE(rc);
	printf("[info] run state=%d exit_code=%llu\n", state, (unsigned long long)code);

	/* 正常批次应以 0 退出; 拒绝批次应以非 0 退出, 且槽位在退出后恢复. */
	int ok;
	if (expect_fail) {
		ok = (state != TEE_RUN_EXITED || code != 0);
	} else {
		ok = (state == TEE_RUN_EXITED && code == 0);
	}
	if (have_capacity) {
		struct tee_capacity after;
		if (ioctl(fd, TEE_IOC_GET_CAPACITY, &after) == 0) {
			printf(
				"[info] avail slots after: %llu (before=%llu)\n",
				(unsigned long long)after.free_slots,
				(unsigned long long)capacity.free_slots
			);
			if (expect_fail) {
				ok = ok && (after.free_slots == capacity.free_slots);
			}
		} else if (expect_fail) {
			ok = 0;
		}
	}
	host_report(expect_fail ? "ta-batch-reject" : "ta-batch", ok);
	printf(
		"[info] %s completed: %s\n", expect_fail ? "ta-batch-reject" : "ta-batch",
		ok ? "pass" : "fail"
	);

	shutdown_enclave(fd, enclave_id);
	close(fd);
	return ok ? 0 : 1;
}

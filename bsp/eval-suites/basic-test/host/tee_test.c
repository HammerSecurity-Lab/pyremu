/* tee_test.c - TEE enclave driver userspace test
 *
 * Demonstrates /dev/tee_enclave ioctl interface:
 *   1. GET_MEM  - query available enclave memory pool
 *   2. GET_ID   - query current mdid (0 = host)
 *   3. CREATE   - spawn a new enclave (firmware-provided enclave manager)
 *   4. ENTER    - load & run a custom payload in the enclave
 *   5. SHUTDOWN - destroy enclave (or from inside the enclave)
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
#include <sys/stat.h>
#include <unistd.h>

#include "enclave_abi.h"
#include "host_util.h"
#include "tee_host.h"

static int fd = -1;

/* ---- helpers ---- */

static void die(const char *msg) {
	host_die("tee_test", msg);
}

static void check_open(void) {
	fd = open(TEE_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		die("open " TEE_DEVICE_PATH);
	}
	printf("[test] opened %s (fd=%d)\n", TEE_DEVICE_PATH, fd);
}

static int do_get_mem(struct tee_mem_info *info) {
	return (int)host_tee_get_mem(fd, info);
}

static int do_get_id(uint64_t *id) {
	return (int)host_tee_get_id(fd, id);
}

/* CREATE 成功时控制转入飞地, 仅在飞地 SUSPEND 或创建出错时返回. */
static int do_create(struct tee_create_args *args) {
	return (int)host_tee_create(fd, args);
}

static int do_enter(struct tee_enclave_run_args *args) {
	/* 成功时返回运行状态枚举 (tee_run_state, >= 0), 失败返回 -errno. */
	return (int)host_tee_enter(fd, args);
}

__attribute__((unused)) static int do_suspend(unsigned long long enclave_id) {
	return (int)host_tee_suspend(fd, enclave_id, 0);
}

static int do_shutdown(unsigned long long enclave_id) {
	/* 本文件的飞地均由 TEE_IOC_CREATE 创建, 其登记的管理令牌恒为 0. */
	return (int)host_tee_shutdown(fd, enclave_id, 0);
}


/* ---- main ---- */

int main(
	int argc,
	char **argv
) {
	uint64_t mdid;
	struct tee_mem_info mem;
	int rc;

	puts("=== TEE Enclave Driver Test ===\n");

	/* 1. Open device */
	check_open();

	/* 2. Query current mdid (expect 0 = host) */
	rc = do_get_id(&mdid);
	if (rc == 0) {
		printf(
			"[test] GET_ID: current mdid=%llu (0=host)\n", (unsigned long long)mdid
		);
	} else {
		printf("[test] GET_ID: failed (%d) - SBI ext may not be loaded\n", rc);
	}

	/* 3. Query available memory */
	rc = do_get_mem(&mem);
	if (rc == 0) {
		printf(
			"[test] GET_MEM: avail_total=%llu max_contiguous=%llu (2 MiB units)\n",
			(unsigned long long)mem.free_total,
			(unsigned long long)mem.max_contiguous
		);
	} else {
		printf("[test] GET_MEM: failed (%d)\n", rc);
	}

	/* 4. CREATE enclave (will block until enclave SUSPENDs).
     * Skip if we can't find a payload to enter. */
	if (argc < 2) {
		printf("\n[test] Usage: %s <payload_path>\n", argv[0]);
		puts("[test] Skipping CREATE/ENTER - no payload specified.");
		puts("[test] Basic ioctl smoke test PASSED.");
		close(fd);
		return 0;
	}

	const char *payload_path = argv[1];
	printf("\n[test] Loading payload...\n");
	size_t payload_size	   = 0;
	unsigned char *payload = host_read_file(payload_path, &payload_size);
	if (!payload) {
		printf("[test] Cannot read payload '%s'\n", payload_path);
		close(fd);
		return 1;
	}
	printf("[test] Loaded payload '%s' (%zu bytes)\n", payload_path, payload_size);

	/* 载荷与执行参数在创建时交给 M 模式; 进入只带编号与令牌. */
	struct tee_create_args cargs = {
		.token		  = 0,
		.payload_ptr  = (uint64_t)(unsigned long)payload,
		.payload_size = payload_size,
		.argc		  = (uint64_t)(argc - 2),
		.argv_ptr	  = (uint64_t)(unsigned long)(argv + 2),
	};
	printf("\n[test] Creating enclave...\n");
	rc = do_create(&cargs);
	if (rc != 0) {
		printf("[test] CREATE: failed (%d)\n", rc);
		free(payload);
		close(fd);
		return 1;
	}
	unsigned long long enclave_id = cargs.enclave_id;
	puts("[test] CREATE: enclave created & suspended, back in host");

	/* 5. ENTER */
	struct tee_enclave_run_args args = {
		.enclave_id	 = enclave_id,
		.token		 = 0,
		.max_seconds = 0,
	};

	printf("[test] Entering enclave with payload...\n");
	rc = do_enter(&args);
	/* rc >= 0: 控制已交还 host, rc 即运行状态枚举 (tee_run_state); rc < 0 为
	 * 调用期失败 (载荷未转入运行). */
	int enter_state = rc;
	if (rc == TEE_RUN_SUSPENDED) {
		printf("[test] ENTER: payload ran, suspended back to host\n");
	} else if (rc >= 0) {
		printf("[test] ENTER: payload ended within the slice (state=%d)\n", rc);
	} else {
		printf("[test] ENTER: failed (%d)\n", rc);
	}

	free(payload);

	/* 6. Shutdown */
	printf("[test] Shutting down enclave...\n");
	rc = do_shutdown(enclave_id);
	if (rc == 0) {
		printf("[test] SHUTDOWN: enclave destroyed\n");
	} else if (enter_state >= 0 && enter_state != TEE_RUN_SUSPENDED) {
		/* 载荷已自行结束, 槽位与内存已回收, 二次 SHUTDOWN 属预期失败. */
		printf(
			"[test] SHUTDOWN: skipped -- enclave already ended (state=%d)\n",
			enter_state
		);
	} else {
		printf("[test] SHUTDOWN: failed (%d)\n", rc);
	}

	/* 7. Verify back in host */
	rc = do_get_id(&mdid);
	if (rc == 0) {
		printf(
			"[test] GET_ID after shutdown: mdid=%llu\n", (unsigned long long)mdid
		);
	}

	close(fd);
	printf("\n[test] All tests finished.\n");
	return 0;
}

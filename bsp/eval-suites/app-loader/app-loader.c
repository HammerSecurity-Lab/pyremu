/* app-loader.c - 最小扩展应用装载器
 *
 * 把一个载荷创建并转入飞地, 在载荷让出期间应答它的模块请求, 直到载荷终止.
 * 用法: ./app-loader <payload> <modules_dir>
 * 编译: riscv64-linux-gnu-gcc -static -O2 -I../common app-loader.c \
 *           ../common/mod_loader.c -o bin/app-loader
 *
 * 退出码: 0 载荷自行退出且退出码为 0; 1 载荷以其它形态结束或执行期出错; 2 用法错误.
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
#include <sys/syscall.h>
#include <unistd.h>

#include "enclave_abi.h"
#include "mod_loader.h"

static long loader_ioctl(
	int fd,
	unsigned long cmd,
	void *arg
) {
	long rc = syscall(SYS_ioctl, fd, cmd, arg);
	if (rc < 0) {
		return -errno;
	}
	return rc;
}

/* 读入整个文件. 失败返回 NULL. */
static uint8_t *read_whole_file(
	const char *path,
	size_t *out_size
) {
	FILE *fp = fopen(path, "rb");
	if (!fp) {
		fprintf(stderr, "open '%s' failed (errno=%d)\n", path, errno);
		return NULL;
	}
	fseek(fp, 0, SEEK_END);
	long sz = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	if (sz <= 0) {
		fprintf(stderr, "'%s' is empty\n", path);
		fclose(fp);
		return NULL;
	}
	uint8_t *buf = malloc((size_t)sz);
	if (!buf) {
		fprintf(stderr, "out of memory for %ld bytes\n", sz);
		fclose(fp);
		return NULL;
	}
	if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
		fprintf(stderr, "read '%s' failed\n", path);
		free(buf);
		fclose(fp);
		return NULL;
	}
	fclose(fp);
	*out_size = (size_t)sz;
	return buf;
}

int main(
	int argc,
	char **argv
) {
	if (argc < 3) {
		fprintf(stderr, "usage: %s <payload> <modules_dir>\n", argv[0]);
		return 2;
	}
	const char *payload_path = argv[1];
	const char *modules_dir	 = argv[2];

	struct mod_loader_table modules;
	int n = mod_loader_table_init(&modules, modules_dir);
	if (n < 0) {
		fprintf(stderr, "module table for '%s' failed (%d)\n", modules_dir, n);
		return 1;
	}
	printf(
		"[app-loader] %d modules from %s (images are read on request)\n", n,
		modules_dir
	);
	for (int i = 0; i < modules.count; i++) {
		printf(
			"[app-loader]   id=%u path=%s\n", modules.entries[i].module_id,
			modules.entries[i].path
		);
	}

	size_t payload_size = 0;
	uint8_t *payload	= read_whole_file(payload_path, &payload_size);
	if (!payload) {
		return 1;
	}
	printf("[app-loader] payload %s (%zu bytes)\n", payload_path, payload_size);

	int fd = open(TEE_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "open " TEE_DEVICE_PATH " failed (errno=%d)\n", errno);
		free(payload);
		return 1;
	}

	/* 载荷在创建时交给 M 模式, 进入只带编号与令牌. */
	struct tee_create_args create_args = {
		.token		  = 0,
		.payload_ptr  = (uint64_t)(uintptr_t)payload,
		.payload_size = payload_size,
	};
	if (loader_ioctl(fd, TEE_IOC_CREATE, &create_args) < 0) {
		fprintf(stderr, "CREATE failed (errno=%d)\n", errno);
		free(payload);
		close(fd);
		return 1;
	}
	uint64_t enclave_id = create_args.enclave_id;
	printf("[app-loader] enclave=%llu\n", (unsigned long long)enclave_id);

	/*
        CREATE 登记的令牌为 0, 故后续进入、恢复与模块应答均以令牌 0 调用.
        TODO: 生产环境须由 attest 服务给出不可猜测的令牌, 本次创建与后续调用
        使用同一值; 令牌的持有以装载器自身的完整性为前提.
    */
	struct tee_run_args args = {
		.enclave_id	 = enclave_id,
		.token		 = 0,
		.max_seconds = 0,
		.exit_code	 = 0,
	};

	long rc			   = loader_ioctl(fd, TEE_IOC_ENTER, &args);
	uint64_t exit_code = rc >= 0 ? args.exit_code : 0;
	int serviced	   = 0;
	while (rc == TEE_RUN_SUSPENDED) {
		int served = mod_loader_serve(fd, &modules, enclave_id, 0);
		if (served > 0) {
			serviced++;
		}
		struct tee_run_args resume_args = {
			.enclave_id	 = enclave_id,
			.token		 = 0,
			.max_seconds = 0,
			.exit_code	 = 0,
		};
		rc = loader_ioctl(fd, TEE_IOC_RESUME, &resume_args);
		if (rc >= 0) {
			exit_code = resume_args.exit_code;
		}
	}

	free(payload);
	/* 回收它占用的内存及固件管理空间. */
	if (rc == TEE_RUN_SUSPENDED || rc < 0) {
		struct tee_token_args shutdown_args = {
			.enclave_id = enclave_id,
			.token		= 0,
		};
		(void)loader_ioctl(fd, TEE_IOC_SHUTDOWN, &shutdown_args);
	}
	close(fd);

	if (rc < 0) {
		printf("[app-loader] enter/resume failed (errno=%ld)\n", -rc);
		return 1;
	}

	printf("[app-loader] serviced=%d\n", serviced);
	printf(
		"[app-loader] result: state=%d exit=%llu\n", TEE_RUN_STATE(rc),
		(unsigned long long)exit_code
	);
	return (TEE_RUN_STATE(rc) == TEE_RUN_EXITED && exit_code == 0) ? 0 : 1;
}

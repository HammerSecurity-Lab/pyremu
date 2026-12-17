/* 通用端点 /init 装载器.
 *
 * 读取 virtio-blk 结果盘配置区中记录的载荷 ELF, 写入根文件系统后执行.
 * 内核与装载器自身在各测试间保持不变, 因此启动快照可在不同载荷间复用.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

#include "endpoint_common.h"

struct loader_header {
	uint8_t magic[8];
	uint32_t version;
	uint32_t header_size;
	uint64_t payload_size;
	uint8_t reserved[LOADER_HEADER_SIZE - 24];
};

static void mount_devtmpfs(void) {
	(void)mkdir("/dev", 0755);
	(void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
}

static int read_all_at(
	int fd,
	uint64_t offset,
	uint8_t *data,
	size_t length
) {
	while (length > 0) {
		ssize_t count = pread(fd, data, length, (off_t)offset);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -1;
		}
		if (count == 0) {
			return -1;
		}
		data += count;
		offset += (uint64_t)count;
		length -= (size_t)count;
	}
	return 0;
}

static int write_all(
	int fd,
	const uint8_t *data,
	size_t length
) {
	while (length > 0) {
		ssize_t count = write(fd, data, length);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -1;
		}
		if (count == 0) {
			return -1;
		}
		data += count;
		length -= (size_t)count;
	}
	return 0;
}

int main(void) {
	static const uint8_t magic[8] = {'P', 'R', 'O', 'T', 'O', 'I', 'N', 'I'};
	struct loader_header header;
	uint8_t buffer[65536];
	uint64_t remaining;
	uint64_t offset;
	int disk_fd;
	int payload_fd;

	setvbuf(stdout, NULL, _IONBF, 0);
	mount_devtmpfs();
	disk_fd = open(RESULT_DEVICE, O_RDONLY);
	if (disk_fd < 0) {
		printf("LOADER FAIL disk open: %s\n", strerror(errno));
		goto fail;
	}
	if (read_all_at(
			disk_fd, DISK_CONFIG_OFFSET, (uint8_t *)&header, sizeof(header)
		) < 0) {
		printf("LOADER FAIL header read\n");
		close(disk_fd);
		goto fail;
	}
	if (memcmp(header.magic, magic, sizeof(magic)) != 0 ||
		header.version != LOADER_VERSION ||
		header.header_size != LOADER_HEADER_SIZE ||
		header.payload_size == 0 ||
		header.payload_size > LOADER_MAX_PAYLOAD) {
		printf("LOADER FAIL header invalid\n");
		close(disk_fd);
		goto fail;
	}
	payload_fd = open("/payload", O_WRONLY | O_CREAT | O_TRUNC, 0755);
	if (payload_fd < 0) {
		printf("LOADER FAIL file create: %s\n", strerror(errno));
		close(disk_fd);
		goto fail;
	}
	remaining = header.payload_size;
	offset	  = DISK_PAYLOAD_OFFSET;
	while (remaining > 0) {
		size_t chunk =
			remaining < sizeof(buffer) ? (size_t)remaining : sizeof(buffer);

		if (read_all_at(disk_fd, offset, buffer, chunk) < 0 ||
			write_all(payload_fd, buffer, chunk) < 0) {
			printf("LOADER FAIL payload copy\n");
			close(payload_fd);
			close(disk_fd);
			goto fail;
		}
		offset += chunk;
		remaining -= chunk;
	}
	close(disk_fd);
	if (close(payload_fd) < 0 || chmod("/payload", 0755) < 0) {
		printf("LOADER FAIL payload finalize\n");
		goto fail;
	}
	{
		char *arguments[] = {"/payload", NULL};
		extern char **environ;

		execve("/payload", arguments, environ);
	}
	printf("LOADER FAIL execve: %s\n", strerror(errno));
fail:
	(void)reboot(LINUX_REBOOT_CMD_POWER_OFF);
	for (;;) {
		pause();
	}
}

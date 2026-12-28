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
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/mman.h>
#else
#include <linux/reboot.h>
#include <sys/mount.h>
#endif

#include "endpoint_common.h"

#define PAYLOAD_PATH	 "/payload"
#define COPY_BUFFER_SIZE 65536U

struct loader_header {
	uint8_t magic[8];
	uint32_t version;
	uint32_t header_size;
	uint64_t payload_size;
	uint8_t reserved[LOADER_HEADER_SIZE - 24];
};

_Static_assert(
	sizeof(struct loader_header) == LOADER_HEADER_SIZE,
	"loader header size mismatch"
);

static const uint8_t loader_magic[8] = {'P', 'R', 'O', 'T', 'O', 'I', 'N', 'I'};

extern char **environ;

static void mount_devtmpfs(void) {
#ifndef __FreeBSD__
	(void)mkdir("/dev", 0755);
	(void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
#endif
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

static int read_loader_header(
	int disk_fd,
	struct loader_header *header
) {
	if (read_all_at(
			disk_fd, DISK_CONFIG_OFFSET, (uint8_t *)header, sizeof(*header)
		) < 0) {
		printf("LOADER FAIL header read\n");
		return -1;
	}
	if (memcmp(header->magic, loader_magic, sizeof(loader_magic)) != 0 ||
		header->version != LOADER_VERSION ||
		header->header_size != LOADER_HEADER_SIZE ||
		header->payload_size == 0 ||
		header->payload_size > LOADER_MAX_PAYLOAD) {
		printf("LOADER FAIL header invalid\n");
		return -1;
	}
	return 0;
}

static int create_payload_file(void) {
#ifdef __FreeBSD__
	return memfd_create("payload", 0);
#else
	return open(PAYLOAD_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0755);
#endif
}

static int copy_payload(
	int disk_fd,
	int payload_fd,
	uint64_t payload_size
) {
	static uint8_t buffer[COPY_BUFFER_SIZE];
	uint64_t remaining = payload_size;
	uint64_t offset	   = DISK_PAYLOAD_OFFSET;

	while (remaining > 0) {
		size_t chunk =
			remaining < sizeof(buffer) ? (size_t)remaining : sizeof(buffer);

		if (read_all_at(disk_fd, offset, buffer, chunk) < 0 ||
			write_all(payload_fd, buffer, chunk) < 0) {
			printf("LOADER FAIL payload copy\n");
			return -1;
		}
		offset += chunk;
		remaining -= chunk;
	}
	return 0;
}

static int launch_payload(int payload_fd) {
#ifdef __FreeBSD__
	char *arguments[] = {"payload", NULL};
#else
	char *arguments[] = {PAYLOAD_PATH, NULL};
#endif

	if (fchmod(payload_fd, 0755) < 0) {
		printf("LOADER FAIL payload finalize\n");
		close(payload_fd);
		return -1;
	}
#ifdef __FreeBSD__
	fexecve(payload_fd, arguments, environ);
	printf("LOADER FAIL fexecve: %s\n", strerror(errno));
	close(payload_fd);
#else
	if (close(payload_fd) < 0) {
		printf("LOADER FAIL payload finalize\n");
		return -1;
	}
	execve(PAYLOAD_PATH, arguments, environ);
	printf("LOADER FAIL execve: %s\n", strerror(errno));
#endif
	return -1;
}

static int load_payload(void) {
	struct loader_header header;
	int disk_fd;
	int payload_fd;

	disk_fd = open(RESULT_DEVICE, O_RDONLY);
	if (disk_fd < 0) {
		printf("LOADER FAIL disk open: %s\n", strerror(errno));
		return -1;
	}
	if (read_loader_header(disk_fd, &header) < 0) {
		close(disk_fd);
		return -1;
	}
	payload_fd = create_payload_file();
	if (payload_fd < 0) {
		printf("LOADER FAIL file create: %s\n", strerror(errno));
		close(disk_fd);
		return -1;
	}
	if (copy_payload(disk_fd, payload_fd, header.payload_size) < 0) {
		close(payload_fd);
		close(disk_fd);
		return -1;
	}
	close(disk_fd);
	return launch_payload(payload_fd);
}

static void power_off(void) {
#ifdef __FreeBSD__
	(void)reboot(RB_POWEROFF | RB_HALT);
#else
	(void)reboot(LINUX_REBOOT_CMD_POWER_OFF);
#endif
}

int main(void) {
	setvbuf(stdout, NULL, _IONBF, 0);
	mount_devtmpfs();
	(void)load_payload();
	power_off();
	for (;;) {
		pause();
	}
}

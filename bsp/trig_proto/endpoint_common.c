/* 端点载荷共用的结果盘写入与确定性载荷辅助函数实现. */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "endpoint_common.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef __FreeBSD__
#include <sys/mount.h>
#endif
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PAYLOAD_PERIOD 256
#define PAYLOAD_BLOCK  512

static char failure_buffer[192];
static int result_device_fd = -1;
static uint8_t payload_period[PAYLOAD_BLOCK];
static int payload_period_ready;

void failf(
	const char *format,
	...
) {
	va_list args;

	va_start(args, format);
	vsnprintf(failure_buffer, sizeof(failure_buffer), format, args);
	va_end(args);
}

const char *failure_reason(void) {
	return failure_buffer;
}

unsigned long long transfer_total_bytes(void) {
	return TOTAL_BYTES;
}

unsigned long long monotonic_ms(void) {
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (unsigned long long)now.tv_sec * 1000ULL +
		   (unsigned long long)now.tv_nsec / 1000000ULL;
}

unsigned long long transfer_chunk_count(unsigned long long total) {
	return (total + CHUNK_SIZE - 1) / CHUNK_SIZE;
}

size_t transfer_chunk_length(
	unsigned long long index,
	unsigned long long total
) {
	unsigned long long offset = index * CHUNK_SIZE;
	unsigned long long left	  = total - offset;

	return left < CHUNK_SIZE ? (size_t)left : CHUNK_SIZE;
}

void ensure_devtmpfs(void) {
#ifndef __FreeBSD__
	if (mkdir("/dev", 0755) < 0 && errno != EEXIST) {
		return;
	}
	if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) < 0 && errno != EBUSY) {
		return;
	}
#endif
}

static void write_result_all(
	int fd,
	unsigned long long offset,
	const uint8_t *data,
	size_t length
) {
	size_t written = 0;

	while (written < length) {
		ssize_t count =
			pwrite(fd, data + written, length - written, (off_t)(offset + written));
		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return;
		}
		if (count == 0) {
			return;
		}
		written += (size_t)count;
	}
}

int result_open(void) {
	ensure_devtmpfs();
	result_device_fd = open(RESULT_DEVICE, O_WRONLY);
	return result_device_fd;
}

void result_sync(void) {
	if (result_device_fd < 0) {
		return;
	}
	fsync(result_device_fd);
}

void result_write(
	int fd,
	unsigned long long offset,
	const uint8_t *data,
	size_t length
) {
	if (fd < 0 || length == 0) {
		return;
	}
	write_result_all(fd, offset, data, length);
#ifndef __FreeBSD__
	/* 立即发起写回, 使端点被终止时已写出的数据仍能在块设备侧保留. */
	(void)sync_file_range(fd, (off_t)offset, (off_t)length, SYNC_FILE_RANGE_WRITE);
#endif
}

uint8_t payload_byte(unsigned long long offset) {
	return (uint8_t)((offset * 131ULL + 7ULL) & 0xFFULL);
}

static void ensure_payload_period(void) {
	size_t index;

	if (payload_period_ready) {
		return;
	}
	for (index = 0; index < PAYLOAD_BLOCK; index++) {
		payload_period[index] = payload_byte(index);
	}
	payload_period_ready = 1;
}

void fill_payload(
	uint8_t *data,
	unsigned long long offset,
	size_t length
) {
	size_t phase;
	size_t first;
	size_t filled;

	if (length == 0) {
		return;
	}
	ensure_payload_period();
	phase = (size_t)(offset & (PAYLOAD_PERIOD - 1));
	first = length < PAYLOAD_PERIOD ? length : PAYLOAD_PERIOD;
	memcpy(data, payload_period + phase, first);
	filled = first;
	while (filled < length) {
		size_t count = length - filled;

		if (count > filled) {
			count = filled;
		}
		memcpy(data + filled, data, count);
		filled += count;
	}
}

long long verify_payload(
	const uint8_t *data,
	unsigned long long offset,
	size_t length
) {
	size_t phase;
	size_t position = 0;

	if (length == 0) {
		return -1;
	}
	ensure_payload_period();
	phase = (size_t)(offset & (PAYLOAD_PERIOD - 1));
	while (position < length) {
		size_t block			= length - position;
		const uint8_t *expected = payload_period + phase;
		size_t index;

		if (block > PAYLOAD_PERIOD) {
			block = PAYLOAD_PERIOD;
		}
		if (memcmp(data + position, expected, block) == 0) {
			position += block;
			continue;
		}
		for (index = 0; index < block; index++) {
			if (data[position + index] != expected[index]) {
				return (long long)(position + index);
			}
		}
		position += block;
	}
	return -1;
}

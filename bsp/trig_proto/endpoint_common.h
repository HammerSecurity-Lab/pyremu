/* 端点载荷共用的结果盘写入与确定性载荷辅助函数. */

#ifndef TRIG_PROTO_ENDPOINT_COMMON_H
#define TRIG_PROTO_ENDPOINT_COMMON_H

#include <stddef.h>
#include <stdint.h>

#ifndef RESULT_DEVICE
#define RESULT_DEVICE "/dev/vda"
#endif

#define LOADER_VERSION		1U
#define LOADER_HEADER_SIZE	512ULL
#define DISK_CONFIG_OFFSET	(256ULL * 1024ULL * 1024ULL)
#define DISK_PAYLOAD_OFFSET (DISK_CONFIG_OFFSET + LOADER_HEADER_SIZE)
#define LOADER_MAX_PAYLOAD	(4ULL * 1024ULL * 1024ULL)
#define DISK_IMAGE_SIZE		(DISK_PAYLOAD_OFFSET + LOADER_MAX_PAYLOAD)

unsigned long long transfer_total_bytes(void);
unsigned long long monotonic_ms(void);
unsigned long long transfer_chunk_count(unsigned long long total);
size_t transfer_chunk_length(
	unsigned long long index,
	unsigned long long total
);
void ensure_devtmpfs(void);
void failf(
	const char *format,
	...
);
const char *failure_reason(void);
int result_open(void);
void result_sync(void);
void result_write(
	int fd,
	unsigned long long offset,
	const uint8_t *data,
	size_t length
);
uint8_t payload_byte(unsigned long long offset);
void fill_payload(
	uint8_t *data,
	unsigned long long offset,
	size_t length
);
long long verify_payload(
	const uint8_t *data,
	unsigned long long offset,
	size_t length
);

#endif

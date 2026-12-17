#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef TOTAL_BYTES
#define TOTAL_BYTES 4096ULL
#endif
#ifndef CHUNK_SIZE
#define CHUNK_SIZE 64
#endif

#ifndef AF_IEEE802154
#define AF_IEEE802154 36
#endif
#define WPAN_HEADER 9

#include "../endpoint_common.h"

static int configure_interface(const char *name) {
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0) {
		return -1;
	}
	for (;;) {
		memset(&ifr, 0, sizeof(ifr));
		strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
		if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
			ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
			if (ioctl(fd, SIOCSIFFLAGS, &ifr) == 0) {
				close(fd);
				return 0;
			}
		}
		usleep(100000);
	}
}

static void set_receive_timeout(
	int fd,
	int seconds
) {
	struct timeval timeout;

	timeout.tv_sec	= seconds;
	timeout.tv_usec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
}

static size_t fill_frame(
	uint8_t *buffer,
	size_t length,
	unsigned long long offset,
	uint8_t tag
) {
	buffer[0] = 0x41;
	buffer[1] = 0x88;
	buffer[2] = (uint8_t)(offset & 0xFF);
	buffer[3] = 0x34;
	buffer[4] = 0x12;
	buffer[5] = 0x02;
	buffer[6] = 0x00;
	buffer[7] = 0x01;
	buffer[8] = 0x00;
	if (tag != 0) {
		memset(buffer + WPAN_HEADER, tag, length);
	} else {
		fill_payload(buffer + WPAN_HEADER, offset, length);
	}
	return WPAN_HEADER + length;
}

static int send_frame(
	int fd,
	const uint8_t *buffer,
	size_t length
) {
	ssize_t count = send(fd, buffer, length, 0);

	if (count < 0) {
		if (errno == EINTR) {
			return send_frame(fd, buffer, length);
		}
		failf("frame send failed: %s", strerror(errno));
		return -1;
	}
	if ((size_t)count != length) {
		failf("frame partial send: %zd/%zu", count, length);
		return -1;
	}
	return 0;
}

#ifndef ROLE_TX
static int send_ready(int fd) {
	uint8_t buffer[WPAN_HEADER + 1];

	fill_frame(buffer, 1, 0, 'R');
	return send_frame(fd, buffer, sizeof(buffer));
}

static ssize_t receive_with_ready(
	int fd,
	uint8_t *buffer,
	size_t size
) {
	for (;;) {
		ssize_t count = recv(fd, buffer, size, 0);

		if (count >= 0) {
			return count;
		}
		if (errno == EINTR) {
			continue;
		}
		if (send_ready(fd) < 0) {
			return -1;
		}
	}
}
#endif

#ifdef ROLE_TX
static int wait_ready(int fd) {
	uint8_t buffer[WPAN_HEADER + CHUNK_SIZE + 16];

	for (;;) {
		ssize_t count = recv(fd, buffer, sizeof(buffer), 0);

		if (count > 0) {
			if ((size_t)count == WPAN_HEADER + 1 && buffer[WPAN_HEADER] == 'R') {
				return 0;
			}
			continue;
		}
		if (count < 0 && errno == EINTR) {
			continue;
		}
	}
}
#endif

#ifdef ROLE_TX
static int run_tx(void) {
	uint8_t *buffer;
	unsigned long long offset = 0;
	int fd;
	int result_fd;

	if (configure_interface("wpan0") < 0) {
		failf("TX interface failed: %s", strerror(errno));
		return 1;
	}
	fd = socket(AF_IEEE802154, SOCK_RAW, 0);
	if (fd < 0) {
		failf("TX socket failed: %s", strerror(errno));
		return 1;
	}
	result_fd = result_open();
	printf("TX interface ready\n");
	set_receive_timeout(fd, 1);
	if (wait_ready(fd) < 0) {
		failf("TX peer not ready");
		close(fd);
		return 1;
	}
	buffer = malloc(WPAN_HEADER + CHUNK_SIZE);
	if (buffer == NULL) {
		failf("allocate TX buffer failed");
		close(fd);
		return 1;
	}
	while (offset < TOTAL_BYTES) {
		unsigned long long left = TOTAL_BYTES - offset;
		size_t length			= left < CHUNK_SIZE ? (size_t)left : CHUNK_SIZE;
		size_t total			= fill_frame(buffer, length, offset, 0);

		result_write(result_fd, offset, buffer + WPAN_HEADER, length);
		if (send_frame(fd, buffer, total) < 0) {
			free(buffer);
			close(fd);
			return 1;
		}
		offset += length;
	}
	printf("TX bytes=%llu\n", offset);
	free(buffer);
	close(fd);
	return 0;
}

#else
static int run_rx(void) {
	uint8_t buffer[WPAN_HEADER + CHUNK_SIZE + 16];
	unsigned long long offset = 0;
	int fd;
	int result_fd;

	if (configure_interface("wpan0") < 0) {
		failf("RX interface failed: %s", strerror(errno));
		return 1;
	}
	fd = socket(AF_IEEE802154, SOCK_RAW, 0);
	if (fd < 0) {
		failf("RX socket failed: %s", strerror(errno));
		return 1;
	}
	result_fd = result_open();
	printf("RX interface ready\n");
	set_receive_timeout(fd, 1);
	if (send_ready(fd) < 0) {
		close(fd);
		return 1;
	}
	while (offset < TOTAL_BYTES) {
		ssize_t count = receive_with_ready(fd, buffer, sizeof(buffer));
		size_t length;
		long long verify;

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			failf("RX recv failed: %s", strerror(errno));
			close(fd);
			return 1;
		}
		if (count < WPAN_HEADER) {
			continue;
		}
		length = (size_t)count - WPAN_HEADER;
		result_write(result_fd, offset, buffer + WPAN_HEADER, length);
		verify = verify_payload(buffer + WPAN_HEADER, offset, length);
		if (verify >= 0) {
			failf("RX verify failed at %llu", offset + (unsigned long long)verify);
			close(fd);
			return 1;
		}
		offset += length;
	}
	printf("RX bytes=%llu verify=ok\n", offset);
	close(fd);
	return 0;
}

#endif

int main(void) {
	int rc;
	const char *role;

	setvbuf(stdout, NULL, _IONBF, 0);
#ifdef ROLE_TX
	role = "tx";
	rc	 = run_tx();
#else
	role = "rx";
	rc	 = run_rx();
#endif
	if (rc == 0) {
		printf("DONE layer=ieee802154 role=%s rc=0\n", role);
	} else {
		const char *reason = failure_reason();

		printf(
			"FAIL layer=ieee802154 role=%s rc=%d reason=%s\n", role, rc,
			reason[0] != '\0' ? reason : "unknown"
		);
	}
	result_sync();
	sync();
	reboot(LINUX_REBOOT_CMD_POWER_OFF);
	for (;;) {
		pause();
	}
	return rc;
}

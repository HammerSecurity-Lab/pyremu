/* TCP 载荷: 在 IPv4 上建立字节流连接并核对全部数据. */

#include "common.h"

#ifdef ROLE_TX
static int disable_interface(const char *name) {
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	int rc;

	if (fd < 0) {
		return -1;
	}
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		close(fd);
		return -1;
	}
	ifr.ifr_flags &= (short)~IFF_UP;
	rc = ioctl(fd, SIOCSIFFLAGS, &ifr);
	close(fd);
	return rc;
}

static int write_all(
	int fd,
	const uint8_t *data,
	size_t length
) {
	size_t written = 0;

	while (written < length) {
		ssize_t count = write(fd, data + written, length - written);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -1;
		}
		written += (size_t)count;
	}
	return 0;
}

static int run_tx(void) {
	struct sockaddr_in peer;
	uint8_t *buffer;
	unsigned long long offset = 0;
	int fd;
	int result_fd;

	if (configure_interface(ENDPOINT_IFACE, IP_ADDR) < 0) {
		failf("TX config failed: %s", strerror(errno));
		return 1;
	}
	result_fd = result_open();
	printf("TX interface ready\n");
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		failf("TX socket failed: %s", strerror(errno));
		return 1;
	}
	memset(&peer, 0, sizeof(peer));
	peer.sin_family = AF_INET;
#ifdef __FreeBSD__
	peer.sin_len = sizeof(peer);
#endif
	peer.sin_port = htons(PORT);
	inet_pton(AF_INET, PEER_ADDR, &peer.sin_addr);
	for (;;) {
		if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0) {
			break;
		}
		usleep(100000);
	}
	buffer = malloc(CHUNK_SIZE);
	if (buffer == NULL) {
		failf("allocate TX buffer failed");
		return 1;
	}
	while (offset < transfer_total_bytes()) {
		unsigned long long left = transfer_total_bytes() - offset;
		size_t length			= left < CHUNK_SIZE ? (size_t)left : CHUNK_SIZE;

		fill_payload(buffer, offset, length);
		result_write(result_fd, offset, buffer, length);
		if (write_all(fd, buffer, length) < 0) {
			failf("TX write failed: %s", strerror(errno));
			free(buffer);
			close(fd);
			return 1;
		}
		offset += length;
	}
	/* 等对端读完全部数据并关闭连接, 避免本端先停机丢失仍在发送队列中的帧. */
	if (shutdown(fd, SHUT_WR) < 0) {
		failf("TX shutdown failed: %s", strerror(errno));
		free(buffer);
		close(fd);
		return 1;
	}
	{
		char discard;

		for (;;) {
			ssize_t count = read(fd, &discard, 1);

			if (count > 0) {
				continue;
			}
			if (count == 0 || errno != EINTR) {
				break;
			}
		}
	}
	printf("TX bytes=%llu\n", offset);
	free(buffer);
	close(fd);
	disable_interface(ENDPOINT_IFACE);
	return 0;
}
#else
/* TCP 是字节流, read 可以返回少于请求的字节数; 链路注入延迟或丢包后
 * 更常见, 故累读到本次请求的长度或遇到错误. */
static int read_all(
	int fd,
	uint8_t *data,
	size_t length
) {
	size_t received = 0;

	while (received < length) {
		ssize_t count = read(fd, data + received, length - received);

		if (count > 0) {
			received += (size_t)count;
			continue;
		}
		if (count == 0) {
			return -1;
		}
		if (errno == EINTR) {
			continue;
		}
		return -1;
	}
	return 0;
}

static int run_rx(void) {
	struct sockaddr_in local;
	uint8_t *buffer;
	unsigned long long offset = 0;
	int fd;
	int result_fd;

	if (configure_interface(ENDPOINT_IFACE, IP_ADDR) < 0) {
		failf("RX config failed: %s", strerror(errno));
		return 1;
	}
	result_fd = result_open();
	puts("RX interface ready");
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		failf("RX socket failed: %s", strerror(errno));
		return 1;
	}
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
#ifdef __FreeBSD__
	local.sin_len = sizeof(local);
#endif
	local.sin_addr.s_addr = htonl(INADDR_ANY);
	local.sin_port		  = htons(PORT);
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		failf("RX bind failed: %s", strerror(errno));
		close(fd);
		return 1;
	}
	if (listen(fd, 1) < 0) {
		failf("RX listen failed: %s", strerror(errno));
		close(fd);
		return 1;
	}
	fd = accept(fd, NULL, NULL);
	if (fd < 0) {
		failf("RX accept failed: %s", strerror(errno));
		return 1;
	}
	buffer = malloc(CHUNK_SIZE);
	if (buffer == NULL) {
		failf("allocate RX buffer failed");
		close(fd);
		return 1;
	}
	while (offset < transfer_total_bytes()) {
		unsigned long long left = transfer_total_bytes() - offset;
		size_t wanted			= left < CHUNK_SIZE ? (size_t)left : CHUNK_SIZE;
		long long verify;

		if (read_all(fd, buffer, wanted) < 0) {
			failf("RX read failed at %llu", offset);
			free(buffer);
			close(fd);
			return 1;
		}
		result_write(result_fd, offset, buffer, wanted);
		verify = verify_payload(buffer, offset, wanted);
		if (verify >= 0) {
			failf("RX verify failed at %llu", offset + (unsigned long long)verify);
			free(buffer);
			close(fd);
			return 1;
		}
		offset += wanted;
	}
	printf("RX bytes=%llu verify=ok\n", offset);
	free(buffer);
	shutdown(fd, SHUT_WR);
	usleep(200000);
	close(fd);
	return 0;
}
#endif

int protocol_run(void) {
#ifdef ROLE_TX
	return run_tx();
#else
	return run_rx();
#endif
}

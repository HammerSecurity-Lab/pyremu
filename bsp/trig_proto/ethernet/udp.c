/* UDP 载荷: 在 IPv4 上收发数据报并校验载荷. */

#include "common.h"

#ifdef ROLE_TX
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
	fd = socket(AF_INET, SOCK_DGRAM, 0);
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
	buffer = malloc(CHUNK_SIZE);
	if (buffer == NULL) {
		failf("allocate TX buffer failed");
		close(fd);
		return 1;
	}
	while (offset < transfer_total_bytes()) {
		unsigned long long left = transfer_total_bytes() - offset;
		size_t length			= left < CHUNK_SIZE ? (size_t)left : CHUNK_SIZE;

		fill_payload(buffer, offset, length);
		result_write(result_fd, offset, buffer, length);
		if (sendto(fd, buffer, length, 0, (struct sockaddr *)&peer, sizeof(peer)) <
			0) {
			failf("TX send failed: %s", strerror(errno));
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
	fd = socket(AF_INET, SOCK_DGRAM, 0);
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
	buffer = malloc(CHUNK_SIZE);
	if (buffer == NULL) {
		failf("allocate RX buffer failed");
		close(fd);
		return 1;
	}
	while (offset < transfer_total_bytes()) {
		ssize_t count = recv(fd, buffer, CHUNK_SIZE, 0);
		long long verify;

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			failf("RX recv failed: %s", strerror(errno));
			free(buffer);
			close(fd);
			return 1;
		}
		result_write(result_fd, offset, buffer, (size_t)count);
		verify = verify_payload(buffer, offset, (size_t)count);
		if (verify >= 0) {
			failf("RX verify failed at %llu", offset + (unsigned long long)verify);
			free(buffer);
			close(fd);
			return 1;
		}
		offset += (unsigned long long)count;
	}
	printf("RX bytes=%llu verify=ok\n", offset);
	free(buffer);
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

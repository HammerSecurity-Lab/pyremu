/* IPv6 载荷: 两端在链路本地地址上通过 UDP 收发数据. */

#include "common.h"

static void mac_to_link_local(
	const uint8_t mac[6],
	struct in6_addr *addr
) {
	memset(addr, 0, sizeof(*addr));
	addr->s6_addr[0]  = 0xFE;
	addr->s6_addr[1]  = 0x80;
	addr->s6_addr[8]  = mac[0] ^ 0x02;
	addr->s6_addr[9]  = mac[1];
	addr->s6_addr[10] = mac[2];
	addr->s6_addr[11] = 0xFF;
	addr->s6_addr[12] = 0xFE;
	addr->s6_addr[13] = mac[3];
	addr->s6_addr[14] = mac[4];
	addr->s6_addr[15] = mac[5];
}

static int bind_udp6_socket(void) {
	struct sockaddr_in6 local;
	int fd		  = socket(AF_INET6, SOCK_DGRAM, 0);
	int is_v6only = 1;

	if (fd < 0) {
		return -1;
	}
	setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &is_v6only, sizeof(is_v6only));
	memset(&local, 0, sizeof(local));
	local.sin6_family = AF_INET6;
#ifdef __FreeBSD__
	local.sin6_len = sizeof(local);
#endif
	local.sin6_port = htons(PORT);
	local.sin6_addr = in6addr_any;
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int send_udp6(
	int fd,
	const struct sockaddr_in6 *peer,
	const uint8_t *buffer,
	size_t length
) {
	for (;;) {
		ssize_t sent = sendto(
			fd, buffer, length, 0, (const struct sockaddr *)peer, sizeof(*peer)
		);
		if (sent == (ssize_t)length) {
			return 0;
		}
		if (errno != EINTR &&
			errno != EAGAIN &&
			errno != ENETUNREACH &&
			errno != EADDRNOTAVAIL &&
			errno != ENETDOWN) {
			return -1;
		}
		usleep(CONTROL_INTERVAL_US);
	}
}

#ifdef ROLE_TX
static int run_tx(void) {
	struct sockaddr_in6 peer;
	uint8_t peer_mac[6];
	uint8_t *buffer;
	unsigned long long offset = 0;
	int fd;
	int result_fd;
	int seen_ready = 0;
	int seen_done  = 0;

	if (bring_interface_up(ENDPOINT_IFACE) < 0) {
		failf("TX config failed: %s", strerror(errno));
		return 1;
	}
	if (parse_mac(PEER_MAC, peer_mac) < 0) {
		failf("TX MAC failed");
		return 1;
	}
	fd = bind_udp6_socket();
	if (fd < 0) {
		failf("TX socket failed: %s", strerror(errno));
		return 1;
	}
	memset(&peer, 0, sizeof(peer));
	peer.sin6_family = AF_INET6;
#ifdef __FreeBSD__
	peer.sin6_len = sizeof(peer);
#endif
	peer.sin6_port	   = htons(PORT);
	peer.sin6_scope_id = if_nametoindex(ENDPOINT_IFACE);
	mac_to_link_local(peer_mac, &peer.sin6_addr);
	set_recv_timeout(fd, RECV_POLL_MS);
	result_fd = result_open();
	printf("TX interface ready\n");
	if (transfer_total_bytes() == 0) {
		printf("TX bytes=0\n");
		close(fd);
		return 0;
	}
	while (!seen_ready) {
		uint8_t reply[64];
		ssize_t count = recv(fd, reply, sizeof(reply), 0);

		if (count < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
				continue;
			}
			if (errno == ECONNREFUSED) {
				continue;
			}
			failf("TX recv failed: %s", strerror(errno));
			close(fd);
			return 1;
		}
		if (count == 5 && memcmp(reply, "READY", 5) == 0) {
			seen_ready = 1;
		}
	}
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
		if (send_udp6(fd, &peer, buffer, length) < 0) {
			failf("TX send failed: %s", strerror(errno));
			free(buffer);
			close(fd);
			return 1;
		}
		offset += length;
	}
	while (!seen_done) {
		uint8_t reply[64];
		ssize_t count = recv(fd, reply, sizeof(reply), 0);

		if (count < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
				continue;
			}
			if (errno == ECONNREFUSED) {
				continue;
			}
			failf("TX recv failed: %s", strerror(errno));
			free(buffer);
			close(fd);
			return 1;
		}
		if (count == 4 && memcmp(reply, "DONE", 4) == 0) {
			seen_done = 1;
		}
	}
	printf("TX bytes=%llu\n", offset);
	free(buffer);
	close(fd);
	return 0;
}
#else
static int run_rx(void) {
	struct sockaddr_in6 peer;
	uint8_t peer_mac[6];
	uint8_t *buffer;
	unsigned long long offset = 0;
	int fd;
	int result_fd;
	int is_started = 0;
	int index;

	if (bring_interface_up(ENDPOINT_IFACE) < 0) {
		failf("RX config failed: %s", strerror(errno));
		return 1;
	}
	if (parse_mac(PEER_MAC, peer_mac) < 0) {
		failf("RX MAC failed");
		return 1;
	}
	fd = bind_udp6_socket();
	if (fd < 0) {
		failf("RX socket failed: %s", strerror(errno));
		return 1;
	}
	memset(&peer, 0, sizeof(peer));
	peer.sin6_family = AF_INET6;
#ifdef __FreeBSD__
	peer.sin6_len = sizeof(peer);
#endif
	peer.sin6_port	   = htons(PORT);
	peer.sin6_scope_id = if_nametoindex(ENDPOINT_IFACE);
	mac_to_link_local(peer_mac, &peer.sin6_addr);
	set_recv_timeout(fd, RECV_POLL_MS);
	result_fd = result_open();
	printf("RX interface ready\n");
	if (transfer_total_bytes() == 0) {
		printf("RX bytes=0 verify=ok\n");
		close(fd);
		return 0;
	}
	buffer = malloc(CHUNK_SIZE);
	if (buffer == NULL) {
		failf("allocate RX buffer failed");
		close(fd);
		return 1;
	}
	while (offset < transfer_total_bytes()) {
		ssize_t count;
		long long verify;

		if (!is_started) {
			(void)sendto(fd, "READY", 5, 0, (struct sockaddr *)&peer, sizeof(peer));
		}
		count = recv(fd, buffer, CHUNK_SIZE, 0);
		if (count < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
				continue;
			}
			if (errno == ECONNREFUSED) {
				continue;
			}
			failf("RX recv failed: %s", strerror(errno));
			free(buffer);
			close(fd);
			return 1;
		}
		if (count == 5 && memcmp(buffer, "READY", 5) == 0) {
			continue;
		}
		if (count == 4 && memcmp(buffer, "DONE", 4) == 0) {
			continue;
		}
		is_started = 1;
		if (count == 0 ||
			offset + (unsigned long long)count > transfer_total_bytes()) {
			failf("RX length invalid at %llu", offset);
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
	for (index = 0; index < 10; index++) {
		(void)send_udp6(fd, &peer, (const uint8_t *)"DONE", 4);
		usleep(CONTROL_INTERVAL_US / 10);
	}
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

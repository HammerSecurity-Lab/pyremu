/* IPv4 载荷: 原始 ICMP 套接字收发回显请求与应答. */

#include "common.h"

#define TX_WINDOW	 32
#define TX_TICK_MS	 10
#define TX_RTO_MS	 100
#define DONE_QUIET_MS (RECV_POLL_MS * 3)
#define DATA_IDENT	 0x4242

static uint16_t icmp_checksum(
	const uint8_t *data,
	size_t length
) {
	uint32_t sum = 0;
	size_t index;

	for (index = 0; index + 1 < length; index += 2) {
		sum += ((uint32_t)data[index] << 8) | data[index + 1];
	}
	if (length & 1) {
		sum += (uint32_t)data[length - 1] << 8;
	}
	while (sum >> 16) {
		sum = (sum & 0xFFFF) + (sum >> 16);
	}
	return (uint16_t)~sum;
}

static size_t build_icmp_packet(
	uint8_t *packet,
	uint8_t type,
	uint16_t ident,
	uint16_t seq,
	const uint8_t *payload,
	size_t payload_length
) {
	uint16_t checksum;

	packet[0] = type;
	packet[1] = 0;
	packet[2] = 0;
	packet[3] = 0;
	packet[4] = (uint8_t)(ident >> 8);
	packet[5] = (uint8_t)(ident & 0xFF);
	packet[6] = (uint8_t)(seq >> 8);
	packet[7] = (uint8_t)(seq & 0xFF);
	if (payload_length > 0) {
		memmove(packet + 8, payload, payload_length);
	}
	checksum  = icmp_checksum(packet, 8 + payload_length);
	packet[2] = (uint8_t)(checksum >> 8);
	packet[3] = (uint8_t)(checksum & 0xFF);
	return 8 + payload_length;
}

static int send_icmp_packet(
	int fd,
	const struct sockaddr_in *peer,
	const uint8_t *packet,
	size_t length
) {
	return sendto(
			   fd, packet, length, 0, (const struct sockaddr *)peer, sizeof(*peer)
		   ) == (ssize_t)length
			   ? 0
			   : -1;
}

static int icmp_from_ipv4(
	const uint8_t *buffer,
	ssize_t count,
	uint8_t **icmp,
	size_t *payload_length
) {
	size_t ihl;

	if ((size_t)count < 28 || (buffer[0] >> 4) != 4) {
		return -1;
	}
	ihl = (size_t)(buffer[0] & 0x0F) * 4;
	if (ihl < 20 || (size_t)count < ihl + 8) {
		return -1;
	}
	*icmp			   = (uint8_t *)(buffer + ihl);
	*payload_length = (size_t)count - ihl - 8;
	return 0;
}

static uint16_t icmp_ident(const uint8_t *icmp) {
	return (uint16_t)(((uint16_t)icmp[4] << 8) | icmp[5]);
}

static uint16_t icmp_seq(const uint8_t *icmp) {
	return (uint16_t)(((uint16_t)icmp[6] << 8) | icmp[7]);
}

static int open_icmp_socket(struct sockaddr_in *peer) {
	int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

	if (fd < 0) {
		return -1;
	}
	memset(peer, 0, sizeof(*peer));
	peer->sin_family = AF_INET;
	inet_pton(AF_INET, PEER_ADDR, &peer->sin_addr);
	set_recv_timeout(fd, RECV_POLL_MS);
	return fd;
}

#ifdef ROLE_TX
static int build_data_packet(
	uint8_t *packet,
	unsigned long long index
) {
	unsigned long long offset = index * CHUNK_SIZE;
	size_t length			  = transfer_chunk_length(index, TOTAL_BYTES);

	fill_payload(packet + 8, offset, length);
	build_icmp_packet(
		packet,
		8,
		(uint16_t)(index >> 16),
		(uint16_t)(index & 0xFFFF),
		packet + 8,
		length
	);
	return (int)(8 + length);
}

static int send_chunk(
	int fd,
	const struct sockaddr_in *peer,
	uint8_t *packet,
	unsigned long long index
) {
	int total = build_data_packet(packet, index);

	if (send_icmp_packet(fd, peer, packet, (size_t)total) < 0) {
		failf("TX send failed: %s", strerror(errno));
		return -1;
	}
	return 0;
}

static int wait_done(int fd) {
	unsigned long long last_done = 0;

	for (;;) {
		uint8_t buffer[2048];
		ssize_t count = recv(fd, buffer, sizeof(buffer), 0);
		uint8_t *icmp;
		size_t payload_length;

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				if (last_done != 0 &&
					monotonic_ms() - last_done >= DONE_QUIET_MS) {
					return 0;
				}
				continue;
			}
			failf("TX recv failed: %s", strerror(errno));
			return -1;
		}
		if (icmp_from_ipv4(buffer, count, &icmp, &payload_length) != 0) {
			continue;
		}
		if (icmp[0] == 8 && payload_length == 4 &&
			memcmp(icmp + 8, "DONE", 4) == 0) {
			last_done = monotonic_ms();
		}
	}
}

static int run_tx_window(
	int fd,
	const struct sockaddr_in *peer,
	uint8_t *packet,
	int result_fd
) {
	unsigned long long total  = TOTAL_BYTES;
	unsigned long long chunks = transfer_chunk_count(total);
	unsigned long long base	  = 0;
	unsigned long long next	  = 0;

	if (chunks > 0xFFFFFFFFULL) {
		failf("TX chunk count exceeds 32-bit sequence space");
		return 1;
	}
	unsigned long long last_sent[TX_WINDOW] = {0};
	uint8_t acked[TX_WINDOW] = {0};

	set_recv_timeout(fd, TX_TICK_MS);
	while (base < chunks) {
		unsigned long long now = monotonic_ms();
		unsigned long long i;

		while (next < chunks && next < base + TX_WINDOW) {
			unsigned long long slot = next % TX_WINDOW;
			unsigned long long offset = next * CHUNK_SIZE;
			size_t length = transfer_chunk_length(next, total);

			fill_payload(packet + 8, offset, length);
			result_write(result_fd, offset, packet + 8, length);
			build_icmp_packet(
				packet,
				8,
				(uint16_t)(next >> 16),
				(uint16_t)(next & 0xFFFF),
				packet + 8,
				length
			);
			if (send_icmp_packet(fd, peer, packet, 8 + length) < 0) {
				failf("TX send failed: %s", strerror(errno));
				return 1;
			}
			acked[slot]	  = 0;
			last_sent[slot] = now;
			next++;
		}
		for (i = base; i < next; i++) {
			unsigned long long slot = i % TX_WINDOW;

			if (acked[slot]) {
				continue;
			}
			if (now < last_sent[slot] + TX_RTO_MS) {
				continue;
			}
			if (send_chunk(fd, peer, packet, i) < 0) {
				return 1;
			}
			last_sent[slot] = now;
		}
		{
			uint8_t buffer[2048];
			ssize_t count = recv(fd, buffer, sizeof(buffer), 0);
			uint8_t *icmp;
			size_t payload_length;

			if (count < 0) {
				if (errno == EINTR || errno == EAGAIN ||
					errno == EWOULDBLOCK) {
					continue;
				}
				failf("TX recv failed: %s", strerror(errno));
				return 1;
			}
			if (icmp_from_ipv4(buffer, count, &icmp, &payload_length) != 0) {
				continue;
			}
			if (icmp[0] != 0) {
				continue;
			}
			i = ((unsigned long long)icmp_ident(icmp) << 16) |
				(unsigned long long)icmp_seq(icmp);
			if (i < base || i >= next) {
				continue;
			}
			if (payload_length != transfer_chunk_length(i, total)) {
				continue;
			}
			if (verify_payload(icmp + 8, i * CHUNK_SIZE, payload_length) >=
				0) {
				continue;
			}
			acked[i % TX_WINDOW] = 1;
			while (base < next && acked[base % TX_WINDOW]) {
				acked[base % TX_WINDOW] = 0;
				base++;
			}
		}
	}
	return wait_done(fd);
}

static int run_tx(void) {
	struct sockaddr_in peer;
	uint8_t *packet;
	int fd;
	int result_fd;
	int is_ready = 0;

	if (configure_interface("eth0", IP_ADDR) < 0) {
		failf("TX config failed: %s", strerror(errno));
		return 1;
	}
	result_fd = result_open();
	printf("TX interface ready\n");
	if (transfer_total_bytes() == 0) {
		printf("TX bytes=0\n");
		return 0;
	}
	fd = open_icmp_socket(&peer);
	if (fd < 0) {
		failf("TX socket failed: %s", strerror(errno));
		return 1;
	}
	packet = malloc(CHUNK_SIZE + 8);
	if (packet == NULL) {
		failf("allocate TX packet buffer failed");
		close(fd);
		return 1;
	}
	while (!is_ready) {
		uint8_t buffer[2048];
		ssize_t count = recv(fd, buffer, sizeof(buffer), 0);
		uint8_t *icmp;
		size_t payload_length;

		if (count < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
				continue;
			}
			failf("TX recv failed: %s", strerror(errno));
			free(packet);
			close(fd);
			return 1;
		}
		if (icmp_from_ipv4(buffer, count, &icmp, &payload_length) != 0) {
			continue;
		}
		if (icmp[0] == 8 && payload_length == 5 &&
			memcmp(icmp + 8, "READY", 5) == 0) {
			is_ready = 1;
		}
	}
	if (run_tx_window(fd, &peer, packet, result_fd) != 0) {
		free(packet);
		close(fd);
		return 1;
	}
	printf("TX bytes=%llu\n", transfer_total_bytes());
	free(packet);
	close(fd);
	return 0;
}
#else
static int send_done_until_reply(
	int fd,
	const struct sockaddr_in *peer,
	uint8_t *packet
) {
	for (;;) {
		unsigned long long deadline = monotonic_ms() + RECV_POLL_MS;

		if (send_icmp_packet(
				fd,
				peer,
				packet,
				build_icmp_packet(
					packet,
					8,
					DATA_IDENT,
					0,
					(const uint8_t *)"DONE",
					4
				)
			) < 0) {
			failf("RX send failed: %s", strerror(errno));
			return -1;
		}
		for (;;) {
			uint8_t buffer[2048];
			ssize_t count = recv(fd, buffer, sizeof(buffer), 0);
			uint8_t *icmp;
			size_t payload_length;

			if (count < 0) {
				if (errno == EINTR) {
					continue;
				}
				if (errno == EAGAIN || errno == EWOULDBLOCK) {
					break;
				}
				failf("RX recv failed: %s", strerror(errno));
				return -1;
			}
			if (icmp_from_ipv4(buffer, count, &icmp, &payload_length) != 0) {
				continue;
			}
			if (icmp[0] == 0 && icmp_ident(icmp) == DATA_IDENT &&
				icmp_seq(icmp) == 0 && payload_length == 4 &&
				memcmp(icmp + 8, "DONE", 4) == 0) {
				return 0;
			}
			if (monotonic_ms() >= deadline) {
				break;
			}
		}
	}
}

static int disable_kernel_echo_reply(void) {
	int fd;
	ssize_t written;

	if (mkdir("/proc", 0755) < 0 && errno != EEXIST) {
		return -1;
	}
	if (mount("proc", "/proc", "proc", 0, NULL) < 0 && errno != EBUSY) {
		return -1;
	}
	fd = open("/proc/sys/net/ipv4/icmp_echo_ignore_all", O_WRONLY);
	if (fd < 0) {
		return -1;
	}
	written = write(fd, "1\n", 2);
	close(fd);
	return written == 2 ? 0 : -1;
}

static int send_echo_reply(
	int fd,
	const struct sockaddr_in *peer,
	uint8_t *packet,
	uint16_t ident,
	uint16_t seq,
	const uint8_t *payload,
	size_t length
) {
	size_t total = build_icmp_packet(
		packet, 0, ident, seq, payload, length
	);

	return send_icmp_packet(fd, peer, packet, total);
}

static int received_bit(const uint8_t *bits, unsigned long long index) {
	return (bits[index / 8] >> (index % 8)) & 1;
}

static void mark_received(uint8_t *bits, unsigned long long index) {
	bits[index / 8] |= (uint8_t)(1u << (index % 8));
}

static int run_rx(void) {
	struct sockaddr_in peer;
	uint8_t *packet;
	uint8_t *received;
	unsigned long long total  = transfer_total_bytes();
	unsigned long long chunks = transfer_chunk_count(total);
	unsigned long long count_ok = 0;
	int fd;
	int result_fd;
	int is_started = 0;
	int need_ready = 1;

	if (chunks > 0xFFFFFFFFULL) {
		failf("RX chunk count exceeds 32-bit sequence space");
		return 1;
	}
	if (disable_kernel_echo_reply() < 0) {
		failf("RX disable kernel echo failed: %s", strerror(errno));
		return 1;
	}
	if (configure_interface("eth0", IP_ADDR) < 0) {
		failf("RX config failed: %s", strerror(errno));
		return 1;
	}
	fd = open_icmp_socket(&peer);
	if (fd < 0) {
		failf("RX socket failed: %s", strerror(errno));
		return 1;
	}
	packet = malloc(CHUNK_SIZE + 8);
	if (packet == NULL) {
		failf("allocate RX packet buffer failed");
		close(fd);
		return 1;
	}
	received = calloc((size_t)((chunks + 7) / 8), 1);
	if (received == NULL) {
		failf("allocate RX receive bitmap failed");
		free(packet);
		close(fd);
		return 1;
	}
	result_fd = result_open();
	printf("RX interface ready\n");
	if (total == 0) {
		printf("RX bytes=0 verify=ok\n");
		free(received);
		free(packet);
		close(fd);
		return 0;
	}
	while (count_ok < chunks) {
		uint8_t buffer[2048];
		ssize_t count;
		uint8_t *icmp;
		size_t payload_length;
		unsigned long long index;
		unsigned long long offset;
		size_t wanted;

		if (!is_started && need_ready) {
			build_icmp_packet(
				packet,
				8,
				DATA_IDENT,
				0,
				(const uint8_t *)"READY",
				5
			);
			(void)send_icmp_packet(fd, &peer, packet, 13);
			need_ready = 0;
		}
		count = recv(fd, buffer, sizeof(buffer), 0);
		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			if (errno == EAGAIN || errno == EWOULDBLOCK) {
				need_ready = 1;
				continue;
			}
			failf("RX recv failed: %s", strerror(errno));
			goto fail;
		}
		if (icmp_from_ipv4(buffer, count, &icmp, &payload_length) != 0) {
			continue;
		}
		if (icmp[0] != 8) {
			continue;
		}
		if (payload_length == 5 && memcmp(icmp + 8, "READY", 5) == 0) {
			continue;
		}
		if (payload_length == 4 && memcmp(icmp + 8, "DONE", 4) == 0) {
			continue;
		}
		index = ((unsigned long long)icmp_ident(icmp) << 16) |
				(unsigned long long)icmp_seq(icmp);
		if (index >= chunks) {
			continue;
		}
		offset = index * CHUNK_SIZE;
		wanted = transfer_chunk_length(index, total);
		if (payload_length != wanted) {
			continue;
		}
		if (verify_payload(icmp + 8, offset, wanted) >= 0) {
			continue;
		}
		if (!received_bit(received, index)) {
			is_started = 1;
			result_write(result_fd, offset, icmp + 8, wanted);
			mark_received(received, index);
			count_ok++;
		}
		/* 重传请求也要应答, 否则应答丢失后发送端无法推进窗口. */
		if (send_echo_reply(
				fd,
				&peer,
				packet,
				icmp_ident(icmp),
				icmp_seq(icmp),
				icmp + 8,
				wanted
			) < 0) {
			failf("RX send failed: %s", strerror(errno));
			goto fail;
		}
	}
	printf("RX bytes=%llu verify=ok\n", total);
	if (send_done_until_reply(fd, &peer, packet) < 0) {
		goto fail;
	}
	free(received);
	free(packet);
	close(fd);
	return 0;
fail:
	free(received);
	free(packet);
	close(fd);
	return 1;
}
#endif

int protocol_run(void) {
#ifdef ROLE_TX
	return run_tx();
#else
	return run_rx();
#endif
}

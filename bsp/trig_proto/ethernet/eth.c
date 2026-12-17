/* 链路层载荷: 通过 AF_PACKET 在两端之间收发原始以太帧. */

#include "common.h"

#define DATA_ETHERTYPE	  0x88B6
#define CONTROL_ETHERTYPE 0x88B7
#define ETH_HEADER_LEN	  14
#define DATA_LENGTH_LEN	  2
#define DATA_OFFSET		  (ETH_HEADER_LEN + DATA_LENGTH_LEN)
#define ETH_MIN_FRAME	  60
#define ETH_FRAME_LIMIT	  (DATA_OFFSET + CHUNK_SIZE)

static unsigned int interface_index(void) {
	static unsigned int cached_index;

	if (cached_index == 0) {
		cached_index = if_nametoindex("eth0");
	}
	return cached_index;
}

static int open_packet_socket(void) {
	int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
	struct sockaddr_ll address;
	unsigned int ifindex;

	if (fd < 0) {
		return -1;
	}
	ifindex = interface_index();
	if (ifindex == 0) {
		close(fd);
		return -1;
	}
	memset(&address, 0, sizeof(address));
	address.sll_family	 = AF_PACKET;
	address.sll_protocol = htons(ETH_P_ALL);
	address.sll_ifindex	 = (int)ifindex;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void fill_eth_header(
	uint8_t *frame,
	const uint8_t dst[6],
	const uint8_t src[6],
	uint16_t ethertype
) {
	memcpy(frame, dst, 6);
	memcpy(frame + 6, src, 6);
	frame[12] = (uint8_t)(ethertype >> 8);
	frame[13] = (uint8_t)(ethertype & 0xFF);
}

static int send_eth_frame(
	int fd,
	const uint8_t *frame,
	size_t length
) {
	struct sockaddr_ll address;
	unsigned int ifindex = interface_index();

	memset(&address, 0, sizeof(address));
	address.sll_family	 = AF_PACKET;
	address.sll_protocol = htons((uint16_t)(((uint16_t)frame[12] << 8) | frame[13]));
	address.sll_ifindex	 = (int)ifindex;
	address.sll_halen	 = 6;
	memcpy(address.sll_addr, frame, 6);
	return sendto(
			   fd, frame, length, 0, (struct sockaddr *)&address, sizeof(address)
		   ) == (ssize_t)length
			   ? 0
			   : -1;
}

#ifndef ROLE_TX
static void send_control_frame(
	int fd,
	const uint8_t dst[6],
	const uint8_t src[6],
	const char *tag
) {
	uint8_t frame[ETH_HEADER_LEN + 16];
	size_t length = strlen(tag);

	fill_eth_header(frame, dst, src, CONTROL_ETHERTYPE);
	memcpy(frame + ETH_HEADER_LEN, tag, length);
	(void)send_eth_frame(fd, frame, ETH_HEADER_LEN + length);
}
#endif

#ifdef ROLE_TX
static int is_control_frame(
	const uint8_t *frame,
	size_t count,
	const char *tag
) {
	size_t length = strlen(tag);

	return count >= ETH_HEADER_LEN + length &&
		   frame[12] == (CONTROL_ETHERTYPE >> 8) &&
		   frame[13] == (CONTROL_ETHERTYPE & 0xFF) &&
		   memcmp(frame + ETH_HEADER_LEN, tag, length) == 0;
}
#endif

#ifdef ROLE_TX
static int run_tx(void) {
	uint8_t own_mac[6];
	uint8_t peer_mac[6];
	uint8_t *frame;
	unsigned long long offset = 0;
	int fd;
	int result_fd;

	if (bring_interface_up("eth0") < 0) {
		failf("TX config failed: %s", strerror(errno));
		return 1;
	}
	if (read_interface_mac("eth0", own_mac) < 0 ||
		parse_mac(PEER_MAC, peer_mac) < 0) {
		failf("TX MAC failed");
		return 1;
	}
	fd = open_packet_socket();
	if (fd < 0) {
		failf("TX socket failed: %s", strerror(errno));
		return 1;
	}
	result_fd = result_open();
	printf("TX interface ready\n");
	if (transfer_total_bytes() == 0) {
		printf("TX bytes=0\n");
		close(fd);
		return 0;
	}
	set_recv_timeout(fd, RECV_POLL_MS);
	for (;;) {
		uint8_t reply[ETH_FRAME_LIMIT];
		ssize_t count = recv(fd, reply, sizeof(reply), 0);

		if (count < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
				continue;
			}
			failf("TX ready failed: %s", strerror(errno));
			close(fd);
			return 1;
		}
		if (is_control_frame(reply, (size_t)count, "READY")) {
			break;
		}
	}
	frame = malloc(ETH_FRAME_LIMIT);
	if (frame == NULL) {
		failf("allocate TX frame buffer failed");
		close(fd);
		return 1;
	}
	fill_eth_header(frame, peer_mac, own_mac, DATA_ETHERTYPE);
	while (offset < transfer_total_bytes()) {
		unsigned long long left = transfer_total_bytes() - offset;
		size_t length			= left < CHUNK_SIZE ? (size_t)left : CHUNK_SIZE;

		frame[ETH_HEADER_LEN]	  = (uint8_t)(length >> 8);
		frame[ETH_HEADER_LEN + 1] = (uint8_t)(length & 0xFF);
		fill_payload(frame + DATA_OFFSET, offset, length);
		result_write(result_fd, offset, frame + DATA_OFFSET, length);
		{
			size_t frame_length = DATA_OFFSET + length;

			if (frame_length < ETH_MIN_FRAME) {
				memset(frame + frame_length, 0, ETH_MIN_FRAME - frame_length);
				frame_length = ETH_MIN_FRAME;
			}
			if (send_eth_frame(fd, frame, frame_length) < 0) {
				failf("TX send failed: %s", strerror(errno));
				free(frame);
				close(fd);
				return 1;
			}
		}
		offset += length;
	}
	for (;;) {
		uint8_t reply[ETH_FRAME_LIMIT];
		ssize_t count = recv(fd, reply, sizeof(reply), 0);

		if (count < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
				continue;
			}
			failf("TX done failed: %s", strerror(errno));
			free(frame);
			close(fd);
			return 1;
		}
		if (is_control_frame(reply, (size_t)count, "DONE")) {
			break;
		}
	}
	printf("TX bytes=%llu\n", offset);
	free(frame);
	close(fd);
	return 0;
}
#else
static int run_rx(void) {
	uint8_t own_mac[6];
	uint8_t peer_mac[6];
	uint8_t *frame;
	unsigned long long offset = 0;
	int fd;
	int result_fd;
	int is_started = 0;
	int index;
	long long verify;

	if (bring_interface_up("eth0") < 0) {
		failf("RX config failed: %s", strerror(errno));
		return 1;
	}
	if (read_interface_mac("eth0", own_mac) < 0 ||
		parse_mac(PEER_MAC, peer_mac) < 0) {
		failf("RX MAC failed");
		return 1;
	}
	fd = open_packet_socket();
	if (fd < 0) {
		failf("RX socket failed: %s", strerror(errno));
		return 1;
	}
	result_fd = result_open();
	printf("RX interface ready\n");
	if (transfer_total_bytes() == 0) {
		printf("RX bytes=0 verify=ok\n");
		close(fd);
		return 0;
	}
	frame = malloc(ETH_FRAME_LIMIT);
	if (frame == NULL) {
		failf("allocate RX frame buffer failed");
		close(fd);
		return 1;
	}
	set_recv_timeout(fd, RECV_POLL_MS);
	while (offset < transfer_total_bytes()) {
		ssize_t count;
		size_t payload_length;

		if (!is_started) {
			send_control_frame(fd, peer_mac, own_mac, "READY");
		}
		count = recv(fd, frame, ETH_FRAME_LIMIT, 0);
		if (count < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
				continue;
			}
			failf("RX recv failed: %s", strerror(errno));
			free(frame);
			close(fd);
			return 1;
		}
		if ((size_t)count < DATA_OFFSET) {
			continue;
		}
		if (frame[12] != (DATA_ETHERTYPE >> 8) ||
			frame[13] != (DATA_ETHERTYPE & 0xFF)) {
			continue;
		}
		if (memcmp(frame, own_mac, 6) != 0 || memcmp(frame + 6, peer_mac, 6) != 0) {
			continue;
		}
		is_started = 1;
		payload_length =
			((size_t)frame[ETH_HEADER_LEN] << 8) | frame[ETH_HEADER_LEN + 1];
		if (payload_length == 0 ||
			DATA_OFFSET + payload_length > (size_t)count ||
			offset + payload_length > transfer_total_bytes()) {
			failf("RX length invalid at %llu", offset);
			free(frame);
			close(fd);
			return 1;
		}
		result_write(
			result_fd, offset, frame + DATA_OFFSET, payload_length
		);
		verify = verify_payload(
			frame + DATA_OFFSET, offset, payload_length
		);
		if (verify >= 0) {
			failf(
				"RX verify failed at %llu",
				offset + (unsigned long long)verify
			);
			free(frame);
			close(fd);
			return 1;
		}
		offset += payload_length;
	}
	printf("RX bytes=%llu verify=ok\n", offset);
	for (index = 0; index < 10; index++) {
		send_control_frame(fd, peer_mac, own_mac, "DONE");
		usleep(CONTROL_INTERVAL_US / 10);
	}
	free(frame);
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

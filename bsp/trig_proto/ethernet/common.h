/* 端点载荷的公共定义与辅助函数. */

#ifndef TRIG_PROTO_ETH_INIT_COMMON_H
#define TRIG_PROTO_ETH_INIT_COMMON_H

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef __FreeBSD__
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if_dl.h>
#include <sys/sockio.h>
#ifndef ENDPOINT_IFACE
#define ENDPOINT_IFACE "vtnet0"
#endif
#else
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/reboot.h>
#include <sys/mount.h>
#ifndef ENDPOINT_IFACE
#define ENDPOINT_IFACE "eth0"
#endif
#endif

#include "../endpoint_common.h"

#ifndef IP_ADDR
#define IP_ADDR "10.0.0.1"
#endif
#ifndef PEER_ADDR
#define PEER_ADDR "10.0.0.2"
#endif
#ifndef PEER_MAC
#define PEER_MAC "02:00:00:00:00:02"
#endif
#ifndef NETMASK
#define NETMASK "255.255.255.0"
#endif
#ifndef PORT
#define PORT 12345
#endif
#ifndef TOTAL_BYTES
#define TOTAL_BYTES 1048576ULL
#endif
#ifndef CHUNK_SIZE
#define CHUNK_SIZE 65536
#endif

#define RECV_POLL_MS		200
#define CONTROL_INTERVAL_US 100000

int configure_interface(
	const char *name,
	const char *ip
);
int bring_interface_up(const char *name);
int read_interface_mac(
	const char *name,
	uint8_t mac[6]
);
int parse_mac(
	const char *text,
	uint8_t mac[6]
);
void set_recv_timeout(
	int fd,
	int milliseconds
);
int protocol_run(void);

#endif

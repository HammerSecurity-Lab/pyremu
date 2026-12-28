/* 端点载荷的公共辅助函数实现. */

#include "common.h"

#include <stdarg.h>

#ifndef __FreeBSD__
static int set_iface_addr(
	int fd,
	const char *name,
	int request,
	const char *value
) {
	struct ifreq ifr;
	struct sockaddr_in *addr;

	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	addr			 = (struct sockaddr_in *)&ifr.ifr_addr;
	addr->sin_family = AF_INET;
	if (inet_pton(AF_INET, value, &addr->sin_addr) != 1) {
		return -1;
	}
	return ioctl(fd, request, &ifr);
}
#endif

#ifdef __FreeBSD__
static int configure_interface_freebsd(
	const char *name,
	const char *ip
) {
	struct ifaliasreq ifra;
	struct sockaddr_in *addr;
	struct sockaddr_in *mask;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0) {
		return -1;
	}
	memset(&ifra, 0, sizeof(ifra));
	strncpy(ifra.ifra_name, name, IFNAMSIZ - 1);
	addr			 = (struct sockaddr_in *)&ifra.ifra_addr;
	addr->sin_len	 = sizeof(*addr);
	addr->sin_family = AF_INET;
	if (inet_pton(AF_INET, ip, &addr->sin_addr) != 1) {
		close(fd);
		return -1;
	}
	mask			 = (struct sockaddr_in *)&ifra.ifra_mask;
	mask->sin_len	 = sizeof(*mask);
	mask->sin_family = AF_INET;
	if (inet_pton(AF_INET, NETMASK, &mask->sin_addr) != 1) {
		close(fd);
		return -1;
	}
	if (ioctl(fd, SIOCAIFADDR, &ifra) < 0) {
		close(fd);
		return -1;
	}
	close(fd);
	return bring_interface_up(name);
}
#endif

int configure_interface(
	const char *name,
	const char *ip
) {
#ifdef __FreeBSD__
	return configure_interface_freebsd(name, ip);
#else
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0 || set_iface_addr(fd, name, SIOCSIFADDR, ip) < 0) {
		if (fd >= 0) {
			close(fd);
		}
		return -1;
	}
	if (set_iface_addr(fd, name, SIOCSIFNETMASK, NETMASK) < 0) {
		close(fd);
		return -1;
	}
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		close(fd);
		return -1;
	}
	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
#endif
}

int bring_interface_up(const char *name) {
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0) {
		return -1;
	}
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		close(fd);
		return -1;
	}
#ifdef __FreeBSD__
	ifr.ifr_flags |= IFF_UP;
#else
	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
#endif
	if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}

int read_interface_mac(
	const char *name,
	uint8_t mac[6]
) {
#ifdef __FreeBSD__
	struct ifaddrs *addrs = NULL;
	struct ifaddrs *item;
	int rc = -1;

	if (getifaddrs(&addrs) < 0) {
		return -1;
	}
	for (item = addrs; item != NULL; item = item->ifa_next) {
		if (item->ifa_addr == NULL ||
			item->ifa_addr->sa_family != AF_LINK ||
			strcmp(item->ifa_name, name) != 0) {
			continue;
		}
		memcpy(mac, LLADDR((struct sockaddr_dl *)item->ifa_addr), 6);
		rc = 0;
		break;
	}
	freeifaddrs(addrs);
	return rc;
#else
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0) {
		return -1;
	}
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
		close(fd);
		return -1;
	}
	memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
	close(fd);
	return 0;
#endif
}

int parse_mac(
	const char *text,
	uint8_t mac[6]
) {
	unsigned int values[6];
	int index;

	if (sscanf(
			text, "%x:%x:%x:%x:%x:%x", &values[0], &values[1], &values[2],
			&values[3], &values[4], &values[5]
		) != 6) {
		return -1;
	}
	for (index = 0; index < 6; index++) {
		mac[index] = (uint8_t)values[index];
	}
	return 0;
}

void set_recv_timeout(
	int fd,
	int milliseconds
) {
	struct timeval timeout;

	timeout.tv_sec	= milliseconds / 1000;
	timeout.tv_usec = (milliseconds % 1000) * 1000;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
}

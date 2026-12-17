/* HCI 标准协议端点 — 通过 BlueZ l2test 建立 L2CAP 连接并传输测试载荷.
 *
 * 本文件只负责客户机平台准备 (H4 串口与启用 hci0)、参数构造与结果盘/日志
 * L2CAP 连接、监听、套接字选项与发送接收流程由 BlueZ l2test 实现,
 * 在 PROTO_ENDPOINT 模式下把数据通路接到端点公共的结果盘辅助函数.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <linux/reboot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef TOTAL_BYTES
#define TOTAL_BYTES 4096ULL
#endif
#ifndef CHUNK_SIZE
#define CHUNK_SIZE 512
#endif
#ifndef PEER_MAC
#define PEER_MAC "02:00:00:00:00:02"
#endif

#ifndef AF_BLUETOOTH
#define AF_BLUETOOTH 31
#endif
#define BTPROTO_HCI		1
#define HCIDEVUP		_IOW('H', 201, int)
#define N_HCI			15
#define HCIUARTSETPROTO _IOW('U', 200, int)
#define HCI_UART_H4		0
#define L2TEST_PSM		0x1011

#include "../endpoint_common.h"

int l2test_main(
	int argc,
	char *argv[]
);

static int open_hci_uart(void) {
	int ldisc = N_HCI;
	int proto = HCI_UART_H4;
	int fd;

	ensure_devtmpfs();
	fd = open("/dev/ttySIF1", O_RDWR | O_NOCTTY);
	if (fd < 0) {
		failf("serial open failed: %s", strerror(errno));
		return -1;
	}
	if (ioctl(fd, TIOCSETD, &ldisc) < 0) {
		failf("N_HCI failed: %s", strerror(errno));
		close(fd);
		return -1;
	}
	if (ioctl(fd, HCIUARTSETPROTO, proto) < 0) {
		failf("H4 failed: %s", strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

static int enable_hci_device(void) {
	int fd = socket(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI);

	if (fd < 0) {
		failf("HCI socket failed: %s", strerror(errno));
		return -1;
	}
	for (;;) {
		if (ioctl(fd, HCIDEVUP, 0) == 0 || errno == EALREADY) {
			close(fd);
			return 0;
		}
		if (errno == EINTR) {
			continue;
		}
		failf("HCIDEVUP failed: %s", strerror(errno));
		close(fd);
		return -1;
	}
}

static int run_l2test(int is_tx) {
	char chunk_arg[32];
	char mtu_arg[32];
	int mtu = CHUNK_SIZE > 672 ? CHUNK_SIZE : 672;
	char *argv[20];
	int argc = 0;
	pid_t pid;
	int status = 0;

	snprintf(chunk_arg, sizeof(chunk_arg), "%d", (int)CHUNK_SIZE);
	snprintf(mtu_arg, sizeof(mtu_arg), "%d", mtu);
	argv[argc++] = "l2test";
	argv[argc++] = is_tx ? "-w" : "-u";
	argv[argc++] = "-P";
	argv[argc++] = "0x1011";
	argv[argc++] = "-b";
	argv[argc++] = chunk_arg;
	argv[argc++] = "-I";
	argv[argc++] = mtu_arg;
	argv[argc++] = "-O";
	argv[argc++] = mtu_arg;
	if (!is_tx) {
		argv[argc++] = (char *)PEER_MAC;
	}
	argv[argc] = NULL;

	pid = fork();
	if (pid < 0) {
		failf("fork failed: %s", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		int rc = l2test_main(argc, argv);

		_exit(rc);
	}
	for (;;) {
		if (waitpid(pid, &status, 0) >= 0) {
			break;
		}
		if (errno != EINTR) {
			failf("waitpid failed: %s", strerror(errno));
			return -1;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		return 1;
	}
	return 0;
}

#ifdef ROLE_TX
static int run_role(void) {
	int tty;
	int rc;
	int result_fd;

	tty = open_hci_uart();
	if (tty < 0) {
		return 1;
	}
	if (enable_hci_device() < 0) {
		close(tty);
		return 1;
	}
	result_fd = result_open();
	(void)result_fd;
	printf("TX interface ready\n");
	if (TOTAL_BYTES == 0) {
		printf("TX bytes=0\n");
		close(tty);
		return 0;
	}
	rc = run_l2test(1);
	if (rc == 0) {
		printf("TX bytes=%llu\n", transfer_total_bytes());
	}
	close(tty);
	return rc == 0 ? 0 : 1;
}
#else
static int run_role(void) {
	int tty;
	int rc;
	int result_fd;

	tty = open_hci_uart();
	if (tty < 0) {
		return 1;
	}
	if (enable_hci_device() < 0) {
		close(tty);
		return 1;
	}
	result_fd = result_open();
	(void)result_fd;
	printf("RX interface ready\n");
	if (TOTAL_BYTES == 0) {
		printf("RX bytes=0 verify=ok\n");
		close(tty);
		return 0;
	}
	rc = run_l2test(0);
	if (rc == 0) {
		printf("RX bytes=%llu verify=ok\n", transfer_total_bytes());
	}
	close(tty);
	return rc == 0 ? 0 : 1;
}
#endif

int main(void) {
	int rc;
	const char *role;

	setvbuf(stdout, NULL, _IONBF, 0);
#ifdef ROLE_TX
	role = "tx";
#else
	role = "rx";
#endif
	rc = run_role();
	if (rc == 0) {
		printf("DONE layer=hci role=%s rc=0\n", role);
	} else {
		const char *reason = failure_reason();

		printf(
			"FAIL layer=hci role=%s rc=%d reason=%s\n", role, rc,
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

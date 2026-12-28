#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

extern int bb_main(int argc, char **argv);

#define MARKER_PATH "udp_msg"
#define MARKER_TEXT "nc_udp: udp round trip ok\n"

#define DEFAULT_ADDR "10.0.0.2"
#define DEFAULT_PORT "5555"

/* nc 的参数: "busybox" "nc" -u -w 1 -p 端口 地址 端口 */
#define NC_ARGC 8

static int is_dotted_quad(const char *text) {
	int parts = 0;

	for (;;) {
		int digits = 0;
		int value  = 0;

		while (*text >= '0' && *text <= '9') {
			value = value * 10 + (*text - '0');
			digits++;
			text++;
		}
		if (digits == 0 || digits > 3 || value > 255) {
			return 0;
		}
		parts++;
		if (*text != '.') {
			break;
		}
		text++;
	}
	return parts == 4 && *text == '\0';
}

/* *text* 为 1 至 65535 的十进制数时返回 1, 其余输入返回 0。 */
static int is_port(const char *text) {
	int digits = 0;
	int value  = 0;

	while (*text >= '0' && *text <= '9') {
		value = value * 10 + (*text - '0');
		digits++;
		text++;
	}
	return digits > 0 && digits <= 5 && value >= 1 && value <= 65535 && *text == '\0';
}

/* 把 *text* 写入描述符 *fd*。 */
static void say(int fd, const char *text) {
	const char *end = text;

	while (*end) {
		end++;
	}
	write(fd, text, (size_t)(end - text));
}

/* 报告返回编号 *value* 的调用, 供失败路径使用。 */
static void report_call(const char *call, int value) {
	char line[96];
	int len = snprintf(line, sizeof(line), "nc_udp: %s returned %d\n", call, value);

	if (len > 0) {
		write(2, line, (size_t)len);
	}
}

int main(int argc, char **argv) {
	const char *addr = DEFAULT_ADDR;
	const char *port = DEFAULT_PORT;
	char line[96], *bb_argv[NC_ARGC + 2];
	int len, fd, rc;

	if (argc > 1 && is_dotted_quad(argv[1])) {
		addr = argv[1];
		if (argc > 2 && is_port(argv[2])) {
			port = argv[2];
		}
	}

	/* 标准输入换为 ramfs 上的文件: nc 的发送方向读自标准输入。 */
	close(0);
	fd = open(MARKER_PATH, O_CREAT | O_RDWR, 0600);
	if (fd != 0) {
		report_call("open " MARKER_PATH, fd);
		return 1;
	}
	if (write(0, MARKER_TEXT, sizeof(MARKER_TEXT) - 1)
		!= (ssize_t)(sizeof(MARKER_TEXT) - 1)) {
		say(2, "nc_udp: write " MARKER_PATH " failed\n");
		return 1;
	}
	if (lseek(0, 0, SEEK_SET) != 0) {
		say(2, "nc_udp: lseek " MARKER_PATH " failed\n");
		return 1;
	}
	// clang-format off
	len = snprintf(
		line, sizeof(line),
        "nc_udp: stdin=%s peer=%s:%s\n",
        MARKER_PATH, addr, port
    );
	// clang-format on
	if (len > 0) {
		write(1, line, (size_t)len);
	}

	bb_argv[0] = "busybox";
	bb_argv[1] = "nc";
	bb_argv[2] = "-u";
	bb_argv[3] = "-w";
	bb_argv[4] = "1";
	bb_argv[5] = "-p";
	bb_argv[6] = (char *)port;
	bb_argv[7] = (char *)addr;
	bb_argv[8] = (char *)port;
	bb_argv[9] = NULL;

	rc = bb_main(NC_ARGC + 1, bb_argv);

    // clang-format off
	len = snprintf(
        line, sizeof(line),
        "nc_udp: nc exit=%d\n", rc
    );
    // clang-format on
    if (len > 0) {
		write(1, line, (size_t)len);
	}
	return rc;
}

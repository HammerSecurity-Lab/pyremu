/* host_util.c - 评测套件宿主侧的公共工具实现. */

#define _GNU_SOURCE

#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "host_util.h"

long host_ioctl(
	int fd,
	unsigned long req,
	void *arg
) {
	return syscall(SYS_ioctl, fd, req, arg);
}

uint8_t *host_read_file(
	const char *path,
	size_t *out_sz
) {
	FILE *fp = fopen(path, "rb");
	if (!fp) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return NULL;
	}
	fseek(fp, 0, SEEK_END);
	long sz = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	if (sz <= 0) {
		fclose(fp);
		return NULL;
	}
	uint8_t *buf = malloc((size_t)sz);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
		free(buf);
		fclose(fp);
		return NULL;
	}
	fclose(fp);
	*out_sz = (size_t)sz;
	return buf;
}

/* 取本进程可运行的 hart 集合, 返回个数, 编号写入 harts[]; 失败返回 -1. */
int host_online_harts(
	int *harts,
	int max
) {
	cpu_set_t set;

	if (sched_getaffinity(0, sizeof(set), &set) != 0) {
		return -1;
	}
	int count = 0;
	for (int cpu = 0; cpu < CPU_SETSIZE && count < max; cpu++) {
		if (CPU_ISSET(cpu, &set)) {
			harts[count++] = cpu;
		}
	}
	return count;
}

/* 把本进程绑定在一个 hart 上, 成功返回 0. */
int host_pin_to_hart(int hart) {
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(hart, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

int host_pin_and_settle(int hart) {
	if (host_pin_to_hart(hart) != 0) {
		return -2;
	}
	for (int i = 0; i < 1000; i++) {
		int cpu = sched_getcpu();
		if (cpu == hart || cpu < 0) {
			return cpu;
		}
		sched_yield();
		usleep(1000);
	}
	return sched_getcpu();
}

/* 检查结果行的颜色只在标准输出是终端且未设置 NO_COLOR 时启用, 与 regress.sh
   的判定一致. */
static const char *report_color(int ok) {
	const char *no_color = getenv("NO_COLOR");

	if (!isatty(STDOUT_FILENO) || (no_color != NULL && no_color[0] != '\0')) {
		return "";
	}
	return ok ? "\033[32m" : "\033[31m";
}

void host_report(
	const char *name,
	int ok
) {
	const char *color = report_color(ok);
	const char *reset = color[0] != '\0' ? "\033[0m" : "";

	printf(
		"%s>> regress-check %s: %s%s\n", color, name, ok ? "PASS" : "FAIL", reset
	);
}

_Noreturn void host_die(
	const char *prog,
	const char *msg
) {
	fprintf(stderr, "%s: %s (errno=%d)\n", prog, msg, errno);
	exit(EXIT_FAILURE);
}

const char *host_errno_text(
	int err,
	char *buf,
	size_t size
) {
	if (err < 0) {
		snprintf(buf, size, "not run");
	} else if (err == 0) {
		snprintf(buf, size, "ok");
	} else {
		snprintf(buf, size, "%d (%s)", err, strerror(err));
	}
	return buf;
}

void host_split_tag(
	char *spec,
	char **tag
) {
	char *at = strrchr(spec, '@');

	if (at) {
		*at	 = '\0';
		*tag = at + 1;
	} else {
		*tag = NULL;
	}
}

static const struct host_arg_spec *find_arg_spec(
	const struct host_arg_spec *specs,
	size_t spec_count,
	const char *name
) {
	for (size_t i = 0; i < spec_count; i++) {
		if (strcmp(specs[i].name, name) == 0) {
			return &specs[i];
		}
	}
	return NULL;
}

int host_parse_args(
	int argc,
	char **argv,
	const struct host_arg_spec *specs,
	size_t spec_count
) {
	int argi = 1;

	while (argi < argc) {
		const struct host_arg_spec *spec;

		if (strcmp(argv[argi], "--") == 0) {
			return argi + 1;
		}
		if (argv[argi][0] != '-' || argv[argi][1] == '\0') {
			return argi;
		}
		spec = find_arg_spec(specs, spec_count, argv[argi]);
		if (spec == NULL) {
			fprintf(stderr, "unknown option: %s\n", argv[argi]);
			return -1;
		}
		if (spec->type == HOST_ARG_FLAG) {
			*(int *)spec->target = 1;
			argi++;
			continue;
		}
		if (argi + 1 >= argc) {
			fprintf(stderr, "option %s requires a value\n", spec->name);
			return -1;
		}
		if (spec->type == HOST_ARG_STRING) {
			*(const char **)spec->target = argv[argi + 1];
			argi += 2;
			continue;
		}
		char *end = NULL;
		long value;
		errno = 0;
		value = strtol(argv[argi + 1], &end, 10);
		if (end == argv[argi + 1] ||
			*end != '\0' ||
			errno != 0 ||
			value < INT_MIN ||
			value > INT_MAX) {
			fprintf(
				stderr, "option %s: invalid integer '%s'\n", spec->name,
				argv[argi + 1]
			);
			return -1;
		}
		*(int *)spec->target = (int)value;
		argi += 2;
	}
	return argi;
}

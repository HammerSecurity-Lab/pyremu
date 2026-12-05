/* host_util.h - 评测套件宿主侧的公共工具.
 *
 * 设备 ioctl 的调用包装, 载荷文件读取, hart 绑定, 选项解析与检查结果打印.
 * 实现位于 host_util.c, 各宿主程序以 -I../common 找到本头文件.
 */
#ifndef HOST_UTIL_H
#define HOST_UTIL_H

#include <stddef.h>
#include <stdint.h>

/* 宿主测试程序可绑定的 hart 数量上限. */
#define HOST_MAX_HARTS 64

/* 以 syscall 直接调用 ioctl, 返回值保持原始语义: 失败时为 -errno. */
long host_ioctl(
	int fd,
	unsigned long req,
	void *arg
);

/* 读取整个文件到新分配的缓冲区, 成功时返回缓冲区并把字节数写入 out_size. */
uint8_t *host_read_file(
	const char *path,
	size_t *out_size
);

/* 取本进程可运行的 hart 集合, 返回个数, 编号写入 harts[]; 失败返回 -1. */
int host_online_harts(
	int *harts,
	int max
);

/* 把本进程绑定到 hart 上, 成功返回 0. */
int host_pin_to_hart(int hart);

/* 绑定本进程并等到它确实运行在目标 hart 上, 返回实测 hart. */
int host_pin_and_settle(int hart);

/* 打印一条检查结果: >> regress-check <name>: PASS|FAIL. */
void host_report(
	const char *name,
	int ok
);

/* 报告致命错误并退出: "<prog>: <msg> (errno=<errno>)". */
_Noreturn void host_die(
	const char *prog,
	const char *msg
);

/* 把错误码写成可读文本: 负数为 "not run", 0 为 "ok", 其余为 "<errno> (<text>)". */
const char *host_errno_text(
	int err,
	char *buf,
	size_t size
);

/* 在最后一个 '@' 处把 spec 截成两段; 没有 '@' 时 tag 置 NULL. */
void host_split_tag(
	char *spec,
	char **tag
);

/* 选项的取值类型. */
enum host_arg_type {
	/* 不带取值; 出现时把 int 目标置 1. */
	HOST_ARG_FLAG,
	/* 取下一个参数作为十进制整数, 写入 int 目标. */
	HOST_ARG_INT,
	/* 取下一个参数作为字符串, 写入 const char * 目标. */
	HOST_ARG_STRING,
};

/* 一条选项声明: 名称、取值类型与写入目标. */
struct host_arg_spec {
	const char *name;
	enum host_arg_type type;
	void *target;
};

/* 解析 argv 开头的选项, 返回第一个位置参数的索引.
 *
 * 选项须写在位置参数之前; "--" 之后的内容全部按位置参数处理.
 * 未知选项或取值非法时打印原因并返回 -1. */
int host_parse_args(
	int argc,
	char **argv,
	const struct host_arg_spec *specs,
	size_t spec_count
);

#endif /* HOST_UTIL_H */

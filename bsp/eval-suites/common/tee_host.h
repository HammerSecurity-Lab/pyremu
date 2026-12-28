/* tee_host.h - 飞地设备 ioctl 的公共包装.
 *
 * 成功返回值取决于调用: create/shutdown/suspend/get_available_mem/get_enclave_id
 * 返回 0; enter/resume 返回飞地交还宿主时的运行状态枚举, 退出码写入入参结构的
 * exit_code 字段. 失败一律返回 -errno, 与 host_ioctl 的语义一致.
 */
#ifndef TEE_HOST_H
#define TEE_HOST_H

#include <stdint.h>

#include "enclave_abi.h"

long host_tee_create(
	int fd,
	struct tee_create_args *args
);

long host_tee_enter(
	int fd,
	struct tee_run_args *args
);

long host_tee_resume(
	int fd,
	struct tee_run_args *args
);

long host_tee_shutdown(
	int fd,
	uint64_t enclave_id,
	uint64_t token
);

long host_tee_suspend(
	int fd,
	uint64_t enclave_id,
	uint64_t token
);

long host_tee_get_mem(
	int fd,
	struct tee_mem_info *info
);

long host_tee_get_id(
	int fd,
	uint64_t *id
);

/* 把 enum tee_run_state 的取值写成可读名称. */
const char *host_run_state_name(long state);

#endif /* TEE_HOST_H */

/* tee_host.c - 飞地设备 ioctl 的公共包装实现. */

#include <errno.h>

#include "host_util.h"
#include "tee_host.h"

long host_tee_create(
	int fd,
	struct tee_create_args *args
) {
	return host_ioctl(fd, TEE_IOC_CREATE, args) < 0 ? -errno : 0;
}

long host_tee_enter(
	int fd,
	const struct tee_enclave_run_args *args
) {
	long rc = host_ioctl(fd, TEE_IOC_ENTER, (void *)(uintptr_t)args);

	return rc < 0 ? -errno : rc;
}

long host_tee_resume(
	int fd,
	const struct tee_enclave_run_args *args
) {
	long rc = host_ioctl(fd, TEE_IOC_RESUME, (void *)(uintptr_t)args);

	return rc < 0 ? -errno : rc;
}

long host_tee_shutdown(
	int fd,
	uint64_t enclave_id,
	uint64_t token
) {
	struct tee_enclave_token_args args = {
		.enclave_id = enclave_id,
		.token		= token,
	};

	return host_ioctl(fd, TEE_IOC_SHUTDOWN, &args) < 0 ? -errno : 0;
}

long host_tee_suspend(
	int fd,
	uint64_t enclave_id,
	uint64_t token
) {
	struct tee_enclave_token_args args = {
		.enclave_id = enclave_id,
		.token		= token,
	};

	return host_ioctl(fd, TEE_IOC_SUSPEND, &args) < 0 ? -errno : 0;
}

long host_tee_get_mem(
	int fd,
	struct tee_mem_info *info
) {
	return host_ioctl(fd, TEE_IOC_GET_MEM, info) < 0 ? -errno : 0;
}

long host_tee_get_id(
	int fd,
	uint64_t *id
) {
	return host_ioctl(fd, TEE_IOC_GET_ID, id) < 0 ? -errno : 0;
}

const char *host_run_state_name(long state) {
	switch (state) {
	case TEE_RUN_SUSPENDED:
		return "suspended (resumable)";
	case TEE_RUN_EXITED:
		return "self-exited, code 0";
	case TEE_RUN_EXITED_ERR:
		return "self-exited, code non-zero";
	case TEE_RUN_ABORTED:
		return "aborted";
	case TEE_RUN_HOST_KILL:
		return "killed by host";
	case TEE_RUN_TIMEOUT:
		return "timeout";
	default:
		return "unknown state";
	}
}

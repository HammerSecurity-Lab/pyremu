/*
    ioctl.c — /dev/tee_enclave 的 ioctl 分发

    本驱动的 ENTER、RESUME 与 AS_ONE_ENTER ioctl 直接以运行状态枚举作为返回值:
      rc >= 0 表示控制已交还 host, rc 即枚举值; 退出码写入入参结构的 exit_code;
      rc < 0 为调用期失败 (errno), 载荷未被转入运行.
      其余 ioctl (CREATE/SUSPEND/SHUTDOWN) 保持 rc < 0 为错误否则 0 的既有语义.

    各命令的实现分置于 ioctl/ 下的同名文件, 本文件只保留分发表.

    SPDX-License-Identifier: MIT
*/

#include <linux/fs.h>

#include "drv_internal.h"
#include "enclave_abi.h"
#include "ioctl/ioctl_ops.h"

long tee_ioctl(
	struct file *filp,
	unsigned int cmd,
	unsigned long arg
) {
	(void)filp;

	switch (cmd) {
	case TEE_IOC_CREATE:
		return tee_ioctl_create(arg);
	case TEE_IOC_ENTER:
		return tee_ioctl_enter(arg);
	case TEE_IOC_GET_ENCLAVE_ID:
		return tee_ioctl_get_enclave_id(arg);
	case TEE_IOC_GET_AVAILABLE_MEM:
		return tee_ioctl_get_available_mem(arg);
	case TEE_IOC_GET_CAPACITY:
		return tee_ioctl_get_capacity(arg);
	case TEE_IOC_AS_ONE_BEGIN:
		return tee_ioctl_as_one_begin(arg);
	case TEE_IOC_AS_ONE_ADD:
		return tee_ioctl_as_one_add(arg);
	case TEE_IOC_AS_ONE_QUERY:
		return tee_ioctl_as_one_query(arg);
	case TEE_IOC_AS_ONE_ENTER:
		return tee_ioctl_as_one_enter(arg);
	case TEE_IOC_ENCLAVE_RUN:
		return tee_ioctl_enclave_run(arg);
	case TEE_IOC_BATCH_BEGIN:
		return tee_ioctl_batch_begin(arg);
	case TEE_IOC_BATCH_ADD:
		return tee_ioctl_batch_add(arg);
	case TEE_IOC_BATCH_COMMIT:
		return tee_ioctl_batch_commit(arg);
	case TEE_IOC_BATCH_ITEM:
		return tee_ioctl_batch_item(arg);
	case TEE_IOC_BATCH_WAIT:
		return tee_ioctl_batch_wait(arg);
	case TEE_IOC_BATCH_RESULT:
		return tee_ioctl_batch_result(arg);
	case TEE_IOC_BATCH_RELEASE:
		return tee_ioctl_batch_release(arg);
	case TEE_IOC_GET_SHARED_CODE:
		return tee_ioctl_get_shared_code(arg);
	case TEE_IOC_SUSPEND:
		return tee_ioctl_suspend(arg);
	case TEE_IOC_RESUME:
		return tee_ioctl_resume(arg);
	case TEE_IOC_SHUTDOWN:
		return tee_ioctl_shutdown(arg);
	case TEE_IOC_REQUEST_SHUTDOWN:
		return tee_ioctl_request_shutdown(arg);
	case TEE_IOC_MODULE_REQ:
		return tee_ioctl_module_req(arg);
	case TEE_IOC_MODULE_SIZE:
		return tee_ioctl_module_size(arg);
	case TEE_IOC_MODULE_IMG:
		return tee_ioctl_module_img(arg);
	default:
		return -ENOTTY;
	}
}

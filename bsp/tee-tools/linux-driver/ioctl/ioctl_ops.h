/*
    ioctl_ops.h — ioctl 各命令的实现入口

    只在本目录内使用.

    SPDX-License-Identifier: MIT
*/

#ifndef TEE_ENCLAVE_IOCTL_OPS_H
#define TEE_ENCLAVE_IOCTL_OPS_H

/* TEE_IOC_CREATE */
long tee_ioctl_create(unsigned long arg);

/* TEE_IOC_ENTER */
long tee_ioctl_enter(unsigned long arg);

/* TEE_IOC_GET_ENCLAVE_ID */
long tee_ioctl_get_enclave_id(unsigned long arg);

/* TEE_IOC_GET_AVAILABLE_MEM */
long tee_ioctl_get_available_mem(unsigned long arg);

/* TEE_IOC_GET_CAPACITY */
long tee_ioctl_get_capacity(unsigned long arg);

/* TEE_IOC_AS_ONE_BEGIN */
long tee_ioctl_as_one_begin(unsigned long arg);

/* TEE_IOC_AS_ONE_ADD */
long tee_ioctl_as_one_add(unsigned long arg);

/* TEE_IOC_AS_ONE_QUERY */
long tee_ioctl_as_one_query(unsigned long arg);

/* TEE_IOC_AS_ONE_ENTER */
long tee_ioctl_as_one_enter(unsigned long arg);

/* TEE_IOC_GET_SHARED_CODE */
long tee_ioctl_get_shared_code(unsigned long arg);

/* TEE_IOC_SUSPEND */
long tee_ioctl_suspend(unsigned long arg);

/* TEE_IOC_RESUME */
long tee_ioctl_resume(unsigned long arg);

/* TEE_IOC_SHUTDOWN */
long tee_ioctl_shutdown(unsigned long arg);

/* TEE_IOC_ENCLAVE_RUN */
long tee_ioctl_enclave_run(unsigned long arg);

/* TEE_IOC_BATCH_BEGIN */
long tee_ioctl_batch_begin(unsigned long arg);

/* TEE_IOC_BATCH_ADD */
long tee_ioctl_batch_add(unsigned long arg);

/* TEE_IOC_BATCH_COMMIT */
long tee_ioctl_batch_commit(unsigned long arg);

/* TEE_IOC_BATCH_ITEM */
long tee_ioctl_batch_item(unsigned long arg);

/* TEE_IOC_BATCH_WAIT */
long tee_ioctl_batch_wait(unsigned long arg);

/* TEE_IOC_BATCH_RESULT */
long tee_ioctl_batch_result(unsigned long arg);

/* TEE_IOC_BATCH_RELEASE */
long tee_ioctl_batch_release(unsigned long arg);

/* TEE_IOC_REQUEST_SHUTDOWN */
long tee_ioctl_request_shutdown(unsigned long arg);

/* TEE_IOC_MODULE_REQ */
long tee_ioctl_module_req(unsigned long arg);

/* TEE_IOC_MODULE_SIZE */
long tee_ioctl_module_size(unsigned long arg);

/* TEE_IOC_MODULE_IMG */
long tee_ioctl_module_img(unsigned long arg);

#endif /* TEE_ENCLAVE_IOCTL_OPS_H */

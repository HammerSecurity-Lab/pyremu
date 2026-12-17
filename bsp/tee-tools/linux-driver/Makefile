# SPDX-License-Identifier: MIT
# tee_enclave_drv Kbuild Makefile
#
# 外部模块编译: 工具链必须与编译内核树所用完全一致,
# 否则 ABI 不匹配会导致 insmod 时符号解析失败或运行时崩溃.
#
# 当前内核树编译命令可参考 bsp/build-linux.sh, 默认 gcc:
#   make HOSTCC=gcc ARCH=riscv CROSS_COMPILE=riscv64-linux-gnu- -j8

obj-m := tee_enclave_drv.o

# 子目录中的源文件按模块根目录解析公共头文件.
ccflags-y += -I$(src)
tee_enclave_drv-y := drv_main.o ioctl.o ecall_aux.o
# ioctl 各命令的实现, 分发表留在 ioctl.c.
tee_enclave_drv-y += ioctl/create.o ioctl/enter.o ioctl/suspend.o ioctl/resume.o
tee_enclave_drv-y += ioctl/shutdown.o ioctl/request_shutdown.o
tee_enclave_drv-y += ioctl/get_enclave_id.o ioctl/get_available_mem.o
tee_enclave_drv-y += ioctl/get_capacity.o ioctl/get_shared_code.o
tee_enclave_drv-y += ioctl/as_one_begin.o ioctl/as_one_add.o
tee_enclave_drv-y += ioctl/as_one_query.o ioctl/as_one_enter.o
tee_enclave_drv-y += ioctl/run.o
tee_enclave_drv-y += ioctl/batch_begin.o ioctl/batch_add.o ioctl/batch_commit.o
tee_enclave_drv-y += ioctl/batch_item.o ioctl/batch_wait.o ioctl/batch_result.o
tee_enclave_drv-y += ioctl/batch_release.o
tee_enclave_drv-y += ioctl/module_req.o ioctl/module_size.o ioctl/module_img.o

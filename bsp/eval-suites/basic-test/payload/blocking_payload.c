/* blocking_payload.c - 批成员的宿主可见让出回归载荷
 *
 * 在一个不会被唤醒的 futex 上等待, 运行时的线程调度因此转入空闲让出. 批成员没有
 * 宿主为它恢复, 固件须把整批标记为失败并终止本成员, 而不是让整批永远等待.
 *
 * 编译: make blocking_payload
 *
 * SPDX-License-Identifier: MIT
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

/* 映像内的 musl 头文件不含内核头文件, 本文件只用到 FUTEX_WAIT 一个操作码. */
#ifndef FUTEX_WAIT
#define FUTEX_WAIT 0
#endif
#ifndef SYS_futex
#define SYS_futex __NR_futex
#endif

int main(void) {
	static int word;
	printf("[blocking-payload] wait\n");
	syscall(SYS_futex, &word, FUTEX_WAIT, 0, 0, 0, 0);
	printf("[blocking-payload] woken\n");
	return 0;
}

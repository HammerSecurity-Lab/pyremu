/* multi_payload.c - 多载荷飞地的并发演示载荷
 *
 * 以 argv[1] 作为本实例的标号, 打印开始与结束, 其间做有限次数的整数运算.
 * 同一映像被交付多份时, 各份在自己的地址空间中并发运行, 输出按调度交错.
 *
 * 编译: make multi_payload
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdio.h>

/* 运算轮数: 使两份实例的运行时间足以被调度器切成多个时间片. */
#define ROUNDS 2000000UL

int main(
	int argc,
	char **argv
) {
	const char *tag	  = (argc > 1 && argv[1]) ? argv[1] : "-";
	unsigned long acc = 0;

	printf("[multi-payload] %s start\n", tag);
	for (unsigned long i = 0; i < ROUNDS; i++) {
		acc += i ^ (i >> 3);
	}
	printf("[multi-payload] %s done acc=%lu\n", tag, acc);
	return 0;
}

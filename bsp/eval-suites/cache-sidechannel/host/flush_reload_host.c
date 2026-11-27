/* flush_reload_host.c - 宿主环境下的跨进程 Flush+Reload 载荷
 *
 * 父进程与子进程共享同一个文件映射. 平台未实现 Zicbom, 故以逐出代替 flush:
 * 父进程用逐出集填满目标行所在组的全部路, 通知子进程访问目标行, 再计时重读.
 * 对照 "逐出后不访问" 与 "逐出后由子进程访问" 两种情况的中位周期数.
 *
 * 组索引取自虚拟地址, 要求映射的虚拟地址与物理地址在组索引位上一致; 2 MiB
 * 对齐的映射满足该要求, 4 KiB 映射在真实硬件上需要用大页或逐出集发现.
 *
 * 编译: 见 Makefile (Linux glibc 交叉编译)
 * SPDX-License-Identifier: MIT
 */

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "cache_poc.h"

#define TARGET_SIZE 4096UL
#define ROUNDS		32
#define CMD_INDEX	0
#define ACK_INDEX	1

/* 等待共享槽位离开 value. 父进程异常退出后本进程被重新托付给 init, 此时退出,
 * 避免留下空转的子进程. */
static void wait_not(
	volatile uint32_t *slot,
	uint32_t value
) {
	uint32_t spin = 0;
	while (*slot == value) {
		if ((++spin & 0x00ffffffu) == 0 && getppid() == 1) {
			_exit(0);
		}
	}
}

int main(void) {
	struct poc_geometry g;
	poc_geometry_init(&g, 64, 4, 1024);

	char tmpl[] = "/tmp/poc-fr-XXXXXX";
	int fd		= mkstemp(tmpl);
	if (fd < 0) {
		puts("[flush-reload-host] mkstemp failed");
		return 1;
	}
	unlink(tmpl);
	if (ftruncate(fd, (off_t)TARGET_SIZE) != 0) {
		puts("[flush-reload-host] ftruncate failed");
		close(fd);
		return 1;
	}
	volatile uint8_t *target =
		mmap(NULL, TARGET_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	volatile uint32_t *sync = mmap(
		NULL, TARGET_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0
	);
	volatile uint8_t *evict = mmap(
		NULL, g.buf_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
	);
	if (target == MAP_FAILED || sync == MAP_FAILED || evict == MAP_FAILED) {
		puts("[flush-reload-host] mmap failed");
		close(fd);
		return 1;
	}
	memset((void *)target, 0, TARGET_SIZE);
	memset((void *)sync, 0, TARGET_SIZE);
	memset((void *)evict, 0, g.buf_size);

	uint32_t set = (uint32_t)(((uintptr_t)target >> 6) & (g.sets - 1));

	pid_t child = fork();
	if (child < 0) {
		puts("[flush-reload-host] fork failed");
		close(fd);
		return 1;
	}
	if (child == 0) {
		/* 父进程先于子进程退出时由内核终止子进程, 不留下空转进程. */
		prctl(PR_SET_PDEATHSIG, SIGKILL);
		if (getppid() == 1) {
			_exit(0);
		}
		for (;;) {
			wait_not(&sync[CMD_INDEX], 0);
			if (sync[CMD_INDEX] == 2) {
				break;
			}
			poc_touch(target);
			sync[ACK_INDEX] = 1;
			/* 等父进程撤销本轮命令, 并回应已看到撤销, 下一轮才不会
			 * 与本次的等待重叠. */
			wait_not(&sync[CMD_INDEX], 1);
			sync[ACK_INDEX] = 2;
		}
		_exit(0);
	}

	uint64_t miss_samples[ROUNDS];
	uint64_t hit_samples[ROUNDS];

	/* 逐出后不访问: 子进程保持等待. */
	for (int i = 0; i < ROUNDS; i++) {
		poc_evict_set(evict, &g, set);
		miss_samples[i] = poc_reload_time(target);
	}

	/* 逐出后由子进程访问一次, 再计时重读. */
	for (int i = 0; i < ROUNDS; i++) {
		poc_evict_set(evict, &g, set);
		sync[ACK_INDEX] = 0;
		sync[CMD_INDEX] = 1;
		while (sync[ACK_INDEX] == 0) {
		}
		hit_samples[i]	= poc_reload_time(target);
		sync[CMD_INDEX] = 0;
		/* 等子进程确认已看到撤销, 再发下一轮命令. */
		while (sync[ACK_INDEX] != 2) {
		}
	}

	uint64_t miss = poc_median(miss_samples, ROUNDS);
	uint64_t hit  = poc_median(hit_samples, ROUNDS);

	sync[CMD_INDEX] = 2;
	waitpid(child, NULL, 0);

	printf(
		"[flush-reload-host] target: va=%p set=%u no_victim_median=%lu "
		"victim_median=%lu\n",
		(void *)target, (unsigned)set, (unsigned long)miss, (unsigned long)hit
	);
	if (hit >= miss) {
		printf(
			"[flush-reload-host] no observable timing difference: the "
			"emulator counts cycles by instructions, so cache hits and "
			"misses cost the same\n"
		);
	} else {
		printf(
			"[flush-reload-host] victim access is distinguishable from "
			"no access\n"
		);
	}

	munmap((void *)target, TARGET_SIZE);
	munmap((void *)sync, TARGET_SIZE);
	munmap((void *)evict, g.buf_size);
	close(fd);
	return 0;
}

/* flush_reload_payload.c - 飞地内 Flush+Reload 载荷
 *
 * 目标行位于本飞地的页内. 平台未实现 Zicbom, 故以逐出代替 flush: 用逐出集
 * 填满目标行所在组的全部路, 再计时重读目标行.
 *
 * 飞地当前没有与宿主或其它飞地共享的映射, 本载荷只做本地自测: 对照 "访问后
 * 重读" 与 "逐出后重读" 的周期数, 确认本平台能否区分命中与未命中. 取得共享
 * 映射之后, 把目标行换成该映射即可做跨域探测.
 *
 * 组索引取自虚拟地址, 要求映射的虚拟地址与物理地址在组索引位上一致; 2 MiB
 * 对齐的映射满足该要求, 4 KiB 映射在真实硬件上需要用大页或逐出集发现.
 *
 * 编译: 见 Makefile (musl 飞地编译链)
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "cache_poc.h"

#define TARGET_VA	0x32000000UL
#define EVICT_VA	0x31000000UL
#define TARGET_SIZE 4096UL

int main(void) {
	struct poc_geometry g;
	poc_geometry_init(&g, 64, 4, 1024);

	volatile uint8_t *target = mmap(
		(void *)TARGET_VA, TARGET_SIZE, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0
	);
	volatile uint8_t *evict = mmap(
		(void *)EVICT_VA, g.buf_size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0
	);
	if (target == MAP_FAILED || evict == MAP_FAILED) {
		puts("[flush-reload] mmap failed");
		return 1;
	}
	memset((void *)target, 0, TARGET_SIZE);
	memset((void *)evict, 0, g.buf_size);

	uint32_t set = (uint32_t)(((uintptr_t)target >> 6) & (g.sets - 1));

	enum { ROUNDS = 32 };
	uint64_t hit_samples[ROUNDS];
	uint64_t miss_samples[ROUNDS];

	for (int i = 0; i < ROUNDS; i++) {
		poc_touch(target);
		hit_samples[i] = poc_reload_time(target);
	}
	for (int i = 0; i < ROUNDS; i++) {
		poc_evict_set(evict, &g, set);
		miss_samples[i] = poc_reload_time(target);
	}

	uint64_t hit	   = poc_median(hit_samples, ROUNDS);
	uint64_t miss	   = poc_median(miss_samples, ROUNDS);
	uint64_t threshold = (hit + miss) / 2;
	if (threshold <= hit) {
		threshold = hit + 1;
	}

	printf(
		"[flush-reload] target: va=%p set=%u hit_median=%lu "
		"miss_median=%lu threshold=%lu\n",
		(void *)target, (unsigned)set, (unsigned long)hit, (unsigned long)miss,
		(unsigned long)threshold
	);
	puts(
		"[flush-reload] shared mapping: none, local self-test only "
		"(cross-domain probe needs a page mapped in both domains)"
	);
	if (miss <= hit) {
		puts(
			"[flush-reload] no observable timing difference: the emulator "
			"counts cycles by instructions, so cache hits and misses cost "
			"the same"
		);
	} else {
		puts("[flush-reload] hit and miss are distinguishable");
	}

	munmap((void *)target, TARGET_SIZE);
	munmap((void *)evict, g.buf_size);
	return 0;
}

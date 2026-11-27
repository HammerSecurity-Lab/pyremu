/* prime_probe_payload.c - 飞地内 Prime+Probe 载荷
 *
 * 在自己的地址空间内按 L2 几何建立探测缓冲区: prime 阶段填满全部组,
 * 目标访问阶段用逐出集触碰每 7 个组中的一组, 模拟被观测飞地的访问,
 * probe 阶段逐组计时重读并统计每组被逐出的路数.
 *
 * 缓冲区尺寸与组索引由运行时按几何计算, 不把 256 KiB 与 4 路写死.
 *
 * 编译: 见 Makefile (musl 飞地编译链)
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "cache_poc.h"

#define PROBE_VA	  0x30000000UL
#define EVICT_VA	  0x31000000UL
#define TARGET_STRIDE 7

int main(void) {
	struct poc_geometry g;
	poc_geometry_init(&g, 64, 4, 1024);

	volatile uint8_t *probe = mmap(
		(void *)PROBE_VA, g.buf_size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0
	);
	volatile uint8_t *evict = mmap(
		(void *)EVICT_VA, g.buf_size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0
	);
	if (probe == MAP_FAILED || evict == MAP_FAILED) {
		puts("[prime-probe] mmap failed");
		return 1;
	}
	memset((void *)probe, 0, g.buf_size);
	memset((void *)evict, 0, g.buf_size);

	struct poc_stats st;
	poc_calibrate(probe, evict, &g, &st);
	poc_report_stats("prime-probe", &g, &st);
	if (!st.is_distinguishable) {
		/* 判定阈值来自命中样本, 噪声样本仍会超过它; 计时不可区分时不做
		 * 探测, 避免把噪声报告成命中组. */
		puts(
			"[prime-probe] result: no observable difference; skip probe on "
			"this platform"
		);
		munmap((void *)probe, g.buf_size);
		munmap((void *)evict, g.buf_size);
		return 0;
	}

	poc_prime(probe, &g);

	/* 目标访问: 只触碰每 TARGET_STRIDE 个组中的一组. */
	uint32_t expected = 0;
	for (uint32_t s = 0; s < g.sets; s += TARGET_STRIDE) {
		poc_evict_set(evict, &g, s);
		expected++;
	}

	uint32_t hits[POC_MAX_SETS];
	memset(hits, 0, sizeof(hits));
	uint32_t hit_sets = poc_probe(probe, &g, st.threshold, hits, g.sets);

	uint32_t matched = 0;
	for (uint32_t s = 0; s < g.sets; s += TARGET_STRIDE) {
		if (hits[s] != 0) {
			matched++;
		}
	}

	printf(
		"[prime-probe] expected_sets=%u observed_hit_sets=%u matched=%u\n", expected,
		hit_sets, matched
	);
	if (!st.is_distinguishable) {
		puts(
			"[prime-probe] result: no observable difference; the payload "
			"cannot confirm the access pattern on this platform"
		);
	} else if (matched == expected) {
		puts("[prime-probe] result: access pattern recovered");
	} else {
		puts("[prime-probe] result: partial recovery");
	}

	munmap((void *)probe, g.buf_size);
	munmap((void *)evict, g.buf_size);
	return 0;
}

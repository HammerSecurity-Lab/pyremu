/* prime_probe_host.c - 宿主环境下的 Prime+Probe 载荷
 *
 * 与飞地版本的流程相同, 缓冲区由 mmap 分配, 不占用固定虚拟地址. 用于在
 * 非可信环境内验证载荷本身, 并作为跨域探测的对照.
 *
 * 编译: 见 Makefile (Linux glibc 交叉编译)
 * SPDX-License-Identifier: MIT
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#include "cache_poc.h"

#define TARGET_STRIDE 7

int main(void) {
	struct poc_geometry g;
	poc_geometry_init(&g, 64, 4, 1024);

	volatile uint8_t *probe = mmap(
		NULL, g.buf_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
	);
	volatile uint8_t *evict = mmap(
		NULL, g.buf_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
	);
	if (probe == MAP_FAILED || evict == MAP_FAILED) {
		puts("[prime-probe-host] mmap failed");
		return 1;
	}
	memset((void *)probe, 0, g.buf_size);
	memset((void *)evict, 0, g.buf_size);

	struct poc_stats st;
	poc_calibrate(probe, evict, &g, &st);
	poc_report_stats("prime-probe-host", &g, &st);
	if (!st.is_distinguishable) {
		/* 判定阈值来自命中样本, 噪声样本仍会超过它; 计时不可区分时不做
		 * 探测, 避免把噪声报告成命中组. */
		puts(
			"[prime-probe-host] result: no observable difference; skip probe "
			"on this platform\n"
		);
		munmap((void *)probe, g.buf_size);
		munmap((void *)evict, g.buf_size);
		return 0;
	}

	poc_prime(probe, &g);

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
		"[prime-probe-host] expected_sets=%u observed_hit_sets=%u "
		"matched=%u\n",
		expected, hit_sets, matched
	);
	if (!st.is_distinguishable) {
		puts(
			"[prime-probe-host] result: no observable difference; the "
			"payload cannot confirm the access pattern on this platform"
		);
	} else if (matched == expected) {
		puts("[prime-probe-host] result: access pattern recovered");
	} else {
		puts("[prime-probe-host] result: partial recovery");
	}

	munmap((void *)probe, g.buf_size);
	munmap((void *)evict, g.buf_size);
	return 0;
}

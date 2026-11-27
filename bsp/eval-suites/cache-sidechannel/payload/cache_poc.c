/* cache_poc.c - 缓存侧信道载荷的公共实现
 *
 * 计时方式: fence 之后读 cycle, 访问目标行, 再读 cycle. 在 pyremu 中 cycle
 * 按本 hart 已执行指令数乘以固定常数换算, 命中与未命中的结果相同, 标定会
 * 报告没有可观测差异.
 *
 * SPDX-License-Identifier: MIT
 */

#include "cache_poc.h"

#include <stdio.h>

void poc_geometry_init(
	struct poc_geometry *g,
	uint32_t line_size,
	uint32_t ways,
	uint32_t sets
) {
	g->line_size = line_size ? line_size : 64;
	g->ways		 = ways ? ways : 4;
	g->sets		 = sets ? sets : 1024;
	if (g->ways > POC_MAX_WAYS) {
		g->ways = POC_MAX_WAYS;
	}
	if (g->sets > POC_MAX_SETS) {
		g->sets = POC_MAX_SETS;
	}
	g->stride	= (size_t)g->sets * g->line_size;
	g->buf_size = g->stride * g->ways;
}

uint64_t poc_reload_time(volatile uint8_t *p) {
	uint64_t t0, t1;
	/* 输出用 & 标记为早期破坏 */
	__asm__ volatile( // %0 在访问前写入，如与%2共用寄存器会覆盖被测试地址
		"fence iorw, iorw\n\t"
		"rdcycle %0\n\t"
		"lb zero, 0(%2)\n\t"
		"rdcycle %1\n\t"
		: "=&r"(t0), "=&r"(t1)
		: "r"(p)
		: "memory"
	);
	return t1 - t0;
}

void poc_touch(volatile uint8_t *p) {
	__asm__ volatile("lb zero, 0(%0)" : : "r"(p) : "memory");
}

volatile uint8_t *poc_line(
	volatile uint8_t *base,
	const struct poc_geometry *g,
	uint32_t set,
	uint32_t way
) {
	return base + (size_t)set * g->line_size + (size_t)way * g->stride;
}

static void sort_u64(
	uint64_t *v,
	size_t n
) {
	for (size_t i = 1; i < n; i++) {
		uint64_t key = v[i];
		size_t j	 = i;
		while (j > 0 && v[j - 1] > key) {
			v[j] = v[j - 1];
			j--;
		}
		v[j] = key;
	}
}

uint64_t poc_median(
	uint64_t *samples,
	size_t n
) {
	if (n == 0) {
		return 0;
	}
	sort_u64(samples, n);
	return samples[n / 2];
}

void poc_evict_set(
	volatile uint8_t *evict,
	const struct poc_geometry *g,
	uint32_t set
) {
	for (uint32_t w = 0; w < g->ways; w++) {
		poc_touch(poc_line(evict, g, set, w));
	}
}

void poc_calibrate(
	volatile uint8_t *probe,
	volatile uint8_t *evict,
	const struct poc_geometry *g,
	struct poc_stats *st
) {
	enum { SAMPLES = 32 };
	uint64_t samples[SAMPLES];

	/* 命中: 先访问再计时重读. */
	for (uint32_t i = 0; i < SAMPLES; i++) {
		volatile uint8_t *p = poc_line(probe, g, i % g->sets, 0);
		poc_touch(p);
		samples[i] = poc_reload_time(p);
	}
	st->hit_median = poc_median(samples, SAMPLES);

	/* 未命中: 先访问, 再用逐出集把同组全部路填满, 再计时重读. */
	for (uint32_t i = 0; i < SAMPLES; i++) {
		uint32_t set		= i % g->sets;
		volatile uint8_t *p = poc_line(probe, g, set, 0);
		poc_touch(p);
		poc_evict_set(evict, g, set);
		samples[i] = poc_reload_time(p);
	}
	st->miss_median = poc_median(samples, SAMPLES);

	/* 噪声也会造成一两个周期的差异, 判定需要的最小差值取命中中位数的
	 * 八分之一与 8 个周期中的较大者. */
	uint64_t margin = st->hit_median / 8;
	if (margin < 8) {
		margin = 8;
	}
	if (st->miss_median > st->hit_median + margin) {
		st->threshold = (st->hit_median + st->miss_median) / 2;
		if (st->threshold <= st->hit_median) {
			st->threshold = st->hit_median + 1;
		}
		st->is_distinguishable = 1;
	} else {
		/* 命中与未命中的周期数没有明显差异: 判定阈值取命中中位数加一,
		 * 使探测不会把普通命中误报为逐出. */
		st->threshold		   = st->hit_median + 1;
		st->is_distinguishable = 0;
	}
}

void poc_prime(
	volatile uint8_t *probe,
	const struct poc_geometry *g
) {
	for (uint32_t s = 0; s < g->sets; s++) {
		for (uint32_t w = 0; w < g->ways; w++) {
			poc_touch(poc_line(probe, g, s, w));
		}
	}
}

uint32_t poc_probe(
	volatile uint8_t *probe,
	const struct poc_geometry *g,
	uint64_t threshold,
	uint32_t *hits,
	uint32_t max_sets
) {
	uint32_t hit_sets = 0;
	uint32_t limit	  = g->sets < max_sets ? g->sets : max_sets;
	for (uint32_t s = 0; s < limit; s++) {
		uint32_t ways_hit = 0;
		for (uint32_t w = 0; w < g->ways; w++) {
			if (poc_reload_time(poc_line(probe, g, s, w)) >= threshold) {
				ways_hit++;
			}
		}
		hits[s] = ways_hit;
		if (ways_hit != 0) {
			hit_sets++;
		}
	}
	return hit_sets;
}

void poc_report_stats(
	const char *tag,
	const struct poc_geometry *g,
	const struct poc_stats *st
) {
	printf(
		"[%s] geometry: line=%u ways=%u sets=%u stride=%zu size=%zu\n", tag,
		(unsigned)g->line_size, (unsigned)g->ways, (unsigned)g->sets, g->stride,
		g->buf_size
	);
	printf(
		"[%s] calibration: hit_median=%lu miss_median=%lu threshold=%lu\n", tag,
		(unsigned long)st->hit_median, (unsigned long)st->miss_median,
		(unsigned long)st->threshold
	);
	if (!st->is_distinguishable) {
		printf(
			"[%s] no observable timing difference: the emulator counts "
			"cycles by instructions, so cache hits and misses cost the same\n",
			tag
		);
	}
}

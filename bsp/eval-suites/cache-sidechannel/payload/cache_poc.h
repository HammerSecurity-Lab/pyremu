/* cache_poc.h - 缓存侧信道载荷的公共接口
 *
 * 计时、组索引、逐出与统计由本文件与 cache_poc.c 提供; 宿主程序与飞地载荷
 * 共用同一套实现, 区别只在缓冲区来自哪里.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef CACHE_POC_H
#define CACHE_POC_H

#include <stddef.h>
#include <stdint.h>

#define POC_MAX_SETS 4096
#define POC_MAX_WAYS 16

/* stride 为同组相邻路之间的地址间隔, buf_size 为覆盖全部组与路
 * 所需的字节数. */
struct poc_geometry {
	uint32_t line_size;
	uint32_t ways;
	uint32_t sets;
	size_t stride;
	size_t buf_size;
};

/* 标定结果. is_distinguishable 为 0 表示命中与未命中的重读周期数没有差异,
 * 此时 threshold 取命中中位数加一, 探测不会报告任何命中组. */
struct poc_stats {
	uint64_t hit_median;
	uint64_t miss_median;
	uint64_t threshold;
	int is_distinguishable;
};

void poc_geometry_init(
	struct poc_geometry *g,
	uint32_t line_size,
	uint32_t ways,
	uint32_t sets
);

/* 计时读一行: 以 fence 分隔读 cycle 与访问, 返回两条读 cycle 之差. */
uint64_t poc_reload_time(volatile uint8_t *p);

/* 访问一行, 不计时. */
void poc_touch(volatile uint8_t *p);

/* 组 set 第 way 路的地址. */
volatile uint8_t *poc_line(
	volatile uint8_t *base,
	const struct poc_geometry *g,
	uint32_t set,
	uint32_t way
);

/* 读取若干样本的中位数; 会就地排序 samples. */
uint64_t poc_median(
	uint64_t *samples,
	size_t n
);

/* 以 probe 与 evict 两个缓冲区标定命中与未命中的重读周期数, 给出判定阈值. */
void poc_calibrate(
	volatile uint8_t *probe,
	volatile uint8_t *evict,
	const struct poc_geometry *g,
	struct poc_stats *st
);

void poc_prime(
	volatile uint8_t *probe,
	const struct poc_geometry *g
);

/* 逐组计时重读, hits[set] 写入该组被逐出的路数; 返回存在命中的组数. */
uint32_t poc_probe(
	volatile uint8_t *probe,
	const struct poc_geometry *g,
	uint64_t threshold,
	uint32_t *hits,
	uint32_t max_sets
);

/* 用 evict 把组 set 的 ways 路全部填满. */
void poc_evict_set(
	volatile uint8_t *evict,
	const struct poc_geometry *g,
	uint32_t set
);

void poc_report_stats(
	const char *tag,
	const struct poc_geometry *g,
	const struct poc_stats *st
);

#endif /* CACHE_POC_H */

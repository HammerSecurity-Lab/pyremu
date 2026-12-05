/*
	https://github.com/nepoche/Flush-Reload/blob/master/newspy.cpp
*/
#include "flush_reload.h"
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PAGE_SIZE 4096
size_t array[5 * 1024];
size_t hit_histogram[80];
size_t miss_histogram[80];

size_t just_reload(void *addr) {
	size_t time = rdtsc();
	maccess(addr);
	size_t delta = rdtsc() - time;
	return delta;
}

size_t flush_then_reload(void *addr) {
	size_t time = rdtsc();
	maccess(addr);
	size_t delta = rdtsc() - time;
	flush(addr);
	return delta;
}

int main(
	int argc,
	char **argv
) {
	memset(array, -1, 5 * 1024 * sizeof(size_t));
	maccess(array + 2 * 1024);
	sched_yield();
	for (int i = 0; i < 1024 * PAGE_SIZE; ++i) {
		size_t d = just_reload(array + 2 * 1024);
		hit_histogram[MIN(79, d / 5)]++;
		sched_yield();
	}
	flush(array + 1024);
	for (int i = 0; i < 1024 * PAGE_SIZE; ++i) {
		size_t d = flush_then_reload(array + 2 * 1024);
		miss_histogram[MIN(79, d / 5)]++;
		sched_yield();
	}
	printf(".\n");
	size_t hit_max	  = 0;
	size_t hit_max_i  = 0;
	size_t miss_min_i = 0;
	for (int i = 0; i < 80; ++i) {
		printf("%3d: %10zu %10zu\n", i * 5, hit_histogram[i], miss_histogram[i]);
		if (hit_max < hit_histogram[i]) {
			hit_max	  = hit_histogram[i];
			hit_max_i = i;
		}
		if (miss_histogram[i] > 3 && miss_min_i == 0) {
			miss_min_i = i;
		}
	}
	if (miss_min_i > hit_max_i + 4) {
		puts("flush-reload: possible");
	} else if (miss_min_i > hit_max_i + 2) {
		puts("flush-reload: probably possible");
	} else if (miss_min_i < hit_max_i + 2) {
		puts("flush-reload: maybe not possible");
	} else {
		puts("flush-reload: impossible");
	}
	size_t min	 = -1UL;
	size_t min_i = 0;
	for (int i = hit_max_i; i < miss_min_i; ++i) {
		if (min > (hit_histogram[i] + miss_histogram[i])) {
			min	  = hit_histogram[i] + miss_histogram[i];
			min_i = i;
		}
	}
	printf("The lower the threshold, the lower the number of false positives.\n");
	printf("Suggested cache hit/miss threshold: %zu\n", min_i * 5);
	return min_i * 5;
}

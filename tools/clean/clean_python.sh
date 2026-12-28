#!/usr/bin/env bash
# 清理 Python 解释器缓存、测试工具缓存与代码生成物.

set -u

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

clean_caches() {
	local dir
	for dir in pyremu tests tools bsp/trig_proto; do
		[ -d "$repo_root/$dir" ] || continue
		find "$repo_root/$dir" -type d \( \
			-name __pycache__ -o \
			-name .pytest_cache -o \
			-name .ruff_cache -o \
			-name .mypy_cache \
		\) -prune -exec rm -rf {} +
	done
}

clean_root_artifacts() {
	rm -rf \
		"$repo_root/.pytest_cache" \
		"$repo_root/.ruff_cache" \
		"$repo_root/.mypy_cache" \
		"$repo_root/htmlcov" \
		"$repo_root/pyremu.egg-info" \
		"$repo_root/analyze-dep/analyze_dep.egg-info"
	rm -f "$repo_root"/.coverage "$repo_root"/.coverage.*
}

clean_generated() {
	rm -f \
		"$repo_root/pyremu/configs_gen.py" \
		"$repo_root/pyremu/lib/cpu/src/configs_gen.rs" \
		"$repo_root/pyremu/lib/ffi_spec.json" \
		"$repo_root/pyremu/lib/defs_gen.py"
}

clean_caches
clean_root_artifacts
clean_generated
echo "done..."

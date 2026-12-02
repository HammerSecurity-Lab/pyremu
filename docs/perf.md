# 模拟器性能现状

本文记录当前模拟器在宿主侧的开销分布与主要瓶颈, 数据由
[tools/perf_profile.py](../tools/perf_profile.py) 在进程内采集. 结果随代码与
宿主负载变化, 更新本文件时同时更新测量日期与构造.

## 测量方法

- `tools/perf_profile.py` 的 `measure(emu, config)` 是上下文管理器: 进入时把
  perf 附加到本进程, 退出时写 `summary.txt` 并打印线程占用、共享对象占用与
  自身占用分布.
- 启动窗口取 Linux 启动到 zsh 的 30 秒, 与
  [ex./demo_profile.py](../ex./demo_profile.py) 相同.
- 空闲窗口先启动到 shell, 再单独测量 10 秒.
- 外部暂停在连续执行中由 `Emulator.notify_processor()` 发起, 测量从请求到
  `run()` 返回的时间.

构建注意: `PYREMU_AIA` 是编译期常量. 构建 AIA 版本必须显式给出
`PYREMU_AIA=1`, 否则 `make build-native` 按 `mk/emu-feats.mk` 的默认值 0
重新生成 legacy 配置.

```bash
# AIA
PYREMU_AIA=1 make __configs-gen build-native
PYTHONPATH=. uv run python ex./demo_profile.py

# legacy
PYREMU_AIA=0 make __configs-gen build-native
```

测量窗口中的进程 CPU 取自 `/proc/self/stat`, 指令数为加速执行引擎累计的
受调试程序指令数.

## 最近数据

2026-11-28, 3 hart, 3 GiB 主存, 单次运行, 启用 IMSIC 的按字摘要之后:

| 场景 | 时长 | 进程 CPU | 平均 hart 占用 | 指令吞吐 |
|------|------|---------|---------------|---------|
| AIA 启动到 shell | 30.7 s | 16.71 s | 54.4% | 9.26M 条/秒, 共 284.2M |
| legacy 启动到 shell | 30.7 s | 16.11 s | 52.5% | 9.15M 条/秒, 共 281.1M |

该窗口不驱动 eie 屏蔽下的持续线路同步, 故与 2026-11-27 的 9.22M 与 9.17M
相比差异在噪声之内; 摘要生效后屏蔽状态下的同步不再调用 `imsic_topei_peek`,
由用例断言其调用次数为 0.

2026-11-27, 3 hart, 3 GiB 主存, 单次运行:

| 场景 | 时长 | 进程 CPU | 平均 hart 占用 | 指令吞吐 |
|------|------|---------|---------------|---------|
| AIA 启动到 shell | 30.7 s | 16.95 s | 55.2% | 9.22M 条/秒, 共 283.2M |
| legacy 启动到 shell | 30.7 s | 16.31 s | 53.1% | 9.17M 条/秒, 共 281.5M |
| AIA 空闲 | 10.4 s | 0.09 s | 0.9% | 98K 条/秒 |
| legacy 空闲 | 10.3 s | 0.13 s | 1.3% | 127K 条/秒 |
| 外部暂停 | — | — | — | 1.00 s 内返回 |

同一方法的早期基线为启动窗口进程 CPU 19.73 s、平均 hart 占用 64.2%, 见
[2026-11 变更记录](changelogs/2026-11.md) 的 PMP 条目.

## 样本分布

AIA 启动窗口共 3291 个样本, legacy 3180 个. 下表为自身占用, 同一符号在两列
中分别给出.

| 符号 | AIA | legacy | 说明 |
|------|-----|--------|------|
| `hart_sched::hart_worker` | 45.97% | 48.24% | 每 hart 的执行循环与指令边界检查 |
| `mem::pmp::pmp_ok` | 14.01% | 13.14% | 每次物理访问的 PMP 判定 |
| `mem::translate::translate_va` | 8.63% | 6.95% | 地址翻译与页表遍历 |
| `decode_compressed` | 4.98% | 4.15% | 压缩指令字段解码 |
| `instr::exec::dispatch_concurrent` | 4.38% | 4.09% | 按 opcode 分派 |
| `MmioDevice::sync_legacy_ext_mip` | 2.49% | 2.83% | 外部线路归属同步的接口 |
| `peripheral::bus::BusCtx::read` | 2.43% | 1.92% | 设备表遍历与后备字节读取 |
| `mem::translate::tlb::tlb_lookup` | 2.40% | 2.30% | TLB 查找 |
| `instr::fetch::translate_fetch_pc_concurrent` | 1.40% | — | 取指地址翻译 |
| `instr::exec::ram_write_raw` | 1.25% | — | 主存写入 |
| `handlers::compressed::store_mem_compressed` | 1.15% | 1.54% | 压缩存储 |
| `sync_mtip` | 0.88% | 2.45% | 定时器中断位复核 |
| `PlicDevice::sync_legacy_ext_mip` | — | 1.79% | PLIC 仲裁结果重算 |
| `ClintDevice::{read,write}` | 0.73% | — | CLINT 寄存器 |
| `__tls_get_addr` | 1.03% | 1.29% | 线程局部存储访问 |

宿主 Python 线程在启动窗口中占 2% 至 4%, 主要来自每批次的状态编组、设备处理
与调试器轮询; 共享对象 `libdecode.so` 占 94.8%, Python 解释器占 3.6%.

## 主要瓶颈

1. **执行循环与指令边界检查**. `hart_worker` 连同 `dispatch_concurrent` 约占
   一半样本. 每条指令都要做中断线路同步、定时器复核、TLB 陈旧判定与断点
   判定; 外部线路同步即使没有事件也要遍历设备表.
2. **PMP 判定**. 约占 14%, 每次物理访问一次. 已按配置代际缓存解码结果,
   进一步的空间在把判定结果缓存到 TLB 条目, 或在同一页内合并多次访问.
3. **地址翻译**. 翻译、TLB 查找与取指翻译合计约 12%. TLB 命中仍需函数调用
   与权限检查; 未命中时逐级遍历页表.
4. **压缩指令路径**. 解码与访存辅助函数合计约 6%. 压缩访存单独维护跨页与
   对齐分支, 与 32 位路径的公共部分尚未合并.
5. **设备入口**. `BusCtx::read` 与 CLINT 读写合计约 3%. 主存访问也要遍历设备
   表; 设备区间表非空时可在地址不落在任何区间的情况下直接返回 `Memory`.
6. **legacy 外部线路同步**. 接口与 PLIC 实现合计约 4.6%, 高于 AIA 的 2.5%,
   原因是每条指令都要按 PLIC 的挂起、使能与优先级重算两位.

## 已排除或已修复的开销

- AIA 的 `stopi` 按本 hart 指令计数判定 STIP, 与陷态投递的共享 mtime 判定
  不一致, 进入 shell 后出现 146% 至 187% 的空闲占用; 已改为共享 mtime 判定.
- legacy 的 WFI 幻影唤醒使空闲占用达到 302%; 已按 PLIC 仲裁结果置位与唤醒.
- `pmp_check` 由样本的 24.4% 降到 14% 量级, 见 PMP 代际缓存条目.
- 每轮切换的线程创建改为常驻线程池, 批次开销不再随轮次增长.
- SBI 控制台输出与 UART 发送在引擎内完成, 不再逐字符退出到 Python.

## 待办与优先级

1. 把外部线路同步限制到 `ext_irq.pending` 置位或设备状态变更时, 并让 legacy
   的 PLIC 重算按变更序号跳过, 目标是压掉第 1 项与第 6 项中的每指令开销.
2. 在 TLB 条目缓存 PMP 判定, 减少第 2 项与第 3 项的重复检查.
3. 设备区间表非空时, `BusCtx` 在地址不落在任何区间时直接返回 `Memory`.
4. 合并压缩与 32 位访存路径的跨页、对齐与末尾处理.

## 复现

```bash
# 在项目根目录下，调用下列命令启动性能评估流程
PYTHONPATH=. uv run python ex./demo_profile.py

# 空闲窗口: 先启动到 shell, 再单独测量 10 秒
# 见本文测量方法; 外部暂停请求由 emulator.notify_processor() 发起
```

数据仅作同一宿主上的相对比较. 宿主负载、perf 采样率与内核版本变化都会影响
绝对取值; 更新代码后应重新采集并替换本文的表格.

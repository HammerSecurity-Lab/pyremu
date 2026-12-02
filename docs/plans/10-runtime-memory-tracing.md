# 计划十 运行期内存占用的采样与统计

**状态**: 待确认

## 目标

在不引入第三方依赖、不改变模拟行为的前提下, 提供一项由环境变量开启的运行期内存
采样: 按固定间隔记录模拟器进程的常驻内存与 Python 侧的分配计数, 运行结束时输出
起止快照的差分与按行号聚合的排行. 采样默认关闭, 只用于内存诊断, 不用于吞吐与
时序测量.

## 开关与参数

沿用 [configs_aux.py](../../pyremu/configs_aux.py) 的环境变量读取方式, 新增:

| 环境变量 | 含义 | 缺省 |
|---------|------|------|
| `PYREMU_MEM_TRACE` | 是否开启, 空或 `"0"` 为关闭 | 关闭 |
| `PYREMU_MEM_TRACE_INTERVAL` | 相邻两次采样的间隔秒数, 小于 1 时取 1 | 10 |
| `PYREMU_MEM_TRACE_FRAMES` | `tracemalloc` 记录的回溯层数 | 25 |
| `PYREMU_MEM_TRACE_DIR` | 输出根目录, 相对当前工作目录 | `build/mem-trace` |

环境变量只决定诊断行为, 不进入模拟配置, 也不写入设备树.

## 实现位置

新增 `pyremu/emu/mem_trace.py`:

- `MemoryTraceConfig`: 上述四个参数的不可变数据类, `from_env()` 负责读取并校验.
- `MemoryTracer`: 持有采样线程与输出目录, 提供 `start()`、`stop()` 与
  `sample_once()`; `stop()` 幂等, 线程以 daemon 启动并在停止时按超时 join.

采样对象是宿主上的模拟器进程, 不是受调试程序的地址空间, 故放在 `emu/` 下;
不依赖 `debug/` 的命令层, 无头评测与示例程序同样可以使用.

## 采样内容

每次采样读取:

- `/proc/self/statm` 的 size 与 resident, 按页大小换算为字节;
- `/proc/self/status` 的 `Threads`;
- `/proc/self/smaps_rollup` 的 `Pss`, 不可读时该字段为 null;
- `tracemalloc.get_traced_memory()` 的 current 与 peak;
- 单调时钟与本次运行的已用秒数.

非 Linux 或字段缺失时对应项写 null, 采样线程不因此中断. 读取函数通过构造参数注入,
单元测试不依赖真实的 `/proc`.

`tracemalloc.start(frames)` 只在开启时调用, 且当前未处于跟踪状态时才调用;
启动位置在 `Emulator.__init__` 装配主存之前, 使客机 RAM 的 `bytearray` 计入
峰值. 进程内只跟踪一份, 多个 `Emulator` 实例各自写自己的输出目录.

## 输出

输出目录为 `<PYREMU_MEM_TRACE_DIR>/<pid>-<yyyymmddThhmmss>/`:

- `meta.json`: 命令行、Python 版本、是否自由线程构建、采样间隔、回溯层数、
  原生加速库是否可用.
- `trace.jsonl`: 每次采样一行, 例如
  `{"elapsed_s": 10.0, "rss": ..., "pss": ..., "vmsize": ..., "threads": 12, "py_current": ..., "py_peak": ...}`.
- `final.txt`: 停止时写一次, 内含起始快照与结束快照按行号与按回溯的前 30 项差分,
  以及两条快照的总量变化.

快照只在启动与停止时各取一次, 逐次采样只读计数; 不按间隔生成快照文件, 避免采样
本身成为主要开销与磁盘增长来源.

## 接入点

- [emulator.py](../../pyremu/emulator.py): 在 `__init__` 装配主存之前按配置启动,
  在 `close()` 中停止; 同时以 `atexit` 注册停止, 覆盖未调用 `close()` 的退出路径.
- 停止时先写 `final.txt` 再释放跟踪, 写文件失败只记录一次警告, 不改变退出状态.
- 采样线程不访问模拟器内部状态, 不参与执行循环, 也不持有任何模拟器锁.

## 不做的事

- 不提供原生库分配的逐栈归因. `libdecode.so` 与 `libtermio.so` 的分配只体现在
  RSS/Pss 中; 需要逐栈归因时按 Memray 的外部用法另行运行, 该工具对 3.15 自由线程
  构建的兼容性待确认, 另立计划.
- 不按 hart 或按飞地拆分 Python 分配. 解释器的分配统计是进程级的, 无法可靠归属.
- 不把采样结果接入调试器界面, 不新增调试命令.

## 验证

单元用例放在 `tests/test_emu_mem_trace.py`, 不启动模拟器:

- 关闭时不起线程、不建目录、不调用 `tracemalloc.start`.
- 开启时用注入的时钟、RSS 读取器与快照函数驱动一次 `sample_once()`, 断言生成的
  `trace.jsonl` 行数与字段.
- 间隔小于 1 时取 1; 重复 `stop()` 不抛异常; 字段缺失时写 null.
- 停止后 `final.txt` 含两个快照的差分; 快照函数抛异常时仍写出其余文件.

端到端验证需要用户确认后启动模拟器: 开启环境变量跑一段固件, 检查输出目录的三类
文件与 RSS 曲线是否随客机 RAM 装载上升; 不将这一项纳入常规回归.

## 风险

- `tracemalloc` 增加每次分配的固定开销, 会改变执行速度; 开启期间得到的吞吐与时序
  数据不可用于性能结论.
- 快照本身可能占用可观内存与时间, 故只在起止各取一次, 排行限制为前 30 项.
- 自由线程构建下分配统计仍是进程级, 且其他线程的分配会一并计入.
- 长时间运行时 `trace.jsonl` 按间隔线性增长; 以 10 秒间隔计每天约 8640 行, 暂不设
  文件大小上限, 若需要再加按大小轮转.

## 步骤

1. 新增 `MemoryTraceConfig` 与 `MemoryTracer`, 参数与输出格式按上表实现.
2. 接入 `Emulator` 的构造与关闭路径, 注册 `atexit` 兜底.
3. 补齐单元用例, 运行 `ruff check` 与相关用例.
4. 文档最后统一更新时, 在 `CLAUDE.md` 的 Commands 一节给出开启方式与输出位置.
5. 用户确认后做一次端到端验证; 结果记入 `docs/changelogs/` 当月文件.
6. 视需要另立计划, 提供 Memray 的包装脚本与 3.15 自由线程构建的兼容性结论.

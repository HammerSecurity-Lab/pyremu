# 计划十二 缓存侧信道载荷

**状态**: 实现中, 载荷已实装并在 qemu-user 上运行, 待在 pyremu 上复测

## Context

模拟器的 L2 为 256 KiB、4 路组相联、64 字节行, 共 1024 组, 组索引取物理
地址的相应位; MDID 只用于域切换时按域失效, 不参与 tag 比较. `mcycle` 与
`rdcycle` 按本 hart 已执行指令数乘以固定常数换算, 不区分命中与未命中;
平台未实现 Zicbom.

[bsp/eval-suites/cache-sidechannel](../../bsp/eval-suites/cache-sidechannel)
已有 `attacker_cache_payload.c` 的 prime+probe 与 `cross_enclave_cache.c`
的跨飞地探测, 但前者把 256 KiB 与 4 路写死, 后者只做一次判定; 两者都没有
flush+reload, 也没有宿主与飞地共用同一份载荷源码.

## 目标

1. 写出 prime+probe 载荷: 运行时按 L2 参数计算组索引与逐出集, 输出每组的
   命中次数, 不把缓存几何写死.
2. 写出 flush+reload 载荷: 存在双方可见的同一物理页时对目标行计时; 不存在
   时报告前置条件不成立, 不输出伪造的差异.
3. 两种手法各有一份入口, 同一份公共代码可编为宿主程序 (glibc) 与飞地载荷
   (musl).
4. 不修改模拟器: `rdcycle` 的换算方式、缓存替换策略与 PMP 行为不变.

## 非目标

- 不为模拟器增加缓存命中与未命中的时序或计数观测.
- 不实现 Zicbom, 也不模拟缓存维护指令.
- 不改变飞地的内存分配与映射语义.

## 设计

### 公共代码

新增 `payload/cache_poc.h` 与 `payload/cache_poc.c`:

- 计时: `fence iorw, iorw` 之后读 `rdcycle`, 访问目标行, 再读 `rdcycle`;
- 组索引: 由运行时传入的 L2 大小、路数与行大小算出组数与逐出集, 缓冲区按
  256 KiB 对齐, 同组相邻路的地址间隔为组数乘行大小;
- 统计: 每个样本保留重读周期数, 输出中位数与每组的命中次数;
- 结果: 若全部样本的中位数没有差异, 输出 "模拟器内无可观测差异", 不把固定
  的指令数换算当成命中证据.

### prime+probe

- prime 阶段顺序读探测缓冲区的全部行, 填满全部组;
- 目标载荷运行或让出之后, probe 阶段逐组计时重读, 任一路的重读周期数高于
  同组其余路的判定阈值时记为该组命中;
- 判定阈值由同一轮内各路的样本中位数给出, 不取绝对周期数.

### flush+reload

- 需要双方可见的同一物理页. 满足时, 攻击方对目标函数的缓存行做 flush 与
  reload; 平台未实现 Zicbom 时以逐出代替 flush, 即访问与目标行同组的逐出集;
- 宿主版本以宿主自身映射的共享库页为目标, 由两个宿主进程通过共享文件映射
  构造;
- 飞地版本以双方可见的映射为目标; 当前没有该映射时, 载荷检查前置条件并
  报告不成立.

### 文件与构建

| 文件 | 说明 |
|------|------|
| `payload/cache_poc.h` | 公共接口 |
| `payload/cache_poc.c` | 计时、组索引、统计 |
| `payload/prime_probe_payload.c` | 飞地版本 |
| `payload/flush_reload_payload.c` | 飞地版本 |
| `host/prime_probe_host.c` | 宿主版本 |
| `host/flush_reload_host.c` | 宿主版本 |

Makefile 增加 musl 与 glibc 目标; `eval.mk` 增加 `poc` 目标, 依次运行
两种手法的宿主与飞地版本.

## 步骤

1. 编写公共代码与两组入口, 接入 Makefile.
2. 宿主版本先在宿主环境内自测: 两个进程共享文件映射, 确认计时能区分命中
   与未命中; 该结论只用于确认载荷本身, 不依赖模拟器.
3. 飞地版本编入 `/eval`, 由 `eval.mk` 的 `poc` 目标运行; 在 pyremu 上应按
   设计输出 "模拟器内无可观测差异".
4. 在已有的 `cross_enclave_cache.c` 与 `attacker_cache_payload.c` 中复用
   公共代码, 去掉写死的缓存几何.
5. 运行现有 TEE 回归用例, 确认载荷改动不影响生命周期与并发用例.

## 验收标准

- 两种手法各有宿主与飞地版本, 均能编译并运行;
- prime+probe 输出每组的命中次数, 判定阈值来自同一轮样本;
- flush+reload 在缺少共享页时明确报告前置条件不成立;
- 在 pyremu 上两个版本都给出 "模拟器内无可观测差异";
- 不修改模拟器代码, 现有飞地用例如期通过.

## 进展

- 新增 `payload/cache_poc.h`、`payload/cache_poc.c` 与四个入口; Makefile 增加
  对应的 glibc 与 musl 目标, `eval.mk` 增加 `poc` 目标;
- 判定阈值要求未命中中位数高于命中中位数至少 8 个周期或命中中位数的八分之一,
  避免噪声被当作命中; 计时不可区分时跳过探测, 不输出噪声统计;
- 四个二进制已编译并在 qemu-user 上运行, 均报告 "no observable difference";
- 修复计时内联汇编缺少早期破坏标记的问题: 输出寄存器可能与被测地址共用而
  覆盖地址, 导致段错误. `payload/cache_poc.c` 与
  `payload/attacker_cache_payload.c` 均已修改;
- 修复 `flush_reload_host` 的两个进程问题: 命令与应答的握手增加撤销确认,
  避免下一轮命令与上一轮等待重叠而死锁; 子进程设置
  `PR_SET_PDEATHSIG` 并在父进程消失后退出, 父进程被异常终止时不留下空转
  进程;
- 尚未把二进制部署到 `/eval` 并在 pyremu 的受调试程序内复测.

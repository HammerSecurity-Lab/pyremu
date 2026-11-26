# 计划十 AIA 中断线路的按字摘要与 APLIC 的 EOI 内联

**状态**: 运行期已回退到基线; 摘要与 EOI 内联代码保留但未启用, 待重新评估

## Context

AIA 模式下的键盘回显延迟在 termio 改为 eventfd 通知后仍然存在, 同一负载在
legacy PLIC 模式下没有该现象. 本计划从代码路径给出可核对的原因与修改方案,
不依赖运行期采样. 运行期占用的测量方法见
[09-host-cpu-profiling.md](09-host-cpu-profiling.md).

## 已确认的代码事实

1. `eip_ext_any` 的语义是"任一外部 eip 位非 0", 不看 `eie`.

   - [imsic.py:98](../pyremu/interrupt/imsic.py#L98) 的 `_update_any_ext` 只扫描
     eip;
   - [hart_ffi.py:49](../pyremu/nexus/hart_ffi.py#L49) 的 `_has_ext_interrupt`
     同样只看 eip;
   - [imsic.rs:35](../pyremu/_native/cpu/src/interrupt/imsic.rs#L35) 的
     `imsic_eip_set` 在置 eip 后无条件置位该文件的 mip 位, 不检查 eie.

   按 AIA 规范, 外部中断线路的电平为 `eip & eie`; 软件中断号 1 与 3
   单独走快路径.

2. 加速执行循环的每次迭代都会调用
   [sync_ext_irq_mip](../pyremu/_native/cpu/src/interrupt/mod.rs#L177). 该函数
   以共享标志 `ext_irq.pending` 作为前置条件; 当文件的 `eip_ext_any` 非 0 而
   mip 的 SEIP 或 MEIP 为 0 时, 每次迭代都调用 `sync_imsic_one`, 后者调用
   `imsic_topei_peek`.

3. [imsic_topei_peek](../pyremu/_native/cpu/src/interrupt/imsic.rs#L478) 从
   第 63 个字向第 0 个字扫描, 每个字最多读取 eip 与 eie 两次. eip 只有
   低编号位时, 单次调用要扫描 64 个字.

4. `eie` 屏蔽而 eip 仍置位时, 上述扫描不会把 mip 位置起, 因而下一次迭代仍满
   足"`eip_ext_any` 非 0 且 mip 位为 0", 再次扫描. 该状态只要 `eie` 屏蔽与
   `ext_irq.pending` 保持, 就按指令重复, 不会自行结束.

5. [step_interrupts](../pyremu/_native/cpu/src/hart_sched.rs#L140) 在 mip 的
   SEIP 或 MEIP 置位时也调用 `imsic_topei_peek`, 且不检查 `mie` 是否使能、
   当前特权级是否可投递. 受调试程序进入 S 模式陷态处理函数后, 从取陷态到
   读取 `stopei` 之间, 每次迭代仍执行一次同样的 64 字扫描.

6. legacy PLIC 路径在屏蔽状态下只扫描一次: `plic_find_highest` 找不到
   pending 且使能的源时清除 mip 位, 后续迭代
   [plic_sync_mip_if_legacy](../pyremu/_native/cpu/src/peripheral/plic.rs#L102)
   因 mip 位为 0 直接返回. 两种模式的差异因此落在"屏蔽时是否重复扫描".

7. 共享标志 `ext_irq.pending` 在接收环形缓冲区或 UART FIFO 非空时保持置位,
   见 [native.py:159](../pyremu/emu/native.py#L159). 设备已把字节注入 FIFO
   而受调试程序尚未读出时, 该标志不会清除.

8. [wfi.rs:78](../pyremu/_native/cpu/src/interrupt/wfi.rs#L78) 把
   `ext_irq.pending` 直接作为唤醒条件. 全部 hart 处于 WFI 且输入留在 FIFO 时,
   hart 被该标志反复唤醒, 回到 WFI 后再次立即醒来, 形成自旋.

9. AIA 模式下每次 UART 中断至少产生一次 MMIO 退出: 受调试程序写 APLIC 的
   `setipnum_le` 作为 EOI. APLIC 的 EOI 内联当前未启用, 见
   [setup.py:289](../pyremu/emu/setup.py#L289). legacy 的 PLIC claim 与 complete
   在引擎内联处理, 不产生该退出. 这是每次中断的固定开销, 与事实 2 至 5 的
   每指令开销叠加.

## 判断

AIA 模式在外部 eip 已置位而 `eie` 屏蔽, 或陷态处理函数尚未读取 `stopei`
期间, 每条指令执行一次最多 64 字、每字两次原子读取的扫描. 输入进入 FIFO 后
`ext_irq.pending` 保持置位, 使该状态持续到受调试程序读出全部输入. 受调试程序
在临界区关闭中断的时间越长, 扫描持续越久, 表现为宿主侧 CPU 占用高与回显停顿,
且停顿随驱动状态变化而间歇出现.

该判断可由代码路径直接核对, 不需要先做采样. 采样用于确认各路径的占比, 以及
修复后的剩余开销.

## 修改说明

外部中断线路的电平只由 `eip & eie` 决定, 软件中断号 1 与 3 单独处理.
`eip_ext_any` 只能作为"是否需要检查"的快速排除条件, 不能代替线路电平.

线路电平与最高优先级中断都由每个文件的一个 64 位摘要表示:

- 摘要的第 i 位表示 `(eip[i] & eie[i])` 中是否存在中断号不小于 6 的位;
- eip 或 eie 的某个字写入、claim 清除某个字之后, 只重算该字对应的摘要位;
- Python 注入 MSI 时按位写入变化的那一个 eip 位, 并置位一个待重算位图;
  Rust 侧消费该位图, 用自己掌握的 eie 重算对应的摘要位.

摘要按字增量维护后, 线路电平为"摘要非 0", 最高优先级中断为"摘要最高位对应
的字中 eip 与 eie 的最高位". 两条查询都不再扫描 64 个字. `eithreshold` 为 0
时最高优先级即摘要最高位; `eithreshold` 非 0 时只遍历摘要中非 0 的字, 不遍历
全部 64 个字.

## 步骤

### 一. 按字维护的摘要

- 在 IMSIC 文件的镜像结构中加入两个字段:
  - `pending_words`: 64 位摘要, 按字记录外部中断是否同时满足 eip 与 eie;
  - `eip_dirty_words`: 64 位待重算位图, 由 Python 在写入 eip 字后置位,
    由 Rust 侧消费.
- Python 的 `_ImsicFile` 与 Rust 的 `ImsicFile` 各自维护摘要; 跨 FFI 的字段
  布局由生成器更新, 并同步
  [test_ffi_layout.py](../tests/test_ops/test_ffi_layout.py) 的断言.
- Python 的 `_publish_eip` 按位写入发生变化的 eip 位, 并置位对应的待重算位;
  不再每次复制全部 64 个字.

### 二. 最高优先级中断的查询

- `imsic_topei_peek` 先查软件中断位, 再由 `pending_words` 的最高位确定字号,
  只读取该字的 eip 与 eie, 取其中最高位得到中断号. `eithreshold` 为 0 时
  一次完成; 非 0 时按摘要中非 0 的字从高到低检查, 跳过不满足阈值的字.
- `compute_mtopi`、`compute_stopi` 与 `imsic_topei_claim_iid` 使用同一摘要,
  CSR 读取不再扫描 64 个字.

### 三. 加速执行循环

- `sync_ext_irq_mip` 读取摘要判断线路电平, 据此置位或清除 mip 位, 不再调用
  `imsic_topei_peek`.
- `step_interrupts` 不再按指令查询最高优先级中断. 摘要为 0 时清除 mip 位;
  摘要非 0 时保留 mip 位, 由 `check_pending_interrupts` 按 `mie` 与特权级
  决定投递.
- `imsic_eip_set` 先更新目标字的摘要, 只在 eie 允许该中断号, 或中断号为软件
  中断时置位 mip; 与线路电平的定义一致.
- claim 清除 eip 位后只重算该字对应的摘要位与 mip 位.

### 四. WFI 唤醒

- WFI 的唤醒条件把 `ext_irq.pending` 与摘要、接收环形缓冲区状态一起判定;
  摘要为 0 且没有可投递中断时, 不因该标志单独醒来.
- 全部 hart 空闲的宿主侧等待仍由该标志与唤醒事件触发, 不改变既有低功耗路径.

### 五. APLIC 的 EOI 内联

- [try_handle_aplic_concurrent](../pyremu/_native/cpu/src/peripheral/aplic.rs#L20)
  已实现 `setipnum_le` 的内联处理: 按表项把目标 MSI 重新写入 IMSIC, 源已失效
  时直接吸收写入. 当前只是未在运行期装配观察者与内联源集合, 见
  [setup.py](../pyremu/emu/setup.py#L289).
- 运行期装配暂缓: 内联逻辑保留, 先确认基线可用后再逐项启用.
- 运行期装配步骤:
  - 分配 `AplicEoiTable`, 由 APLIC 的观察者写入;
  - 把 UART 与 virtio 的中断源加入内联源集合, 其余源保留在 Python;
  - 每轮编组时把表地址与源数写入设备上下文;
  - UART 的输入电平、APLIC 的 sourcecfg 与 target 变化时重算对应表项.
- 内联 EOI 重新投递 MSI 时, `imsic_eip_set` 按摘要与 eie 决定是否置位 mip,
  避免屏蔽期间重新拉起线路.
- 完整的 APLIC 寄存器内联不在本计划内. sourcecfg、target、setie 与 clrie 的
  写入只发生在配置与开关中断时, 其状态由 Python 的 APLIC 持有; 要内联这些
  写入需要再维护一份 APLIC 镜像, 对回显延迟没有直接收益.
- 不为加速执行引擎增加按时间或指令数的轮次上限. Python 侧的工作可分为三类:
  发送归档与接收守护由 eventfd 驱动; 设备配置、virtio 通知、UART 控制寄存器
  与 RXDATA 的访问以 MMIO 退出进入 Python; 定时器、WFI 与停止请求由引擎内部
  检查. 三类都不依赖固定的轮次周期. QEMU 的普通 TCG 主循环与 legacy PLIC 路径
  同样不设该类上限, 只在 `-icount` 等确定性模式下使用指令预算.
- 若内联后仍出现输出停滞, 应找出仍依赖轮次边界的 Python 侧工作并改为事件
  驱动, 不以固定轮次上限掩盖该依赖.

### 六. 发送输出的所有者

- 输入线程与输出线程分离. 输入线程只读 stdin 并写入接收环形缓冲区; 新增的
  发送输出线程独占 ``tx_drain``, 等待 ``tx_stdout_fd`` 后调用 ``drain_tx``
  写标准输出. stdout 阻塞时只停住输出线程, 不影响键盘输入.
- 环形缓冲区的条目由输出线程写出; Python 的发送归档线程只维护 hart 日志,
  UART 以 ``console_submit`` 开关跳过这类条目的待发送队列.
- 直接写 TXDATA 的字节不经过环形缓冲区, 因此不受该开关影响, 仍由 UART 的
  待发送队列提交. 两种来源不会重复输出, 也不会因开关关闭而丢失.
- 停止时先置停止标志并唤醒输出线程, 再依次 join 输出线程与输入线程.

### 七. 测试

- Rust 用例: eip 某个字置位后只更新该字的摘要位; 同一字内清除最后一个外部
  位后摘要位随之清除.
- Rust 用例: 外部 eip 置位而 eie 屏蔽时, 摘要为 0, `sync_ext_irq_mip` 不置位
  mip, 且不调用 `imsic_topei_peek`.
- Rust 用例: eie 使能后摘要置位, mip 置位; claim 后摘要与 mip 清除.
- Rust 用例: `eithreshold` 为 0 时 `imsic_topei_peek` 读取的字数不随 eip 数组
  长度增长; 非 0 时只遍历摘要中非 0 的字.
- Python 用例: `_publish_eip` 只写入变化的 eip 字, 镜像摘要与待重算位图与
  `_ImsicFile` 一致; eie 写入后摘要随之改变.
- APLIC 内联用例: 源仍有效时 EOI 重投 MSI; 源已失效时不重投; eie 屏蔽时
  重投不置位 mip.
- 回归用例: 构造 eip 已置位、eie 屏蔽、`ext_irq.pending` 保持的循环, 比较修复
  前后的指令吞吐与 `imsic_topei_peek` 调用次数.
- 终端线程用例: 发送输出 eventfd 就绪时, 终端线程把环形缓冲区写入 stdout,
  并在退出前提交剩余条目.
- 端到端用例: AIA 模式下串口输出不依赖后续输入即可出现, 键盘回显延迟分位
  与应用内联前可比.

## 验收标准

- 屏蔽状态下不再出现按指令的 64 字扫描, `imsic_topei_peek` 的调用次数与
  eip、eie 的写入次数同阶.
- 同一负载下 AIA 模式的指令吞吐不低于 legacy 模式的 80%.
- 回显延迟的 95 分位不高于 legacy 模式的 1.5 倍; 该测量使用同一宿主、同一
  负载与同一采样脚本.
- 全部新增用例在修复前失败, 修复后通过.

## 待确认

- 摘要与待重算位图放进 IMSIC 的 FFI 镜像结构, 还是放在 Rust 侧按 hart 编号
  索引的静态数组. 前者与现有状态发布方式一致, 但需要重新生成 FFI 定义; 后者
  不改结构布局, 但需要为 Python 写入新增通知入口.
- Python 的按位写入与引擎对同一 eip 字的写入之间是否需要导出的原子置位接口.
  当前按位读改写已避免整字覆盖, 同一字内的并发置位仍有竞争窗口.
- `eithreshold` 非 0 时是否接受"遍历摘要中非 0 的字"这一代价, 还是再维护一份
  按优先级排序的结构. Linux 当前把阈值保持为 0, 前者已足够.
- APLIC 的 EOI 内联纳入哪些中断源: 只纳入 UART, 还是同时纳入 virtio 与
  网卡. 纳入的源越多, 表重算的路径越多.
- WFI 唤醒条件的修改是否与摘要改动同一提交.
- APLIC 的 EOI 内联与按字摘要是否同一提交, 还是先摘要后内联.

## 测量记录

2026-11-24, 同一宿主, pty 逐键输入与 shell 命令, 每次运行 3 GiB 内存.
512 MiB 无法启动: 固件保留区间 [0x83000000, 0x113000000) 超出主存, 启动前
即报错.

| 模式 | 运行 | 逐键回显中位 | 逐键回显最大 | 命令响应中位 |
|------|------|--------------|--------------|--------------|
| AIA | 1 | 11.7 ms | 202.6 ms | 805 ms |
| AIA | 2 | 7.2 ms | 12.3 ms | 176 ms |
| AIA | 3 | 7.9 ms | 346.3 ms | 273 ms |
| AIA | 4 | 10.9 ms | 139.1 ms | 233 ms |
| legacy | 1 | 7.5 ms | 8.8 ms | 117 ms |
| legacy | 2 | 7.3 ms | 8.5 ms | 116 ms |
| legacy | 3 | 7.4 ms | 8.6 ms | 130 ms |
| AIA, 输出线程 | 1 | 8.1 ms | 1635.6 ms | 247 ms |
| legacy, 输出线程 | 1 | 7.4 ms | 11.4 ms | 124 ms |

逐键回显的中位数在两种模式下相近, 差异在尾部: AIA 出现 139 至 346 ms
的停顿, legacy 三次运行均不超过 9 ms. 命令响应包含 shell 提示符重绘,
两种模式都有约 1.3 s 的尾部, 区分度低于逐键回显.

## 回显延迟的定位记录

使用 [measure_termio_burst.py](../../tests/test_tools/measure_termio_burst.py)
模拟“快速输入、停顿 2 秒、再次快速输入”:

| 模式 | 首次突发 | 停顿后突发 | 紧接的第三次突发 |
|------|----------|------------|------------------|
| AIA | 0.4 至 2.9 s | 0.3 至 2.9 s | 0.03 至 0.06 s |
| legacy | 0.02 至 0.05 s | 0.02 至 0.04 s | 0.02 至 0.05 s |

对慢的一次突发加时间戳:

- 10 个字节从 stdin 进入接收环形缓冲区约 0.4 ms, 再写入 UART FIFO;
- 此后 Python 主线程进入一次约 1.2 s 的加速执行, 期间没有轮次返回;
- 受调试程序在该次加速执行结束后才写出回显字节.

因此延迟不在 termio 的接收搬运, 也不在宿主侧的 WFI 睡眠: 输入已经到达 UART
FIFO, 是受调试程序在 AIA 下没有及时处理该中断. 两种模式的差异集中在 IMSIC 的
目标 hart 与中断投递, 与轮次数量无关. 后续需要记录 APLIC 的目标 hart、IMSIC
的 SEIP 置位与该 hart 的 WFI 唤醒, 再决定修改方向.

### 诊断日志补充（2026-11-25）

使用 ``PYREMU_DIAG`` 打开 Python 与 Rust 的诊断输出后, 在一次停顿后突发的
慢样本中观察到:

- UART 源为 10, APLIC 每次投递到 hart 1, eiid 为 2;
- 10 个字节约 10 ms 内进入 UART FIFO 并被受调试程序读出, hart 1 的 SEIP
  在输入后约 4 ms 置位, WFI 正常唤醒;
- 受调试程序读空 FIFO 后, 下一次回显字节约 2.1 s 后才写出;
- 该时段内没有 IMSIC 的 ``eip_set`` 记录, hart 1 的 WFI 只被 STIP 唤醒,
  没有观察到跨 hart 的 IMSIC IPI; 主线程在同一时段处于一次约 2.1 s 的
  加速执行中.

据此, 输入接收与 UART 中断在 AIA 下是及时的; 延迟发生在受调试程序读走
输入之后, 与跨 hart 的调度唤醒或定时器推进有关, 不在 termio 与 PLIC/AIA
的输入投递本身. 下一步需要记录 CLINT 的 MSIP、AIA 的 IPI 以及 mtime 的
推进, 确认是 IPI 未投递还是定时器到期过晚.

### 跨 hart 唤醒的补充记录（2026-11-25）

在长轮次上记录各 hart 的指令增量:

- 一次 1.85 s 的长轮次中, hart 0 执行约 1756 万条, hart 2 约 1431 万条,
  hart 1 仅约 1.5 千条;
- hart 1 是 UART 中断的目标 hart, 已在前一段把输入读入 tty;
- 该长轮次期间没有 IMSIC 的 ``eip_set`` 记录, 即没有观察到 AIA 的 IPI;
- 长轮次结束后才写出回显字节.

因此, 输入投递之后受调试程序内部出现跨 hart 的等待: 目标 hart 空闲, 其余
hart 长时间执行, 又没有 IPI 唤醒. 下一步应记录 Sstc 的 stimecmp 到期、CLINT
的 MSIP 以及 IMSIC M 文件 eip 的置位, 判断是定时器未推进、IPI 未投递, 还是
目标 hart 的 WFI 唤醒条件不成立.

### 结论（2026-11-25）

在完整运行中使用 ``PYREMU_DIAG`` 记录后:

- 用户输入阶段没有出现 CLINT MSIP 写入, 也没有 IMSIC ``eip_set``, 即受调试
  程序没有发送跨 hart 的 IPI;
- 定时器中断本身可见: 各 hart 的 STIP 在长轮次中于 ``set mip`` 记录处置位,
  WFI 也按 STIP/SEIP 正常唤醒;
- 长轮次中受调试程序按指令推进的时间远慢于宿主流逝的时间, 因此一个只差
  数毫秒的客户机定时器到期, 在宿主侧可能表现为数秒的等待.

结论: 不是 IPI 投递失败, 也不是 WFI 唤醒失效, 而是客户机时间按指令数推进,
在宿主执行速度较低或长批次中, 定时器与调度唤醒的墙钟延迟被放大. 通用修复
应把 mtime 的推进改为"指令时间与宿主流逝时间的较大者", 且只在引擎执行期间
生效; 全部 hart 等待时仍由宿主阻塞, 不额外推进时钟. 该修复与中断控制器和
指令扩展无关.

### vCPU kick 与时钟解耦的进展（2026-11-25）

已实现:

- `shared` 模块保存本轮 hart 线程与看门狗线程的句柄, 提供 `kick_hart` 与
  `kick_all`;
- IMSIC 的 `imsic_eip_set`、CLINT 的 MSIP 写入与 Python 的设备中断注入都
  调用 kick, 不再等 5 ms 轮询;
- 导出 `native_kick_harts` 供 Python 设备中断投递后唤醒 WFI 中的 hart;
- 新增 `native_set_wall_clock`, 普通运行可让 mtime 按宿主流逝时间推进.

未完成:

- 去掉 WFI 的 5 ms 轮询需要由定时器截止驱动唤醒; 直接改为无限 `park` 与
  墙钟 mtime 时, 全部 hart 等待的路径出现启动停滞, 因此当前仍保留 5 ms
  轮询, 墙钟模式关闭;
- kick 本身未消除停顿后突发的尾部: 实测仍有一次 1.5 至 1.7 s 的延迟, 说明
  该延迟不是设备中断未唤醒 hart, 而是受调试程序内部的调度等待.

下一步: 以定时器截止为核心的等待接口 (最近 mtimecmp 与 stimecmp 的截止) 替代
5 ms 轮询, 再把墙钟虚拟时钟接入该接口; 每一步单独验证启动与突发测试.

### SBI IPI 在 AIA 下的路径修正（2026-11-25）

发现一处确定的实现缺陷: SBI IPI 快速路径只写 CLINT 的 MSIP. AIA 模式下
IPI 应经 IMSIC M 文件的 minor identity 1 投递, CLINT MSIP 不参与该路径.
现在 SBI 发送 IPI 时检查目标 hart 的 ``imsic_m.present``, 为真时调用
``imsic_eip_set`` 置位 M 文件 eip identity 1, 否则仍写 CLINT MSIP.

该修正补上了 AIA 下 IPI 丢失的一条路径. 在突发测试的用户阶段仍未观察到
IPI 发送, 因此该样本的延迟不属于这条路径.

### 截止驱动的等待设计（待实现）

``park`` 不能无条件替代 5 ms 轮询: 没有截止时间与外部事件时, 等待方没有
唤醒源, 启动路径因此停滞. 正确做法:

1. 全部 hart 的 ``mtimecmp`` 与 ``stimecmp`` 登记为截止表;
2. 等待线程取最近的截止时刻, 睡到该时刻或设备事件先到;
3. 截止到达后推进虚拟时钟、置位对应中断并 kick 目标 hart;
4. 没有截止时才能无限 ``park``, 并依赖设备中断、IPI 与停止请求的 kick.

在指令计数时钟下, 截止换算到指令数, 由活动 hart 推进时检查并 kick;
在墙钟虚拟时钟下, 截止换算到宿主时间, 由看门狗线程按时唤醒.

### 截止驱动等待已落地（2026-11-25）

- `advance_wall_clock` 按 ``st_time_val`` 的宿主流逝时间推进 mtime;
- `deliver_due_timers` 扫描全部 hart 的 ``mtimecmp`` 与 ``stimecmp``, 对已到期者
  置位 MTIP/STIP, 把 mtime 推到该截止值, 并 kick 对应 hart;
- WFI 与看门狗不再按 5 ms 轮询: 等待到最近截止时刻、运行超时或 kick;
- 无截止且无超时时阻塞, 由设备中断、IPI 与停止请求的 kick 唤醒;
- 普通运行启用墙钟虚拟时钟.

测量: 启动正常, 但停顿后突发的回显仍出现 0.1 至 3.7 s 的尾部. 诊断日志中
用户阶段仍没有 SBI IPI、CLINT MSIP 或 IMSIC eip_set; 受调试程序没有发送
IPI, 截止定时器到期后才有后续调度.

### 截止表诊断结果（2026-11-25）

记录看门狗的长等待后发现一处确定缺陷: 未装定的 ``mtimecmp`` 以
``u64::MAX`` 表示, 截止表把它当成真实截止, 算出的下一次等待为
35,915,609 ms, 约 10 小时. 该等待期间只有设备事件能唤醒 hart, 回显因此
表现为数秒停顿. 已在截止计算中把 ``0`` 与 ``u64::MAX`` 视为未装定.

修正后单次测量的停顿减少, 但多次运行仍有 0.1 至 3.6 s 的尾部, 且截止驱动
与墙钟组合在全部 hart 等待的启动路径上不稳定. 当前运行期保留 5 ms 轮询与
指令计数时钟; 截止表、墙钟接口、vCPU kick 与 SBI IPI 的 AIA 路径保留,
待后续稳定化.

### 无轮询等待已落地（2026-11-25）

- WFI 不再 `park_timeout`, 改为 `park`, 仅由 kick 与定时器截止唤醒;
- 看门狗不再周期性 `unpark_all_harts`, 改为投递到期定时器后阻塞, 由设备事件、
  IPI、截止与停止请求唤醒;
- 指令时钟下, 活动 hart 推进 mtime 越过截止时 kick 等待方; 全部 hart 等待时
  由空闲判定退出本轮, Python 负责按截止休眠;
- 未装定的 `mtimecmp` 与 `stimecmp` 以 0 或 `u64::MAX` 表示, 不进入截止表.

连续两次启动与突发测量均成功, 无 5 ms / 周期性轮询.

### 响应 hart 的行为（诊断结论）

慢样本中:

- UART 输入到达后, 响应 hart(1) 在约 5 ms 内读完全部 10 个 RXDATA 字节;
- 该 hart 没有发送 SBI IPI、CLINT MSIP 或 IMSIC IPI;
- 受调试程序随后进入数秒的执行/等待, 回显字节在该阶段结束前后才写出;
- 其它 hart 持续执行, WFI 与定时器中断均正常.

因此输入投递与响应 hart 的读取是及时的; 缺口在受调试程序读取输入之后没有
发送跨 hart 唤醒, 也没有在响应 hart 上立即完成 tty 回显. 这不是模拟器的
UART/中断控制器投递缺陷.

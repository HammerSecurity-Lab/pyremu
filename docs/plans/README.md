# 计划索引

未完成的计划每条一份文件存放于本目录, 已完成的计划只保留在
[completed.md](completed.md) 中。

## 编号规则

- 本目录内的计划按"最小且未被其他计划使用的正整数"编号, 编号连续, 不留空缺。
- 计划完成后不再占用编号: 正文并入 [completed.md](completed.md) 的无序列表,
  原文件删除, 释放出的编号留给下一条新计划。
- 新增计划取当前未被使用的正整数中最小的一个, 并在下表追加一行。
- 跨计划引用按同一编号书写, 编号变更时一并更新引用。

## 待办计划

| 编号 | 计划 | 当前状态 |
|------|------|---------|
| 计划一 | 代码内使用者可见字符串的国际化 | 搁置, [01-internationalization.md](01-internationalization.md) |
| 计划二 | `pyremu/_native` 内与项目规范相悖的注释重写 | 实现中, 第一批已改, [02-native-comment-rewrite.md](02-native-comment-rewrite.md) |
| 计划三 | 依芯片设备树配置模拟器、总线补充与客机输出串行化 | 实现中, 待手工复核, [03-chip-dts-platform.md](03-chip-dts-platform.md) |
| 计划四 | H 扩展与两阶段地址翻译 | 待确认, [04-hypervisor-extension.md](04-hypervisor-extension.md) |
| 计划五 | 远程调试 | 实现中, crypto 与 sock 帧/安全已实现, [05-remote-debugging.md](05-remote-debugging.md) |
| 计划六 | 多串口支持 | 待确认, [06-multi-uart.md](06-multi-uart.md) |
| 计划七 | 生物特征设备的驱动与用户态接口 | 待确认, [07-biometric-devices.md](07-biometric-devices.md) |
| 计划八 | 人机交互设备的通用驱动 | 搁置, [08-hmi-devices.md](08-hmi-devices.md) |
| 计划十 | AIA 中断线路的按字摘要与 APLIC 的 EOI 内联 | 已回退到基线, 待重新评估, [10-aia-line-state-cache.md](10-aia-line-state-cache.md) |
| 计划十一 | 扩展能力改为按 64 位分组的容量与载荷 | 待确认, [11-isa-ext-bitvector.md](11-isa-ext-bitvector.md) |
| 计划十二 | 缓存侧信道载荷 | 待确认, [12-cache-side-channel-poc.md](12-cache-side-channel-poc.md) |
| 计划九 | 平台装配对外设与中断控制器的导入屏蔽 | 待确认, [09-platform-assembly.md](09-platform-assembly.md) |

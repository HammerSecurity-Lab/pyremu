# 计划索引

未完成的计划每条一份文件存放于本目录, 已完成的计划只保留在
[completed.md](completed.md) 中。

## 编号规则

- 本目录内的计划按"最小且未被其他计划使用的正整数"编号, 编号连续, 不留空缺。
- 计划完成后不再占用编号: 正文并入 [completed.md](completed.md) 的无序列表,
  原文件删除, 释放出的编号留给下一条新计划。
- 新增计划取当前未被使用的正整数中最小的一个, 并在下表追加一行。
- 跨计划引用按同一编号书写, 编号变更时一并更新引用。

## 目录形式

计划内容较多时, 以 `编号-计划名/` 建立目录, 目录内按部分存放多个 `.md` 文件,
以 `README.md` 为入口。索引表中的链接指向该目录的 `README.md`。内容较少的计划
仍使用单个 `编号-计划名.md` 文件。

## 待办计划

| 编号 | 计划 | 当前状态 |
|------|------|---------|
| 计划一 | 代码内使用者可见字符串的国际化 | 搁置, [01-internationalization.md](01-internationalization.md) |
| 计划二 | `pyremu/lib` 内与项目规范相悖的注释重写 | 实现中, 第一批已改, [02-native-comment-rewrite.md](02-native-comment-rewrite.md) |
| 计划三 | 依芯片设备树配置模拟器、总线补充与客机输出串行化 | 实现中, 待手工复核, [03-chip-dts-platform.md](03-chip-dts-platform.md) |
| 计划四 | H 扩展、两阶段地址翻译与 RISC-V IOMMU | 部分实现, H 扩展主体与 IOMMU 设备上下文已落地, RISC-V IOMMU 寄存器与队列待实现, [04-hypervisor-extension.md](04-hypervisor-extension.md) |
| 计划五 | 远程调试 | 实现中, crypto 与 sock 帧/安全已实现, [05-remote-debugging.md](05-remote-debugging.md) |
| 计划六 | termio 终端显示状态与宿主视图 | ANSI 屏幕、宿主渲染与缩放重绘已实现, 待客机尺寸配置与全屏程序验收, [06-termio-display-state.md](06-termio-display-state.md) |
| 计划七 | 生物特征设备的驱动与用户态接口 | 待确认, [07-biometric-devices.md](07-biometric-devices.md) |
| 计划八 | 人机交互设备的通用驱动 | 搁置, [08-hmi-devices.md](08-hmi-devices.md) |
| 计划九 | 飞地管理令牌的签发与校验 | 待确认, [09-attest-token.md](09-attest-token.md) |
| 计划十 | 运行期内存占用的采样与统计 | 待确认, [10-runtime-memory-tracing.md](10-runtime-memory-tracing.md) |
| 计划十一 | Qt 图形界面 | 搁置, [11-qt-gui.md](11-qt-gui.md) |
| 计划十二 | 缓存侧信道载荷 | 待确认, [12-cache-side-channel-poc.md](12-cache-side-channel-poc.md) |
| 计划十三 | 运行期间将内存数据流恢复为递归定义结构化表示 | 搁置, [13-mem-deserializer.md](13-mem-deserializer.md) |
| 计划十四 | 跨操作系统的 termio | 搁置, [14-cross-os-termio.md](14-cross-os-termio.md) |
| 计划十五 | 与网络设备无关的协议逻辑测试框架 | 实现中, 端点、快照与限时 fuzz 已落地, [15-network-protocol-testing/](15-network-protocol-testing/README.md) |

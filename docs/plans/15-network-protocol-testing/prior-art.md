# 既有实践

以下做法已经证明“在设备边界注入故障、不触碰实现内部队列”是可行的; 本计划的
选择与它们一致。

## Zephyr 与 BabbleSim

Zephyr 用 BabbleSim 作为蓝牙与 802.15.4 的物理层仿真器, `nrf52_bsim` 等板级
目标编译为 Linux 可执行文件, 通过 BabbleSim 的 Phy 组件交换无线电报文; 测试由
twister 驱动, 可在无射频硬件的情况下覆盖连接建立、广播与多节点干扰。无线电
信道参数由 Phy 组件给出, 不需要修改协议栈源码。

参考资料: <https://docs.zephyrproject.org/latest/develop/test/bsim.html>

## Contiki-NG 与 Cooja

Cooja 提供多种无线电介质: UDGM 按固定成功比丢包, DGRM 按节点对配置链路状态,
MRM 按射线追踪计算接收功率; 另有实现 802.15.4 位错误的无线电模型, 按信噪比
在报文中引入位翻转。场景文件记录节点位置、随机种子与介质类型, 使丢包与损坏
可复现。其边界同样是无线电抽象层, 不涉及协议内部队列。

参考资料: <https://github.com/contiki-ng/contiki-ng/tree/develop/tools/cooja>

## packetdrill

packetdrill 用 TUN 设备作为报文边界, 脚本按时间戳注入入站报文并断言出站报文,
同时调用套接字系统调用检查 TCP 状态。它不依赖数据包队列的内部布局, 也不需要
真实网卡; 延迟、丢包与乱序由脚本中的时间与报文序列表达。这一实践说明: 固定
的报文边界加脚本化事件足以测试完整的 TCP/IP 栈。

参考资料: <https://github.com/google/packetdrill>

## TCP-Fuzz

TCP-Fuzz 用 packetdrill 的脚本生成报文与系统调用序列，以“分支转移”作为覆盖
反馈，并把同一份输入交给多份 TCP 实现比较输出，以发现语义缺陷。它在 TLDK、
F-Stack、mTCP、FreeBSD 与 Linux 上运行，报告了五十余个缺陷。其差分检查器只
比较最终输出，不比较窗口与时刻，因此拥塞控制与性能差异不在覆盖范围内。这一
做法与本计划的差分判定一致: 输入流采用脚本化的报文序列，多份实现接收同一份
输入。

参考资料: <https://www.usenix.org/system/files/atc21-zou.pdf>

## NetBSD rump 内核

rump 内核把未经修改的 NetBSD 内核组件放到用户态进程运行, 网络栈通过
`virtif`、`sockin`、`shmif` 等接口与宿主交换报文; 一个宿主进程可以启动大量
虚拟节点, 内核态故障变成进程崩溃。对 BSD 实现, 这是比源码剥离更忠实的
最小环境。

参考资料: <https://www.netbsd.org/docs/rump/>

## ns-3 Direct Code Execution

ns-3 的 DCE 把真实的 Linux 或 BSD 网络栈加载进离散事件仿真器, 应用与内核代码
无需修改; 仿真器负责时序与报文投递。它说明“真实实现 + 仿真链路”可行, 但维护
成本高, 且需要随内核版本更新。

参考资料: <https://www.nsnam.org/about/projects/direct-code-execution/>

## Shadow

Shadow 在宿主机上直接执行真实应用, 通过系统调用插桩把它们接入离散事件网络
仿真; 网络延迟、丢包与拓扑由仿真器给出, 实验可确定性重放。它把隔离边界放在
系统调用与网络接口, 而不是实现内部的内存结构。

参考资料: <https://shadow.github.io/>

## FoundationDB 的确定性仿真

FoundationDB 在单进程内运行完整集群的确定性仿真: 虚拟时钟、可播种的随机数、
网络与机器的故障注入, 以及按场景复现的故障序列。其经验是故障注入与检查点
必须由场景驱动, 并且同一随机种子必须产生同一执行顺序。

参考资料: <https://apple.github.io/foundationdb/testing.html>

## Jepsen 与 Maelstrom

Maelstrom 让每个节点作为独立进程运行, 通过标准输入输出的 JSON 消息交换报文;
它提供模拟网络、延迟、丢包、分区与故障注入, 并用检查器验证线性一致性等性质。
节点不需要知道自己的报文队列位于何处, 网络完全由外部模型提供。这与本计划
“每节点一个进程、端口固定、链路模型在外部”的选择一致。

参考资料: <https://github.com/jepsen-io/maelstrom>

## Linux 自身的软件网络测试

Linux 用 `netdevsim`、`veth`、`netem` 与 `tools/testing/selftests/net` 在无
硬件条件下测试网络栈; `netem` 提供延迟、丢包、乱序与重复。它验证了在驱动与
排队规则边界注入故障的有效性, 但依赖完整内核与网络设备模型, 不属于最小环境。

参考资料:

- <https://docs.kernel.org/process/maintainer-netdev.html#netdevsim>
- <https://man7.org/linux/man-pages/man8/tc-netem.8.html>

## 共同结论

- 故障注入的边界是网卡驱动、无线电抽象层或系统调用, 不是实现内部队列。
- 节点之间的隔离足以依靠进程或虚拟机边界, 不需要在同一地址空间内做时分复用。
- 场景必须记录种子、介质或链路参数与事件顺序, 否则故障不可复现。

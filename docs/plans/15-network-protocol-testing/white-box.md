# 对真实内核网络栈的白盒测试

## 难点

- 内核协议函数不是独立函数, 调用前需要全局状态、锁、每处理器数据与初始化路径;
- 状态多为静态变量或结构体字段, 没有稳定 ABI;
- 定时器、软中断与并发会使同一操作的结果依赖宿主时钟;
- 收发路径与设备驱动耦合, 直接替换设备需要明确的适配边界。

白盒测试要同时解决两件事: 把事件送进真实实现, 把内部状态读出来。

## 允许的介入范围与停止条件

允许的介入只有三类:

- 定义报文结构与字段布局;
- 提供链路行为: 延迟、丢包、重复、乱序与重传;
- 为检测加入只读探针、sanitizer、金丝雀与状态快照.

出现下列任一情况时立即停止模拟并报告现场, 不继续推进:

- 任一层解析或编码返回错误、抛出异常或触发断言;
- 进程或内核崩溃、panic、收到致命信号;
- KASAN、ASan 或 UBSan 报告越界写、释放后使用或未定义行为;
- 有状态或队列语义下快照不一致, 且无法由链路状态解释.

报告内容包括事件序号、逻辑时刻、触发报文、端点、失败类别、最近一次状态快照,
以及链路上的在途、丢失与重复记录。

## 四条路径

| 路径 | 事件注入 | 状态读取 | 保真度 | 成本 |
|------|----------|----------|--------|------|
| KUnit 或内核测试模块 | 直接构造参数并调用函数 | 直接访问结构体 | 最高 | 中到高 |
| 虚拟设备与内核探针 | veth、netem、hci_vhci、netgraph | kprobe、BPF、DTrace | 高 | 中 |
| QEMU、KGDB 与调试器 | 虚拟网卡、断点与单步 | 调试符号与内存 | 高 | 中到高 |
| 用户态内核库 | rump、LKL、F-Stack | 直接访问 | 中, 实现为派生版本 | 低到中 |

推荐以虚拟设备加内核探针为主线, KUnit 补充函数级用例, QEMU 与调试器用于定时器
与故障的确定性复现。

## Linux

### KUnit

- 用 `CONFIG_KUNIT=y` 构建测试内核, 在 QEMU 中运行;
- 测试代码与内核一起编译, 可以直接调用非导出函数并访问结构体;
- 构造 `sk_buff`、`sock`、`net_device` 后调用 `ip6_input`、`tcp_v6_rcv`、
  `l2cap_recv_acldata` 等入口;
- 静态函数只有在同一编译单元内才能直接调用, 否则需要一个测试钩子或把测试
  放进该文件;
- 外部依赖用 KUnit 的 mock 或最小桩替换。

适合解析、状态迁移与错误分支的细粒度用例; 不适合完整定时器与并发路径。

### 虚拟网络与 netem

- 用网络命名空间与 `veth` 对连接两个端点, 不接触真实网卡;
- `tc qdisc add dev veth0 root netem delay 10ms loss 5% duplicate 2% reorder 10%`
  提供延迟、丢包、重复与乱序;
- 测试程序按 1 B、1 KiB、1 MiB、1 GiB 等规模写入数据, 边界值单独列出;
- 状态由 kprobe、BPF 或 tracepoint 读取。

常见的读取点:

- `kprobe` 挂到 `tcp_v6_rcv`、`tcp_sendmsg`、`ip6_input`;
- 从参数或 `struct sock` 读取 `snd_una`、`snd_nxt`、`rcv_nxt`、`snd_wnd`;
- `tracepoint:sock:inet_sock_set_state` 记录连接状态迁移;
- `tracepoint:tcp:tcp_retransmit_skb` 记录重传。

`bpftrace` 可以直接输出这些字段:

```
bpftrace -e 'kprobe:tcp_v6_rcv {
    printf("rcv %llu\n", ((struct tcp_sock *)arg0)->rcv_nxt);
}'
```

需要 `CONFIG_DEBUG_INFO_BTF=y` 才能用 CO-RE 读取结构体字段; 没有 BTF 时用
DWARF 与固定偏移, 或退回内核模块。

### 蓝牙 hci_vhci

- `CONFIG_BT_VHCI` 提供 `/dev/vhci`; 用户态写入 HCI 命令、事件与 ACL 数据,
  读取控制器发出的报文;
- 这是不依赖真实控制器的设备边界, 上层仍走完整的 HCI、L2CAP 与套接字路径;
- 用 L2CAP 套接字发起连接与数据, 用 HCI 注入构造链路事件;
- 用 kprobe 读取 `struct l2cap_chan` 的 `state`、`tx_win`、`ident` 与发送队列;
- 重复请求、响应丢失与标识符回绕都可以在 `/dev/vhci` 的报文序列上构造。

### QEMU 与调试器

- `qemu-system-riscv64 -s -S` 配合 GDB 与带调试信息的 `vmlinux`;
- 在协议函数设置断点, 读取静态变量与结构体;
- 虚拟网卡负责收发, 适合复现定时器与中断路径;
- pyremu 的调试器与虚拟网卡可以替代 QEMU, 并提供快照与逻辑时钟; 代价是速度
  与符号支持范围。

## FreeBSD

- `bsp/build-freebsd.sh` 已能生成可由 U-Boot EFI 引导的 FreeBSD 磁盘镜像,
  `bsp/trig_proto` 提供 FreeBSD 端点; 接入 DTrace 或 netgraph 前仍需保留调试
  符号的测试内核与协议适配层.
- 内核测试模块与 ATF 测试可以编译进内核或用 `make buildkernel` 的测试配置;
  用 `DEBUG=-g` 保留结构体与符号信息;
- `epair(4)` 或 `if_vmove` 构造虚拟接口, `dummynet` 或 `pf` 提供延迟、丢包与
  带宽限制;
- 蓝牙用 netgraph: `ng_hci`、`ng_l2cap` 与 `ngctl` 可以在用户态注入 HCI
  报文, 不需要真实控制器;
- DTrace 的 `fbt` 提供函数入口与返回探针, 读取 `struct tcpcb` 的
  `snd_una`、`snd_nxt`、`rcv_nxt`、`snd_wnd`;
- `kgdb` 用于断点、单步与内存读取。

```
dtrace -n 'fbt::tcp_input:entry {
    printf("rcv_nxt=%u", ((struct tcpcb *)arg1)->rcv_nxt);
}'
```

## 状态读取的共同问题

- 符号表给出地址, DWARF 或 BTF 给出类型与字段偏移;
- 静态变量与每处理器变量需要基址换算;
- 结构体字段可能被优化或内联, 需要调试构建或稳定的探针参数;
- 查询项应固定为“名字、类型、字段路径、单位”, 作为状态快照的稳定接口;
- 不能依赖未声明的内存布局; 查询项必须随内核版本记录。

## 确定性

- 真实内核使用宿主时钟, 重传与延迟难以逐次复现;
- QEMU 的 `-icount` 可以提供确定的指令计数时钟;
- 或者放大 RTO、固定 netem 参数与注入顺序, 记录种子与配置;
- KUnit 直接调用函数时, 定时器路径可以单独测试, 不必经过真实时钟。

## 与 proto_diff 的接法

- `FrameSchedule` 的丢包、破坏、延迟与重放对应 netem、dummynet 或 HCI 注入表;
- 状态快照由 kprobe、BPF、DTrace 或调试器读出;
- `pyremu.proto_diff.compare` 的协议比较器只作为一致性检测器, 不要求完整重建协议模型;
- 适配层负责发送、接收、查询与推进逻辑时钟;
- 端点抛出的异常或返回的错误由运行器立即捕获, 记录为失败并停止;
- 同一组规则可以同时用于简化模型与真实内核, 便于先验证检测器再验证实现。

## 建议顺序

1. Linux IP: 网络命名空间、veth 与 netem, 先用 `bpftrace` 读取 TCP 状态,
   覆盖握手、丢包重传与 32 位序号边界;
2. Linux 蓝牙: `/dev/vhci` 注入 HCI, 读取 L2CAP 通道状态与未完成标识符;
3. KUnit: 对解析与状态迁移做函数级白盒用例;
4. FreeBSD: DTrace 与 netgraph, 需要先有构建目录;
5. QEMU 或 pyremu: 对定时器、软中断与跨节点场景做确定性复现。

所有探针与虚拟设备测试应在独立命名空间或虚拟机中进行, 不接触宿主真实网络。

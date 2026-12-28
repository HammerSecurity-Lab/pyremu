# trig_proto — 网络组件测试

本目录保存网络协议栈测试的端点部署工具与客户机载荷，与
`pyremu.proto_diff` 的解析、日志、差分与 Broker 配合使用。

```
args/           # 命令行参数解析、端点映像构造与启动参数构造
types.py        # 配置与结果数据类型
deploy.py       # 部署矩阵与端点映像校验
launch.py       # 启动单个 Linux 或 FreeBSD 端点并接入给定链路
config/         # 端点基址、中断、MAC、IP、数据规模与寻址配置
worker.py       # 共享传输子进程入口与限时常驻端点 worker
worker_pool.py  # 限时模糊测试的常驻端点 worker 池
prepare.py      # 结果盘、端点启动描述与启动快照准备
session.py      # 共享内存链路、Broker、端点生命周期与结果汇总
run_test.py     # 端到端传输测试的命令行入口
process.py      # 端点输出解析、就绪/完成/崩溃事件
report.py       # 载荷差异、串口状态与轮次结果签名
rounds.py       # 轮次闭包、保留与种子导出
artifacts.py    # 当前轮产物保护与中断清理
boot_snapshot.py # 启动快照缓存键与 initramfs 入口解析
ethernet/       # Linux 以太网按协议层拆分的载荷 (eth/ipv4/ipv6/tcp/udp)
hci/            # Linux 蓝牙 HCI 端点载荷与 H4 串口接线
ieee802154/     # IEEE 802.15.4 SPI 射频端点载荷与链路接线
```

## 端到端测试

```
make test-proto
make test-proto PROTOCOL=udp
make test-proto PROTO_BYTES=4194304 PROTO_CAPTURE=full
```

`make test-proto` 先经 `test-proto-prepare` 把全部 `(PROTO_BYTES 或
PROTO_SIZES) × PROTO_CHUNK_SIZES` 组合的载荷 ELF 与通用装载器 initramfs
打包到载荷目录, 并为每个组合建立内核启动到装载器入口的快照, 然后恢复快照
启动两个端点与帧级 Broker, 等待两端客户机载荷就绪并完成传输. 梯度测试与
多操作系统组合默认按可用 CPU 与可用内存自动并行运行至多 2 个组合
(`PROTO_JOBS=auto`, 也可给出正整数, 1 为串行; 自动取值按各端点主存占用
估算, 需要更多并发时显式指定), 各组合使用独立的输出目录与结果盘.
`PROTO_TX_OS` 与 `PROTO_RX_OS` 取 `linux` 或 `bsd`,
给出空格分隔的多个取值时依次运行全部发送端与接收端组合, 多操作系统组合的
输出位于 `os-<发送端>-<接收端>` 子目录. 端点启动时由通用装载器从结果盘读取本组合的载荷 ELF 并执行,
因此同一平台与角色组合的各个 size、chunk 与协议共享同一个启动快照. 测试结束
或中断时清理编译出的载荷与装载器产物; 仅当端点日志中检测到内核崩溃时保留
载荷产物以便定位, `make clean-proto` 可强制清理. 端点启动
快照缓存默认启用
(`PROTO_SNAPSHOT=1`): 首次运行在 `/init` 入口保存快照, 同一端点映像与平台
配置再次运行时恢复快照继续执行, 跳过固件与内核启动; 置 0 可关闭缓存.
缓存文件位于 `PROTO_SNAPSHOT_DIR` (默认 `build/proto_diff/snapshots/`).
`PROTO_ROUNDS` 控制同一载荷组合重复运行的轮数; 每轮开始时调用策略的
`start_round()` 清理轮内历史, 自适应权重与覆盖率语料跨轮保留; 链路动作与
变异随机流包含轮次号, 同一载荷的后续轮次使用不同的动作与变异选择.
`layered` 策略在无显式 `PROTO_MUTATION_FIELD` 时按轮交替选择协议开始阶段与
结束阶段, 在握手与关闭报文上施加报文结构变异: 非法标志组合、越界或错配的
首部长度字段、异常的选项长度与序号边界、IP 分片与扩展头字段取值等. 每轮在
临时目录执行并在离线比较后决定是否保留: 只有首次出现载荷内容差异或协议语义异常的轮次保留为
`round-<序号>-<签名前 8 位>` 目录; 协议语义异常包括语义差分不匹配以及
`invalid_response`、`unexp_resp`、`miss_resp` 计数非零. 产生 crash/panic
的轮次单独保留在 `crashes/` 下; 其余轮次在比较后删除. `rounds-summary.json` 记录运行轮数、
结果闭包与保留轮次. `coverage-attribution.json` 记录相对此前轮次新增的基本块与
迁移边, 并关联该轮事件日志中动作不是 `pass` 的帧记录的方向、帧序号、动作、
目标字段路径、变异操作与解析结果; 没有新增覆盖的轮次不产生条目. 设置 `PROTO_FUZZ_TIME` 为正秒数时改为限时模糊测试:
在时限内反复恢复端点快照运行, 每轮离线比较载荷结果文件与两端串口结果
标记; 出现新的结果变化时保持当前单一变异方案并推进方向, 否则轮换到下一个
方案并推进方向, 持续运行到设定时限后继续后续组合. 构建时设置
`PYREMU_EXEC_TRACE=1` 后, 端点把基本块执行轨迹导出到
`traces/<role>.trace`, 离线覆盖率与 Broker 的业务覆盖一起计入覆盖率语料,
并作为一轮的新覆盖反馈给变异策略. 变异策略按接收端解析结果调整各字段的
权重: 完整解析且字段数不少于原报文的变异提高权重, 在首部被截断或拒绝的
变异降低权重. `broker_metrics` 的 `parse_status` 与 `corrupt_parse_status`
分别统计全部输出报文与损坏报文在各解析状态下的数量. 测试启动时以 `YYYY-MM-DD HH:MM:SS test-proto: 开始测试 <协议>`
输出本地时间. 产生新的崩溃、载荷内容差异或语义差分不匹配的轮次以
`test-proto<载荷长度,分块>#轮次, upd(status,sig):` 输出, 其中
`status` 为结果状态, `sig` 为结果签名; 启用基本块追踪时还附带
`kern_cov(tx,rx): <tx>,<rx>` 内核网络栈区域覆盖比例, 取值以科学记数法百分比输出.
超时与纯端点失败属于链路故障注入下的正常处理, 不计入结果变化, 不输出更新行;
仅语义应答计数或链路、解析分类统计发生变化的轮次也不输出更新行, 仍更新覆盖率
语料、结果闭包与崩溃状态.
`status` 中还按非零计数给出 `parse_reject(N)` 与 `parse_truncated(N)`, 分别
表示解析器以 `unsupported` 或 `unknown` 拒绝的帧数以及截断的帧数; 链路策略
主动丢弃的计数只保留在 `rounds-summary.json` 的 `closure` 与
`retained_rounds` 的 `protocol.link` 字段中, 不写入状态行.
保留轮次的目录内保存 `seed-sequence.json`, 可直接作为 `--verify-seed` 的输入
重放整轮捕获的报文序列; 帧按 `{"tx": "hex"}` 或 `{"rx": "hex"}` 的紧凑形式
记录, 策略只保存摘要. 覆盖率语料保存在 `PROTO_CORPUS_DIR/corpus.bin`, 采用
带版本头的 zlib 压缩 pickle 序列化.
长度为 0 的载荷组合不参与限时 fuzz, 正常测试仍会运行.
限时 fuzz 期间每个组合保留一对常驻端点 worker: worker 进程只创建一次,
每轮从快照恢复并重建链路后端; 结果盘在测试进程的临时目录之外原地复用,
需要保留的轮次再复制到输出目录. 端点进程异常退出或启动失败时该轮立即终止,
不再继续重复发起同样的失败任务.

Broker 按协议接入语义模型, 在 `broker_metrics.feedback` 与事件日志中记录
应答反馈. 超时分为端点就绪 (`PROTO_READY_TIMEOUT`, 默认 120 秒)、就绪后
无 Broker 帧活动 (`PROTO_IDLE_TIMEOUT`, 默认 10 秒)、整体运行
(`PROTO_TIMEOUT`, 默认 1200 秒) 与语义应答 (`PROTO_SEMANTIC_TIMEOUT`,
默认 5 秒) 四层; `summary.json` 的 `timeout_layer` 记录命中的阶段. 记录写到
`output/test-proto/`:

- `broker.jsonl.gz`: Broker 的帧事件日志;
- `tx.log` 与 `rx.log`: 两个端点的完整输出;
- `traces/tx.trace` 与 `traces/rx.trace`: 启用基本块追踪构建时的物理内存执行轨迹;
- `summary.json`: 两端退出码、就绪与完成标记、超时阶段、Broker 统计、基本块覆盖摘要与耗时.

发送端与接收端分别用 `--tx-os` 与 `--rx-os` 指定, 可取 `linux` 或 `bsd`;
四种组合均受支持, 但涉及 FreeBSD 的组合只接受以太网协议族 (`eth`、`ipv4`、
`ipv6`、`tcp` 与 `udp`). FreeBSD 端点经 U-Boot EFI 引导根磁盘镜像, 由注入
根文件系统的 `/init` 装载器从第二个 virtio-blk 结果盘 `/dev/vtbd1` 读取载荷
ELF 并在匿名内存文件中执行, 根文件系统以只读方式挂载.

事件日志头记录两端操作系统与 `发送端->接收端` 变体. 给出 `--reference-log`
时, `differential.json` 除轨迹差分外还包含 `response_flow`, 按协议、规则与
请求方向列出双方响应步骤及语义结果计数, 并分别报告流程差异 `response.flow`
与结果差异 `response.result`; make 中以 `PROTO_REFERENCE_LOG=<日志>` 传入该选项.
给出 `PROTO_DIFF_CHECK=1` 并运行多个操作系统组合时, `tools/run/run_proto_cases.sh`
在全部组合完成后调用 `python -m bsp.trig_proto.report <输出根目录> --os-diff
--reference <参考组合>`, 以 `PROTO_DIFF_REFERENCE` 指定的组合为参考, 对每个
字节数与分块大小组合比较其余组合的归一化协议轨迹与响应流程; 存在协议轨迹、
响应流程或结果差异时返回非零:

```bash
make test-proto PROTO_TX_OS="linux bsd" PROTO_RX_OS=linux PROTO_DIFF_CHECK=1
python -m bsp.trig_proto.report output/test-proto \
    --os-diff --reference linux-linux
```

## 覆盖范围

当前载荷按协议层覆盖:

- `eth`: 链路层原始以太帧, 使用 AF_PACKET 在两端间收发, 校验 MAC 与载荷;
- `ipv4`: ICMP 回显请求与应答, 经 IPv4 原始套接字收发并核对载荷;
- `ipv6`: 通过链路本地地址上的 UDP 校验 IPv6 头、邻居发现与载荷;
- `udp`: IPv4 UDP 数据报, 校验数据报边界与载荷;
- `tcp`: IPv4 TCP 连接、握手、数据流与校验;
- `hci`: 蓝牙最小 HCI 控制器的初始化、连接与 ACL 转发, 隧道承载在以太类型
  `0x88B5` 上;
- `ieee802154`: IEEE 802.15.4 帧经 SPI 射频收发.

以太网各层载荷的公共代码位于 `ethernet/common.{c,h}` 与 `ethernet/init.c`,
每个协议层一个源文件, 按 `LAYER` 选择编译. 载荷按
`(offset * 131 + 7) & 0xFF` 生成并逐字节核对.

报文头结构定义存放在 `assets/yaml/protocols/` 下, 由 `index.yml` 登记协议名与
定义文件; 通用解析器按需加载协议定义并解析各层字段.

尚未覆盖、需要继续补充的部分:

- 链路层、IPv4、IPv6 与 UDP 载荷只通过套接字触发内核协议栈收发, 没有
  应用层重传, 仅在 `tcp` 或关闭故障策略时能稳定完成传输.
- IPv6 解析没有扩展头与 ICMPv6 ND 的完整差分覆盖.
- BLE 端点使用内核蓝牙宿主栈与 BlueZ l2test, 尚未补 SMP/ATT 字段模型;
  模型也不做跨 ACL 分片的 L2CAP 重组.
- FreeBSD 端点当前只覆盖以太网协议族; HCI 与 IEEE 802.15.4 载荷仍只有
  Linux 版本.
- IPv4 载荷的回显应答由内核处理, 发送端只核对内核生成的应答载荷.

## 端点

两个端点各自运行一个 S 模式内核，每个端点只有一张 `virtio_net`
网卡，不同 MAC。端点不共享内存，也不经过调试器注入寄存器。

## 以太网载荷

```
make -C bsp/trig_proto/ethernet tx BYTES=1048576
make -C bsp/trig_proto/ethernet rx BYTES=1048576
```

产物在 `build/proto_diff/`。发送端与接收端编译进不同的角色宏；数据按
`(offset * 131 + 7) & 0xFF` 流式生成与校验，不在客户机内缓存整个文件。

init 直接通过 ioctl 配置 `eth0`，不依赖 `iproute2`、`netns` 或完整 rootfs：

- `SIOCSIFADDR` 设置地址；
- `SIOCSIFNETMASK` 设置掩码；
- `SIOCGIFFLAGS` 与 `SIOCSIFFLAGS` 拉起接口。

MAC、IPv4 地址与子网掩码由 `TX_MAC`、`RX_MAC`、`TX_IP`、`RX_IP`、
`NETMASK` 指定，并传入 `run_test.py` 与 `launch.py`；对应的 make 变量为
`PROTO_TX_MAC`、`PROTO_RX_MAC`、`PROTO_TX_IP`、`PROTO_RX_IP` 与
`PROTO_NETMASK`。载荷不写入静态路由表，接口地址与掩码由内核自行维护路由；
两端地址须由非零子网掩码覆盖在同一子网内，内核才会为接口建立直连路由，
子网掩码 0.0.0.0 不生成该路由，校验时拒绝。

## 蓝牙内核配置

`hci` 协议端点依赖内核的 H4 串口 HCI 支持，配置由
`bsp/configs/linux/base.config` 与 `bsp/configs/linux/net-proto.config`
提供：

```
CONFIG_BT=y
CONFIG_BT_BREDR=y
CONFIG_BT_HCIVHCI=y
CONFIG_BT_HCIUART=y
CONFIG_BT_HCIUART_H4=y
```

修改后需要重新构建 Linux 内核。

## 内核调试配置

Linux 端点使用 `bsp/configs/linux/proto-debug.config`, 在基础与网络配置之上
启用 KASAN、KFENCE、UBSAN、`DEBUG_LIST`、`LIST_HARDENED`、
`BUG_ON_DATA_CORRUPTION`、`FORTIFY_SOURCE`、`HARDENED_USERCOPY`、
`INIT_ON_ALLOC_DEFAULT_ON`、`INIT_ON_FREE_DEFAULT_ON`、`SLUB_DEBUG_ON` 与
`DEBUG_NET`。启动参数包含 `panic_on_warn=1`, 使内核告警与内存检查报告转入
内核崩溃; 重新构建 Linux 内核后生效。

FreeBSD 端点使用 `bsp/configs/freebsd/GENERIC-PROTO`, 在 `GENERIC` 已启用的
`INVARIANTS`、`WITNESS` 与 `MALLOC_DEBUG_MAXZONES` 基础上启用 `DIAGNOSTIC`、
`DEBUG_REDZONE` 与 `SOCKBUF_DEBUG`。RISC-V 平台的 FreeBSD 尚无 KASAN 支持,
因此改用内存红区检查; 镜像生成时在 `loader.conf.local` 设置
`vm.redzone.panic="1"`。`bsp/build-freebsd.sh` 的 `FREEBSD_KERNEL_CONFIG`
默认取 `GENERIC-PROTO`, 重新构建镜像后生效。

崩溃识别覆盖内核 `BUG`、`panic`、`oops`、`UBSAN` 与红区或链表损坏等报告,
并统一按小写匹配。

## 部署矩阵

| 发送端 \ 接收端 | Linux | BSD |
|------------------|-------|-----|
| Linux | 已支持 | 已支持 |
| BSD | 已支持 | 已支持 |

- Linux 与 Linux：默认由 `session.py` 建立共享内存队列，两个端点经 fork
  继承同一组队列；`--transport socket` 改为 `launch.py` 启动端点，`--link`
  指向 Broker 的套接字。Broker 使用 `--frame ble-tun` 解析 HCI-over-Ethernet
  隧道。
- 涉及 BSD 的组合：`make test-proto PROTO_TX_OS=bsd` 或 `PROTO_RX_OS=bsd`
  选择 FreeBSD 端点；两者都可给出空格分隔的多个取值以运行全部组合。
  `test-proto-prepare` 先构建 `freebsd-init-loader` 与
  `build/freebsd-proto.img`; 后者由现有 `bsp/build-freebsd.sh` 的 world
  与内核构建产物生成, 注入装载器并把根文件系统设为只读. 端点启动时第一个
  virtio-blk 为根磁盘 `/dev/vtbd0`, 结果盘挂在 `0x10006000` 的第二个
  virtio-blk 设备上, 即 `/dev/vtbd1`. 两个端点可以共用同一份只读根磁盘镜像.
- FreeBSD 的载荷由 `bsp/trig_proto/ethernet/Makefile` 以 `OS=bsd` 使用
  FreeBSD sysroot 交叉编译; 结果盘设备取 `/dev/vtbd1`. 链路层载荷经
  `/dev/bpf` 收发原始以太帧, IP 与传输层载荷使用标准套接字.

`deploy.py` 的 `Deployment.validate()` 接受四种组合; 涉及 FreeBSD 时要求
协议属于以太网协议族, 其他协议以 `UnsupportedDeploymentError` 拒绝.

## Broker 对接

```bash
python -m pyremu.proto_diff broker \
    --socket /tmp/pd.sock --frame ble-tun --log events.jsonl.gz

python -m bsp.trig_proto.launch --role tx \
    --firmware build/elf/opensbi_fw_jump.elf \
    --kernel bsp/os/linux/arch/riscv/boot/Image \
    --initrd build/proto_diff/initramfs-tx-1048576.cpio.gz \
    --link /tmp/pd.sock
```

`launch.py` 用 `endpoint_platform()` 装配 `virtio_net`，用
`attach_link()` 安装 `LinkClientBackend`。默认链路是
`pyremu.proto_diff.shm_link` 的共享内存队列；`--transport socket` 时端点通过
`SocketNetLink` 连接 Broker，两端都用同一套帧格式：四字节大端长度前缀加
完整帧。

## 平台配置与后端接入

`link.py` 提供两个入口：

- `endpoint_platform(endpoint, ram_mb=128)`：以 `PlatformConfig.basic_machine()`
  为底，设置 net0 槽位的基址、中断与 MAC，把 net1 槽位的基址置 0，默认 128 MB
  内存；
- `attach_link(emu, link)`：在 net0 上安装 `LinkClientBackend`，返回设备与后端，
  后续由执行循环排空到达帧。

```python
from pyremu.emulator import Emulator
from pyremu.sock.net_link import SocketNetLink
from bsp.trig_proto import attach_link, endpoint_platform

endpoint = default_endpoints()[0]
emu = Emulator(endpoint_platform(endpoint))
link = SocketNetLink(path="/tmp/pd.sock")
net, backend = attach_link(emu, link)
```

## 检查

- 各端点 init 结束时打印 `DONE layer=... role=... rc=0`；失败时打印 `FAIL layer=... role=... rc=... reason=...`；
- 发送端打印 `TX bytes=...`，接收端打印 `RX bytes=... verify=ok`；
- 编排进程以这些标记停止端点，并检查退出码、Broker 统计与超时。

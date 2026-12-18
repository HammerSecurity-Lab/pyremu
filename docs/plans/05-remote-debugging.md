# 计划五 远程调试

**状态**: 实现中 (crypto、sock 的帧与安全已实现; 调试后端接口与本地模式已开始, 状态命令已迁移)

## Context

[rvdbg 调试器](../../pyremu/debug/) 与被调试的 `Emulator` 处于同一进程:
[pyremu/debug/cli/](../../pyremu/debug/cli/) 解析参数、装载固件并启动 REPL,
各操作类直接读写 `Emulator` 持有的 hart、`Bus`、中断控制器与符号表。
[pyremu/emulator.py](../../pyremu/emulator.py) 是纯执行引擎,
[pyremu/emu/run.py](../../pyremu/emu/run.py) 的 `run()` 负责连续执行,
执行中由 `notify_processor()` 置位停止标志并经 `_wake_event` 唤醒 Python 侧。
上述状态没有对进程外调用方暴露的接口。

远程调试要求把控制端与被调试进程分开: 控制端可以是另一台机器上的 rvdbg,
也可以是支持 GDB Remote Serial Protocol 的现成前端。当前实现没有传输层、请求协议与并发仲裁。

计划初稿把后端抽象、协议与目标侧服务放进同一个远程调试包, 调试器仍只有一种
模式。组织结构上有三个问题需要先定:

- 本地模式与远程模式共用同一套命令层, 但目标访问方式不同。不把两种模式拆成
  独立的包, 本地专用的平台装配、终端接管与快照实现会与远程客户端的连接状态
  混在一起。
- 传输、绑定策略、令牌与 TLS 被所有调试协议共用, 与调试语义无关。放在
  `pyremu/debug/remote/` 等于把网络与安全职责交给命令层。
- 后续适配多种调试协议时, 目标侧的调试操作必须先有与协议无关的定义。否则每
  增加一种协议都要复制一份请求分派与执行控制。

## 目标

- 调试器按目标位置分为两种模式: [pyremu/debug/local/](../../pyremu/debug/)
  直接持有 `Emulator`, [pyremu/debug/remote/](../../pyremu/debug/) 经协议访问
  目标。命令层与显示层留在 `pyremu/debug/`, 只依赖 `TargetBackend` 接口。
- 套接字通信与调试协议位于 [pyremu/sock/](../../pyremu/): `pyremu/sock/` 给出
  TCP、Unix 域套接字、长度前缀帧与安全, `pyremu/sock/rdp/` 给出与协议无关的
  消息、协议适配接口与各协议实现; 不导入调试命令层与 `Emulator`。
  `pyremu/debug/remote/` 导入该包, 实现远程模式的目标访问与目标侧服务。
- 密码学原语位于 [pyremu/crypto/](../../pyremu/), 不隶属于 `pyremu.sock`:
  令牌的生成与校验、常数时间比较等定义会被 TEE 证明、模块签名与磁盘映像校验
  复用。`pyremu/sock/sec.py` 只组合这些原语与标准库 `ssl`。
- 目标侧服务与连接管理位于 `pyremu/debug/remote/`, 持有 `Emulator`, 串行处理
  寄存器读写、内存读写、断点、单步与连续执行; 连续执行期间只接受暂停与状态
  查询。
- 新增一种调试协议只增加 `pyremu/sock/rdp/` 下的一个子包; 调试服务、传输、
  安全与命令层不随之修改。首版实现私有协议, GDB Remote Serial
  Protocol 作为后续阶段的子包。
- 客户端提供 `rvdbg --connect <地址>`; 目标侧提供
  `rvdbg <固件> --listen <地址>`, 启动后不进入 REPL。
- 协议覆盖 rvdbg 的主要只读与调试操作: hart 列表与状态、通用寄存器与 CSR、
  虚拟与物理内存读写、断点设置与清除、单步、连续执行、暂停、TLB 与缓存状态、
  设备区间、映像区间、磁盘映像摘要、符号模块清单。

## 运行期查询能力

协议栈端点测试需要在运行期间判断内核是否进入 panic/oops, 并读取调用栈. 该能力
复用计划五的传输与目标侧服务, 不另建控制套接字, 也不把调试语义写进
`pyremu/sock` 或 `bsp/trig_proto`.

分层如下:

- `pyremu/debug/backend.py` 与 `pyremu/debug/local/backend.py`: 在现有
  `TargetBackend` 上增加只读的 `console_text` 与 `stack_frames`; 本地后端
  复用 `StackWalkOps`, 不另写调用栈回溯.
- `pyremu/sock/tcp.py` 与 `pyremu/sock/unix.py`: 监听与连接.
- `pyremu/sock/rdp/`: 与协议无关的请求、响应与私有协议编解码.
- `pyremu/debug/remote/service.py`: 把 `Request` 分派到 `TargetBackend` 的
  操作表, 维护 `RUNNING/STOPPED/EXITING` 状态.
- `pyremu/debug/remote/server.py` 只依赖 `ProtocolAdapter`, 不直接解码私有协议.
- `bsp/trig_proto/launch.py` 以 `LocalBackend` 构造 `DebugService`, 启动
  `DebugServer`; 端口由端点会话分配并写入摘要.

查询操作:

- `status`: 运行状态、hart 数量、PC/模式、停止原因、关机/复位请求.
- `console`: UART 最近发送字节; panic/oops 与 `Call Trace` 的判定位于
  `bsp/trig_proto/crash.py`, 不进入调试器.
- `stack`: 读取各 hart 的 PC、`ra`、`sp`、`s0`, 复用 `StackWalkOps` 的帧指针
  链; 当前是只读快照, 执行控制与暂停属于后续阶段.

暂停由服务向 emulator 置位停止标志并在指令边界生效; 端点主循环把同一停止原因
交回服务, 查询完成后恢复执行. 端点正常 shutdown、超时或异常退出时服务进入
`EXITING`, 回复最后一个状态后关闭监听.

## 包结构

```
pyremu/debug/                  # 命令层与显示层, 与目标位置无关
  backend.py                   # TargetBackend 接口与请求、响应数据类型
  cli/                         # 参数解析, 不导入 pyremu.sock 与 Emulator
  dispatch.py, reg.py, mem.py, ...   # 现有命令模块, 经 backend 访问目标
  local/                       # 本地模式
    backend.py                 # LocalBackend, 直接持有 Emulator
  remote/                      # 远程模式
    backend.py                 # RemoteBackend, 控制端
    client.py                  # 连接、握手与断线处理
    service.py                 # DebugService, 目标侧, 独占 Emulator
    server.py                  # 目标侧监听、连接独占与请求分派
    types.py                   # 查询结果类型
pyremu/sock/                   # 套接字、字节流与安全
  errors.py                    # 错误码与 SockError
  frame/                       # 长度前缀帧, 供私有协议使用
    layout.py                  # 头部、长度与校验码的字节布局
    codec.py                   # 帧的编码与解码
  tcp.py                       # TCP 监听、连接与超时
  unix.py                      # Unix 域套接字的监听、连接与清理
  sec.py                       # 绑定策略、令牌校验与 TLS 配置
  rdp/                         # remote debug protocol
    README.md                  # 包名含义、分层与扩展方式
    msg.py                     # 与协议无关的请求、响应、事件与停止原因
    adapter.py                 # ProtocolAdapter 接口与能力描述
    private/                   # 私有协议
      codec.py                 # 帧到消息的编解码与错误码
      consts.py                # 操作码、请求编号与版本字段
    gdb/                       # GDB Remote Serial Protocol
      codec.py                 # 包边界、校验和、转义与 ACK/NACK
      packets.py               # 请求与应答的映射
      features.py              # qXfer 的目标描述 XML
pyremu/crypto/                 # 跨子系统的密码学原语
  token.py                     # 令牌的生成、解析与校验; 常数时间比较直接使用
                               #   cryptography 库的 constant_time.bytes_eq
```

物理层、链路层、网络层与传输层由宿主内核提供, `pyremu/sock/` 只实现套接字
之上的字节流处理与安全: `frame/` 给出帧结构与编解码, `tcp.py` 与 `unix.py`
给出监听与连接, `sec.py` 承担绑定、令牌与 TLS. 不建立 phys、link、ipvx 与
tcpip 模块, 这些层在 pyremu 内没有实现与状态.

`rdp/` 是 remote debug protocol 的缩写. 包内把调试语义、协议适配接口与具体
协议分开: `msg.py` 只表达调试语义; `adapter.py` 给出扩展接口; `private/`
与 `gdb/` 各自实现一种协议的编解码. 分帧、校验、应答确认与请求编号由各协议
子包处理, 不进入 `msg.py`.

依赖方向:

- `pyremu.debug` 的命令层不导入 `pyremu.sock`、`pyremu.emulator` 与
  `pyremu.debug.local`、`pyremu.debug.remote`。
- `pyremu.debug.local` 导入 `pyremu.emulator`, 只实现本地目标。
- `pyremu.debug.remote.backend` 与 `client` 只导入 `pyremu.sock` 的字节流与
  `pyremu.sock.rdp`, 不导入同包的 `service` 与 `server`。
- `pyremu.debug.remote.service` 导入 `pyremu.emulator` 与
  `pyremu.sock.rdp.msg`; `server` 再导入字节流、安全与协议适配。
- `pyremu.debug.remote.service` 只导入 `TargetBackend` 与 `rdp` 消息,
  不导入 `Emulator` 或套接字实现; 控制台与调用栈由后端提供.
- `pyremu.sock` 不导入 `pyremu.debug` 与 `pyremu.emulator`。
- `pyremu.crypto` 不导入项目内其它子系统, 只可使用 `pyremu.utils` 的通用工具; `pyremu.sock.sec` 可导入
  `pyremu.crypto`, 其余套接字模块不直接使用密码学原语。
- `pyremu.sock.rdp` 只做消息与字节的互转, 不导入 `tcp.py`、`unix.py` 与
  `sec.py`; `rdp.private` 可导入 `pyremu.sock.frame`, `rdp.gdb` 自带分帧。

分帧、绑定、令牌与 TLS 不放在 `pyremu/debug/remote/` 的理由: 这些能力被
私有协议与 GDB Remote Serial Protocol 共用, 且与调试命令层无关。
`pyremu/debug/remote/` 只保留远程模式的后端、服务与连接管理, 套接字通信位于
`pyremu/sock/`, 调试协议位于 `pyremu/sock/rdp/`。

[pyremu/debugger.py](../../pyremu/debugger.py) 是命令行入口, 按参数选择本地、
远程或监听模式, 分别调用各模式包的启动函数; 嵌入式查询服务经
`pyremu.debug.remote.api` 启动, 不经过 `debugger.py`。

## 协议扩展接口

`rdp` 是 remote debug protocol 的缩写, 容纳与协议无关的调试消息、协议适配接口
与各具体协议的实现. `msg.py` 只表达调试语义, 不包含分帧、校验、应答确认与
请求编号; `adapter.py` 定义 `ProtocolAdapter`; `private/` 与 `gdb/` 各自实现
一种协议.

`ProtocolAdapter` 的接口:

- `name`、`version` 与 `capabilities`: 协议名、版本与能力集合, 供握手、日志与
  能力查询使用.
- `feed(data: bytes) -> list[Request | Pause]`: 增量解码. 输入是任意切分的
  字节流, 返回已经完整的请求与暂停事件; 不足一包的数据留在适配器内部. 分帧
  方式由具体协议决定, 私有协议使用长度前缀, GDB 使用 `$` 与 `#` 包围的包.
- `encode(event: Response | StopEvent) -> bytes`: 把响应与停止通知编码为字节.
- `on_connect()` 与 `on_close()`: 连接建立后的握手与能力协商, 以及断开后的
  资源清理.

`msg.py` 的类型:

- `Request`: 操作码与参数, 不要求请求编号.
- `Response`: 对应 `Request` 的结果或错误.
- `StopEvent`: 断点命中、全部 hart 停机、关机或复位请求、时钟源超时、执行错误
  与客户端断开; 可以不由请求触发.
- `Pause`: 传输线程置位的暂停事件.

请求编号、应答确认与重传属于具体协议, 不进入服务层: 私有协议在 `private/` 内
给请求编号并配对响应; GDB 的 ACK/NACK、`vCont` 与停止应答(stop reply)在
`gdb/` 内处理. `DebugService` 只接收与发送 `msg.py` 的类型, 两种协议共用同一
套执行控制与状态机.

协议差异由适配器吸收:

- 分帧: 私有协议使用长度前缀; GDB 使用 `$` 与 `#` 包围的包, 另有校验和与
  转义.
- 多 hart: 私有协议使用 hart 编号字段; GDB 映射为线程编号.
- 目标描述: 私有协议按消息返回元数据; GDB 经 `qXfer:features` 与
  `qXfer:memory-map` 返回 XML.
- 异步事件: 私有协议的停止原因作为独立响应; GDB 的停止原因为停止应答, 暂停
  请求为单字节 `0x03`.

新增协议时新增 `rdp/` 下的一个子包, 实现 `ProtocolAdapter`; 服务、传输、安全
与命令层不随之修改. `rdp/README.md` 说明包名、分层与新增协议的步骤.

## 可靠性设计

- **单线程所有权**: `DebugService` 的执行线程独自访问 `Emulator`。传输线程只
  把请求放入队列, 暂停请求只调用 `notify_processor()`, 不读写 hart、`Bus` 与
  设备状态。
- **状态机**: 目标按 `DETACHED`、`STOPPED`、`RUNNING`、`EXITING` 四种状态
  处理请求。读写寄存器、内存与断点只在 `STOPPED` 接受, 其余状态返回 `busy`;
  `continue` 只在 `STOPPED` 接受, 进入 `RUNNING` 直到出现停止原因。
- **请求与响应**: 私有协议给每个请求编号与操作码, 响应与请求一一对应。执行
  期间到达的暂停请求单独编号, 不占用 `continue` 的响应。重复编号的请求在原
  请求完成前只排队一次, 避免重试引起重复写入。GDB 的 ACK/NACK 与停止应答由
  `rdp/gdb/` 处理, 服务层不感知。
- **停止原因**: 断点命中、全部 hart 停机、关机或复位请求、时钟源超时、执行
  错误与客户端断开分别给出稳定的停止原因码, 由客户端恢复 REPL 状态。
- **版本与能力**: 私有协议在握手时交换主次版本与能力集合; GDB 经
  `qSupported` 协商能力。缺少必需能力的对端拒绝连接并给出错误码; 未知的可选
  能力忽略。
- **连接独占**: 一个连接独占目标, 第二个连接在首个连接关闭前收到拒绝响应。
  连接关闭后释放请求队列与符号模块登记, 允许重新连接。执行期间断开时, 目标
  在下一指令边界暂停并保留状态。
- **安全**: 默认只绑定 `127.0.0.1`; 绑定其他地址时必须在命令行显式给出, 并在
  握手阶段校验令牌, 令牌取自环境变量或文件。协议不提供任意代码执行、文件写入
  或符号文件上传, 只暴露调试所需的内存与寄存器访问。传输可选 TLS。

## 实现风险与应对

| 问题 | 应对 |
|------|------|
| 字节流不保留消息边界 | 私有协议使用长度前缀帧, GDB 适配器按 `$` 与 `#` 切分包; 读取侧维护累积缓冲区, 剩余字节留到下一次读取 |
| 长度字段与包长不可信 | 帧长上限、包长上限与操作码白名单; 超限、校验和错误、截断或未知操作码不分配内存, 返回稳定错误码并关闭连接 |
| 写入不完整 | 使用 sendall 或循环写入并处理 EINTR; 写失败按断线处理 |
| 套接字与文件描述符泄漏 | 监听套接字、连接与 `Emulator` 均由 with 或 try/finally 关闭; 先停服务线程, 再停终端桥接与看门狗, 最后关闭 `Emulator` |
| 对端异常断开 | 捕获 ConnectionResetError 与 BrokenPipeError; 执行中断开时在下一指令边界暂停, 保留 hart 状态 |
| 半开连接 | 握手超时与空闲超时; 可选 TCP keepalive; 超时后按断线处理 |
| 请求队列无界增长 | 有界队列; 满时返回 busy, 不阻塞传输线程 |
| 响应与请求失配 | 私有协议每连接一个写线程, 响应带请求编号, 允许乱序完成但不允许丢失; GDB 按包序与停止应答处理 |
| 重复请求 | 私有协议的请求编号在连接内唯一, 原请求未完成时重复编号只登记一次; GDB 的包重传由适配器的 ACK 状态处理 |
| 并发访问 `Emulator` | 执行线程独占访问; 传输线程只入队与置暂停标志; 不跨线程读写 hart、`Bus` 与设备 |
| 版本或能力不一致 | 握手校验主版本与必需能力; 不满足时拒绝连接并给出错误码 |
| 令牌泄漏 | 常数时间比较; 不写入日志; 限制失败次数; 只从环境变量或文件读取 |
| TLS 配置错误 | 启动时校验证书与私钥, 失败即终止; 不降级为明文连接 |
| Unix 域套接字残留 | 启动前检查并删除残留文件; 路径长度按平台上限校验; 退出时删除 |
| 端口被占用 | 监听失败时报告地址与原因; 允许调用方选择其他端口; 使用 SO_REUSEADDR |
| 大块内存读取与快照 | 单次读取上限并分块传输; 快照只传句柄 |
| 终端输入争用 | `--listen` 不启动 stdin 转发; 远程客户端不接收终端字节流 |

## 步骤

1. 定义后端接口。在 [pyremu/debug/](../../pyremu/debug/) 新增 `backend.py`,
   给出 `TargetBackend` 与请求、响应数据类型: hart 列表与状态、寄存器、CSR、
   内存、断点、执行控制、TLB 与缓存、设备区间、映像区间与符号模块元数据。
2. 实现本地模式。新增 `pyremu/debug/local/backend.py` 的 `LocalBackend`, 保持
   现有的直接访问。命令层逐个域改为经后端调用, 先迁移读操作, 再迁移写操作与
   执行控制; 每一步由现有 `tests/test_dbg/` 用例验证行为不变。
3. 拆分模式包与入口。把 `DebuggerBase` 持有的 `Emulator` 引用改为
   `TargetBackend`; [pyremu/debug/exec.py](../../pyremu/debug/exec.py)、
   [pyremu/debug/base.py](../../pyremu/debug/base.py) 与
   [pyremu/debug/attrs.py](../../pyremu/debug/attrs.py) 中的 `Emulator` 类型
   改为后端类型。`pyremu/debugger.py` 按参数选择模式, 各模式包提供启动函数。
4. 实现传输、安全与密码学原语。`pyremu/crypto/token.py` 已实现令牌的生成、
   解析与校验, 常数时间比较使用 `cryptography.hazmat.primitives.constant_time.
   bytes_eq`; 新增 `pyremu/sock/errors.py`, 给出错误码与 `SockError`;
   `pyremu/sock/frame/` 的 `layout.py` 定义帧头、载荷长度与校验码的布局,
   `codec.py` 给出帧的编码与解码, 数据不足时返回 `None`, 缓冲区由协议操作
   对象维护; 新增 `pyremu/sock/tcp.py` 与 `pyremu/sock/unix.py`, 给出监听、
   连接、部分读写与超时; `pyremu/sock/sec.py` 组合 `pyremu.crypto` 与标准库
   `ssl`, 给出绑定策略、令牌校验与可选 TLS。这些模块不导入协议、调试服务
   与 `Emulator`。
5. 定义调试消息、扩展接口与私有协议。新增 `pyremu/sock/rdp/README.md`, 说明
   包名、分层与新增协议的步骤; `msg.py` 给出与协议无关的请求、响应、停止
   事件与暂停事件; `adapter.py` 给出 `ProtocolAdapter` 的 `feed`、`encode`、
   `on_connect` 与 `on_close`; `private/codec.py` 与 `private/consts.py` 给出
   私有协议的帧到消息编解码、操作码、请求编号、错误码与版本字段。请求与响应只
   承载数值、
   字节串与字符串, 不传输 Python 对象; 符号与栈回溯的格式化留在客户端。
6. 实现目标侧服务。新增 `pyremu/debug/remote/service.py` 的 `DebugService`:
   独占 `Emulator` 的执行线程、四状态机、请求队列与停止原因。服务只接收
   `msg.py` 定义的数据类型, 不感知帧格式、连接与具体协议。
7. 实现目标侧服务端与监听模式。新增 `pyremu/debug/remote/server.py`, 接受
   连接、完成握手、校验令牌与版本, 并经 `ProtocolAdapter` 把字节解码为
   `msg.py` 的消息交给 `DebugService`。`--listen` 模式装载 `Emulator` 后启动
   服务, 不启动 REPL。
8. 实现控制端。`pyremu/debug/remote/backend.py` 的 `RemoteBackend` 把后端操作
   映射为协议消息, `client.py` 负责连接、握手、超时与断线。命令行增加
   `--connect` 与 `--listen`, 两者互斥; `--connect` 可选择协议, 首版只有自有
   协议。
9. 处理符号、映像与终端。符号文件由客户端读取并建立索引, 目标侧只报告映像的
   物理地址范围与已登记模块的元数据, 模块内容校验所需的内存读取经协议完成。
   `--listen` 模式不启动 `TerminalIO` 的 stdin 转发, 避免目标进程与控制端争用
   宿主标准输入; UART 输出仍按现有路径写入日志或标准输出。远程客户端不接收
   受调试程序的终端字节流, 该能力留到后续阶段。
10. 适配后续协议。新增 `pyremu/sock/rdp/gdb/` 子包: `codec.py` 实现包边界、
    校验和、转义与 ACK/NACK; `packets.py` 把 `?`、`g`/`G`、`p`/`P`、`m`/`M`、
    `Z`/`z`、`s`、`c`、`C`、`vCont` 映射到 `msg.py` 的同一组消息;
    `features.py` 给出 `qXfer:features` 与 `qXfer:memory-map` 的 XML. 多 hart
    映射为 GDB 的线程。调试服务与传输不随协议修改。
11. 故障注入与资源验证。`tests/test_remote_debug.py` 覆盖半帧、多帧拼接、非法长度、
    校验和错误、未知操作码、握手版本不符、令牌错误、执行中断开、重复请求编号
    与队列满; 对两种适配器的增量解码与分帧差异增加用例, 并对编解码增加随机
    字节输入的边界用例。每个用例结束比较 `/proc/self/fd` 的条目数, 确认监听
    套接字、连接与 `Emulator` 的资源均已释放。

## 涉及文件

| 文件 | 改动 |
|------|------|
| pyremu/debug/backend.py | 新增 `TargetBackend` 与请求、响应数据类型 |
| pyremu/debug/local/ | 新增本地模式包, 含 `LocalBackend` |
| pyremu/debug/remote/backend.py | 新增 `RemoteBackend` |
| pyremu/debug/remote/client.py | 新增连接、握手与断线处理 |
| pyremu/debug/remote/service.py | 新增协议无关的 `DebugService` |
| pyremu/debug/remote/server.py | 新增目标侧监听、连接独占与请求分派 |
| pyremu/debug/base.py | 持有 `TargetBackend`, 不导入 `Emulator` |
| pyremu/debug/attrs.py | 共享属性的类型改为后端与调试数据类型 |
| pyremu/debug/exec.py | 单步、连续执行、暂停与快照经后端 |
| pyremu/debug/reg.py | 通用寄存器与 CSR 读写经后端 |
| pyremu/debug/mem.py | 虚拟与物理内存读写经后端 |
| pyremu/debug/breakpoint.py | 断点设置、清除与命中检查经后端 |
| pyremu/debug/status.py | hart 状态与 CSR 位域经后端 |
| pyremu/debug/tlb_cache.py | TLB 与 L2 缓存状态经后端 |
| pyremu/debug/mmu_view.py | PMP、SATP 与页表遍历经后端 |
| pyremu/debug/device_map.py | 设备总线区间经后端 |
| pyremu/debug/bins.py | 映像与物理地址范围经后端 |
| pyremu/debug/disk.py | 磁盘映像摘要由客户端解析, 路径由后端给出 |
| pyremu/debug/sym/ | 符号索引留在客户端, 模块元数据与内存读取经后端 |
| pyremu/debug/cli/ | 增加 `--connect`、`--listen` 与令牌参数, 不导入套接字模块 |
| pyremu/debugger.py | 按参数选择本地、远程与监听模式 |
| pyremu/sock/errors.py | 新增错误码与 SockError |
| pyremu/sock/frame/layout.py | 新增帧头、长度与校验码的字节布局 |
| pyremu/sock/frame/codec.py | 新增帧的编码与解码 |
| pyremu/sock/tcp.py | 新增 TCP 监听、连接与超时 |
| pyremu/sock/unix.py | 新增 Unix 域套接字的监听、连接与清理 |
| pyremu/sock/sec.py | 新增绑定策略、令牌校验与可选 TLS |
| pyremu/crypto/token.py | 新增令牌生成、解析与校验, 供各子系统复用 |
| pyremu/utils/wrapper.py | 新增 raise_as 上下文管理器 |
| pyremu/sock/rdp/README.md | 新增包名含义、分层与扩展方式 |
| pyremu/sock/rdp/msg.py | 新增协议无关的请求、响应、事件与停止原因 |
| pyremu/sock/rdp/adapter.py | 新增 `ProtocolAdapter` 接口、能力描述与握手 |
| pyremu/sock/rdp/private/codec.py | 新增私有协议的帧到消息编解码 |
| pyremu/sock/rdp/private/consts.py | 新增操作码、请求编号、错误码与版本字段 |
| pyremu/sock/rdp/gdb/codec.py | 后续阶段新增包边界、校验和、转义与 ACK/NACK |
| pyremu/sock/rdp/gdb/packets.py | 后续阶段新增 GDB 请求与应答的映射 |
| pyremu/sock/rdp/gdb/features.py | 后续阶段新增 qXfer 的目标描述 XML |
| pyremu/emulator.py | 提供执行状态查询, 不改变 `notify_processor()` 语义 |
| tests/test_sock.py | 新增帧与安全配置用例 |
| tests/test_remote_debug.py | 新增协议、服务、传输与回环集成用例 |
| tests/test_dbg/ | 本地模式经后端后的行为回归 |

## 依赖与前置

- 后端抽象必须先完成, 且 `tests/test_dbg/` 全部通过; 在此之前不实现协议层,
  避免同一状态访问出现两套路径。
- 协议扩展接口先于具体协议定稿; 私有协议与 GDB 子包都只实现 `ProtocolAdapter`,
  不在服务层加入协议分支。GDB 子包在接口稳定后加入, 避免同一调试操作出现两套
  映射。
- 模式包与 `pyremu/sock` 的依赖方向由静态用例检查, 与
  [tests/test_ops/test_cyclic_deps.py](../../tests/test_ops/test_cyclic_deps.py)
  检查 `nexus` 的做法相同。
- 快照与回滚在首版只支持目标侧快照句柄: 客户端取得句柄、按句柄回滚, 不传输
  整份内存副本。该选择取决于 `HartSnapshot` 与内存变更表的大小, 实施前需按
  实际固件测量。
- 符号模块的部署校验会读取目标内存, 远程模式下该读取走协议; `--sym-dir` 与
  模块登记仍由客户端负责, 与 [计划一](01-internationalization.md) 的用户可见
  字符串无依赖。
- 与 [计划三](03-chip-dts-platform.md) 的设备区间列举共用 `devices` 命令的
  数据结构, 本计划只增加后端边界, 不修改区间分配规则。
- 协议适配的测试与传输测试分开: `DebugService` 在同一进程内直接实例化,
  协议与连接测试使用临时端口或套接字对, 不依赖外部网络。

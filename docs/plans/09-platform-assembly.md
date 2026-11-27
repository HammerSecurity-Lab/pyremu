# 计划九 平台装配对外设与中断控制器的导入屏蔽

**状态**: 待确认

## Context

`pyremu/emulator.py` 与 `pyremu/emu/setup.py` 目前直接导入 `CLINT`、`PLIC`、
`IMSIC` 与 `APLIC`, 并按 `interrupt_mode` 分支创建控制器、注册 MMIO 区间、
绑定中断源与接线到每个 hart. 外设侧已由
[platform/devices.py](../pyremu/platform/devices.py) 的 `build_peripherals`
集中创建, 但 `Emulator` 仍逐个声明设备字段并把名字映射回字段; `native.py`
也直接读取 `self.uart`、`self.virtio_blk`、`self.plic`、`self.aplic` 与
`self.imsic` 编组 FFI 上下文.

后果:

- 新增一种外设或更换中断控制器需要修改 `Emulator`、`SetupOps` 与
  `NativeOps` 的字段与分支, 即使该设备对执行流程没有特别语义;
- AIA 与 legacy 的差异散落在装配、hart 接线与每轮 FFI 编组三处;
- 单元测试无法用替身替换中断控制器, 只能构造真实控制器.

Rust 侧已把设备寄存器语义收敛到 `MmioDevice` 与 `BusCtx`, 指令执行不再
接收具体设备, 见 [2026-11 变更记录](../changelogs/2026-11.md). 本计划把同一原则应用到 Python 装配层: `Emulator` 只依赖
装配结果与能力, 不导入任何具体设备或中断控制器.

## 目标

1. 中断控制器的创建、MMIO 注册、中断源路由、hart 接线与 FFI 状态绑定集中到
   一个对象, 由唯一一个工厂函数按 `interrupt_mode` 选择实现.
2. `pyremu/emulator.py` 不再导入 `CLINT`、`PLIC`、`IMSIC` 或 `APLIC`.
3. 外设按能力而不是按名字访问: 控制台、可停止设备、可重置设备与 FFI 设备
   各自给出视图, 新增外设不需要修改 `Emulator`.
4. 对外行为与公开属性保持兼容, 现有用例全部通过.

## 非目标

- 不改变客机可见的中断号、地址布局与设备树内容.
- 不修改 `Hart` 持有的 `plic` 与 `imsic` 字段. 让 hart 只持有一个中断视图
  需要重写陷态处理, 列为后续独立计划.
- 不引入新的第三方依赖.

## 设计

### 一. `pyremu/interrupt/fabric.py`

```python
class InterruptFabric:
    @classmethod
    def create(cls, config, *, clint, sink, kick, wake) -> "InterruptFabric":
        """按 interrupt_mode 创建控制器; 唯一导入具体控制器的地方."""

    def attach(self, bus) -> None:        # 注册 MMIO 区间与中断源路由
    def bind_hart(self, hart) -> None:    # 设置 hart 的中断控制器视图
    def bind_ffi_states(self, states) -> None
    def reset(self) -> None
    def controllers(self) -> tuple[InterruptController, ...]
```

当前 `SetupOps._setup_interrupt_controllers` 的全部逻辑迁入 `create` 与
`attach`, 包括 AIA 下 APLIC M 域的创建、virtio-net-M 中断源绑定与
`set_fallback`. `CLINT` 一并由工厂创建, 使调用方不再区分定时器与外部中断
控制器.

### 二. `pyremu/platform/devices.py` 的设备集合

`build_peripherals` 返回 `DeviceSet`:

```python
class DeviceSet(Mapping[str, Device]):
    @property
    def console(self) -> ConsoleDevice | None: ...
    @property
    def resettable(self) -> Iterable[Resettable]: ...
    @property
    def stoppable(self) -> Iterable[Stoppable]: ...
```

控制台、可停止与可重置分别以 `typing.Protocol` 声明, 由现有设备隐式满足.
`Emulator` 内部改用能力视图, 公开字段 `uart`、`virtio_blk` 等保留为从
`DeviceSet` 读取的只读 property.

### 三. `native.py` 的 FFI 编组

新增 `FfiPlatformView`, 由中断装配对象与外设集合共同构造, 给出
`uart_ctx()`、`interrupt_ctx()` 与 `devices_ctx()`. `NativeOps` 只读取这三个
入口, 不再判断当前是 PLIC 还是 APLIC, 也不再逐个设备取字段.

## 步骤

### 一. 中断装配对象

新增 `fabric.py`, 迁移 `_setup_interrupt_controllers`; `emulator.py` 与
`emu/setup.py` 改为只导入 `InterruptFabric`. `plic`、`imsic`、`aplic` 与
`clint` 属性委托给装配对象.

### 二. 设备集合

`build_peripherals` 返回 `DeviceSet`; 删除 `_declare_device_slots` 与逐名字段
映射; `close`、`reset_internal_state` 与 `_init_termio` 改用能力视图.

### 三. FFI 编组

把 `NativeOps` 中的设备上下文构造迁入 `FfiPlatformView`; 补充 PLIC 与 AIA
两种模式下的差分用例, 覆盖每轮编组的字段取值.

### 四. 验证

现有 Python 用例按子系统分组全部通过; `ruff check .` 通过; 两种模式的 Linux
启动到 shell 各跑一次, 确认设备树、中断号与控制台输出不变.

## 验收标准

- `pyremu/emulator.py` 不出现具体设备或中断控制器的导入;
- 新增一种外设只需实现协议并在平台层登记, 不修改 `Emulator`;
- 公开属性与设备树内容不变, 现有用例全部通过;
- legacy 与 AIA 各跑一次启动到 shell.

from collections.abc import Callable
import copy
import io
import sys

import pytest
from rich.console import Console

from pyremu.configs_aux import examed_elf_dir, force_config, path_join
from pyremu.debug import Debugger
from pyremu.debug.local.backend import LocalBackend
from pyremu.emu.hart import Hart
from pyremu.emulator import Emulator
from pyremu.platform import PeripheralConfig, PlatformConfig
from pyremu.utils.parse_bin import FirmwareImage, parse_firmware

AIA_IMSIC_M_BASE = 0x2400_0000
AIA_IMSIC_S_BASE = 0x2800_0000
AIA_APLIC_S_BASE = 0x0C00_0000
AIA_APLIC_M_BASE = 0x0C00_8000

TEST_RAM_BASE = 0x8000_0000


@pytest.fixture(autouse=True, scope="session")
def _stable_feature_knobs():
    """构建选项不应改变用例结果: 会话内把可运行时切换的特性开关固定为开启.

    ``PYREMU_NO_TLB`` 在每次查询与插入时读取, 故可在此临时覆盖; 关闭 TLB 的
    构建若直接跑用例, 与 TLB 数据结构相关的用例会整体失效, 掩盖真正的回归.
    ``PYREMU_NO_L2`` 在模块导入时取值为常量, 无法在此覆盖, 依赖 L2 行为的
    用例改用 skipif 处理.
    """
    with force_config("PYREMU_NO_TLB", 0):
        yield


# 测试代码所在的物理地址.
TEST_PROG_PA = 0x8000_8000

# 三级页表在测试平台 RAM 内的基址, 一级为根页表.
TEST_PT_L1_BASE = 0x8000_0000
TEST_PT_L2_BASE = 0x8000_1000
TEST_PT_L3_BASE = 0x8000_2000

# 用例使用固定的外设基址, 不随 mk/ 下的编译选项变化; 基址取 0 表示该设备在
# 本次用例中不注册, 需要关闭某个设备的用例显式传入 0 覆盖本表.
TEST_PERIPH_BASES: dict[str, int] = {
    "uart_base": 0x1000_0000,
    "spi_base": 0x1000_1000,
    "i2c_base": 0x1000_2000,
    "gpio_base": 0x1000_3000,
    "watchdog_base": 0x1000_4000,
    "crng_base": 0x1000_6000,
    "power_base": 0x0010_0000,
    "clint_base": 0x0200_0000,
    "plic_base": 0x0C00_0000,
}


def make_test_config(
    *,
    harts_num: int = 1,
    ram_base: int = TEST_RAM_BASE,
    ram_size: int | None = None,
    prog_cnt: int | None = None,
    pmp_entries: int | None = None,
    **periph_fields: int,
) -> PlatformConfig:
    """构造测试用的平台配置.

    RAM 基址与程序装载地址固定为 0x8000_0000, 不随 mk/ 下的编译选项变化.
    prog_cnt 缺省时与 ram_base 相同, ram_size 缺省时取 PlatformConfig 的默认值.
    外设基址取 TEST_PERIPH_BASES 的固定值, periph_fields 按 PeripheralConfig 的
    字段名覆盖, 使用例不随 mk/ 下的编译选项变化.
    """
    periph = dict(TEST_PERIPH_BASES)
    periph.update(periph_fields)
    config = PlatformConfig(
        harts_num=harts_num,
        ram_base=ram_base,
        prog_cnt=ram_base if prog_cnt is None else prog_cnt,
        periph=PeripheralConfig(**periph),
    )
    # 测试平台不声明保留内存区间; 涉及保留区间的用例自行给出
    config.reserved_memory_ranges = []
    if ram_size is not None:
        config.ram_size = ram_size
    if pmp_entries is not None:
        config.pmp_entries = pmp_entries
    return config


@pytest.fixture
def emu_factory():
    """按给定配置构造 Emulator, 并在用例结束后关闭本用例创建的全部实例."""
    created: list[Emulator] = []

    def create(config: PlatformConfig, **kwargs) -> Emulator:
        emu = Emulator(config, **kwargs)
        created.append(emu)
        return emu

    yield create
    for emu in reversed(created):
        emu.close()


@pytest.fixture
def multi_hart_emu():
    """装载多 hart 内核的 2-hart 模拟器."""
    config = PlatformConfig.basic_machine()
    config.harts_num = 2
    # 时钟源取固定值, 使 mtime 的推进量与项目的编译选项无关.
    config.timebase_freq = 10_000_000
    emu = Emulator(config)
    kernel = parse_firmware(path_join(examed_elf_dir(), "kernel.elf"))
    assert kernel is not None, "kernel.elf 解析失败"
    emu.load_firmware(kernel)
    return emu


def make_test_emu(
    *,
    harts_num: int = 1,
    ram_size: int | None = None,
    ram_base: int = TEST_RAM_BASE,
    prog_cnt: int | None = None,
    pmp_entries: int | None = None,
    **periph_fields: int,
) -> Emulator:
    """按测试平台配置构造 Emulator, 参数含义同 make_test_config."""
    return Emulator(
        make_test_config(
            harts_num=harts_num,
            ram_size=ram_size,
            ram_base=ram_base,
            prog_cnt=prog_cnt,
            pmp_entries=pmp_entries,
            **periph_fields,
        )
    )


def make_test_ram(
    size: int = 2 * 1024 * 1024,
    *,
    has_bounds_check: bool = False,
) -> tuple[
    bytearray,
    Callable[[int, int], bytes],
    Callable[[int, bytes], None],
]:
    """构造模拟物理内存, 返回 (内存, 读函数, 写函数).

    读写函数以内存数组内的偏移为地址. has_bounds_check 为真时越界读返回同样
    长度的零字节, 越界写被丢弃; 为假时读按切片截短, 越界写抛出 IndexError.
    """
    ram = bytearray(size)

    def read_fn(addr: int, length: int) -> bytes:
        if has_bounds_check and (addr < 0 or addr + length > len(ram)):
            return b"\x00" * length
        return bytes(ram[addr : addr + length])

    def write_fn(addr: int, data: bytes) -> None:
        if has_bounds_check and (addr < 0 or addr + len(data) > len(ram)):
            return
        for i, b in enumerate(data):
            ram[addr + i] = b

    return ram, read_fn, write_fn


def make_test_image() -> FirmwareImage:
    """构造最小固件映像: 入口 0x1000, 不带段, 带三个符号."""
    return FirmwareImage(
        format="elf",
        entry_point=0x1000,
        segments=[],
        symbols={"main": 0x2000, "_start": 0x1000, "uart_puts": 0x3000},
    )


class DbgTestBase:
    """调试器操作类单元测试的通用基类.

    提供 _emu、_backend、_hart_id、_console 与 hart 属性; 子类把被测操作类放在
    本类之后.
    """

    def __init__(self, emu: Emulator, hart_id: int = 0) -> None:
        self._emu = emu
        self._backend = LocalBackend(emu)
        self._hart_id = hart_id
        self._console = Console(highlight=False)

    @property
    def hart(self) -> Hart:
        return self._emu.harts[self._hart_id]

    def _warn(self, _msg: str) -> None:
        pass

    def _err(self, _msg: str) -> None:
        pass


def make_test_dbg(
    *,
    harts_num: int = 1,
    ram_size: int = 0x10000,
    prog_cnt: int = 0x1000,
    image: FirmwareImage | None = None,
    is_code_loaded: bool = True,
    **periph_fields: int,
) -> Debugger:
    """按测试平台配置构造 Emulator 与 Debugger.

    is_code_loaded 为真时在 prog_cnt 处写入一条 NOP 指令. periph_fields 按
    PeripheralConfig 的字段名传入, 用于启用默认配置未注册的外设.
    """
    emu = make_test_emu(
        harts_num=harts_num,
        ram_size=ram_size,
        prog_cnt=prog_cnt,
        **periph_fields,
    )
    if is_code_loaded and emu.bus.is_accessible(prog_cnt, 4):
        emu.load_code(prog_cnt, b"\x13\x00\x00\x00")
    return Debugger(
        emulator=emu, hart_id=0, image=image, backend=LocalBackend(emu)
    )


def make_test_dbg_buffered(**kwargs) -> tuple[Debugger, Emulator, io.StringIO]:
    """构造 Debugger 并把输出重定向到内存缓冲区, 参数含义同 make_test_dbg.

    终端 I/O 管理器置空, 使用例不经宿主标准输入输出.
    """
    dbg = make_test_dbg(**kwargs)
    emu = dbg._emu
    emu._termio = None
    buf = io.StringIO()
    dbg._console = Console(file=buf, highlight=False, width=200)
    return dbg, emu, buf


@pytest.fixture
def hart() -> Hart:
    """带模拟物理内存后端的 hart."""
    h = Hart(id=0)
    _, read_fn, write_fn = make_test_ram()
    h.mem_read_phy = read_fn
    h.mem_write_phy = write_fn
    return h


@pytest.fixture(autouse=True)
def _mock_stdin_fileno(monkeypatch):
    """
    因为 pytest 的 DontReadFromInput 的 fileno() 抛 UnsupportedOperation,
    而 Debugger.__init__ 需要它来捕获 stdin fd.
    """
    monkeypatch.setattr(sys.stdin, "fileno", lambda: 0)


@pytest.fixture
def legacy_plic():
    """强制 legacy PLIC 模式 (PYREMU_AIA=0), 供测试 PLIC 内联/直写契约的用例.

    编译期开关 PYREMU_AIA=1 时 Emulator 默认走 AIA (IMSIC+APLIC), 不再创建
    PLIC; 本 fixture 局部覆盖回 legacy, 用例结束自动恢复, 不污染后续测试.
    """
    with force_config("PYREMU_AIA", 0):
        yield


@pytest.fixture
def make_aia_config():
    """返回 AIA 平台配置构造器, 按 hart 数构造."""

    def _make(harts_num: int = 1) -> PlatformConfig:
        cfg = PlatformConfig.basic_aia_machine()
        cfg.harts_num = harts_num
        cfg.reserved_memory_ranges = []
        cfg.periph.imsic_m_base = AIA_IMSIC_M_BASE
        cfg.periph.imsic_s_base = AIA_IMSIC_S_BASE
        cfg.periph.aplic_s_base = AIA_APLIC_S_BASE
        cfg.periph.aplic_m_base = AIA_APLIC_M_BASE
        return cfg

    return _make


@pytest.fixture
def make_aia_emu(make_aia_config):
    """返回按 hart 数创建 AIA 模式 Emulator的构造器."""

    def _make(harts_num: int = 1) -> Emulator:
        return Emulator(make_aia_config(harts_num))

    return _make


@pytest.fixture(scope="session")
def stable_platform() -> PlatformConfig:
    """与 mk/ 编译选项无关的平台配置.

    外设基址由 make_test_config 固定; 需要不同 RAM 大小或 hart 数的用例通过
    make_emu 覆盖, 不直接构造 Emulator(**kwargs).
    """
    return make_test_config()


@pytest.fixture
def make_emu(stable_platform):
    """按需覆盖字段后装配 Emulator."""

    def _make(**overrides: int) -> Emulator:
        config = copy.deepcopy(stable_platform)
        for name, value in overrides.items():
            setattr(config, name, value)
        return Emulator(config)

    return _make

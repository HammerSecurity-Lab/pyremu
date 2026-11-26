# 计划十一 扩展能力改为按 64 位分组的容量与载荷

**状态**: 待确认

## Context

`IsaExts` 当前由 21 个 `bool` 字段组成, 每个字段对应一个扩展:

- Rust 侧 [state.rs](../pyremu/_native/cpu/src/state.rs) 定义字段,
  `check_ext_isa` 与 `misa` 逐字段读取;
- Python 侧 `RatifiedHartAttrs` 与 `marshall_isa_exts` 逐字段写入;
- FFI 结构占 21 字节, 新增扩展要同时改结构、生成物与两侧的字段表.

单个 `u32` 位图被否决: 扩展数量可能超过 64, 且固定宽度无法表达容量.

## 已确认的行为

1. 扩展能力以 64 位为一组存放, 同时传递组的容量与实际使用的组数.
2. 每个扩展对应一个稳定的组号与位号; 组号与位号的分配在代码中集中登记.
3. Rust 侧按组遍历, 不依赖单个固定宽度的整数.
4. 新增扩展只增加登记项; 未超过当前组容量时不改动 FFI 布局.

## 设计

### 数据结构

```
扩展登记: (扩展名, 组号, 位号)
IsaExtBits {
    words: [u64; ISA_EXT_MAX_WORDS],   // 载荷
    len: u32,                          // 使用的组数, 即容量约束
}
```

`len` 小于等于 `ISA_EXT_MAX_WORDS`; 读取第 i 组前检查 `i < len`.
Rust 侧提供 `has(ext_id)` 与逐组遍历; Python 侧维护同一份登记表与掩码.

分组取 64 位, 与 `u64` 的宽度一致, 不引入额外的位序转换.
`IsaExtBits` 整体按值跨 FFI 传递, 与 `IsaExts` 当前的位置相同, 不复制
到堆上; 载荷与容量在同一次调用内都可见.

### 登记的扩展

按当前支持范围登记: I、M、A、F、D、C、B、H、V、Zicsr、Zifencei、Zbb、
Zba、Zbs、Zfh、Zihpm、Zicntr、Sstc、Smaia、Ssaia、Smepmp.
组号与位号一经发布不再复用; 删除扩展时保留其位.

### 消费方

- `check_ext_isa` 以扩展标识查询位; 不再逐字段比较.
- `misa` 按登记表把已使能的单字母扩展映射到 `misa` 的位.
- Python 的 `RatifiedHartAttrs` 保存扩展集合, 编组时生成载荷与组数.
- 设备树与平台配置仍以扩展名声明, 不直接暴露位图.

## 步骤

### 一. 登记表

- 建立扩展标识枚举与 `(组号, 位号)` 登记表, 两侧从同一份定义生成或
  手工保持逐项一致.
- 对组号与位号做编译期或启动时检查: 不重复、不越界, 组数不超过上限.

### 二. FFI 结构

- 以 `IsaExtBits` 替换 `IsaExts`.
- 更新 `defs_aux.py` 生成的 ctypes 定义与布局断言
  [test_ffi_layout.py](../tests/test_ops/test_ffi_layout.py).
- 旧字段名到扩展标识的转换集中在 Python 的编组入口, 不在各调用点分散.

### 三. 判定路径

- `check_ext_isa`、`misa` 与 CSR 门控改为按扩展标识查询.
- 对热路径提供内联的 `has`; 常见扩展的组号与位号为常量.
- 引擎与纯 Python 侧使用同一登记表, 保持 [check_ext_isa.rs](../pyremu/_native/cpu/src/instr/check_ext_isa.rs)
  与 [ext_isa.py](../pyremu/nexus/ext_isa.py) 的对应关系.

### 四. 测试

- 布局用例: 载荷与组数的偏移、`len` 的上界、总字节数.
- 登记完整性: 每个扩展标识都能在登记表中查到, 组号与位号不重复.
- 判定用例: 逐扩展打开与关闭, 验证 `check_ext_isa` 与 `misa` 的结果.
- 差分用例: 纯 Python 与加速执行引擎对同一扩展集合的判定一致.

## 验收标准

- 扩展判定不再依赖逐字段的布尔成员.
- 新增一个扩展只改登记表与使用该扩展的判定, 不改 FFI 布局.
- 全部既有扩展判定与 `misa` 用例保持通过.
- FFI 布局测试与 Rust、Python 两侧的字段访问一致.

## 待确认

- 组数上限取 4 组, 即 256 个扩展, 还是按当前规模取 2 组.
- 登记表由 Rust 生成 JSON 供 Python 读取, 还是两侧手工维护并由测试校验.
- 未使用的位在 `misa` 与 CSR 门控中的处理: 读取恒 0, 还是视为保留.
- 该改动是否与计划十的 IMSIC 布局改动同一提交; 建议分开, 便于定位布局问题.

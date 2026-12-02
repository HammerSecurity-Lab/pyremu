# 已知缺陷

条目按发现时间归档于 [known_issues/](known_issues/)。新增条目写入**当月**文件顶部
(最新在前); 当月文件不存在时按 `YYYY-MM.md` 新建, 并在下表登记。条目的写法沿用
既有分节: 现象 / 已确认 / 待验证 / 修复 (或 未修复)。

| 月份 | 条目数 | 文件 |
|------|--------|------|
| 2026-11 | 4 | [known_issues/2026-11.md](known_issues/2026-11.md) |
| 2026-09 | 1 | [known_issues/2026-09.md](known_issues/2026-09.md) |
| 2026-08 | 1 | [known_issues/2026-08.md](known_issues/2026-08.md) |
| 2026-07 | 1 | [known_issues/2026-07.md](known_issues/2026-07.md) |

## 当前状态

| 发现日期 | 状态 | 条目 |
|----------|------|------|
| 2026-11-29 | 未修复 | [rvdbg 切换输入法后命令补全列表阻塞输入](known_issues/2026-11.md) |
| 2026-11-25 | 未修复 | [AIA 控制台中断落在非 console hart 引起的回显停顿](known_issues/2026-11.md) |
| 2026-11-24 | 未修复 | [AIA 模式下键盘回显间歇性停顿](known_issues/2026-11.md) |
| 2026-11-16 | 未修复 | [客机终端输入长行时整行被清空](known_issues/2026-11.md) |
| 2026-09-14 | 待验证 | [AIA 模式: 空闲后首次输入的响应慢于连续输入](known_issues/2026-09.md) |
| 2026-08-03 | 部分实现, 待验证 | [终端输入延迟 + Ctrl+C 不生效](known_issues/2026-08.md) |
| 2026-07-31 | 已修复, 待验证 | [多 hart WFI / TLB-shootdown IPI 死锁](known_issues/2026-07.md) |

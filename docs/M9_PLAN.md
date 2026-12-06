# 阶段 M9 详细设计：`LC_LOAD_DYLIB`、`LC_DYLD_EXPORTS_TRIE`、`LC_DYLD_CHAINED_FIXUPS` 现代动态链接器与外部 Rust 编译的用户态 `libSystem.B.dylib` + `/bin/rxsh` 管道 Shell 自举

## 1. 阶段 M9 核心目标

阶段 M9（`v0.9.0`）彻底告别手写机器码数组作为唯一用户态来源的限制，完整实现现代 macOS（macOS 12+）采用的 **Chained Fixups + Exports Trie 动态链接架构**，并建立纯 Rust 用户态交叉构建工具链（`userspace/` + `tools/elf2macho`），在 QEMU Q35 真实 CPL=3 隔离 `CR3` 中运行由 `rustc` 编译的 **`/usr/lib/libSystem.B.dylib`**、**`/bin/uname`** 与 **`/bin/rxsh` 管道 Shell**：
1. **现代 `Mach-O` 动态链接规范实现（`rxnu-bsd::macho`）**：
   - `LC_LOAD_DYLIB (0x0C)` / `LC_ID_DYLIB (0x0D)`：支持递归加载 `MH_DYLIB` 动态共享库并映射至进程独立 `CR3`；
   - `LC_DYLD_EXPORTS_TRIE (0x80000033)`：完整实现 Apple **ULEB128 压缩前缀树（Radix Trie）** 编码与符号偏移查找器；
   - `LC_DYLD_CHAINED_FIXUPS (0x80000034)`：解析 `dyld_chained_fixups_header`、`dyld_chained_starts_in_segment` 与 `DYLD_CHAINED_IMPORT`，沿 `__DATA` 页内 4 字节步进的 64 位链条（`DYLD_CHAINED_PTR_64 = 2`）一次性完成内部指针 `Rebase` 与跨动态库外部符号 `Bind`。
2. **纯 Rust 用户态编译管线（`tools/elf2macho` + `userspace/`）**：
   - `userspace/libsystem-darwin`：由 `rustc` 编译生成 `/usr/lib/libSystem.B.dylib`，通过 `LC_DYLD_EXPORTS_TRIE` 导出 `_write`、`_read`、`_open`、`_close`、`_pipe2`、`_dup2`、`_getpid`、`_posix_spawn_stdout`、`_wait4`、`_puts`；
   - `userspace/bin-uname` 与 `userspace/bin-rxsh`：由 `rustc` 编译并通过 `tools/elf2macho` 生成带 `LC_LOAD_DYLIB` + `LC_DYLD_CHAINED_FIXUPS` 的标准 64 位 PIE `Mach-O` 可执行文件。
3. **带 `argv` 与管道文件描述符继承的 `posix_spawn` 及 `/bin/rxsh` 管道闭环**：
   - CPL=3 运行 `/bin/rxsh -c "uname -a | wc -c"`，动态绑定 `libSystem.B.dylib` 后创建匿名管道、跨 `CR3` `posix_spawn` 子进程 `/bin/uname -a` 将其标准输出重定向至管道写端，由 `/bin/rxsh` 读取管道流完成字节统计与格式化输出。

## 2. 验收标准（Definition of Done）
- [x] `tools/elf2macho`、`rxnu-bsd` 及全部上层 crate 100% 保持 `#![forbid(unsafe_code)]` 且零警告编译；
- [x] 宿主机单元测试覆盖 ULEB128 `LC_DYLD_EXPORTS_TRIE` 前缀树查找与 `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_PTR_64`) 绑定/重定位链条；
- [x] QEMU Q35 双核 + 双 SATA 盘实测通过（`./scripts/run_qemu_m9.sh`，退出码 `33`）：将外部 `rustc` 编译生成的 `libSystem.B.dylib`、`/bin/uname`、`/bin/rxsh` 打包进磁盘/VFS，在独立 `CR3` CPL=3 用户态完整跑通 `/bin/rxsh -c "uname -a | wc -c"` 动态链接与跨进程管道流水线。

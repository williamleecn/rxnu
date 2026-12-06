# 阶段 M5 详细设计：纯 Rust APFS 卷驱动、`IOFramebuffer` GOP 显示驱动、`kqueue`/`kevent_qos`、Mach Voucher/Bootstrap 与 PID 1 `launchd` 多进程生态闭环

## 1. 阶段 M5 核心目标

阶段 M5 作为 RXNU 五阶段路线图的收官里程碑，补齐现代 macOS 用户态核心守护进程（PID 1 `launchd`、`libdispatch` 与图形合成服务）所需的全部内核基础设施，并在 100% `#![forbid(unsafe_code)]` 约束下实现纯 Rust **APFS 只读文件系统**与 **UEFI GOP `IOFramebuffer` 显卡驱动**，在 QEMU Q35 + OVMF 中走通从 **APFS `"Macintosh HD"` 卷加载 PID 1 `/sbin/launchd` 并通过 `posix_spawn` 拉起子进程 PID 2 `/sbin/gfx_compositor` 直写硬件显存**的完整闭环。

## 2. 精确对标 Apple 规范的五层模块设计

### M5.1 `kernel/rxnu-apfs`（100% Safe Rust APFS 容器与卷只读驱动）
严格依据 Apple File System Reference 磁盘格式规范实现：
- **块头与校验（`obj_phys_t`，32 字节）**：每个 4096 字节物理块偏移 `[0..8]` 存储对 `[8..4096]` 计算的 **Fletcher-64** 校验和，挂载与读取任意元数据块时强制校验防篡改；紧随 `o_oid: u64`、`o_xid: u64`、`o_type: u32`、`o_subtype: u32`。
- **容器超级块（`nx_superblock_t`，`NX_MAGIC = 0x4253_584E` `"NXSB"`）**：位于 Block `0`，记录 `nx_block_size = 4096`、容器对象映射树 `nx_omap_oid` 与首个卷虚拟 OID `nx_fs_oid[0]`。
- **对象映射树（`omap_phys_t` + `BTNODE_LEAF` B-Tree）**：将虚拟 `(oid, xid)` 映射为容器物理块号 `paddr`。
- **卷超级块（`apfs_superblock_t`，`APFS_MAGIC = 0x4253_5041` `"APSB"`）**：导出卷名（如 `"Macintosh HD"`）、卷 `apfs_omap_oid` 与文件系统根 B-Tree `apfs_root_tree_oid`。
- **FS Root B-Tree 记录解析**：解码 `j_key_t`（高 4 位类型码：`APFS_TYPE_INODE = 3`、`APFS_TYPE_FILE_EXTENT = 8`、`APFS_TYPE_DIR_REC = 9`），支持从根目录 OID `2` 逐级解析路径（如 `/sbin/launchd`、`/sbin/gfx_compositor`、`/Library/LaunchDaemons/org.rxnu.gfx.plist`）并按物理 Extent 读取完整文件字节流挂载进 VFS。

### M5.2 `drivers/drv-gop-fb`（`AppleGOPFramebuffer` / `IOFramebuffer` 显示驱动）
- 将 `RustBootInfo::framebuffer` 报告的 UEFI GOP 线性帧缓冲（QEMU Q35 默认 `1280x800`，32-bit `BGRX8888`，物理基址 `0xc0000000`）注册至 `IoRegistry`（类名 `AppleGOPFramebuffer`）。
- `UserClient` 双径能力：
  1. Selector `0` (`GetModeInfo`)：返回 `[width, height, pixels_per_scanline, bytes_per_pixel]`；
  2. Selector `1` (`FillRect`)：通过 `rxnu-hal` `Revocable<IoMem>` 安全 MMIO 窗口在指定矩形绘制纯色区块；
  3. **`IOConnectMapMemory64` (`memory_type = 0`)**：返回 `SharedMemGrant { phys_frames, writable: true }`，将帧缓冲物理页帧直接映射至用户态进程地址空间（`PagePerms::USER_RW`），允许 CPL=3 图形合成器零系统调用直写像素。

### M5.3 `rxnu-bsd::kqueue`（`kqueue` `#362`、`kevent64` `#369` 与 `kevent_qos` `#374`）
对齐 `xnu/bsd/sys/event.h` 与 `bsd/sys/event_private.h`：
- `struct kevent64_s`（48 字节）：`ident: u64, filter: i16, flags: u16, fflags: u32, data: i64, udata: u64, ext: [u64; 2]`；
- `struct kevent_qos_s`（72 字节）：`ident: u64, filter: i16, flags: u16, qos: i32, udata: u64, fflags: u32, xflags: u32, data: i64, ext: [u64; 4]`；
- 支持 `EVFILT_USER (-10)`（含 `NOTE_TRIGGER = 0x0100_0000`）、`EVFILT_MACHPORT (-8)`（实时探测 `IpcSpace` 接收端口待决消息队列长度）、`EVFILT_PROC (-5)`（子进程退出事件 `NOTE_EXIT`）与 `EVFILT_TIMER (-7)`。

### M5.4 Mach Voucher (`#70`/`#72`)、Task Special Port (`3409`) 与 Bootstrap 名字服务 (`404`/`405`)
- **Mach Voucher Traps**：
  - Trap `#70` `host_create_mach_voucher_trap`（`0x0100_0046`）：解析用户态属性配方（Attribute Recipe），在进程 `IpcSpace` 创建 `KernelObject::Voucher` 端口并返回 `mach_voucher_t` Send 权；
  - Trap `#72` `mach_voucher_extract_attr_recipe_trap`（`0x0100_0048`）：从指定 `mach_voucher_t` 提取保存的 QoS/Activity 配方字节流写回用户态。
- **Mach Task & Bootstrap 子系统**：
  - MIG `3409` `task_get_special_port`（`TASK_BOOTSTRAP_PORT = 4`）：返回系统共享 `BootstrapSpace` 内核对象端口；
  - MIG `404` `bootstrap_register` / `405` `bootstrap_look_up`：允许守护进程按服务名（如 `"org.rxnu.launchd.ipc"`）注册接收端口，并供子进程跨任务查询获取指向同一底层 `IpcPort` 的 Send 权，实现真实跨进程 Mach IPC。

### M5.5 多进程可重入 `posix_spawn` (`#244`) + `wait4` (`#7`) 与 CPL=3 `launchd` 编排
- `tcb/rxnu-hal` 提供 4 槽独立 Ring 0 系统调用栈与 `enter_ring3_reentrant` 嵌套切换现场保护；`rxnu-bsd` 为每个进程槽位隔离 PIE、`/usr/lib/dyld`、用户栈与 VM 窗口，支持父进程 PID 1 `/sbin/launchd` 在 CPL=3 调用 `posix_spawn` 启动子进程 PID 2 `/sbin/gfx_compositor`（子进程自动命中 `#294` `shared_region_check_np` 快速复用已重定位的 `dyld_shared_cache`），并通过 `wait4` 回收子进程退出状态。

## 3. 阶段 M5 验收标准（Definition of Done）与 QEMU Q35 实测日志
- [x] 新增 `rxnu-apfs`、`drv-gop-fb` 及扩展后的全部内核与驱动 crate 100% 保持 `#![forbid(unsafe_code)]` 且零警告编译；
- [x] 10 个可测 crate 共 17 项宿主机单元测试全部通过（覆盖 APFS Fletcher-64 校验、`NXSB`/`APSB`/`omap`/FS B-Tree 路径读取、`kevent64_s` / `kevent_qos_s` 事件触发及跨任务 Bootstrap IPC）；
- [x] QEMU Q35 + OVMF 64-bit UEFI + GOP 全链路收官实测通过（`./scripts/run_qemu_m5.sh`，退出码 `33`）：

```text
--- [Phase 5] Stage M5 APFS, UEFI GOP IOFramebuffer, kqueue/kevent_qos, Voucher/Bootstrap & PID 1 launchd Suite ---
[M5 PASS 1/5] UEFI GOP AppleGOPFramebuffer registered (entry=0x100000109, 1280x800x32bpp, VRAM phys=0xc0000000)
[M5 PASS 2/5] rxnu-apfs mounted 'Macintosh HD' (xid=105, 64 KiB, 5 files, Fletcher-64 verified)
[M5 PASS 3/5] Activated PID 1 '/sbin/launchd' from APFS @ 0x100010000 + dyld @ 0x108000000 (rsp=0x7fff5fbff720)
  [user PID=2 /sbin/gfx_compositor] Bootstrap + IOFramebuffer GOP VRAM Blit OK!
  [user PID=1 /sbin/launchd] APFS + kqueue/kevent_qos + Voucher + posix_spawn(PID=2) OK!
[M5 PASS 4/5] Multi-process CPL=3 closed loop exited 0 (Spawned=1, MachTraps=19, BsdSyscalls=20, MdepTraps=2)
[M5 PASS 5/5] Verified PID 1 Voucher=0x1000006 + kevent_qos(udata=0xcafebeef0001) + IPC(0x47465801), PID 2 #294 fast-path & live GOP VRAM @ 0xc0000000 pixel=0x0000ffaa
================================================================
[M5 COMPLETE] All Stage M1..M5 RXNU subsystems, APFS PID 1 launchd & GOP IOFramebuffer verified!
================================================================
```

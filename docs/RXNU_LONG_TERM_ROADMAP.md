# RXNU 纯 Rust x86_64 框内核（Framekernel）长期演进路线图（v0.1.0 → v11.0.0 GA 十二阶段演进实录）

RXNU 是一个基于 **Framekernel（框内核）** 架构从零构建的 x86_64 操作系统内核：将 100% `unsafe` 硬件特权操作严格收敛于最小可信计算基（`tcb/rxnu-hal` 与 `boot/`），而在全部上层内核子系统（Mach IPC/VM/异常端口、IORegistry/MIG 2800、BSD VFS/进程/线程/信号/`ptrace`/`kdebug`/`dyld` Shared Region/SysV SHM/网络栈、HFS+/APFS/FAT32 文件系统、PCIe/NVMe/xHCI/e1000e/igc/VirtIO-GPU/VirtIO-Input/VirtIO-RNG/VirtIO-Blk/Intel-HDA 驱动、密码学、AMFI 代码签名引擎、Darwin Seatbelt `Sandbox` MAC 强制访问控制引擎、`FSEvents` 实时文件系统事件流、Darwin `rlimit`/`rusage`/`ledger`/`Jetsam` 资源治理子系统，以及 Darwin `/dev/pf` 双栈有状态数据包过滤防火墙）强制开启 `#![forbid(unsafe_code)]`，并在 4 核 QEMU Q35 + Intel VT-d IOMMU 硬件平台上原生引导未经修改的 **Apple macOS 15.2 (`24C101`) `BaseSystem.dmg`**（PID 1 `/sbin/launchd` 及官方系统守护进程与命令行工具链）。

## 一、全生命周期十二阶段里程碑总览（Phase I → Phase XII，M1 → M60）

| 阶段 | 里程碑范围 | 版本跨度 | 核心架构交付与实机验证成果 | 状态 |
| ----- | ----- | ----- | ----- | ----- |
| Phase I | M1 → M5 | v0.1.0 → v1.0.0 GA | UEFI 高半核引导、W^X Pmap、ELF64 `.rkext` 动态重定位驱动、MIG 2800 OOL IPC、Commpage v14、APFS 只读挂载与 Ring 3 PID 1 闭环 | 已完成 ✅ |
| Phase II | M6 → M10 | v1.1.0 → v2.0.0 GA | 4 核 ACPI MADT SMP、隔离 CR3 `UserPmap`、SATA CoW APFS、`#PF` 按需分页/写时复制、Chained Fixups 动态链接、Intel VT-d IOMMU 与 VirtIO-Net TCP/IP | 已完成 ✅ |
| Phase III | M11 → M15 | v2.1.0 → v3.0.0 GA | SMP 工作窃取、MSI-X 异步中断、PCIe NVMe 1.4 多队列与 APFS 空间回收、POSIX `fork()` 硬件 CoW、TCP 滑动窗口/RTO 与抢占式 `fork+execve+wait4` | 已完成 ✅ |
| Phase IV | M16 → M20 | v3.1.0 → v4.0.0 GA | NVMe 64 KiB PRP-List SG-DMA、USB 3.0 xHCI、Intel `e1000e` 千兆网卡 + DHCPv4、8x16 VT100 GOP 终端、`rxsh`/`corebox`/`rxvi` 与 `rxnu-crypto` AEAD SSH | 已完成 ✅ |
| Phase V | M21 → M26 | v4.1.0 → v4.6.0 | 512B FXSAVE64 SSE4.2 上下文、VMA 区间树 + 共享文件页缓存、原生加载 Apple `dyld-1241.17` + `libSystem` + `CoreFoundation`，跑通官方 `/bin/bash` 与 `/usr/bin/curl` HTTPS TLS 1.3 | 已完成 ✅ |
| Phase VI | M27 → M30 | v4.7.0 → v5.0.0 GA | 跨核 Vector `0x43` TLB Shootdown、Universal Fat Mach-O (`0xCAFEBABE`)、可读写 VFAT LFN、USB 3.0 BOT/SCSI 大容量存储与 Intel `igc` 2.5GbE 驱动 | 已完成 ✅ |
| Phase VII | M31 → M35 | v5.1.0 → v6.0.0 GA | TCB 安全加固、原生 HFS+ v4 流式卷 + CoW 覆盖层、跨任务 Mach `ipc_kmsg` 权限移交、XNU `workqueue` / `EVFILT_WORKLOOP` 协议，成功由未经修改的 Apple PID 1 `/sbin/launchd` 接管系统引导 | 已完成 ✅ |
| Phase VIII | M36 → M40 | v6.1.0 → v7.0.0 GA | HFS+ `com.apple.decmpfs`（zlib/LZVN）透明解压、POSIX 共享内存、Firmlinks（`/System/Volumes/Data`）、72B `termios` 作业控制、原生 `/usr/sbin/sshd`、Mach-O `LC_CODE_SIGNATURE` 校验与 `IOSurfaceRoot` | 已完成 ✅ |
| Phase IX | M41 → M45 | v7.1.0 → v8.0.0 GA | Darwin `getattrlist*`、`os_log` Firehose + `opendirectoryd`/`configd`、`IOStorageFamily` + `diskarbitrationd`/`diskutil`/`lsof`、双栈 IPv6 + `dig` + 实机 `:22` SSH 登录、PCIe `virtio-gpu-pci` VT-d 零拷贝 `IOSurface` 扫描输出与 `AMFI`/`codesign -v`/`spctl` 信任链 | 已完成 ✅ |
| Phase X | M46 → M50 | v8.1.0 → v9.0.0 GA | 原生 `/usr/libexec/logd` + `codesign_allocate` 原地重签名、4 核物理 AP Ring 3 真并发用户线程执行 + `/usr/bin/vm_stat`、SATA 持久化可读写 APFS `/System/Volumes/Data` + `xattr`、VirtIO-GPU `cursorq` 双缓冲脏矩形合成器 + VirtIO-Keyboard/Tablet、Darwin Seatbelt `Sandbox` MAC 策略引擎 + `/usr/bin/sandbox-exec` + `AppleSystemPolicy` | 已完成 ✅ |
| Phase XI | M51 → M55 | v9.1.0 → v10.0.0 GA | `SharedDylibAccelerator` 零缺页 `mmap` + PCIe `virtio-rng-pci` 硬件真随机熵源（M51 ✅）、`EVFILT_VNODE` + `/dev/fsevents` + `/usr/bin/fswatch`（M52 ✅）、PCIe Intel ICH9 HD Audio + `IOAudioFamily` + `/dev/dsp` + `/usr/bin/audioctl`（M53 ✅）、VirtIO-GPU VESA EDID 1.4 动态分辨率切换 + `/dev/display0` + `/usr/bin/displayctl`（M54 ✅）、Darwin `rlimit` 实时拦截 + `proc_pid_rusage` (`V0..V6`) + Mach `ledger` (`#373`) + Jetsam `memorystatus` (`#440`) + `/usr/bin/rlimitctl`（M55 `v10.0.0` GA ✅） | 已完成 ✅ |
| Phase XII | M56 → M60 | v10.1.0 → v11.0.0 GA | PCIe `virtio-blk-pci` (`1af4:1042`) VT-d Domain `14` 块存储驱动 + `disk2/disk2s1` 持久化与 `/usr/bin/vblkctl`（M56 `v10.1.0` ✅）、Mach 任务异常端口 `MIG 3413..3415` / `mach_exception_raise 2405` + Darwin `#26 ptrace` + `/usr/bin/ptractl`（M57 `v10.2.0` ✅）、Darwin `/dev/pf` 双栈 IPv4/IPv6 有状态数据包过滤防火墙 + `/usr/bin/pfctl_lite`（M58 `v10.3.0` ✅）、Darwin `kdebug` `#177..#180` & `KERN_KDEBUG` (`[1, 24]`) 64B `kd_buf` 内核追踪引擎 + `/usr/bin/ktrace_lite`（M59 `v10.4.0` ✅）、Darwin `dyld` Shared Region Slide v2/v3 (`#294/#536`) + SysV SHM (`#262..#265`) + `/usr/bin/shmregionctl`（M60 `v11.0.0` GA ✅） | 已完成 ✅ |

## 二、第九至第十一阶段（Phase IX → Phase XI：M41 → M55，v7.1.0 → v10.0.0 GA）完成实录

* **Phase IX（M41 → M45，`v8.0.0` GA，Tag `3426723`）**：完成 `#220/#228/#476/#461 getattrlist*`、`#533 SYS_LOG_DATA` `/dev/oslog` Firehose、`opendirectoryd`/`configd`/`diskarbitrationd`、双栈 IPv6 + `dig` + `:22` Ed25519 SSH、PCIe `virtio-gpu-pci` (`1af4:1050`) VT-d Domain `7` 零拷贝 `IOSurface` 扫描输出，以及 `AMFI` (`HOST_AMFID_PORT = 18`) + `codesign -v` / `spctl --status` 签名信任链。

* **Phase X（M46 → M50，`v9.0.0` GA，Tag `8e197eb`）**：全面落地 `v8.0` 实机诊断提出的 4 项性能与交互体验不变量（静默 `/dev/console` 启动、QEMU `-accel` 自动探测 + 4 核物理 AP Ring 3 真并发、VFS `PathLruCache` `O(1)` 白名单快路径 + `DirLruCache` + `256 MiB` `DecmpfsLruCache`、串口 tick 轮询 + 前台作业控制 `Ctrl+C` `0x03 -> SIGINT` 实时打断 `/sbin/ping`），并交付原生 `/usr/libexec/logd`、`/usr/bin/codesign_allocate`、4 核 AP 抢占调度 + `/usr/bin/vm_stat`、SATA 持久化可读写 APFS `/System/Volumes/Data` + `/usr/bin/xattr`、VirtIO-GPU `cursorq` + VirtIO-Keyboard/Tablet 输入栈、以及 `#381 __mac_syscall("Sandbox", ...)` Seatbelt MAC 策略引擎 + `/usr/bin/sandbox-exec`。

* **Phase XI（M51 → M55，`v10.0.0` GA，Tag `d9ec65d`）**：交付 `SharedDylibAccelerator` 开机预热 `41` 个核心 Darwin `.dylib` 与零 `#PF` 即时页表安装 + PCIe `virtio-rng-pci` (`1af4:1044`) VT-d Domain `12` 真随机熵源（M51 `c70b0b2`）、VFS `EVFILT_VNODE` + `/dev/fsevents` + `/usr/bin/fswatch`（M52 `0bd04c7`）、PCIe Intel ICH9 HD Audio (`8086:293e`) VT-d Domain `13` 48 kHz PCM DMA + `/dev/dsp` + `/usr/bin/audioctl`（M53 `37e61fb`）、VirtIO-GPU `VIRTIO_GPU_CMD_GET_EDID` VESA EDID 1.4 动态分辨率切换 + `/dev/display0` + `/usr/bin/displayctl`（M54 `8526f38`），以及 `RLIMIT_NOFILE`/`RLIMIT_FSIZE`/`RLIMIT_AS`/`RLIMIT_NPROC` 实时拦截 + `proc_pid_rusage` (`V0..V6`) + `#373 SYS_LEDGER` + Jetsam `#440` + `/usr/bin/rlimitctl`（M55 `d9ec65d`）。

## 三、第十二阶段（Phase XII：M56 → M60，v10.1.0 → v11.0.0 GA）完成实录

### 1. Stage M56（`v10.1.0`，Tag `0a98497` — 已完成 ✅）：PCIe Modern VirtIO-Blk 块存储驱动、`disk2/disk2s1` 持久化与 `/usr/bin/vblkctl`

* **PCIe `virtio-blk-pci` (`1af4:1042`) Intel VT-d Domain `14` 驱动（`drv-virtio-blk`）**：以 100% `#![forbid(unsafe_code)]` 实现 VirtIO 1.0 PCIe Modern 能力链表探测、`IOVA 0x3700_0000` 隔离 DMA 弹跳环（8 页 = `32 KiB` 单次链式描述符请求）、`VIRTIO_BLK_T_IN`/`VIRTIO_BLK_T_OUT`/`VIRTIO_BLK_T_FLUSH`/`VIRTIO_BLK_T_GET_ID`（硬件序列号 `RXNU-VBLK-1010`），并在 `IORegistry` 注册完整 `AppleVirtIOBlockDriver -> IOBlockStorageDevice -> IOMedia (disk2 / disk2s1)` 拓扑（`VT-d FSTS=0x0`）。

* **原始块设备多扇区/非对齐 RMW/硬件刷盘与冷盘校验**：升级 `VirtualDiskDevice` 支持跨扇区批量读写、非对齐字节读改写（RMW）及 `DKIOCSYNCHRONIZE` / `F_FULLFSYNC` (`51`) -> `VIRTIO_BLK_T_FLUSH`；交付纯 Rust `/usr/bin/vblkctl` 与 `sysctl kern.virtio_blk_summary` (`[1, 137]`)，实机 `[M56-CHECK 22]` 与宿主机冷盘文件双重校验 LBA 64 `16 KiB` CRC-32（`0xa3772c3c`）及非对齐 RMW 标记持久化落盘。

### 2. Stage M57（`v10.2.0`，Tag `2b86390` — 已完成 ✅）：Mach 任务异常端口、`mach_exception_raise` (`2405`) 与 Darwin `#26 ptrace`

* **Mach 异常端口与 `2401`/`2405` 复合消息上行投递**：对照 [xnu/osfmk/mach/task.defs](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/task.defs)、[xnu/osfmk/mach/mach_exc.defs](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/mach_exc.defs) 与 [xnu/osfmk/mach/exception_types.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/exception_types.h) 在 `exc_mig.rs` 严格校验 `EXC_MASK_VALID` (`0x3FFE`) 与 `EXCEPTION_*` 行为标志（覆盖 `MIG 414..416`、`3413..3415`、`3613..3615`），并在 `kmsg.rs` 构建携带 `thread`/`task` Send 权限与 `SEND_ONCE` 回复端口的 84 字节 `mach_exception_raise` (`2405`) 复合 IPC 消息。

* **Darwin `#26 SYS_PTRACE` 跨 `CR3` 调试闭环与纯 Rust `/usr/bin/ptractl`**：对照 [xnu/bsd/sys/ptrace.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/ptrace.h) 在 `mach_exc.rs` / `mach_exc_consts.rs` 实现 `PT_TRACE_ME`、`PT_ATTACH`、`PT_ATTACHEXC`（触发 `EXC_SOFTWARE` / `EXC_SOFT_SIGNAL` `0x10003` Mach 异常上行并置位 `kinfo_proc` `P_TRACED = 0x800` 及 `wait4(WUNTRACED)` `0x117F`）、跨进程地址空间 `PT_READ_D`/`PT_WRITE_D` 读写、`PT_CONTINUE`、`PT_DETACH`、`PT_KILL`（`SIGKILL = 9`）与 `PT_DENY_ATTACH`（后续附加硬性拒绝返回 `EBUSY = 16`）；实机 `[M57-CHECK 23]` 通过 `ptractl: mig_3413_3415=OK deny_ebusy=16 p_traced=0x800 stop_wstatus=0x117f exc_msgh_id=2405 exc_code=0x10003 poke_word=0x4f4b3537 pt_kill_sig=9 status=OK`。

### 3. Stage M58（`v10.3.0`，Tag `7827ecf` — 已完成 ✅）：Darwin `/dev/pf` 双栈 IPv4/IPv6 有状态数据包过滤防火墙与 `/usr/bin/pfctl_lite`

* **Darwin `/dev/pf` 控制设备与 440 字节 LP64 `pf_status` 编码器**：对照 [xnu/bsd/net/pfvar.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/net/pfvar.h) 在 `rxnu-net/src/{pf_consts.rs, pf.rs}` 与 `rxnu-bsd/src/vfs/pf_dev.rs` 实现 `/dev/pf` 字符设备、`DIOCSTART`（重复启用返回 `EEXIST = 17`）、`DIOCSTOP`、`DIOCGETSTATUS`（精确 440 字节 LP64 `struct pf_status`）、`DIOCCLRSTATUS`、事务化规则集原子提交（`DIOCBEGINRULES_LITE` / `DIOCADDRULE_LITE` / `DIOCCOMMITRULES_LITE`）、规则查询（`DIOCGETRULES_LITE` / `DIOCGETRULE_LITE`）以及状态表快照与清理（`DIOCGETSTATES_LITE` / `DIOCCLRSTATES_LITE`）。

* **`rxnu-net` 双栈收发路径实时拦截、`keep state` 双向流状态表与 `/usr/bin/pfctl_lite`**：在未启用 PF 时通过无锁 `AtomicBool` 保持零热路径开销；启用后按 OpenBSD/Darwin PF 规范优先匹配 `O(log N)` 双向规范化流状态表，再执行 CIDR 前缀、端口区间、协议、网卡与 `PFRULE_QUICK` 规则匹配；交付 `sysctl kern.pf_firewall_summary` (`[1, 139]`) 与纯 Rust `/usr/bin/pfctl_lite`，实机 `[M58-CHECK 24]` 验证 `pfctl_lite: running_eexist=17 rules=4 v4_block_eperm=1 v6_block_eperm=1 stateful_echo=OK states=1 killed=1 matches=3 status=OK`。

### 4. Stage M59（`v10.4.0`，Tag `ab1242b` — 已完成 ✅）：Darwin `kdebug` 内核追踪与 Signpost 引擎及 `/usr/bin/ktrace_lite`

* **Darwin `kdebug` 系统调用（`#177..#180`）与 `KERN_KDEBUG` (`[1, 24]`) 64 字节 `kd_buf` 环形缓冲区**：对照 [xnu/bsd/sys/kdebug.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/kdebug.h) 与 [xnu/bsd/sys/sysctl.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/sysctl.h) 在 `kdebug_consts.rs` / `kdebug.rs` 实现 `8192` 字节 `KDBG_TYPEFILTER_BITMAP` 共享只读页映射（`#177 kdebug_typefilter`）、动态字符串表注册/注销（`#178 kdebug_trace_string`）、64 位与 32 位用户态 Signpost 注入（`#179 kdebug_trace64` / `#180 kdebug_trace`），以及 `KERN_KDSETUP`、`KERN_KDENABLE`、`KERN_KDGETBUF`、`KERN_KDREADCURTHRMAP`（48 字节 LP64 `kd_threadmap`）、`KERN_KDWRITETR` 等完整 `sysctl` 控制平面。

* **BSD / Mach Trap 热路径无锁追踪钩子与纯 Rust `/usr/bin/ktrace_lite`**：在未启用 `kdebug` 时通过单一 `AtomicBool`（`Relaxed`）短路实现零追踪开销；启用后自动采集 `DBG_BSD_EXCP_SC` 与 `DBG_MACH_EXCP_SC` 进出事件及用户态 `DBG_APPS` Signpost；交付 `sysctl kern.kdebug_summary` (`[1, 140]`) 与 `/usr/bin/ktrace_lite`，实机 `[M59-CHECK 25]` 验证 `ktrace_lite: typefilter_sz=8192 nkdbufs=2048 str_id=1 events=8 signpost=OK bsd_sc=OK mach_sc=OK thrmap=11 status=OK`。

### 5. Stage M60（`v11.0.0` GA — 已完成 ✅）：Darwin `dyld` Shared Region Slide v2/v3 引擎、SysV 共享内存与十二阶段总验收

* **Darwin `dyld` Shared Region 多段重定位 Slide v2 / Slide v3 引擎（`#294` / `#536`）**：对照 [xnu/osfmk/vm/vm_shared_region.c](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/vm/vm_shared_region.c) 与 [xnu/osfmk/vm/vm_shared_region_internal.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/vm/vm_shared_region_internal.h) 在 `shared_region_consts.rs` / `shared_region.rs` 实现 `dyld_v1  x86_64` / `dyld_v1  x86_64h` 共享缓存头与 UUID 校验、`vm_shared_region_slide_page_v2`（40B 头、64/32 位链式 delta、`NO_REBASE`、`EXTRA` 多链页与跨页边界处理）、`vm_shared_region_slide_page_v3`（24B 头、51 位线程化指针与 `SLIDE_V3_AUTH_BIT` 重定位、`isBind` 拒绝）、`VM_PROT_ZF` / `VM_PROT_COW` / `VM_PROT_NOAUTH` 以及进程树级隔离硬件 CoW 共享缓存映射，既支持 Ring 3 直接执行 `0x0000_7FF8_0000_0000 + slide` 重定位代码与跨 `fork()` 写时复制隔离，又保持官方 `BaseSystem` 二进制无损走 `SharedDylibAccelerator` 零缺页加速路径。

* **Darwin System V 共享内存（`#262 shmat`、`#263 shmctl`、`#264 shmdt`、`#265 shmget`）与 `/usr/bin/shmregionctl`**：对照 [xnu/bsd/sys/shm.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/shm.h) 在 `sysv_shm_consts.rs` / `sysv_shm.rs` 实现精确 76 字节 `#pragma pack(4)` Darwin LP64 `struct __shmid_ds_new`、跨独立 `CR3` 物理页共享映射、`fork()` 引用计数继承、`execve`/`exit` 自动解绑以及 `IPC_RMID` 延迟物理帧回收；交付 `sysctl kern.shared_region_shm_summary` (`[1, 141]`) 与纯 Rust `/usr/bin/shmregionctl`，实机 `[M60-CHECK 26]` 验证 `shmregionctl: shmid=65537 nattch_fork=2 shm_sync=OK rmid_reclaim=OK sr_base=0x7ff800400000 slide=0x400000 v2_v3_exec=0x300000000000003f fork_cow_sr=OK status=OK`。

## 四、五项强制架构与工程铁律审计状态（Stage M60 / v11.0.0 GA）

1. **测试彻底外置（Rule 1 — 100% 达标）**：全仓 `src/*.rs` 内联 `#[cfg(test)]` / `#[test]` 数量为 **`0`**；`172/172` 项宿主机单元与集成测试 100% 位于各 crate 的 `tests/*.rs`。

2. **千行文件上限（Rule 2 — 100% 达标）**：全仓所有非 `userspace/` `.rs` 源码文件严格 `<= 1,000` 行（全仓最大文件 `wait_sig.rs` 为 `992` 行，`0` 个超限文件）。

3. **协议常量隔离（Rule 3 — 100% 达标）**：新增 `drv-virtio-blk/src/consts.rs`、`mach_exc_consts.rs`、`rxnu-net/src/pf_consts.rs`、`kdebug_consts.rs`、`shared_region_consts.rs` 与 `sysv_shm_consts.rs`，所有硬件寄存器与 XNU ABI 常量统一隔离于 `consts.rs` / `*_consts.rs`。

4. **框内核 TCB 边界与零警告（Rule 4 — 100% 达标）**：`100%` 内核硬件 `unsafe` 收敛于 `tcb/rxnu-hal` 与 `boot/`，全部上层内核与驱动 crate 强制声明 `#![forbid(unsafe_code)]`，并在 `RUSTFLAGS="-D warnings"` 下保持 **`0` 编译警告**。

5. **大体积资产隔离与三道门禁（Rule 5 — 100% 达标）**：版本库严格隔离磁盘镜像、密钥证书与运行日志；`M1 → M60`（`v0.1.0 → v11.0.0` GA）全部通过 **Gate 1**（`172/172` 宿主机测试）、**Gate 2**（`run_qemu_m30.sh` 裸机 4 核 `exit 33`）与 **Gate 3**（`run_qemu_v6_launchd.sh --verify` 全量 26 组 macOS 15.2 生产级 `launchd` 全链路验证 `exit 33`）并完成远端标签推送。
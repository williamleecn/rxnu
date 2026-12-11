# RXNU 纯 Rust x86_64 框内核（Framekernel）长期演进路线图（v0.1.0 → v10.0.0 GA 全阶段演进实录）

RXNU 是一个基于 **Framekernel（框内核）** 架构从零构建的 x86_64 操作系统内核：将 100% `unsafe` 硬件特权操作严格收敛于最小可信计算基（`tcb/rxnu-hal` 与 `boot/`），而在全部上层内核子系统（Mach IPC/VM、IORegistry/MIG 2800、BSD VFS/进程/线程/信号/网络栈、HFS+/APFS/FAT32 文件系统、PCIe/NVMe/xHCI/e1000e/igc/VirtIO-GPU/VirtIO-Input/VirtIO-RNG 驱动、密码学、AMFI 代码签名引擎、Darwin Seatbelt `Sandbox` MAC 强制访问控制引擎与 `FSEvents` 实时文件系统事件流）强制开启 `#![forbid(unsafe_code)]`，并在 4 核 QEMU Q35 + Intel VT-d IOMMU 硬件平台上原生引导未经修改的 **Apple macOS 15.2 (`24C101`) `BaseSystem.dmg`**（PID 1 `/sbin/launchd` 及官方系统守护进程与命令行工具链）。

## 一、全生命周期十一阶段里程碑总览（Phase I → Phase XI，M1 → M55）

| 阶段 | 里程碑范围 | 版本跨度 | 核心架构交付与实机验证成果 | 状态 |
| :--- | :--- | :--- | :--- | :--- |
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
| Phase XI | M51 → M55 | v9.1.0 → v10.0.0 GA | `SharedDylibAccelerator` 零缺页 `mmap` + PCIe `virtio-rng-pci` 硬件真随机熵源（M51 ✅）、`EVFILT_VNODE` + `/dev/fsevents` + `/usr/bin/fswatch`（M52 三门禁实机已验证）、PCIe Intel ICH9 HD Audio + `/dev/dsp`（M53）、VirtIO-GPU VESA EDID 1.4 动态分辨率切换（M54）、Darwin `rlimit`/`rusage`/`ledger`/`memorystatus` 实时治理（M55） | 进行中（M51 已推送，M52 已验待推） |

## 二、第九阶段（Phase IX：M41 → M45，v7.1.0 → v8.0.0 GA）完成实录

第九阶段完成了从内核子系统兼容到 **macOS 15.2 核心守护进程生态、块存储管理栈、双栈 IPv6 网络诊断/SSH 闭环、PCIe VirtIO-GPU 2D VT-d 硬件零拷贝显示以及 AMFI 代码签名信任链** 的全面交付（Tag `3426723`）：

- **Stage M41（`v7.1.0`，Tag `50e2d77`）**：实现 `#220/#228/#476/#461 getattrlist*` 属性位序打包引擎、修复 `#pragma pack(4)` MIG `2856` `io_service_get_state` 56 字节对齐，并落地 `VerifiedCodePageSource` 按需缺页 `#PF` SHA-256 代码页篡改即时拦截。
- **Stage M42（`v7.2.0`，Tag `10e5913`）**：打通 `#533 SYS_LOG_DATA` 与 `/dev/oslog` Firehose 环形缓冲区，补齐 `MachSemaphore` 与 `MIG 4817/4811` 零拷贝共享内存对象，实机拉起原生 `opendirectoryd` 与 `configd`（跑通 `dscl`、`scutil`、`id`、`logger`）。
- **Stage M43（`v7.3.0`，Tag `b35a59e`）**：构建完整 `IOStorageFamily`（`IOMedia` `disk0/disk0s1/disk0s2`）拓扑与 GPT 原始块设备，完善 `#336 proc_info` 与 `mk_timer` 陷阱，实机跑通 `diskarbitrationd`、`diskutil info/list`、`gpt`、`lsof` 与 `hostinfo`。
- **Stage M44（`v7.4.0`，Tag `fc1b25b`）**：实现 `PF_SYSTEM`、双栈 IPv6（`::1` / `fe80::`、ICMPv6、12B 对齐 `cmsghdr`）与 `BlockedPsynch` 票据守恒阻塞互斥锁/条件变量，实机跑通 `ping6 ::1`、`netstat`、多线程 BIND9 `dig` 及 `:22` 端口 Ed25519 SSH 远端命令执行。
- **Stage M45（`v8.0.0` GA，Tag `3426723`）**：实现 PCIe `virtio-gpu-pci` (`1af4:1050`) Intel VT-d Domain `7` 零拷贝 `IOSurface` 1280x800 扫描输出、`AppleMobileFileIntegrity` (`HOST_AMFID_PORT = 18`) + `v0x20400` `CS_CodeDirectory` 签名验证闭环（`codesign -v -v` 与 `spctl --status`），以及 `EVFILT_WORKLOOP` `dq_state` 原子同步守卫。

## 三、第十阶段（Phase X：M46 → M50，v8.1.0 → v9.0.0 GA）完成实录

第十阶段完成了五大生产级深水区目标（Tag `8e197eb`），并全面落地 `v8.0` 实机诊断提出的 4 项性能与交互体验优化（静默 `/dev/console` 启动、QEMU `-accel` 自动探测 + 4 核物理 AP Ring 3 真并发 + 签名页哈希缓存、VFS `PathLruCache` `O(1)` 白名单快路径修复 + `DirLruCache` + `256 MiB` `DecmpfsLruCache`、以及串口 tick 轮询 + 前台作业控制 `Ctrl+C` `0x03 -> SIGINT` 实时打断 `/sbin/ping`）：

- **Stage M46（`v8.1.0`，Tag `558eb19`）**：原生拉起 `/usr/libexec/logd`（`log config --status` / `log show`），对照 [Security/signerutils.cpp](https://raw.githubusercontent.com/apple-oss-distributions/Security/main/OSX/libsecurity_codesigning/lib/signerutils.cpp) 实现纯 Rust `/usr/bin/codesign_allocate` + 官方 `codesign -f -s -` 原地重签名，并落地 4 项提速与 `Ctrl+C` 信号打断修复。
- **Stage M47（`v8.2.0`，Tag `321974c`）**：实现 4 核物理 AP（`CPU#0..CPU#3`）Ring 3 真并行用户态抢占调度（`ap_preempt.rs` + Vector `0x42`/`0x43` IPI）与纯 Rust `/usr/bin/vm_stat`。
- **Stage M48（`v8.3.0`，Tag `e2f3469`）**：在 SATA Port 1（`/dev/disk1s1`）挂载原生可读写持久化 APFS CoW B-Tree `/System/Volumes/Data` 卷，对照 [xnu/bsd/sys/fsctl.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/fsctl.h) 实现 `APFSIOC_GET_DEV_BY_ROLE` 与纯 Rust `/usr/bin/xattr` 及宿主机冷盘校验。
- **Stage M49（`v8.4.0`，Tag `8415397`）**：对照 [qemu/hw/display/virtio-gpu.c](https://raw.githubusercontent.com/qemu/qemu/master/hw/display/virtio-gpu.c) 与 [qemu/hw/input/virtio-input.c](https://raw.githubusercontent.com/qemu/qemu/master/hw/input/virtio-input.c) 实现 VirtIO-GPU `cursorq` 硬件光标、双缓冲脏矩形合成器及 `virtio-keyboard-pci` / `virtio-tablet-pci` 多设备输入栈。
- **Stage M50（`v9.0.0` GA，Tag `8e197eb`）**：对照 [xnu/osfmk/mach/host_special_ports.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/host_special_ports.h) 实现 `#381 __mac_syscall("Sandbox", ...)` Seatbelt SBPL `(version 1)` 编译器、防 Firmlink 逃逸门控、`AppleSystemPolicy` 与纯 Rust `/usr/bin/sandbox-exec`。

## 四、第十一阶段（Phase XI：M51 → M55，v9.1.0 → v10.0.0 GA）推进实录与收官规划

### 1. Stage M51（`v9.1.0`，Tag `c70b0b2` — 已完成并推送 ✅）：`SharedDylibAccelerator` 零缺页预热引擎与 PCIe `virtio-rng-pci` 硬件真随机熵源
- **全系统共享库预热与零 `#PF` 即时页表安装（`SharedDylibAccelerator`）**：开机预热 `41` 个核心 Darwin `.dylib`（`990` 个共享 4 KiB 物理驻留页），为 `0xCAFEBABE` Universal Fat Mach-O 的 `x86_64` 切片建立确定性 `cache_id`，引入 `GLOBAL_HFS_SOURCE_CACHE`、`4 KiB` RAM 缓存 `StreamingApfsFile` `pread` 以及只读/私有 CoW 文件映射的即时 PTE 批量安装；实机 `kern.dylib_cache_summary` 记录 `prewarmed=41 source_hits=155095 pread_hits=3137 fat_hits=728 eager_mmaps=241209 eager_ptes=2562327 page_cache_hits=2627577`，消除逾 256 万次用户态按需缺页异常陷阱。
- **PCIe `virtio-rng-pci` (`1af4:1044`) Intel VT-d Domain `12` 硬件 TRNG 驱动（`drv-virtio-rng`）**：以 100% `#![forbid(unsafe_code)]` 实现 VirtIO 1.0 `requestq` 硬件真随机熵采集，在 `IORegistry` 注册 `AppleVirtIORNG`（`IORandomGenerator = Yes`），并为 `#500 SYS_GETENTROPY` 与 `/dev/random` / `/dev/urandom` 提供硬件熵实时混入重播种（`VT-d FSTS=0x0`）。

### 2. Stage M52（`v9.2.0` — 代码与 Gate 1/2/3 `[M52-CHECK 18]` 实机已验证，待新会话完成推送）：VFS `EVFILT_VNODE`、`/dev/fsevents` 实时事件流与 `/usr/bin/fswatch`
- **全量 VFS `kqueue` `EVFILT_VNODE` (`-4`) 与 Firmlink 双路径广播**：完整支持 `NOTE_DELETE` (`0x01`)、`NOTE_WRITE` (`0x02`)、`NOTE_EXTEND` (`0x04`)、`NOTE_ATTRIB` (`0x08`)、`NOTE_LINK` (`0x10`)、`NOTE_RENAME` (`0x20`)、`NOTE_REVOKE` (`0x40`)、`NOTE_NONE` (`0x80`) 与 `NOTE_FUNLOCK` (`0x100`)，补齐 `#9 SYS_LINK`、`#471 SYS_LINKAT`、`#56 SYS_REVOKE` 与 `flock(2)` 解锁事件追踪，并在跨路径 `rename` 后自动迁移已打开文件描述符上的 `knote` 监听路径。
- **Apple XNU `/dev/fsevents` 克隆伪设备与纯 Rust `/usr/bin/fswatch`**：在 `fsevents_consts.rs` / `fsevents.rs`（`#![forbid(unsafe_code)]`）实现 24 字节 LP64 `FSEVENTS_CLONE` (`0x8018_7301`)、`FSEVENTS_WANT_COMPACT_EVENTS`、`FSEVENTS_WANT_EXTENDED_INFO`、`FSEVENTS_GET_CURRENT_ID`、`FSEVENTS_DEVICE_FILTER` 及原生 `kfs_event`（`FSE_ARG_STRING` / `INO` / `DEV` / `MODE` / `UID` / `GID` / `FSE_ARG_DONE = 0xB33F`）二进制 TLV 事件流；同时将 `SYS_IOCTL` 拆分至 `tty_dev_ioctl.rs` 保持全部内核源码文件 `< 1,000` 行。已通过 Gate 1（`152/152` 宿主机测试）、Gate 2（`run_qemu_m30.sh` `exit 33`）及 Gate 3 实机 `[M52-CHECK 18]`（`fswatch: vnode_fflags=0x13f dir_fflags=0x2 fsevents_packets=6 current_id=2095 status=OK`、跨进程 `fswatch -1 /tmp/m52_live.txt` 实时唤醒 `fflags=0x6`、`kern.fsevents_summary: current_id=2186 vnode_events=2451`）。

### 3. Stage M53 → Stage M55（`v9.3.0 → v10.0.0` GA）后续连续执行规划
- **Stage M53（`v9.3.0`）**：新增 `drivers/drv-intel-hda`（`#![forbid(unsafe_code)]`，Intel VT-d Domain `13`，`IOVA 0x3600_0000`），驱动 PCIe Intel ICH9 HD Audio（`ich9-intel-hda` `8086:293e` + `hda-duplex`）CORB/RIRB 命令环与 BDL 48 kHz 16-bit Stereo PCM DMA 播放流，注册 `AppleHDAController` / `IOAudioEngine`，开放 `/dev/dsp` 与 `kern.hda_audio_summary`。
- **Stage M54（`v9.4.0`）**：在 `drv-virtio-gpu` 扩展 `VIRTIO_GPU_F_EDID` / `VIRTIO_GPU_CMD_GET_EDID` (`0x010A`) 与 128 字节 VESA EDID 1.4 解析器，支持运行时多分辨率（`1280x800` ↔ `1024x768` / `1440x900`）双缓冲资源重分配、`IOSurfaceRoot` 与 `virtio-tablet-pci` 坐标自动重映射，并交付纯 Rust `/usr/bin/displayctl`。
- **Stage M55（`v10.0.0` GA）**：实现 `getrlimit`/`setrlimit`（`RLIMIT_NOFILE`/`RLIMIT_FSIZE`/`RLIMIT_AS`/`RLIMIT_NPROC`）实时内核强制拦截、`proc_pid_rusage` (`RUSAGE_INFO_V0..V6`)、`#373 SYS_LEDGER` 与 `#440 SYS_MEMORYSTATUS_CONTROL` Jetsam 水位接口，完成 `M1 → M55` 全阶段三门禁回归与五项架构铁律终审并发布 `v10.0.0` GA。

## 五、五项强制架构与工程铁律当前审计状态（Stage M52 / v9.2.0）

1. **测试彻底外置（Rule 1 — 100% 达标）**：全仓 `src/*.rs` 内联 `#[cfg(test)]` / `#[test]` 数量为 **`0`**；`152/152` 项宿主机单元与集成测试 100% 位于各 crate 的 `tests/*.rs`。
2. **千行文件上限（Rule 2 — 100% 达标）**：全仓所有非 `userspace/` `.rs` 源码文件严格 `<= 1,000` 行（通过拆分 `tty_dev_ioctl.rs` 将 `net_kq.rs` 降至 `~750` 行，全仓最大文件 `wait_sig.rs` 为 `992` 行，`0` 个超限文件）。
3. **协议常量隔离（Rule 3 — 100% 达标）**：新增 `fsevents_consts.rs` 与 `drv-virtio-rng/src/consts.rs`，所有硬件寄存器与 XNU ABI 常量统一隔离于 `consts.rs` / `*_consts.rs`。
4. **框内核 TCB 边界与零警告（Rule 4 — 100% 达标）**：`100%` 内核硬件 `unsafe` 收敛于 `tcb/rxnu-hal` 与 `boot/`，全部上层内核与驱动 crate 强制声明 `#![forbid(unsafe_code)]`，并在 `RUSTFLAGS="-D warnings"` 下保持 **`0` 编译警告**。
5. **大体积资产隔离与三道门禁（Rule 5 — 100% 达标）**：版本库严格隔离磁盘镜像、密钥证书与运行日志；`M51` (`v9.1.0`) 已通过三门禁并推送到远端，`M52` (`v9.2.0`) 已通过 Gate 1（`152/152`）、Gate 2（`exit 33`）及 Gate 3 `[M52-CHECK 18]` 实机验证。
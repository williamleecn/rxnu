# RXNU 纯 Rust x86_64 框内核（Framekernel）长期演进路线图（v0.1.0 → v12.0.0 GA 十三阶段演进实录）

RXNU 是一个基于 **Framekernel（框内核）** 架构从零构建的 x86_64 操作系统内核：将 100% `unsafe` 硬件特权操作严格收敛于最小可信计算基（`tcb/rxnu-hal` 与 `boot/`），而在全部上层内核子系统（Mach IPC/VM/异常端口/`thread_policy`、IORegistry/`IODTNVRAM`/MIG 2800、Darwin Clutch/QoS 六频段多核抢占式调度器、Turnstile 传递优先级继承、`ulock` 与 `psynch` 同步原语、BSD VFS/进程/线程/信号/`ptrace`/`kdebug`/`dyld` Shared Region/SysV SHM/网络栈、HFS+/原生 APFS/FAT32 文件系统、PCIe/NVMe/xHCI/e1000e/igc/VirtIO-GPU/VirtIO-Input/VirtIO-RNG/VirtIO-Blk/Intel-HDA 驱动、密码学、AMFI 代码签名引擎、Darwin Seatbelt `Sandbox` MAC 强制访问控制引擎、`FSEvents` 实时文件系统事件流、Darwin `rlimit`/`rusage`/`ledger`/`Jetsam` 资源治理子系统，以及 Darwin `/dev/pf` 双栈有状态数据包过滤防火墙）强制开启 `#![forbid(unsafe_code)]`，并在 4 核 QEMU Q35 + Intel VT-d IOMMU 硬件平台上原生引导未经修改的 **Apple macOS 15.2 (`24C101`) `BaseSystem.dmg`**（PID 1 `/sbin/launchd` 及官方系统守护进程与命令行工具链）。

## 一、全生命周期十三阶段里程碑总览（Phase I → Phase XIII，M1 → M65）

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
| Phase XII | M56 → M60 | v10.1.0 → v11.0.0 GA | PCIe `virtio-blk-pci` (`1af4:1042`) VT-d Domain `14` 块存储驱动 + `/usr/bin/vblkctl`（M56 ✅）、Mach 任务异常端口 `MIG 3413..3415` / `2405` + `#26 ptrace` + `/usr/bin/ptractl`（M57 ✅）、Darwin `/dev/pf` 双栈有状态防火墙 + `/usr/bin/pfctl_lite`（M58 ✅）、Darwin `kdebug` `#177..#180` 64B `kd_buf` 追踪引擎 + `/usr/bin/ktrace_lite`（M59 ✅）、`dyld` Shared Region Slide v2/v3 (`#294/#536`) + SysV SHM (`#262..#265`) + `/usr/bin/shmregionctl`（M60 `v11.0.0` GA ✅）及原生 APFS Spaceman/Checkpoint CoW 引擎合并（`f50fea5` ✅） | 已完成 ✅ |
| Phase XIII | M61 → M65 | v11.1.0 → v12.0.0 GA | Apple `IODTNVRAM` (`IODeviceTree:/options`) + UEFI `RXNV` 交接 + `VirtIO-Blk` LBA `32704` 冷盘持久化 + 官方 `/usr/sbin/nvram` & `/usr/bin/nvramctl`（M61 `v11.1.0` ✅）、TCB 公平 FIFO Ticket `IrqSpinLock` + 写优先 `IrqRwLock` + 无锁 `SeqLock` + 64B 每核锁争用遥测 `/usr/bin/lockstatctl`（M62 `v11.2.0` ✅）、Darwin Turnstile 传递优先级继承引擎 (`H -> M -> L`) & 全量 `ulock` (`#515/#544/#516`) + `/usr/bin/ulockctl`（M63 `v11.3.0` ✅）、Darwin Clutch/QoS 六频段多核抢占式 CPU 调度器 + `MIG 3616..3618/3624` `thread_policy` + `/usr/bin/schedqosctl`（M64 `v11.4.0` ✅）、Darwin `psynch` (`#297..#309/#312`) 多核争用写优先读写锁/Turnstile 互斥锁/优先级有序条件变量唤醒 + `/usr/bin/psynchctl`（M65 `v12.0.0` GA ✅） | 已完成 ✅ |

## 二、第九至第十二阶段（Phase IX → Phase XII：M41 → M60，v7.1.0 → v11.0.0 GA）完成实录

* **Phase IX（M41 → M45，`v8.0.0` GA，Tag `3426723`）**：完成 `getattrlist*`、`/dev/oslog` Firehose、`opendirectoryd`/`configd`/`diskarbitrationd`、双栈 IPv6 + `dig` + `:22` Ed25519 SSH、PCIe `virtio-gpu-pci` VT-d Domain `7` 零拷贝 `IOSurface` 扫描输出，以及 `AMFI` + `codesign -v` / `spctl --status` 签名信任链。
* **Phase X（M46 → M50，`v9.0.0` GA，Tag `8e197eb`）**：全面落地 `v8.0` 4 项性能与交互体验不变量（静默 `/dev/console` 启动、4 核物理 AP Ring 3 真并发、VFS `O(1)` LRU 快路径与 `256 MiB` `DecmpfsLruCache`、串口前台作业控制 `Ctrl+C` `0x03 -> SIGINT` 实时打断 `/sbin/ping`），并交付原生 `/usr/libexec/logd`、`/usr/bin/codesign_allocate`、`/usr/bin/vm_stat`、SATA 持久化可读写 APFS `/System/Volumes/Data` + `/usr/bin/xattr`、VirtIO-GPU `cursorq` + VirtIO-Input 以及 Seatbelt MAC `Sandbox` + `/usr/bin/sandbox-exec`。
* **Phase XI（M51 → M55，`v10.0.0` GA，Tag `d9ec65d`）**：交付 `SharedDylibAccelerator`（预热 `41` 个核心 Darwin `.dylib`）+ PCIe `virtio-rng-pci` VT-d Domain `12`（M51）、VFS `EVFILT_VNODE` + `/dev/fsevents` + `/usr/bin/fswatch`（M52）、PCIe Intel ICH9 HD Audio + `/dev/dsp` + `/usr/bin/audioctl`（M53）、VirtIO-GPU VESA EDID 1.4 动态分辨率切换 + `/usr/bin/displayctl`（M54），以及 `rlimit` + `proc_pid_rusage` (`V0..V6`) + Mach `ledger` + Jetsam + `/usr/bin/rlimitctl`（M55）。
* **Phase XII（M56 → M60，`v11.0.0` GA，Tag `b56c7ae` + 原生 APFS `f50fea5`）**：交付 PCIe `virtio-blk-pci` (`1af4:1042`) VT-d Domain `14` + `/usr/bin/vblkctl`（M56 `0a98497`）、Mach 任务异常端口 `MIG 3413..3415` / `mach_exception_raise 2405` + `#26 ptrace` + `/usr/bin/ptractl`（M57 `2b86390`）、`/dev/pf` 双栈有状态防火墙 + `/usr/bin/pfctl_lite`（M58 `7827ecf`）、`kdebug` `#177..#180` 64B `kd_buf` 追踪引擎 + `/usr/bin/ktrace_lite`（M59 `ab1242b`）、`dyld` Shared Region Slide v2/v3 + SysV SHM + `/usr/bin/shmregionctl`（M60 `b56c7ae`），并无冲突合入原生 Apple APFS Spaceman/Checkpoint CoW 流式驱动（`f50fea5`）。

## 三、第十三阶段（Phase XIII：M61 → M65，v11.1.0 → v12.0.0 GA — NVRAM、CPU 调度与锁子系统）完成实录

### 1. Stage M61（`v11.1.0`，Tag `8252b79` — 已完成 ✅）：Apple `IODTNVRAM` (`IODeviceTree:/options`)、UEFI `RXNV` 交接与冷盘持久化 NVRAM

* **UEFI Runtime Services 变量采集与 `IODTNVRAM` `MIG 2812`/`2821`/`2828` 控制平面**：对照 [xnu/osfmk/device/device.defs](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/device/device.defs) 与 [xnu/iokit/Kernel/IONVRAM.cpp](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/iokit/Kernel/IONVRAM.cpp)，在 `boot/rxnu-boot-uefi/src/nvram_boot.rs` 通过 `GetNextVariableName` / `GetVariable` 采集真实 OVMF UEFI 固件变量封装为 `RXNV` 交接表；在 `nvram_mig.rs` 与 `nvram.rs` 实现 `IODeviceTree:/options` (`IODTNVRAM`)、`<data>` Base64 OSSerialize 编解码、`7C436110-AB2A-4BBB-A880-FE41995C9F82` GUID 别名剥离、`IONVRAM-DELETE-PROPERTY`、`IONVRAM-DELETEWRET-PROPERTY`（不存在时返回 `kIOReturnNotFound = 0xe00002f0`）、`IONVRAM-SYNCNOW-PROPERTY` 以及 `euid == 0` / 系统保护键（`kern.*`、`efi-*`）`kIOReturnNotPrivileged = 0xe00002c1` 权限守卫。
* **`VirtIO-Blk` LBA `32704` CRC-32 冷盘持久化与官方 `/usr/sbin/nvram` 实机闭环**：写操作与 `SYNCNOW` 实时刷入 `VirtIO-Blk` 保留尾部扇区 LBA `32704`（`8 KiB` IEEE CRC-32 校验 `RXNV` 记录）；实机未经修改的官方 Apple `/usr/sbin/nvram -p` 直接打印 OVMF `BootCurrent` 等固件变量并完成读写删闭环，纯 Rust `/usr/bin/nvramctl` 与宿主机冷盘 LBA `32704` CRC-32 校验双双通过。

### 2. Stage M62（`v11.2.0`，Tag `7ddb699` — 已完成 ✅）：TCB 公平 FIFO Ticket `IrqSpinLock`、写优先 `IrqRwLock`、无锁 `SeqLock` 与每核锁遥测

* **零饥饿框内核 TCB 同步原语升级（`tcb/rxnu-hal/src/{sync_consts.rs, sync.rs}`）**：将 `IrqSpinLock<T>` 升级为 32 位回绕安全的公平 FIFO Ticket Spinlock；新增置位 `WRITER_WAITING_BIT` 严格阻断后续读者的写优先 `IrqRwLock<T>`（接入 `SharedDylibAccelerator` 共享缓存并发读热路径）以及基于 `read_volatile`/`write_volatile` 序列号快照的无锁 `SeqLock<T: Copy>`（接入 `CLOCK_ANCHOR_SEQLOCK` 单调时钟高频读热路径）。
* **64 字节 Cache-Line 对齐每核零伪共享锁争用遥测**：构建 `#[repr(C, align(64))] PerCpuLockStats`，通过 `sysctl kern.lock_stat_summary` (`[1, 143]`) 暴露 4 核 `spin_fast`/`spin_contended`/`rw_rfast`/`rw_wfast`/`seq_reads`/`active_lock_cpus`；4 核 QEMU 实机运行 `/usr/bin/lockstatctl` 通过 `ticket_fifo_wrap=OK rw_writer_pref=OK seqlock_snap=OK lock_cpus=4 status=OK`。

### 3. Stage M63（`v11.3.0`，Tag `8d01826` — 已完成 ✅）：Darwin Turnstile 传递优先级继承引擎与全量 `ulock` (`#515`/`#544`/`#516`)

* **防环多跳传递优先级继承（`H -> M -> L`）与优先级有序唤醒**：对照 [xnu/bsd/sys/ulock.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/ulock.h) 与 [xnu/bsd/kern/sys_ulock.c](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/sys_ulock.c) 在 `sched/{ulock_consts.rs, ulock_turnstile.rs}` 实现 `<= 8` 跳防死锁不动点松弛传递优先级提升与唤醒/超时/退出时的自动回落（Demotion），并实现 `#96 setpriority`、`#100 getpriority` 与 `#478 bsdthread_ctl`。
* **全 6 种 `UL_*` 操作码、跨进程物理帧共享键与 `ULF_WAIT_ADAPTIVE_SPIN`**：完整支持 32/64 位进程私有与跨 `CR3` 物理页共享 `UL_COMPARE_AND_WAIT*` / `UL_UNFAIR_LOCK*`、`ULF_WAKE_ALL`、`ULF_WAKE_THREAD`、`ULF_DEADLINE`、`ULF_NO_ERRNO` 与持锁者在线自适应自旋；4 核 QEMU 实机 `/usr/bin/ulockctl` 验证 `unfair_pi=15->63->15 shared64=OK no_errno_tmo=-60 bad_op=-22 status=OK`。

### 4. Stage M64（`v11.4.0`，Tag `4c32bde` — 已完成 ✅）：Darwin Clutch / QoS 六频段多核抢占式 CPU 调度器与 `MIG` 线程策略服务

* **Darwin 六频段 Clutch 动态评分、L2 缓存亲和与反饥饿老化（`sched/{qos_clutch_consts.rs, qos_clutch.rs}`）**：对照 [xnu/osfmk/mach/thread_policy.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/thread_policy.h) 与 [xnu/osfmk/mach/thread_act.defs](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/thread_act.defs) 融合 6 个 Darwin QoS 频段（`MAINTENANCE 4` → `USER_INTERACTIVE 63`）与 Turnstile 优先级继承加成，实现 `last_cpu` + `THREAD_AFFINITY_POLICY` 缓存亲和选核、按频段差异化时间片续跑与 CPU 密集型衰减、交互式阻塞唤醒 `+4` 瞬时加成，以及每跳过 `6` 次提升 `+4`（上限 `+28`）的反饥饿老化机制。
* **Mach `MIG 3616`/`3617`/`3618`/`3624` (`thread_policy_set`/`get`) 与 `/usr/bin/schedqosctl`**：在 `rxnu-mig-iokit/src/thread_policy_mig.rs` 实现标准 `thread_act` 线程策略报文编解码，交付 `sysctl kern.sched_qos_summary` (`[1, 145]`) 与 `/usr/bin/schedqosctl`，4 核 QEMU 实机验证 `mig_qos=6/-2 affinity_tag=7 bands_active=OK affinity_hits=3827 wakeup_boosts=920 mig_ops=8 status=OK`。

### 5. Stage M65（`v12.0.0` GA — 已完成 ✅）：Darwin `psynch` 多核争用写优先读写锁、Turnstile 互斥锁与条件变量优先级交接引擎

* **全套 `psynch` (`#297..#309` & `#312`) 多核阻塞与写优先防饥饿读写锁（`psynch_global.rs` & `sched/psynch_sched.rs`）**：对照 [xnu/bsd/kern/syscalls.master](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/syscalls.master) 与 [libpthread/kern/synch_internal.h](https://raw.githubusercontent.com/apple-oss-distributions/libpthread/main/kern/synch_internal.h) 将 `#297..#309` 与 `#312` 全部接入多核抢占调度桥；在 `KsynGlobalEngine` 实现多读者并发共享、写者排队立即置位 `PTH_RWL_WBIT` 阻塞后续新读者以彻底消除连续读者饿死写者（`rw_writer_pref_blocks`）、`#299 psynch_rw_downgrade` 原子降级唤醒排队读者、`#300 psynch_rw_upgrade` 升级与 `#298 psynch_rw_yieldwrlock`，以及基于物理页帧的 `PTHREAD_PROCESS_SHARED` (`0x10`) 跨进程 `CR3` 同步键。
* **Turnstile `psynch_mutexwait` 优先级继承与优先级有序唤醒闭环**：`#301 psynch_mutexwait` 自动将争用等待者与持锁线程 `tid` 注册至 Turnstile 引擎（实机验证低优先级 `BACKGROUND` 持锁进程 `15 -> 63` 实时提权并在 `#302 psynch_mutexdrop` 移交所有权时即时回落 `63 -> 15`），且 `mutexdrop`、`cvsignal` (`#304`) 与 `rw_unlock` (`#308`) 均按有效优先级降序（同级 FIFO）唤醒并联动 Clutch 交互唤醒加成；交付 `sysctl kern.psynch_summary` (`[1, 146]`) 与 `/usr/bin/psynchctl`，4 核 QEMU 实机验证 `psynchctl: rw_writer_pref=OK(1) downgrade_upgrade=OK mtx_pi=15->63->15 prio_wakes=6 cv_prio=OK pshared_ops=20 status=OK`。

## 四、第十四阶段规划展望（Phase XIV：M66 → M70，v12.1.0 → v13.0.0 GA，严格非 APFS 内核域）

| 里程碑 | 目标版本 | 规划子系统与核心交付物（零 APFS 耦合） |
| ----- | ----- | ----- |
| Stage M66 | v12.1.0 | POSIX 命名同步与共享内存完备化（`#266/#267 shm_open`/`shm_unlink` 跨 `execve` 持久对象、`#268..#273 sem_open`/`sem_close`/`sem_unlink`/`sem_wait`/`sem_post`/`sem_trywait` + 纯 Rust `/usr/bin/psemctl`） |
| Stage M67 | v12.2.0 | Darwin `work_interval_ctl` (`#499`) 与 `kqueue_workloop_ctl` (`#530`) 实时音频/渲染帧周期调度协同及 QoS Workloop 动态线程绑定（+ `/usr/bin/workintctl`） |
| Stage M68 | v12.3.0 | Darwin `proc_info` 扩展与 Coalition / Persona 资源组核算（`#458 coalition*`、`#494 persona`、精确线程级 CPU 时间与 Turnstile/Clutch 诊断快照 + `/usr/bin/coalitionctl`） |
| Stage M69 | v12.4.0 | PCIe VirtIO 1.0 Modern `virtio-net-pci` (`1af4:1041`) Intel VT-d 多队列网络驱动与无锁 `SeqLock`/`IrqRwLock` 收发环优化 |
| Stage M70 | v13.0.0 GA | Darwin BSM 安全审计（`#350..#359 auditon`/`getauid`/`setauid`）与 Kauth 凭据缓存无锁 `IrqRwLock` 加速及十四阶段总验收 |

## 五、五项强制架构与工程铁律审计状态（Stage M65 / v12.0.0 GA）

1. **测试彻底外置（Rule 1 — 100% 达标）**：全仓 `src/*.rs` 内联 `#[cfg(test)]` / `#[test]` 数量为 **`0`**；全仓 **`187`** 项单元与集成测试 100% 位于各 crate 的 `tests/*.rs`。
2. **千行文件上限（Rule 2 — 100% 达标）**：全仓所有非 `userspace/` `.rs` 源码文件严格 `<= 1,000` 行（将 `wait_sig.rs` 精简至 `565` 行，新增 `psynch_global.rs` `744` 行与 `psynch_sched.rs` `419` 行，全仓最大文件 `fault_io.rs` 为 `991` 行，`0` 个超限文件）。
3. **协议常量隔离（Rule 3 — 100% 达标）**：Phase XIII 新增 `nvram_consts.rs`、`tcb/rxnu-hal/src/sync_consts.rs`、`sched/ulock_consts.rs`、`sched/qos_clutch_consts.rs` 并扩展 `psynch_consts.rs`，所有硬件寄存器与 XNU ABI 常量统一隔离于 `consts.rs` / `*_consts.rs`。
4. **框内核 TCB 边界、零警告与 APFS 零触碰边界（Rule 4 — 100% 达标）**：`100%` 内核硬件 `unsafe` 收敛于 `tcb/rxnu-hal` 与 `boot/`，全部上层内核与驱动 crate 强制声明 `#![forbid(unsafe_code)]`，在 `RUSTFLAGS="-D warnings"` 下保持 **`0` 编译警告**，且对 APFS 模块保持 **`0` 修改**。
5. **大体积资产隔离与实机闭环（Rule 5 — 100% 达标）**：版本库严格隔离磁盘镜像、密钥证书、`.macho`/`.rkext`/`.efi` 二进制与运行日志；Phase XIII（`M61 → M65`，`v11.1.0 → v12.0.0` GA）全部通过宿主机零警告单元/集成测试与 4 核 QEMU Q35 OVMF UEFI `launchd` 实机联调（`QEMU Exit Code: 33`）并完成标签推送。
# RXNU 长期架构演进与工程实施总计划（v3.0 → v7.0）

**文档版本**：2026-12-09 `v6.0.0` GA 达成版（阶段 **M1–M35** 全量交付验收）

**当前代码基线**：`v6.0.0` GA（已完成阶段 **M1–M35**，全面落实三项强制 Rust 代码规范与 `v4` 架构审查报告全部 P0–P2 整改项；在 4 核 `2048 MiB` QEMU Q35 + Intel VT-d IOMMU + 动态 `.rkext` SATA AHCI + Intel `e1000e` 实机环境下直接挂载苹果官方 `BaseSystem_15.2_24C101.dmg` 提取的完整 HFS+ v4 根卷，由 `PID 0 kernel_task` 原生拉起一字不改的苹果官方 `/sbin/launchd` 作为 `PID 1`，通过 `/usr/libexec/xpcproxy` XPC `spawnattrs` 握手托管启动 `/bin/bash` 控制台服务，完整运行 `/bin/launchctl`、`/bin/bash`、`/bin/sh`、`/bin/dash`、`/bin/ps`、`/usr/bin/uname`、`/usr/bin/sw_vers`、`/bin/ls`、`grep`/`sed`/`awk`、`vi`、`tar`、`find`、`/usr/bin/curl` HTTP/1.1 与 ECDSA TLS 1.3 HTTPS 及 `/sbin/reboot`）

**目标用户态基线**：苹果官方 `macOS 15.2 (Build 24C101)` `BaseSystem_15.2_24C101.dmg` 完整 HFS+ v4 根文件系统（`54,920` 个文件、`12,466` 个目录、`2.68 GiB` 原始卷，零 RAM 预加载按需挂载）及 USB 3.0 / NVMe 可读写 VFAT 数据卷

## 一、现状基线与核心战略演进

经过第一至第五阶段（M1–M26，`v0.5.0` → `v4.0.0` GA）与第六阶段（M27–M30，`v4.1.0` → `v5.0.0` GA）建设，RXNU 建成了严格遵循 **Framekernel** 安全隔离范式的 `x86_64` 多核操作系统内核（底层硬件 `unsafe` 100% 收敛于 `tcb/rxnu-hal` 与 `boot/`，上层全部内核与驱动 crate 强制开启 `#![forbid(unsafe_code)]` 且零编译警告）。

在现已全面收官的 **第七阶段（Phase VII，M31–M35，`v5.1.0` → `v6.0.0` GA ✅）** 中，RXNU 针对架构审查报告指出的底层内存/权限/进程树/FD/信号短板进行了彻底的正向重构，并基于 Apple `TN1150` 规范实现了纯安全 Rust `rxnu-hfsplus` 只读文件系统驱动与完整跨进程 `ipc_kmsg` 权限转换引擎，实现了 **由 `PID 0 kernel_task` 直接从 `BaseSystem_15.2_24C101.dmg` 启动原厂 `/sbin/launchd`（`PID 1`）接管系统服务生命周期与多 Shell 交互环境** 的里程碑跨越。

### 1.1 `BaseSystem_15.2_24C101.dmg` 原厂根卷实测技术特征

| 审计维度 | 实测指标 | 架构影响与落地红利 |
| ----- | ----- | ----- |
| **卷格式与目录规模** | GPT + Apple `HFS+` v4（`4 KiB` 分配块，`54,920` 个文件，`12,466` 个目录） | 新增 100% `#![forbid(unsafe_code)]` `rxnu-hfsplus` 驱动（`64 MiB` 零拷贝块缓存 + B-Tree 惰性检索），零文件预读秒级挂载 `/` |
| **硬链接与软链接体系** | 含 `Metadata Zone` 间接 Inode 硬链接（如 `/bin/sh`、`/bin/launchctl`）及 `/tmp -> private/tmp` 等 `6,419` 条软链 | 完整实现 TN1150 `iNode` 硬链接解析、可写 `RamFs` Overlay 写时提升（Copy-Up）、Whiteout 删除遮罩与软链目录保护 |
| **共享缓存解耦度** | BaseSystem 内全部核心二进制与 `.dylib` / `.framework` 独立落盘，强依赖闭包完整 | 苹果原版 `/usr/lib/dyld`（`dyld-1241.17`）通过按需缺页 `#PF` 与确定性跨进程 `GLOBAL_FILE_PAGE_CACHE` 共享物理页 |
| **`PID 1` 监督器架构** | `/sbin/launchd`（`Darwin Bootstrapper 7.0.0`，`UUID 2ECF7810-98BB-3B75-A7DC-2C65370C7991`） | `PID 0 kernel_task` 以空初始 FD 表生成 `PID 1 /sbin/launchd`，自动通过 `corecrypto.dylib` `FIPS_POST` 自检并由 `xpcproxy` 拉起受管守护服务 |

## 二、架构审查闭环与核心技术决策

| 架构议题 | 架构裁决与落地状态 | 工程依据与实测效果 |
| ----- | ----- | ----- |
| **`v4` 架构审查 P0/P1 安全与资源短板** | **第七阶段 M31/M32 100% 整改闭环 ✅** | TCB 分级 Slab+FreeList 可回收堆、`iretq`/`sysretq` 规范地址与 `RFLAGS` 净化、ChaCha20 CSPRNG、`setuid` `EPERM` 校验、两级 `FdTable -> Arc<OpenFile>`、完整 1..=31 信号位图与孤儿进程重挂载至 `PID 1` |
| **Apple `TN1150` `rxnu-hfsplus` 驱动** | **第七阶段 M33 全新落地 ✅** | `BaseSystem_15.2_24C101.dmg` 实盘为 HFS+ v4 卷；纯安全 Rust 实现 Catalog / Extents Overflow B-Tree、UTF-16BE 大小写不敏感比较与跨进程确定性 `cache_id` |
| **原厂 `/sbin/launchd` 作为 `PID 1`** | **第七阶段 M34/M35 实机闭环 ✅** | 遵循 XNU `PID 0 kernel_task` + `PID 1 /sbin/launchd` 规范模型，补齐跨任务 `ipc_kmsg` 端口权限与 OOL 内存转换、`MACH_RCV_LARGE` 非破坏性探测、`#25 ipc_right_destruct` 与 `libdispatch` Workloop 线程池 |
| **多核 Ring 0 栈与跨核页表同步** | **第六阶段 M27 已完成 ✅** | Per-CPU GDT、`Tss64`、`PER_CPU_GS_SCRATCH` 与 `Vector 0x43` 跨核 IPI TLB Shootdown |
| **可读写持久化数据卷与 USB 3.0** | **第六阶段 M28/M30 已完成 ✅** | `rxnu-fat32`（VFAT UTF-16LE 长文件名）配合 `drv-usb-storage`（`BOT 1.0` / `SBC-3`）与三分区 UEFI GPT 启动镜像构建器 |

## 三、总体四期演进路线图概览（Phase V → Phase VIII）

| 大阶段 | 目标版本 | 里程碑跨度 | 核心达成目标 | 交付状态 |
| ----- | ----- | ----- | ----- | ----- |
| **第五阶段（Phase V，已完成 ✅）** | **`v4.0.0` GA** | **M21 → M26** | 原生引导 `macOS 15.2` 最小根盘，一字不改点亮苹果原版 `/usr/lib/dyld`、`/bin/bash`、`/bin/ps` 与 `/usr/bin/curl` HTTP/HTTPS | **已完成（`v4.0.0` GA）** |
| **第六阶段（Phase VI，已完成 ✅）** | **`v5.0.0` GA** | **M27 → M30** | 4 核 SMP Ring 3 调度与跨核 TLB Shootdown、`psynch_*` + Universal `Fat Mach-O` + 可读写 FAT32、`EVFILT_WORKLOOP` + Port Set、USB 3.0 存储与 Intel 2.5GbE | **已完成（`v5.0.0` GA）** |
| **第七阶段（Phase VII，已完成 ✅）** | **`v6.0.0` GA** | **M31 → M35** | `v4` 架构审查全面加固、`rxnu-hfsplus` 直挂 `BaseSystem_15.2_24C101.dmg`、跨进程 `ipc_kmsg`、原厂 `/sbin/launchd`（`PID 1`）+ `xpcproxy` 服务管理与常用 Shell/工具链全量跑通 | **已完成（`v6.0.0` GA）** |
| **第八阶段（Phase VIII，下一规划 🎯）** | **`v7.0.0` GA** | **M36 → M39** | APFS `decmpfs` 透明解压、`IOSurface` 跨进程零拷贝共享显存与轻量 Quartz/CoreGraphics 图形合成器、PCIe HDA/VirtIO 音频子系统及 `LC_CODE_SIGNATURE` 按需代码签名沙箱 | 下一阶段规划（约 `6,500` 行 Rust） |

## 四、第五至第六阶段实施回顾（M21 → M30，`v4.0.0` → `v5.0.0` GA ✅）

* **Phase V（M21 → M26，`v4.0.0` GA ✅）**：完成 BSP+AP `FXSAVE64`/`FXRSTOR64` 512B 向量上下文、`Commpage` v14 全部 19 处偏移、VMA 区间树与跨进程 `SharedFilePageCache`、标准 XNU 双镜像按需缺页 `execve`（`/usr/lib/dyld` `dyld-1241.17`）、5 大 Mach MIG 子系统、648B `kinfo_proc` 以及 `rxnu-net` ↔ `drv-intel-e1000e` 实机 HTTP/1.1 与 `LibreSSL` HTTPS 通信。

* **Phase VI（M27 → M30，`v5.0.0` GA ✅）**：完成 4 核 Per-CPU GDT/TSS/`swapgs` 与 `Vector 0x43` 跨核 TLB Shootdown、`libpthread` `psynch_*` 同步原语、`0xCAFEBABE` Universal `Fat Mach-O` 加载、可读写 `rxnu-fat32`、`EVFILT_WORKLOOP` + Mach Port Set、`SparseFrameAllocator` 64 GiB 物理内存归一化、`drv-usb-storage` USB 3.0 存储、`drv-intel-igc` 2.5GbE 驱动及一键物理 U 盘镜像构建器。

## 五、第七阶段交付实录：架构加固、原厂 `BaseSystem.dmg` HFS+ 直挂与 `/sbin/launchd`（PID 1）生产自举（M31 → M35，`v6.0.0` GA ✅）

第七阶段全部 5 个里程碑（M31 → M35）均已完成，同步通过 **全部 20 个主机可测 crate 的 `tests/` 集成测试（`84` 项集成测试，0 编译警告）**、**4 核 QEMU Q35 M1–M30 全量硬件回归套件（`exit code 33`）** 以及 **`scripts/run_qemu_v6_launchd.sh --verify` 原厂 `/sbin/launchd`（PID 1）端到端实机验证（`exit code 33`）**：

### 5.1 阶段 M31（`v5.1.0` ✅）：TCB 内存可回收性与 P0 内核安全边界加固

* **核心交付模块**：`tcb/rxnu-hal/src/{mm.rs, arch/ring3_types.rs, arch/hw/traps.rs, time.rs}`、`kernel/rxnu-bsd/src/syscall/info_sync.rs`、`kernel/rxnu-launchd/src/lib.rs`、`kernel/rxnu-osserialize/src/lib.rs`、`tcb/rxnu-hal/tests/m31_tcb_security_tests.rs`、`kernel/rxnu-bsd/tests/m31_security_hardening_tests.rs`。

* **已验证工程成果**：

  1. **全可回收内核分配器与 Ring 3 特权边界净化**：将 `tcb/rxnu-hal` 升级为 9 级幂次 Slab + 侵入式空闲链表合并分配器（100% 回收 `dealloc` 内存块）；强制校验 Ring 3 `iretq`/`sysretq` 规范用户地址与 `RFLAGS`（固定 `IF=1`、清除 `IOPL`/`NT`/`VM`），阻断 `sysretq` 非规范地址提权风险。

  2. **加密级随机源与权限/资源护栏**：基于硬件 `RDRAND` + `RDTSC` 种子构建 ChaCha20（RFC 7539）CSPRNG 驱动 `/dev/urandom` 与 `getentropy`；补齐非 root `setuid`/`setgid` `EPERM` 拦截、`BootstrapSpace` 服务名防抢注保护、`OSSerialize` XML 递归深度上限（`64`）与 OOL 消息内存上限（`64 MiB`）。

### 5.2 阶段 M32（`v5.2.0` ✅）：真实睡眠唤醒调度、两级 POSIX `OpenFile`、守护描述符与完整信号/进程树

* **核心交付模块**：`kernel/rxnu-bsd/src/{vfs/fd_table.rs, ipc_tty.rs, signal.rs, sched/mod.rs, sched/wait_sig.rs, syscall/kq_sig.rs}`、`kernel/rxnu-bsd/tests/m32_fd_sig_proc_tests.rs`。

* **已验证工程成果**：

  1. **阻塞状态机调度与两级文件表**：消除内核态忙等睡眠，支持 `SleepingUntilNs`、`BlockedWait4`、`BlockedUlock` 精确超时与 I/O 事件立即唤醒；将进程 FD 表重构为 `BTreeMap<i32, FdEntry> -> Arc<OpenFile>` 两级架构，`dup`/`dup2`/`fork` 共享底层偏移量，支持管道双端引用计数、多实例 `/dev/ptmx` ↔ `/dev/ttys00N`、`O_CLOEXEC` 及 `launchd` Guarded FD（`#441..#445`）。

  2. **完整 Darwin 信号与进程树生命周期**：完整支持 1..=31 信号位图、`SA_RESTART`/`SA_RESETHAND`/`SA_SIGINFO`、`ITIMER_REAL` 定时器、按 `ppid` 作用域隔离的 `wait4`/`waitid`、进程退出孤儿重挂载至 `PID 1` 及 `EVFILT_PROC`（`NOTE_EXIT`/`NOTE_FORK`/`NOTE_EXEC`）实时投递。

### 5.3 阶段 M33（`v5.3.0` ✅）：纯安全 Rust `rxnu-hfsplus` 驱动与 `BaseSystem_15.2_24C101.dmg` 零预读挂载

* **核心交付模块**：新增 `kernel/rxnu-hfsplus`（`src/{consts.rs, utf16_case.rs, btree.rs, lib.rs}`、`tests/hfsplus_tests.rs`）、`kernel/rxnu-bsd/src/vfs/{hfsplus_mount.rs, apfs_mount.rs, fd_table.rs}`、`kernel/rxnu-bsd/tests/m33_vfs_hfsplus_tests.rs`。

* **已验证工程成果**：

  1. **Apple `TN1150` HFS+ v4 完整解析**：在 `#![forbid(unsafe_code)]` 下实现大端 `HFSPlusVolumeHeader`、8 段内联 Extent + Extents Overflow B-Tree、Catalog B-Tree、`UTF-16BE` NFD 大小写折叠键值比较、间接 Inode 硬链接（`iNode%d`）、`64 MiB` 零拷贝块缓存与跨进程确定性 `HfsPlusPageSource` `cache_id`。

  2. **可写 Overlay + Whiteout 与 Darwin 稀疏定位**：实现只读 HFS+ 根卷之上的 `RamFs` 写时拷贝提升、删除遮罩（Whiteout）、软链目录 `mkdir` `EEXIST` 保护及 `bsdtar` 依赖的 Darwin `lseek(SEEK_HOLE / SEEK_DATA)` 语义。

### 5.4 阶段 M34（`v5.4.0` ✅）：跨任务 `ipc_kmsg` 权限/OOL 转换、目标绑定 MIG 与 `launchd` BSD 接口面

* **核心交付模块**：`kernel/rxnu-mach/src/{kmsg.rs, pset_notify.rs, lib.rs}`、`kernel/rxnu-mig-iokit/src/{launchd_mach_mig.rs, core_mach_mig.rs}`、`kernel/rxnu-bsd/src/syscall/{mach_traps.rs, launchd_bsd.rs}`、`kernel/rxnu-bsd/tests/m34_launchd_kmsg_mig_tests.rs`。

* **已验证工程成果**：

  1. **跨任务 `ipc_kmsg` 引擎**：完整实现 `MOVE_RECEIVE (16)`、`MOVE_SEND (17)`、`MOVE_SEND_ONCE (18)`、`COPY_SEND (19)`、`MAKE_SEND (20)`、`MAKE_SEND_ONCE (21)`、`MACH_MSG_PORT_DESCRIPTOR`、`MACH_MSG_OOL_DESCRIPTOR` 与 `MACH_MSG_OOL_PORTS_DESCRIPTOR` 跨 `CR3` 转换、`InFlightPortRight` RAII 清理以及进程退出 `teardown_all_rights` 自动广播 `DEAD_NAME` / `NO_SENDERS`。

  2. **`launchd` 专属 MIG 与 BSD 系统调用集**：实现按目标任务端口精确派发的 MIG `200/400/3200/3400/3600/4800`（含 `task_set_special_port`、`host_set_special_port`、`mach_vm_remap`）以及 `csrctl`、`kas_info`、`coalition_*`、`kpersona_*`、`fileport_makeport/makefd`、`memorystatus_control`（含 `GET_PRIORITY_LIST`）与 `kern.osvariant_status` 等 `sysctl` 节点。

### 5.5 阶段 M35（`v6.0.0` GA ✅）：原厂 `/sbin/launchd`（PID 1）托管自举、`xpcproxy` 服务拉起与全工具链实机闭环

* **核心交付模块**：`kernel/rxnu-kernel/src/production_boot.rs`、`kernel/rxnu-bsd/src/{posix_spawn_abi.rs, sched/workq_sched.rs, sched/syscall_bridge.rs, sched/wait_sig.rs}`、`scripts/run_qemu_v6_launchd.sh`、`kernel/rxnu-mach/tests/m35_kmsg_rcv_large_tests.rs`、`kernel/rxnu-bsd/tests/m35_workq_launchd_tests.rs`。

* **已验证工程成果**：

  1. **XNU `spawn_internal.h` 精确偏移、`MACH_RCV_LARGE` 非破坏性探测与 `#25 ipc_right_destruct`**：对齐 `_psfa_action` 字节偏移（`PSFA_OPEN=14`、`PSFA_CHDIR=8`、`PSFA_FILEPORT_DUP2=4`）与 `POSIX_SPAWN_START_SUSPENDED` / `POSIX_SPAWN_SETEXEC`；实现非破坏性 `MACH_RCV_LARGE` 头部探测回队、精确 `REQUESTED_TRAILER_SIZE`、纯接收权限 `#50 thread_get_special_reply_port`、独立 `#25 _kernelrpc_mach_port_destruct_trap` 以及 Darwin `#240 listxattr` 兼容。

  2. **macOS 15.2 `libpthread` / `libdispatch` Workloop 并发与 4 核实机全绿验收**：精确初始化 `_pthread_wqthread_setup` 用户态 `%gs` TSD 槽位（`self`、`errno`、`qos`、`_pthread_ptr_munge_token`）与 `WQOPS_THREAD_WORKLOOP_RETURN (0x100)`；4 核 QEMU Q35 实机完整跑通 `PID 0 kernel_task -> PID 1 /sbin/launchd`、`corecrypto` `FIPS_POST`、`xpcproxy` 托管 `/bin/bash`（`PID=8, PPID=1`）、`/bin/launchctl managerpid=1 / managername=System`、`/bin/sh`、`/bin/dash`、`/usr/bin/uname -a`、`/usr/bin/sw_vers`（`macOS 15.2 24C101`）、`/bin/ls -la`、`grep`/`sed`/`awk`、`vi`、`tar`、`find`、`/usr/bin/curl` HTTP/1.1 与 ECDSA TLS 1.3 HTTPS 及 `/sbin/reboot -q`（`exit code 33`）。

## 六、第八阶段远期愿景：APFS 透明压缩、图形桌面合成、多媒体与代码签名沙箱（M36 → M39，`v7.0.0`）

1. **阶段 M36（`v6.1.0`）—— APFS `decmpfs` 透明解压与完整 macOS 系统卷直挂**：支持 APFS 扩展属性与 `LZVN` / `LZFSE` / `Zlib` `decmpfs` 透明压缩文件读取及 `dyld_shared_cache` 按需映射。

2. **阶段 M37（`v6.2.0`）—— `IOSurface` 跨进程零拷贝显存与轻量图形合成器**：基于 `rio-kit` 与 `drv-gop-fb`（及 VirtIO-GPU 2D/3D）实现 `IOSurface.framework` 内核 `IOUserClient`，支撑多窗口帧缓冲零拷贝合成与图形终端模拟器。

3. **阶段 M38（`v6.3.0`）—— PCIe Intel HDA / VirtIO-Sound 音频子系统**：基于 `rio-kit` `IOAudioEngine` 模型提供低延迟 PCM 环形 DMA 音频播放能力。

4. **阶段 M39（`v7.0.0` GA）—— `LC_CODE_SIGNATURE` 按需代码签名校验与细粒度 MAC 沙箱**：在 `rxnu-crypto`（SHA-256 / Ed25519）基础上实现 CodeDirectory 页哈希缺页校验与进程级 VFS/网络访问控制策略。

## 七、全生命周期架构红线、代码规范与工程纪律

### 7.1 架构与安全红线

1. **Framekernel 零破窗铁律**：100% 硬件 `unsafe` 代码永远严格限制在 `tcb/rxnu-hal` 与 `boot/` 最小可信计算基内；所有上层内核模块、VMA、文件系统（含 `rxnu-hfsplus`、`rxnu-apfs`、`rxnu-fat32`）、服务总线（`rxnu-launchd`）、网络栈、MIG 服务与硬件驱动一律维持 `#![forbid(unsafe_code)]` 与 **零编译警告（`-D warnings`）**。

2. **内核源码正向开发准则**：所有 Mach / BSD / VFS / Pthread / Kqueue 行为一律以官方开源 Darwin XNU（`osfmk/`、`bsd/`）、Apple 开源组件（`libpthread`、`libdispatch`、`dyld`、`xpc`）、Apple `TN1150` 及 POSIX / 硬件规范文档为权威依据正向实现。

3. **资产与版权隔离纪律**：苹果官方 `BaseSystem_15.2_24C101.dmg`、提取的 `macos15_base/` 目录以及任何 `.dmg` / `.img` / `.pem` / `.key` 文件严格隔离在仓库之外或 `.gitignore` 忽略列表中，绝不暂存或提交至 GitHub 代码仓库。

### 7.2 Rust 代码组织与测试强制规范（全仓库 100% 强制门禁）

1. **纯集成测试隔离规范（`tests/` 目录专职化）**：所有 Rust 测试一律采用各 crate 顶层 `tests/*.rs` 独立集成测试目录组织，**严禁**在 `src/*.rs` 生产源码内混写 `#[cfg(test)]` 或 `#[test]` 内联测试（全仓 `175` 个源码文件扫描违规数 = **0**）。

2. **单文件体量上限规范（`800 ~ 1,000` 行以内）**：严格按子系统职责拆分模块与子文件，全仓每一个 `.rs` 文件行数均严格控制在 **`<= 1,000` 行以内**（当前全仓最大文件 `995` 行）。

3. **密集常量独立抽离规范（`consts.rs` 专职存放）**：包含较多协议魔数、系统调用号、Mach Trap / MIG ID、寄存器位掩码、HFS+/FAT32 磁盘常量或 ABI 偏移常量的模块一律抽离独立 `consts.rs` / `*_consts.rs` 集中维护。

4. **三轨自动化发布门禁**：每次发布均同时通过 20 个主机可测 crate 全量 `cargo test --tests` 集成测试（`84` 项通过）、4 核 QEMU Q35 M1–M30 全量硬件回归套件（`scripts/run_qemu_m30.sh` → `exit code 33`）以及 4 核 QEMU Q35 原厂 `/sbin/launchd`（PID 1）端到端实机验证（`scripts/run_qemu_v6_launchd.sh --verify` → `exit code 33`）。
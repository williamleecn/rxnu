# RXNU 长期架构演进与工程实施总计划（v3.0 → v6.0）

**文档版本**：2026-12-09 `v5.0.0` GA 达成版（阶段 **M1–M30** 全量交付验收）

**当前代码基线**：`v5.0.0` GA（已完成阶段 **M1–M30**，全面落实三项强制 Rust 代码规范，4 核 SMP 抢占调度 + 跨核 TLB Shootdown、`psynch_*` + Universal `Fat Mach-O` + 可读写 `rxnu-fat32`、`EVFILT_WORKLOOP` + Port Set + `rxlaunchd` 服务总线、USB 3.0 `drv-usb-storage` + Intel `I219`/`I225` 2.5GbE `drv-intel-igc` + 一键物理 U 盘镜像构建器，以及一字不改原生运行苹果官方 `macOS 15.2` `/usr/lib/dyld`、`/bin/ps`、`/bin/bash` 与 `/usr/bin/curl` HTTP/HTTPS）

**目标用户态基线**：`macOS 15.2 (Build 24C101)` Base System 最小根文件系统（`rxnu_macos15_base.zip`，`185` 个常规文件 + `90` 个符号链接 = `204.20 MiB`）及 USB 3.0 / NVMe 可读写 VFAT 开发工具链数据卷

## 一、现状基线与核心战略演进

经过第一至第四阶段（M1–M20，`v0.5.0` → `v3.0.0`）与第五阶段（M21–M26，`v3.1.0` → `v4.0.0` GA）建设，RXNU 建成了严格遵循 **Framekernel** 安全隔离范式的 `x86_64` 内核底座（底层硬件 `unsafe` 100% 收敛于 `tcb/rxnu-hal` 与 `boot/`，上层全部内核与驱动 crate 强制开启 `#![forbid(unsafe_code)]` 且零编译警告），并一字不改原生点亮了苹果官方编译的 `macOS 15.2 (24C101)` 用户态二进制体系（`dyld-1241.17`、`libSystem.B`、`libobjc.A`、`CoreFoundation`、`libxpc`、`/bin/bash`、`/bin/ps` 与 `/usr/bin/curl` 实机 HTTP/HTTPS）。

在现已全面收官的 **第六阶段（Phase VI，M27–M30，`v4.1.0` → `v5.0.0` GA ✅）** 中，RXNU 严格依据官方开源 Darwin XNU（`osfmk/`、`bsd/`）、Apple 开源 `libpthread`/`libdispatch`、POSIX 及 UEFI 2.10 / ACPI 6.5 / xHCI 1.2 / USB BOT 1.0 / SCSI SBC-3 / Intel I225 SDM 规范正向开发，完成了从单核时间片最小命令行闭包到 **4 核 SMP 多线程并行调度 + 跨核 TLB Shootdown、Universal `Fat Mach-O` + 可读写 VFAT 数据卷、`launchd` / XPC 守护总线与 `x86_64` 真机 USB 3.0 / 2.5GbE 部署** 的跨越，并在全仓库 100% 贯彻了三项强制 Rust 工程代码规范。

### 1.1 `macOS 15.2` 最小根文件系统实测技术特征

| 审计维度 | 实测指标 | 架构影响与红利 | 
| ----- | ----- | ----- | 
| **二进制规模与架构** | `167` 个 `Mach-O` 文件（`203.19 MiB`），基础包为 `x86_64`（`0xFEEDFACF`） | 第六阶段 M28 已补齐 `0xCAFEBABE` / `0xCAFEBABF` Universal Slice 解析，无缝兼容外部 `arm64 + x86_64` 胖二进制工具链 | 
| **共享缓存解耦度** | 全部 `167` 个文件 `MH_DYLIB_IN_CACHE = False`（`vmaddr = 0x0` 独立落盘 `.dylib` / `.framework`） | 彻底绕开数 GB 的 `dyld_shared_cache` 解包难题，由真实 `/usr/lib/dyld` 直接从磁盘按需加载动态库 | 
| **依赖闭包完整性** | 强依赖（`LC_LOAD_DYLIB` / `LC_REEXPORT_DYLIB`）缺失数为 **0**；47 个未包含框架均为 `LC_LOAD_WEAK_DYLIB` | 零用户态库伪造工作量；`/bin/bash`（137 个库，`169.37 MiB`）、`/bin/ps`（136 个库）、`/usr/bin/curl`（137 个库）强闭包完全自洽 | 
| **重定位格式分布** | 162 个采用 `LC_DYLD_CHAINED_FIXUPS`（`ptr_format = 6`），5 个底层库采用 `LC_DYLD_INFO_ONLY` | 内核停止预改用户态 `__DATA`，将全部重定位与符号绑定完全移交 Ring 3 苹果原版 `/usr/lib/dyld`（入口 `0x5000`） | 
| **隐式框架拉起链** | `libSystem.B.dylib` 重导出 38 个子库，其中 `libxpc.dylib` 强链接 `CoreFoundation.framework` | 哪怕仅启动 `/bin/bash`，也已在进入 `main()` 前完整跑通 `dyld4` → `libobjc` → `_libSystem_initializer` → `CoreFoundation` 初始化链 | 
| **TLS 后端双栈支持** | `/usr/lib/libcurl.4.dylib` 同时内置 `LibreSSL` 与 `SecureTransport`，且自带 `/private/etc/ssl/cert.pem` | `curl https://` 直接走纯用户态 `LibreSSL` + `cert.pem` 验签，无需强依赖 `trustd` XPC 守护进程 | 

## 二、架构去伪存真与工作包裁剪决策

| 候选方向 | 架构裁决 | 工程理由与落地状态 | 
| ----- | ----- | ----- | 
| **`rxnu-hfs` 只读 HFS+ 驱动** | **砍掉（不做）** | HFS+ 已被现代 macOS 弃用；直接在 `#![forbid(unsafe_code)]` `rxnu-apfs` 上支持 `S_IFLNK` 符号链接记录生成原生 512 MiB GPT+APFS 根盘（已落地 ✅） | 
| **PID 1 `launchd` 服务总线** | **第六阶段 M29 双轨落地 ✅** | 提供 100% `#![forbid(unsafe_code)]` `rxnu-launchd`（`.plist` 解析 + XPC v5 Wire 字典 + Port Set 多路复用 + `KeepAlive`）与原厂 `/sbin/launchd` 内核 ABI 兼容双轨方案 | 
| **多核 Ring 0 栈与调度模型** | **M27 Per-CPU 内核栈 + Task/Thread 解耦 ✅** | 在 `rxnu-hal` 为每颗物理 CPU 配置独立 GDT、`Tss64`、`PER_CPU_GS_SCRATCH`（`gs:[0..192]`）与 Ring 0 栈，在 `rxnu-bsd` 实现多核工作窃取与跨核 TLB Shootdown | 
| **CPU `FXSAVE` 向量上下文** | **第五阶段 M21 已完成 ✅** | BSP+AP 全核启用 512B `FXSAVE64` / `FXRSTOR64` 向量上下文保存恢复 | 
| **VMA 区间树 + 文件按需 `#PF` + 共享页缓存** | **第五阶段 M22 已完成 ✅** | 支持 `MAP_FIXED + MAP_PRIVATE` 任意区间拆分合并与 `SharedFilePageCache` 4KiB 惰性共享页缓存 | 
| **可读写持久化存储层** | **第六阶段 M28/M30 `rxnu-fat32` + USB 3.0 落地 ✅** | `/` 保持高可靠流式只读 APFS 系统卷，`/Volumes/USBData` 与 `/Volumes/Data` 挂载纯安全 Rust 可读写 `rxnu-fat32`（VFAT UTF-16LE 长文件名）卷，直通 NVMe / USB 3.0 物理扇区持久化 | 

## 三、总体三期演进路线图概览（Phase V → Phase VII）

| 大阶段 | 目标版本 | 里程碑跨度 | 核心达成目标 | 交付状态 | 
| ----- | ----- | ----- | ----- | ----- | 
| **第五阶段（Phase V，已完成 ✅）** | **`v4.0.0` GA** | **M21 → M26** | 原生引导 `macOS 15.2` Base System，一字不改点亮苹果原版 `/usr/lib/dyld` (`dyld-1241.17`)、`/bin/bash` (`3.2.57(1)-release`)、`/bin/ps` 与 `/usr/bin/curl` HTTP/HTTPS | **已完成（`v4.0.0` GA）** | 
| **第六阶段（Phase VI，已完成 ✅）** | **`v5.0.0` GA** | **M27 → M30** | 4 核 SMP Ring 3 调度与跨核 TLB Shootdown、`psynch_*` + Universal `Fat Mach-O` + 可读写 FAT32 卷、`EVFILT_WORKLOOP` + Port Set + `rxlaunchd` 服务总线、USB 3.0 存储 + Intel `I219`/`I225` 2.5GbE + 一键 U 盘镜像 | **已完成（`v5.0.0` GA）** | 
| **第七阶段（Phase VII，下一规划 🎯）** | **`v6.0.0` GA** | **M31 → M34** | APFS `decmpfs` 透明压缩与原厂大盘直挂、`IOSurface` 零拷贝共享显存、轻量 Quartz/CoreGraphics 窗口合成器、PCIe HDA/VirtIO 音频子系统与 MAC 代码签名沙箱 | 预估 10 – 14 周（\~`6,500` 行 Rust） | 

## 四、第五阶段实施回顾：原生点亮 macOS 15.2 最小根文件系统（M21 → M26，`v4.0.0` GA ✅）

* **M21 (`v3.1.0`) —— CPU 向量上下文与 `Commpage` v14 对齐**：全核 `FXSAVE64`/`FXRSTOR64` 512B 向量上下文、XNU `SIDT` CPU 编号、`Commpage` v14 全部 19 处偏移与 `1 GiB` 物理内存验证通过。

* **M22 (`v3.2.0`) —— VMA 区间树、按需 `mmap` 与流式 APFS 根盘**：VMA 区间拆分合并、按需文件 `#PF` `mmap` + 跨进程 `SharedFilePageCache`、16 层 `S_IFLNK` 软链解析与 512 MiB 流式 APFS `macOSBaseHD` 挂载验证通过。

* **M23 (`v3.3.0`) —— 原生 XNU 双镜像 `execve` 与 `dyld-1241.17` 自举**：标准 XNU 双镜像按需缺页 `execve`（`MH_EXECUTE` + `/usr/lib/dyld @ 0x108000000`、`8 MiB` 惰性栈、8 键 `apple[]`、`#!` 脚本激活）验证通过。

* **M24 (`v3.4.0`) —— XNU Mach IPC 规范对齐与核心框架初始化**：遵循 `xnu/osfmk/ipc/ipc_entry.h` `MACH_PORT_MAKE` 编码、`_kernelrpc` Mach Traps、5 大 Mach MIG 子系统，`libSystem.B` + `libobjc.A` + `CoreFoundation` + `libxpc` 零崩溃进入 `main()`。

* **M25 (`v3.5.0`) —— 原版 `/bin/bash` 与 `/bin/ps` 生产可用**：对齐 Darwin 16B 内核 `sigaction` 与 648B `kinfo_proc` `sysctl` + `#336 proc_info`，一字不改运行原版 `/bin/ps -ax` 与 `/bin/bash`。

* **M26 (`v4.0.0` GA) —— 实机 `e1000e` 网络桥接与原版 `/usr/bin/curl` HTTP/HTTPS**：打通 `rxnu-net::NetStack` ↔ `drv-intel-e1000e` 物理网卡收发，原版 `/usr/bin/curl` 跑通实机 UDP DNS、HTTP/1.1 与 `LibreSSL` CA+SAN 严格验签 HTTPS。

## 五、第六阶段交付实录：对称多核调度、原生工具链、`launchd` 服务总线与物理真机部署（M27 → M30，`v5.0.0` GA ✅）

第六阶段全部 4 个里程碑（M27 → M30）及全仓库三项 Rust 代码规范重构均已完成，并在 **4 核 `1 GiB` QEMU Q35 + Intel VT-d IOMMU + NVMe + xHCI (`usb-kbd` + `usb-storage` FAT32 U 盘) + `e1000e` + 512 MiB `macOSBaseHD`** 环境下通过全部 19 个主机可测 crate 的 `tests/` 集成测试与 Phases 1–30 实机闭环验收（`exit code 33`，`Intel VT-d FSTS == 0`，0 编译警告）：

### 5.1 阶段 M27（`v4.1.0` ✅）：对称多核（SMP）Ring 3 调度、Task/Thread 解耦与跨核 TLB Shootdown

* **核心交付模块**：`tcb/rxnu-hal/src/{smp_tlb.rs, arch/, apic.rs, mm.rs}`、`kernel/rxnu-bsd/src/{proc.rs, sched/smp_ring3.rs, syscall/}`、`tcb/rxnu-hal/tests/smp_tlb_tests.rs`、`kernel/rxnu-bsd/tests/smp_sched_tests.rs`。

* **已验证工程成果**：

  1. **Per-CPU GDT/TSS 与 `swapgs` 无全局竞态入口**：在 `tcb/rxnu-hal` 实现 `PER_CPU_GDT`、`PER_CPU_TSS`、`PER_CPU_DF_STACKS`、`PER_CPU_RING0_STACKS` 与 192B `PER_CPU_GS_SCRATCH`（`gs:[0..192]`），彻底消除原单核全局 `__rxnu_ring0_saved_rsp` 与 `__rxnu_switch_iret_buf`；AP 启动栈扩容至 `64 KiB` 并支持 `Vector 0x44` AP Ring 3 唤醒。

  2. **硬件跨核页表失效（Cross-Core IPI TLB Shootdown）**：在 `smp_tlb.rs` 与 `UserPmap`/`TaskVmSpace` 中维护 `PER_CPU_ACTIVE_CR3`，`munmap` / `mprotect` / CoW 换帧时自动向远端核发送 `Vector 0x43` 定向 IPI（`<= 32` 页逐页 `invlpg`，大区间重载 `CR3`），4 核实机远端 AP 确认率 100%。

  3. **多核工作窃取调度器**：在 `rxnu-bsd` 解耦 `BsdThreadMeta`、Per-CPU 活动线程栈与 `SmpRing3RunQueue`（本地双端队列头部出队 + 空闲远端核尾部窃取），并发运行多实例苹果原版 `/bin/bash` 子任务零竞态通过。

### 5.2 阶段 M28（`v4.2.0` ✅）：`psynch_*` 内核同步原语、Universal `Fat Mach-O` 与可读写 VFAT 工具链数据卷

* **核心交付模块**：新增 `kernel/rxnu-fat32`（`src/{consts.rs, lfn.rs, lib.rs}`、`tests/fat32_tests.rs`）、`kernel/rxnu-bsd/src/{psynch_consts.rs, psynch.rs, mach_fat.rs, vfs/fat32_mount.rs}`、`kernel/rxnu-bsd/tests/m28_fat_psynch_vfs_tests.rs`。

* **已验证工程成果**：

  1. **`libpthread` `psynch_*` 与多核 `workq`**：对照 Apple 开源 `libpthread` `ksyn_wait_queue` 实现 `#301..#312` 互斥锁/条件变量/读写锁序列字等待队列（含预投递防丢唤醒）以及 `#367/#368 workq_open/workq_kernreturn` 线程池请求协议。

  2. **Universal `Fat Mach-O` 透明切片加载**：对照 `xnu/bsd/kern/mach_fat.c` 支持大端 `0xCAFEBABE`（32 位）与 `0xCAFEBABF`（64 位）胖二进制头部解析、按 `x86_64h` → `x86_64` 优选架构切片与 `FatSlicePageSource` 按需缺页映射（非 `x86_64` 规范返回 `EBADARCH = 86`）。

  3. **纯安全 Rust `rxnu-fat32` 与 VFS 写直通挂载表**：完整实现 FAT32 BPB/FSInfo 格式化与挂载、双 FAT 镜像簇链分配回收、VFAT UTF-16LE 长文件名（LFN）读写及 `RamFs::mount_fat32_volume` 写直通持久化。

### 5.3 阶段 M29（`v4.3.0` ✅）：`EVFILT_WORKLOOP`、Mach Port Set/通知、完整 `posix_spawn` 与 `launchd` 服务总线

* **核心交付模块**：`kernel/rxnu-mach/src/pset_notify.rs`、新增 `kernel/rxnu-launchd`（`src/{consts.rs, plist.rs, xpc_wire.rs, lib.rs}`、`tests/launchd_tests.rs`）、`kernel/rxnu-bsd/src/{posix_spawn_abi.rs, kqueue.rs, syscall/net_kq.rs}`、`kernel/rxnu-mach/tests/m29_pset_notify_tests.rs`、`kernel/rxnu-bsd/tests/m29_workloop_spawn_tests.rs`。

* **已验证工程成果**：

  1. **Mach Port Set、生命周期通知与 32B `AuditToken`**：实现 `MACH_PORT_RIGHT_PORT_SET (3)`、`#20/#22/#23` 成员管理与轮询公平接收、MIG `3213` `MACH_NOTIFY_NO_SENDERS (70)` / `MACH_NOTIFY_DEAD_NAME (72)` 自动内核通知及 52B `MACH_RCV_TRAILER_AUDIT` 凭据尾帧。

  2. **`EVFILT_WORKLOOP` 与 `EVFILT_MACHPORT` 一步消息直收**：升级 `#374/#375 kevent_qos/kevent_id` 支持 `EVFILT_WORKLOOP (-17)` 与 `EVFILT_MACHPORT (-8)` `MACH_RCV_MSG` 用户态 `ext[0..1]` 缓冲区直接出队拷贝。

  3. **完整 `posix_spawn` ABI 与 `rxnu-launchd` PID 1 引擎**：解析 `_posix_spawn_args_desc` 属性与 `PSFA_OPEN`/`CLOSE`/`DUP2`/`INHERIT`/`CHDIR`/`FCHDIR` 文件动作；`RxLaunchdSupervisor` 支持 `.plist` 服务清单解析、`BootstrapSpace` XPC v5 Wire 字典（`0x4213_3742`）服务查找与 `KeepAlive` 守护拉起。

### 5.4 阶段 M30（`v5.0.0` GA ✅）：`x86_64` 真机稀疏内存、USB 3.0 大容量存储、2.5GbE 网卡与一键 U 盘部署

* **核心交付模块**：`tcb/rxnu-hal/src/{sparse_mm.rs, time.rs, console.rs}`、`drivers/bus-xhci/src/{consts.rs, bulk.rs, lib.rs}`、新增 `drivers/drv-usb-storage`、新增 `drivers/drv-intel-igc`、`drivers/drv-intel-e1000e/src/{consts.rs, lib.rs}`、`tools/elf2macho/src/disk_pack.rs`、`scripts/make_bootable_usb.sh`、`scripts/run_qemu_m30.sh`。

* **已验证工程成果**：

  1. **`64 GiB` 多段稀疏物理内存归一化、CPUID 时钟校准与 ACPI 重启**：`sparse_mm.rs` 支持最多 128 段 UEFI 内存图归一化与 `<1MiB`/内核/Initrd/GOP/ACPI/MMIO 空洞精确挖除；支持 `CPUID 0x15/0x16` 晶体频率探测及 `#55 SYS_REBOOT` ACPI FADT `RESET_REG` / `0xCF9` / S5 关机。

  2. **多端口 xHCI Bulk 传输环与 `drv-usb-storage`（`#![forbid(unsafe_code)]`）**：升级 `bus-xhci` 支持多端口独立 Slot/EP0 上下文、`Link TRB (TC=1)` 无限环回、`SET_CONFIGURATION` 与 `Configure Endpoint (TRB Type 12)`；新建 `drv-usb-storage` 实现 USB `BOT 1.0`（31B `CBW` / 13B `CSW`）与 SCSI `SBC-3`（`INQUIRY`、`TEST UNIT READY` + `REQUEST SENSE` 恢复、`READ CAPACITY 10/16`、`READ 10`、`WRITE 10`、`SYNCHRONIZE CACHE 10`），在实机 QEMU Q35 `qemu-xhci` + Intel VT-d (`DID=4`, `FSTS=0`) 下直接挂载 `/Volumes/USBData` 并写入运行 Universal `0xCAFEBABE` `/bin/ps` 落盘持久化。

  3. **Intel `I219` + `drv-intel-igc` 2.5GbE 驱动与一键可启动 U 盘镜像构建器**：`drv-intel-e1000e` 扩展 16 款主流主板 PCH `I217`/`I218`/`I219-LM/V` 设备 ID 与 `EXTCNF_CTRL.SWFLAG` 握手；新增 `#![forbid(unsafe_code)]` `drv-intel-igc` 支持 Intel `I225`/`I226` 2.5GbE（`VT-d DID=6`, `MSI-X 0x35`, Advanced One-Buffer 环）；`scripts/make_bootable_usb.sh` 一键生成含 `ESP (FAT32)` + `APFS 系统卷` + `FAT32 数据卷` 的三分区 CRC32 UEFI GPT 真机直刷镜像。

## 六、第七阶段远期愿景：图形桌面合成、多媒体与安全沙箱（M31 → M34，`v6.0.0`）

1. **阶段 M31（`v5.1.0`）—— APFS `decmpfs` 透明解压与原厂 macOS 数据卷直挂**：支持 APFS 扩展属性与 `LZVN` / `LZFSE` / `Zlib` `decmpfs` 透明压缩文件读取，允许直接只读挂载未经解包的原厂 macOS 系统卷。

2. **阶段 M32（`v5.2.0`）—— `IOSurface` 跨进程零拷贝显存与轻量图形合成器**：基于 `rio-kit` 与 `drv-gop-fb`（及 VirtIO-GPU 2D/3D）实现 `IOSurface.framework` 内核 `IOUserClient`，支撑多窗口帧缓冲零拷贝合成与图形终端模拟器。

3. **阶段 M33（`v5.3.0`）—— PCIe Intel HDA / VirtIO-Sound 音频子系统**：基于 `rio-kit` `IOAudioEngine` 模型提供低延迟 PCM 环形 DMA 音频播放能力。

4. **阶段 M34（`v6.0.0` GA）—— 代码签名校验与细粒度权限沙箱**：在 `rxnu-crypto`（SHA-256 / Ed25519）基础上实现 `LC_CODE_SIGNATURE` CodeDirectory 页哈希按需校验（CS Validation）与进程级 VFS/网络访问控制策略。

## 七、全生命周期架构红线、代码规范与工程纪律

### 7.1 架构与安全红线

1. **Framekernel 零破窗铁律**：100% 硬件 `unsafe` 代码永远严格限制在 `tcb/rxnu-hal` 与 `boot/` 最小可信计算基内；所有上层内核模块、VMA、文件系统（含 `rxnu-apfs`、`rxnu-fat32`）、服务总线（`rxnu-launchd`）、网络栈、MIG 服务与硬件驱动（含 `bus-xhci`、`drv-usb-storage`、`drv-intel-e1000e`、`drv-intel-igc`、`drv-nvme`）一律维持 `#![forbid(unsafe_code)]` 与 **零编译警告**。

2. **内核源码正向开发准则**：所有 Mach / BSD / VFS / Pthread / Kqueue 行为一律以官方开源 Darwin XNU（`osfmk/`、`bsd/`）、Apple 开源组件（`libpthread`、`libdispatch`、`dyld`、`xpc`）及 POSIX / 硬件规范文档为权威依据正向实现，拒绝盲目反编译硬编码。

3. **资产与版权隔离纪律**：苹果官方 `macOS 15.2` 二进制根文件系统（`macos15_base/` 及生成的 `.img` 镜像）严格通过 `.gitignore` 隔离在本地构建环境与测试脚本中，绝不提交或推送至公开 GitHub 代码仓库。

### 7.2 Rust 代码组织与测试强制规范（全仓库 100% 强制门禁）

1. **纯集成测试隔离规范（`tests/` 目录专职化）**：所有 Rust 测试一律采用各 crate 顶层 `tests/*.rs` 独立集成测试目录组织，测试代码与业务实现代码彻底分离，**严禁**在 `src/*.rs` 生产源码内混写 `#[cfg(test)] mod tests` 内联测试块（全仓扫描计数 = **0**）。

2. **单文件体量上限规范（`800 ~ 1,000` 行以内）**：严格按子系统职责拆分模块与子文件，全仓每一个 `.rs` 源码文件行数均严格控制在 **`<= 1,000` 行以内**。

3. **密集常量独立抽离规范（`consts.rs` 专职存放）**：包含较多协议魔数、系统调用号、Mach Trap / MIG ID、寄存器位掩码、文件系统标记或 ABI 偏移常量的模块一律抽离独立 `consts.rs` / `*_consts.rs` 集中维护。

4. **双轨回归门禁**：每次发布均同时通过 19 个主机可测 crate 全量 `cargo test --tests` 集成测试、代码规范行数与零内联测试门禁、三分区可启动 U 盘构建器以及 4 核 QEMU Q35 M1–M30 全量实机验收。
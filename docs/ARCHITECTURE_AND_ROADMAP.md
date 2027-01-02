# RXNU (`x86_64`) 全 Rust 内核与模块化驱动总蓝图及路线图

## 1. 项目定位与核心设计决策

**RXNU** 是面向 `x86_64` 架构从零构建的全 Rust 现代混合内核（对标重构 Apple XNU：Mach + BSD + IOKit），在彻底甩掉内核态历史 C/C++ 包袱的同时，对用户态保持原版 macOS 二进制级兼容。

### 六大架构基石

1. **用户层二进制级兼容（Mach-O + `IOKit.framework` 原生运行）**
   - 完整保留 `x86_64` Syscall 分类编码（`%rax >> 24`：`0x01` Mach Trap、`0x02` BSD/POSIX、`0x03` Machine-Dependent）、用户态只读共享页 `Commpage`（`0x0000_7fff_ffe0_0000`）与 `dyld` 共享缓存映射（BSD `#294` / `#536`）。
   - 完整实现 MIG `iokit` 子系统（编号 `2800`–`2890`，核心含 `2862` `io_service_open_extended`、`2863` `io_connect_map_memory_into_task`、`2865` `io_connect_method`、`2866` `io_connect_async_method`、`2872` `io_connect_method_var_output`、`2878`/`2881` 二进制属性与匹配查询）以及极低延迟寄存器直通入口 **Mach Trap `#100` (`iokit_user_client_trap`)**。
   - 纯 Rust 实现 `OSSerialize`（XML 与 `kOSSerializeBinarySignature = 0x000000d3` 二进制格式）双向编解码，对外与 `IOKitUser` 无缝对话，对内不暴露任何 C++ 对象。

2. **Framekernel 框内核安全隔离（借鉴 Asterinas OSTD）**
   - 将所有 `unsafe` 硬件特权指令、页表管理、上下文切换、MMIO 映射、IOMMU/DMA 与异常恢复收敛在极小的可审计可信计算基 **`rxnu-hal`** 中。
   - 上层 `rxnu-mach`、`rxnu-bsd`、`rio-kit` 驱动框架以及全部内置/动态驱动模块统一运行在 Ring 0，并在编译器级别强制开启 `#![forbid(unsafe_code)]`，兼顾微内核级内存安全与宏内核级零上下文切换性能。

3. **无 C/C++ 包袱的编译期泛型驱动架构 `rio-kit`**
   - 彻底废除 `libkern` C++ 运行时、`OSObject` 手工引用计数、`OSMetaClass` 虚表与 `OSDynamicCast`。
   - 采用泛型 `Bus` Trait（关联 `Device` 与 `MatchRule`）与 `Driver<B: Bus>` Trait，在编译期消除跨总线类型误配。

4. **热插拔生命周期安全（借鉴 Linux Rust `Devres` + `Revocable`）**
   - 设备相关的 `IoMem` 与硬件资源统一封装进基于世代/RCU 读锁保护的 `Revocable<T>` 与 `Devres<T>`。当 PCIe/USB 外设发生热拔出或解绑时，底层同步吊销访问凭证，正在执行的读端安全排空，后续访问立即返回 `Err(HalError::Revoked)`，从根源消灭 Use-After-Free。

5. **快慢双路径混合并发模型（替代 `IOWorkLoop` + `IOCommandGate`）**
   - **同步零分配快径**：高频同步 `IOConnectCallMethod` 与 Trap `#100` 直接持 `RevocableGuard` 无锁执行（如写 NVMe/GPU Doorbell 寄存器）。
   - **每设备无栈异步慢径**：耗时硬件探测、DMA 传输等待、MSI-X 中断下半部与 `IOConnectCallAsyncMethod` 统一运行在内核多核无栈 `async/await` 执行器上，完成后自动向用户态 `wake_port` 投递 `OSNotificationHeader64` 消息。

6. **同工具链原生 `.rkext` ELF 动态驱动模块（借鉴 Theseus）**
   - 绑定固定 `rustc` 工具链与 `rio-kit` 接口 AST 指纹（`ABI_FINGERPRINT`），支持编译期静态内置与运行期动态加载 `ET_REL` ELF64 `.rkext` 模块，经白名单符号重定位与 `W^X` 页权限收紧后直接传递 Rust `Arc<dyn Trait>`，零 FFI 胶水开销。

## 2. 仓库目录拓扑与安全域边界

```text
rxnu/
├── Cargo.toml                  # Workspace 顶层编排与统一编译安全等级
├── rust-toolchain.toml         # 固定工具链通道与裸机/UEFI Target 声明
├── docs/
│   ├── ARCHITECTURE_AND_ROADMAP.md
│   └── M1_PLAN.md
├── scripts/
│   └── run_qemu_m1.sh          # 构建 UEFI ESP 镜像并通过 QEMU Q35 + OVMF 启动验证
├── boot/
│   ├── rxnu-boot-proto/        # 零依赖统一引导契约 RustBootInfo（UEFI 与 OpenCore 共用）
│   ├── rxnu-boot-uefi/         # 纯 Rust UEFI 引导器（采集 ACPI/GOP/ECAM/MemMap，加载 ELF 内核并建立高半核页表）
│   └── rxnu-boot-oc-shim/      # OpenCore / Apple boot.efi 标准 boot_args 转换垫片
├── tcb/
│   └── rxnu-hal/               # 最小可信硬件抽象底座（唯一允许受控 unsafe 的 crate）
├── kernel/
│   ├── rxnu-kernel/            # #![forbid(unsafe_code)] 内核主入口、子系统编排与内核自检套件
│   ├── rxnu-mach/              # [M2+] 类型化 IpcSpace/Port、Mach VM、MIG 2800 路由
│   ├── rxnu-osserialize/       # [M2+] 纯 Rust OSSerialize XML/Binary 编解码器
│   ├── rxnu-rkext-loader/      # [M2+] 原生 Rust ELF (.rkext) 符号白名单重定位加载器
│   ├── rio-kit/                # [M2+] 泛型 Bus/Driver、IORegistry 平面树与快慢双径 UserClient
│   └── rxnu-bsd/               # [M4+] BSD 进程、POSIX Syscall、VFS、Mach-O 与 dyld 共享缓存
└── drivers/                    # [M2+] 全部 #![forbid(unsafe_code)] 的内置及动态 .rkext 驱动
```

## 3. `x86_64` 全局虚拟内存布局规范

| 虚拟地址范围 | 容量 | 映射属性 | 说明 |
| :--- | :--- | :--- | :--- |
| `0x0000_0000_0000_0000` .. `0x0000_0000_ffff_ffff` | 4 GiB | Unmapped (`__PAGEZERO`) | 拦截用户态空指针访问 |
| `0x0000_0001_0000_0000` .. `0x0000_7fff_fdff_ffff` | ~128 TiB | User `R/W/X` (SMEP/SMAP 隔离) | Mach-O 可执行体、堆、栈、`dyld` Shared Region |
| `0x0000_7fff_ffe0_0000` .. `0x0000_7fff_ffe0_3fff` | 16 KiB | User `R--` (`_COMM_PAGE64_BASE_ADDRESS`) | 内核实时更新的 TSC 时间基准、原子特征位与版本签名 |
| `0xffff_8000_0000_0000` .. `0xffff_807f_ffff_ffff` | 512 GiB | Kernel `RW- NX` (`PHYS_DIRECT_MAP_BASE`) | 物理内存高半核线性直映窗口（含 MMIO 受控映射） |
| `0xffff_ff7f_8000_0000` .. `0xffff_ff7f_ffff_ffff` | 2 GiB | Kernel `R-X` / `R--` (`RKEXT_LOAD_BASE`) | `.rkext` 动态 ELF 模块重定位映射窗口（兼容 32 位 PC 相对偏移） |
| `0xffff_ff80_0000_0000` .. `0xffff_ffff_ffff_efff` | 512 GiB | Kernel `R-X` / `RW- NX` (`KERNEL_VM_BASE`) | 对齐 XNU `VM_MIN_KERNEL_ADDRESS`，承载 `rxnu` 内核 ELF 段与内核堆 |

## 4. 五阶段里程碑路线图（M1 – M5）

### 阶段 M1：双入口 EFI 引导与最小可信基 `rxnu-hal` 闭环（当前阶段）
- **目标**：打通从 UEFI 固件启动高半核 ELF64 内核全链路，完成 `rxnu-hal` 核心硬件安全原语，并在 `#![forbid(unsafe_code)]` 的 `rxnu-kernel` 中通过 QEMU Q35 + OVMF 实机级仿真自检。
- **核心交付物**：
  1. `rxnu-boot-proto`：`RustBootInfo`（物理内存图、ACPI RSDP、PCIe MCFG/ECAM 探测、GOP 帧缓冲、BootArchive 切片、高半核偏移）。
  2. `rxnu-boot-uefi` + `rxnu-boot-oc-shim`：原生 UEFI `.efi` 引导器（含极简零外部依赖或轻量化 ELF64 加载器与 4 级页表构建）及 OpenCore `boot_args` 转换器。
  3. `rxnu-hal`：串口与 GOP 早期控制台、GDT/TSS/IDT 异常与缺页捕获、`SYSCALL` MSR 初始化与 XNU 系统调用号解码器（区分 Mach `0x01` / BSD `0x02` / Mdep `0x03` / Trap `#100`）、物理页帧分配器、4 级页表 `Pmap`、内核堆分配器、边界安全 `IoMem`、`Revocable<T>` 热插拔吊销原语、受控 `DmaBuffer<T>`、TSC 时间基准计算器与无栈 `async/await` 内核执行器。
  4. `rxnu-kernel`：100% Safe Rust 内核入口与自动化 M1 内核自检套件（QEMU 启动自动运行并通过串口输出验证报告）。

### 阶段 M2：Mach IPC、动态 `.rkext` 加载器与 `rio-kit` 总线/驱动底座
- **目标**：构建类型化 `IpcSpace` 与 `KernelObject` 句柄系统；实现 `rxnu-osserialize`（XML + Binary `0xd3` 格式）；实现 `rxnu-rkext-loader` 加载首个编译为 `.rkext` 的 `bus-pcie` 与 `drv-virtio` / `drv-nvme` Safe Rust 驱动，生成内存态 `IORegistry` 设备树。

### 阶段 M3：`IOConnectCall` 全链路二进制协议面打通
- **目标**：完成 MIG `2800` 子系统路由与编解码器（`2804`/`2881` 匹配、`2862` 打开连接、`2863` 共享内存映射、`2865` 同步调用、`2866` 异步 `wake_port` 通知、`2872` 变长输出）与 Mach Trap `#100` 快路径，实现 Inband (`<=4096B`) 与 OOL (`>4096B` VM COW) 零拷贝传递。

### 阶段 M4：BSD 子系统、Mach-O / `dyld` 与原生 `IOKit.framework` 用户态点亮
- **目标**：实现 `Commpage` 映射、Mach-O 64 位加载器、BSD 核心系统调用、`shared_region_map_and_slide_2_np` (`#536`) 与模块化 VFS（Ramdisk / VirtioFS），启动真实 macOS 用户态测试二进制及原版 `ioreg` 完成跨态 `IOConnectCallMethod` 实测。

### 阶段 M5：`launchd` 完整用户态生态、原生 Rust APFS 与真机硬件扩展
- **目标**：完善 `kqueue` / `kevent_qos` / Mach Voucher 支撑 `libdispatch` 与 PID 1 `launchd`，实现纯 Rust APFS 卷驱动、XHCI USB 及图形帧缓冲/加速驱动，适配物理 `x86_64` PC / Intel Mac 硬件。

## 5. 五层严格锁层级（`L1..L5`）、SMP 可扩展性与 Darwin 25 ABI 对齐

为消除多核 Q35（4–8 核）上的锁序反转与全局缓存行抖动，RXNU 严格执行无环五层锁层级（`L1 -> L5` 单向获取，禁止逆序）：

| 层级 | 锁域 | 核心机制与性能不变量 |
| :--- | :--- | :--- |
| **L1** | **进程、同步原语与 IOKit 协商** | 扁平化 `shared_region` 与 `TaskVmSpace` 锁序（`BsdProcess` 与 `RegisteredProcMeta` 采用无锁 `AtomicTlsBase`、`Drop` 同步镜像 `ProcPthreadReg` `wqthread_lockfree`/`threadstart_lockfree` 及全套身份/路径/安全只读热字段 `ProcRwField<T>`（`IrqRwLock`）`ctty_dev`/`shared_region`/`cwd`/`comm`/`exec_path`/`cmdline_args`/`code_sig`/`workq_kqueue`/`threads`/`sandbox` 在全仓 `rxnu-bsd` 100% 全部只读访问点（含系统调用、工作队列/`kqueue`、抢占调度器、`AMFI`、`Sandbox`/`ShardedPidMap::get_cloned`、审计、快照、配额与克隆）上全面切换为 `.read()` 多核共享读 0 自旋锁/0 写锁）；**进程全生命周期 `exit()` / `wait4()` / `execve()` 全链路零锁快径**（涵盖 `Phase 20–41` 全部 82 个子系统 `Drop` 同步活跃计数空态零锁直返、`MachExceptionPtraceSubsystem`、`SysvShmSubsystem` 与 `SyncedProcKqueues`，以及 `proc_info(callnum=4,8..14)` 免 `proc_signals` 锁提前分流）；`EVFILT_MACHPORT` 原子存活校验，**`KqueueInstance`（`SyncedInFlightOneshots`/`SyncedKnoteTable`/`lowat_rules`/`vm_knotes` 全链路 `0` `IrqSpinLock` `IrqRwLock` 共享读快径 + 空态零锁直返）**与单分片原子 **`WorkloopKqueueTable::resolve_or_create_kevent_id`**；**64 分片 64B 对齐 `GLOBAL_KSYN_SHARDS` 与 `PsynchTable`（`0` `IrqSpinLock` `IrqRwLock` + 共享读等待计数）** 与 **`TURNSTILE_SHARDS`/`THREAD_PRI_SHARDS`**；**32 分片 64B 对齐 `KQUEUE_UPTR_SHADOW_MAP`** 与 **`F_OFD_*`/POSIX `AdvisoryLockShard` 64B 对齐 `IrqRwLock` 文件锁表（配双层原子计数，空态 `F_GETLK`/`F_OFD_GETLK`/关闭零锁直返）**；**16 分片 64B 对齐 `IrqRwLock`** `IokitMigServer`（含 `launchd` `DYLD_NOTIFY_KEEPALIVE` 与 `VmMigTag` 16 分片表）、`VirtioGpu` `IoSurfaceRootService`（配无锁 `gop_mirror` / `iographics_bridge` 原子镜像）、`MachBootstrapNamespace`、`IoSurfaceSharedRegistry`、`MachVoucher`、`DestroyedSemShard`、`MkTimerShadowShard`（配 `MachSemaphore` 零等待快径）、`WorkIntervalSubsystem`、`MachEventlinkSubsystem`、`CoalitionPersonaSubsystem`、`PosixSemSubsystem`、`GuardedFdSubsystem`、`RlimitLedgerSubsystem`、`MacOsCliGoPyParitySubsystem`、`SyscallRejectSubsystem`、`ProcUuidPolicySubsystem`、`SfiPolicySubsystem`、`MacLabelSubsystem`、`VirtioCryptoSubsystem`，以及 `EndpointSec`/`BsmAudit`/`OsReason`/`CsrMaplink`/`SysOverride`/`GraftPgo`/`MachBridgeTime`/`VirtioConsole`/`VirtioBalloon`/`VirtioScsi` `IrqRwLock` + 原子无锁快径；`rio-kit`（含 `RegistryIterator` 无锁耗尽/有效镜像）、`drv-iographics`（含 `ACTIVE_FRAMEBUFFERS` 空态 0 锁 VBL 与 `IOSurface` 4 槽共享读热点缓存）、`drv-hid-input`（含 `IOHIDEventServiceUserClient` 全链路 `0` `IrqSpinLock`、非阻塞 `try_poll_events` 与空队列 0 锁读取）、**全系 43/43 个硬件与虚拟化 PCI/USB/NVMe/VirtIO-GPU 驱动 crate 100% 达成 `0` `IrqSpinLock`**（全面升级为 `IrqRwLock` + 原子在位 0 锁快径）、**`rxnu-kernel` 生产裸机内核与 `rxnu-launchd` 全面达成 `0` `IrqSpinLock`**（含裸机双卷 System/Data APFS 直装 `SharedNativeApfsVol::Rw` 与 `LaunchdIpcService` `IrqRwLock` + `AtomicUsize` 0 锁计数），以及 18 个 BSD `pci_*.rs` 子系统全面采用 `IrqRwLock` + 原子在位 0 锁快径 |
| **L2** | **地址空间、VFS 路径、代码签名与文件页缓存** | 进程级 `FdTable` 采用 **XNU `fdalloc` 64 位位图 `O(1)` 最低空闲 FD 分配器与扁平槽数组 `FdSlotMap`（同步维护 `occupied_bits`、`cloexec_bits` 与 `kqueue_bits`）**；`TaskVmSpace`（`last_vma_start` 热点提示、非破坏性 `mincore`/`MADV_ZERO`）；**64 分片 `IrqRwLock` `GLOBAL_FILE_PAGE_CACHE`**；**16 分片 64B 对齐 `IrqRwLock`（`0` `IrqSpinLock` + 空分片 0 锁镜像）** `GLOBAL_ZERO_PAGE_POOL`、`IMMUTABLE_RO_HW_POOL`、`VNODE_BIRTHTIME_MAP`、`GLOBAL_CS_SIG_CACHE`、`GLOBAL_VERIFIED_CS_PAGES`、`GLOBAL_FAT_SLICE_CACHE`、`dylib_cache`、`sdk_mmap`、APFS/HFS+ `fsgetpath` 反查表、**`NativeApfsVolume` 16 分片块/元数据缓存与双卷 `SharedNativeApfsVol` `IrqRwLock`**、**`HfsPlusVolume` 全 9 项缓存 16 分片 64B 对齐 `IrqRwLock` 共享读命中快径（零写锁/零自旋锁）**、**`RamBlockDevice` 与 `Fat32Volume` `IrqRwLock` 多核并行只读扇区/目录访问**、全局 `RamFs` **`Drop` 同步无锁空动态挂载表、16 分片 64B 对齐 `IrqRwLock` `ShardedPathOverrideMap`/`ShardedScmRightsTable`（配全局与分片双层原子计数，`recvmsg` 零 `SCM_RIGHTS` 时 0 锁直返）、`SyncedByteBuf` `console_capture` 及 `RamFs` `SyncedSharedRegionState` / **`SyncedSharedRegionVm`（`IrqRwLock<TaskVmSpace>` + `Drop` 同步 `AtomicBool` 镜像，使全量 `FdTable` `read`/`pread`/`write`/`pwrite` 硬件 PMAP 判定 0 锁直返，且 `vfs/mod.rs` 全面达成 `0` `IrqSpinLock`）**（多核 `posix_spawn`/`execve`/`PROC_PIDREGIONPATHINFO` 共享读 0 竞争）/`vt_capture`/`pty_slots`/`dynamic_ramdisk_units`/`hid_kbd_state`/`console_rx_fifo` 、`RwApfsBackend::Native(Arc<SharedNativeApfsVol>)` 及 `SyncedFileBuf(IrqRwLock<Vec<u8>>)`（`RegularFile`/`RamFsPageSource`/`sdk_mmap` 多核并行 `read`/`pread`/`stat`/`mmap` 缺页 0 自旋锁）全链路 `0` `IrqSpinLock` `IrqRwLock`**、`OsLogSubsystem`（`firehose_buf` `IrqRwLock` + 原子长度/事件数镜像）/`AudioDspSubsystem`/`DisplayControlSubsystem`/`FsctlApfsVolEngine` `IrqRwLock` + 原子镜像、`VolfsSparseEngine`、`xattr_overlay`、**`PosixShmObject` `TrackedPages` `IrqRwLock` 并行缺页/读快径（配 `Drop` 同步 `backed_len` 与 `ShardedPosixShm` 空表零锁快径）**、**16 分片 64B 对齐 `DiskImages2` `ACTIVE_DI2_UNITS`、`KauthAclExtSubsystem` 与 `FhMacMountSubsystem`**、`Drop` 同步空态零锁 `VfsSnapshotSubsystem`/`VfsQuotaSubsystem`/`VsockSubsystem`/`PvPanicSubsystem`/`IvshmemSubsystem`/`SdhciMmcSubsystem`、`VfsDataProtectAttrTagEngine`、**16 分片 `NecpSubsystem`、`SkywalkSubsystem`、`ConnectxSubsystem`、`NetTrackerQosSubsystem` 与 `SockBatchNetagentSubsystem`**、零活跃无锁 `KctlUtunSubsystem` 与每槽 64B 对齐 `BpfFilterSubsystem`、**`NetStack` `IrqRwLock` 共享读快径与 `Drop` 同步无锁空 TX / 空重传定时器 / 零 `SO_NOSIGPIPE` 快径**、无锁关闭态 `PfFirewall`、`FsEventsWatcher` `Drop` 同步原子轮询/掩码零锁快径，`ipc_tty`（`PipeBuffer`/`PtyPair` 全链路 `0` `IrqSpinLock` `IrqRwLock` + `Drop` 同步 0 锁轮询就绪镜像与无锁 `AtomicU32`/`AtomicBool` 调制解调器/独占态）、`GLOBAL_VT_CONSOLE_HOOK`/`GLOBAL_NVRAM_STATE` 共享读快径、`ApfsRwMount`/`ApfsStreamingVolume` `IrqRwLock`、**16 分片 64B 对齐 `AMFI` 信任缓存 / `Sandbox` 进程表 / `UnifiedBufferCache` / `rxnu-mach` `IMMUTABLE_RO_SIM_POOL` 与 `SIM_DRIVER_PHYS_PAGES`（全仓共享与驱动 4 KiB 模拟页单元统一采用 `IrqRwLock<[u8; PAGE_SIZE]>` 多核并行读与写时复制快照）**，以及非阻塞 `pump_hw_network_io` 钩子 |
| **L3** | **调度器与每核无锁计费原语** | **64B 缓存行对齐每核系统调用栈 `AlignedProcStackSlot`（`0` `IrqSpinLock` `IrqRwLock` 栈顶共享读 + `XnuSyscallRouter::take_last_spawned_child` `AtomicBool` 空态 0 锁快返）、抢占上下文槽 `AlignedProcSlot`/`AlignedRouterSlot`/`AlignedDeferredDropSlot`/`AlignedHandoffSlot`、`DEFERRED_REAPED_TASKS` 空态 0 锁回收及每核 `AlignedRing3QueueSlot`/`AlignedWorkQueueSlot`（全链路 `0` `IrqSpinLock` `IrqRwLock` + 空态 0 锁轮询与无锁邻核窃取）**；64B 对齐 `IrqRwLock` **`SigSuspendMaskShard`、`ProcItimerShard`、`rxnu_trace`、`LAST_EXITED_RING` 与 `BOOT_AUDIT`** 零活跃快径；`GLOBAL_PREEMPT_SCHED` 内置 **`O(log N)` `tid_to_idx` 索引**；**16 分片 64B 对齐 `IrqRwLock` Darwin 25 `qos_clutch` 交互式与亲和调度引擎**（配 macOS 26.7.3 Aqua 桌面 `Dock`/`Finder`/`ControlCenter`/`WindowManager`/`Calculator` `AtomicU8` 无锁角色分类缓存）；**256 槽 64B 缓存行隔离的无锁 `AtomicU64` `proc_rusage` 计费表**（配 **16 分片 64B 对齐 `IrqRwLock` + `AtomicU64` 零溢出 0 锁快径回退**及 **`SyncedCachedRootVfs` `IrqRwLock` 抢占根 VFS 缓存**）与 **64 槽 64B 隔离的无锁 `CPU_LOAD_SLOTS`**（`MIG #204 host_processor_info` `PROCESSOR_CPU_LOAD_INFO`） |
| **L4** | **内核 PMAP、多队列 NVMe 与 TLB Shootdown** | 跨核 shootdown 前释放 `KERNEL_PMAP_LOCK`；**64B 缓存行隔离的 FIFO ticket `TLB_SHOOTDOWN_*` 原子状态机**；**`drv-nvme` 每队列 64B 对齐独立 `AlignedQueueSlot<IrqRwLock>` I/O 队列锁（`0` `IrqSpinLock`、按核路由 + `try_write` 邻近队列溢出分流 + 共享 `.read()` 遥测 + 无锁 `bound_ctrl`）与 `VirtioGpu` 硬件态 `IrqRwLock`**；`VirtIO-GPU`、`AHCI`、`VirtIO-Net`、`e1000e`、`NVMe` 轮询内主动响应 shootdown，且网卡空 RX 环采用 `try_lock()` 无阻塞快返 |
| **L5** | **内存分配、每核熵源与硬件直映** | **16 槽 64B 对齐每核物理页帧弹匣（`MAG_CAPACITY = 64`, `MAG_BATCH = 32`，含低内存跨核回收 `drain_all_magazines`）**；**每核 12 级 SLUB（`<= 32 KiB`）**；**64 槽 64B 对齐每核 `ChaCha20` `CsprngShard` `IrqRwLock` 分片（`0` `IrqSpinLock` + 无锁种子状态共享读查询）**；**`MSI_REGISTERED_MASK` 无锁中断向量掩码 + `IrqRwLock` 多核并行 MSI/AP 唤醒派发**；**16 分片 64B 对齐 `SimPmap`** 与 **`UserPmap` `IrqRwLock` 多核共享读页表转换（`0` `IrqSpinLock` + 无锁 `mapped_page_count`）**；`IrqRwLock` + 原子镜像零锁快径 **`Iommu` 与 `KernelExecutor`**；**`CONSOLE_LOCK` `0`-`IrqSpinLock` `IrqRwLock` 共享读串口状态查询**；无锁 `DIRECT_MAP_LIMIT_CACHE` 与 `250 us` 节流直映 `Commpage` 时间更新；`IA32_PAT` WC 帧缓冲与 `CR4.SMEP` 隔离 |

### 存储、安全与 Darwin 25（`xnu-12377.121.6`）ABI 能力

- **存储、文件系统与扩展权限**：无锁 Data 卷 APFS `decmpfs`（`Zlib` / `LZVN` / `LZFSE` `bvx1`/`bvx2` Types `1..12`）、`AES-128/256-XTS`、`SHA-384/512` 与 `HMAC-SHA384/512`、原生 Apple UDIF `.dmg`（`koly` v4 + `mish`）虚拟块读取器与 **`DiskImages2` 本地只读 `file://` VFS 零拷贝 UDIF/Raw 快径**（消除 `diskimagesiod` 用户态 IPC 往返阻塞）、动态 HFS+ `EROFS` 只读强约束、`access_extended`（13 项 XNU 扩展权限 + `KAUTH_WKG_*` GUID + `UF_IMMUTABLE`/`SF_IMMUTABLE`/`UF_APPEND` 校验）、`open_dprotected_np` `O_DP_GETRAW*` 标志校验，以及 `F_PUNCHHOLE` / `F_TRIM_ACTIVE_FILE` / `F_SPECULATIVE_READ` / `F_CHKCLEAN` / `F_SETBACKINGSTORE` / `F_GETPATH_MTMINFO` / `F_GETPATH_NOFIRMLINK` / `_PC_XATTR_SIZE_BITS` 与 `F_RDAHEAD` / `F_PATHPKG_CHECK` / `F_FREEZE_FS` / `F_THAW_FS` / `F_NODIRECT` / `F_GETCODEDIR` / `F_TRANSCODEKEY` / `F_ADDFILESUPPL`（配 16 分片 `IrqRwLock` `FdMetaShard` 空态 0 锁快径）与 `PROC_PIDT_SHORTBSDINFO` / `PROC_PIDLISTDYNKQUEUES` / `PROC_INFO_CALL_PIDDYNKQUEUEINFO` / **`PROC_INFO_CALL_PIDFILEPORTINFO` 全套文件端口协议（`VNODEPATHINFO`/`SOCKETINFO`/`PSHMINFO`/`PIPEINFO`）与 `PROC_FLAG_PC_*`/`PROC_FI_GUARD_*`/`PROC_KQUEUE_*`/`RUSAGE_INFO_CURRENT`**、`fsctl.h` **`FSIOC_SYNC_VOLUME`/`FSIOC_FIOSEEKHOLE`/`FSIOC_FIOSEEKDATA`/`FSIOC_FREEZE_EXTENTS`/`FSIOC_THAW_EXTENTS`/`FSCTL_GRAFT_*`**、`disk.h` **`DKIOCGETPROVISIONSTATUS`/`DKIOCGETERRORDESCRIPTION`/`DKIOC*PHYSICALEXTENT*`/`DKIOCSETTIER`/`DKIOCFORMAT`**、Mach Traps **`-48`/`-49`/`-52`/`-53`/`-96` (`debug_control_port_for_pid`)** 及 Core Mach MIG `200`/`3405`/`3612` Darwin 25 完整类型。
- **安全与代码签名**：加固版 `AMFI` trustcache、Darwin 25 `codesign.h`/`cs_blobs.h` 全量 `CS_*`/`CS_EXECSEG_*`/`CS_SIGNER_TYPE_*` 与 `#169/#170 csops`（含 `CS_OPS_SET_STATUS`/`CS_OPS_CLEARINSTALLER`/`CS_OPS_VALIDATION_CATEGORY`/`CS_OPS_CDHASH_WITH_INFO`）、16 分片 `Arc` 共享 `MachOCodeSignature` 与 Universal `FAT_MAGIC`/`FAT_MAGIC_64`（`CPU_SUBTYPE_X86_64_H` 优先）切片缓存、实时 `launch_constraints_v31` 与 `trustcache_execpol` 无锁空态执行策略。
- **网络、IPC、Sysctl 与 CommPage**：`BBRv3` + `FQ-CoDel`、16 分片 `IrqRwLock` Darwin 25 112 字节 `TCP_CONNECTION_INFO` (`0x106`) 与 `TCP_SENDMOREACKS`/`TCP_ENABLE_ECN`/`TCP_FASTOPEN`、`SOL_LOCAL` 真实 8 字 `LOCAL_PEERTOKEN` `audit_token_t` 与 Darwin 25 `SOL_SOCKET` 选项、`IpcSpace` 纯 `SEND_ONCE` 槽位隔离、`mach_port_get_attributes`（flavors `1, 2, 3, 7` 空指针保护）与非破坏性 `mach_port_peek`、原生 **`mach_msg2_trap (-47)`**、原子 `SYS_PSYNCH_RW_DOWNGRADE`、完整 `sys_ulock.c` 64 位对齐与标志位契约、完整 `hw.optional.*` / `hw.perflevel0.*` / `vm.page_pageable_internal_count` sysctl 矩阵、CommPage **`+0x02C` / `+0x048` / `+0x080` / `+0x088`**，Darwin 25 `#322 iopolicysys` **`IOPOL_TYPE_VFS_ENTITLED_RESERVE_ACCESS = 14`**（16 分片 64B 对齐 `IrqRwLock` 0 锁默认快径）与 `PRIO_DARWIN_NONUI = 0x1001`、`filio.h` `FIOASYNC`/`FIOSETOWN`/`FIOGETOWN`/`FIODTYPE`（与 `fcntl` `F_GETOWN`/`F_SETOWN` 共享 16 分片属主表）及 `SOL_SOCKET` `SO_LABEL`/`SO_PEERLABEL`、`mman.h` 原生进程 `MAP_TRANSLATED_ALLOW_EXECUTE` `EINVAL` 强校验与 `attrlist` 实时 `ATTR_CMN_NAMEDATTRCOUNT`/`ATTR_CMN_NAMEDATTRLIST`/`ATTR_FILE_FORKCOUNT`/`ATTR_FILE_*EXTENTS`、`kqueue` **`NOTE_LOWAT` 水位门控与 `EVFILT_VM` 内存压力无锁通知**、`mount.h` **`MNT_EXT_ROOT_DATA_VOL`/`MNT_EXT_FSKIT`/`MNT_SNAPSHOT`/`MNT_CPROTECT` 与双卷 `statfs64.f_flags_ext`**、`sockio.h` `SIOCSHIWAT`/`SIOCGHIWAT`/`SIOCSLOWAT`/`SIOCGLOWAT`/`SIOCATMARK`/`SIOCSPGRP`/`SIOCGPGRP` 与 `SIOCGIFBRDADDR`/`SIOCGIFDSTADDR`/`SIOCGIFMETRIC`、`spawn.h` `POSIX_SPAWN_SETSCHEDPARAM`/`SETSCHEDULER`/`PCONTROL_*`/`PANIC_ON_*`、`guarded.h` **`vnguard` 16 分片文件节点守护与 `work_interval.h` 负载 ID 标志**、`ttycom.h` **`TIOCMODG`/`TIOCMODS`/`TIOCM_*`/`TIOCEXCL`/`TIOCNXCL`/`TIOCGETA_32`/`TIOCSETA*_32`**、`reason.h` **全套 `OS_REASON_*` 命名空间（`0..=49`）** 与 `csr.h` **无锁 `CSR_CAPABILITY_*`/`CSR_ALLOW_DESTRUCTIVE_DTRACE`/`CSR_VALID_FLAGS`**，`kern_memorystatus.h` **全套 `JETSAM_PRIORITY_*`（`-2..=210, 999`）/`MEMORYSTATUS_CMD_*`/`MEMORYSTATUS_FLAGS_*`/`KEV_MEMORYSTATUS_*`（`#440 memorystatus_control`）**、`ptrace.h`/`shm.h`/`persona.h`、`vm_statistics.h` 全量 `VM_MEMORY_*`（`1..=99, 240..=255`）/`VM_FLAGS_*`/`VM_PAGE_QUERY_*`、`socket_private.h` 私有 `SOL_SOCKET` 选项（`SO_NOWAKEFROMSLEEP`..`SO_INTCOPROC_ALLOW` 16 分片 `IrqRwLock` 空态 0 锁 `setsockopt`/`getsockopt`）与 `termios.h` 全量标志/波特率/输入行规程对齐，`machine.h`/`message.h`/`kern_return.h` 全套 `CPU_TYPE_*`/`CPU_SUBTYPE_*`/`MACH_SEND_*`/`MACH_RCV_*`/LP64 trailer/`KERN_*`（`0..=57`）、`if.h`/`if_private.h`/`tcp.h` 全量 `IFF_*`/`IFEF_*`/`IFXF_*`/`IFCAP_*`/`MSG_*`/`TCP_*`、APFS 扩展容器/卷/Inode/保护等级磁盘规范与卷角色内省、`IOReturn.h` 全套 `kIOReturn*`/`SUB_IOKIT_*` 与核心 MIG 例程（`200..5404`），以及 `sysctl.h`/`vnode.h` 全量 `CTL_*`/`KERN_*`（`1..=72`）/`HW_*`（`1..=27`）/`USER_*`/`VTYPE`/`VT_*` 数字 MIB 查询对齐，`hfs_format.h` HFS+/HFSX 全套卷/目录/扩展/CNID 规范与无锁内省、`port.h`/`exception_types.h`/`mach_voucher_types.h` 完整端口守护/异常掩码/凭证配方常量、`IOKitKeys.h`/`IOMessage.h`/`IOPM.h` 全量匹配键与电源管理消息、UEFI/Apple GPT 分区 GUID/属性与 `msdosfs` FAT32 BPB/FSInfo 规范、`stat.h`/`unistd.h` 全套 `UF_*`/`SF_*`/`_PC_*`（`1..=27`）/`AT_*`/`SEEK_HOLE` 路径配置，以及 `signal.h`/`kauth.h` 全量 `SIG*`（`1..=31`）/`SA_*`/`siginfo_t` `si_code`/`KAUTH_VNODE_*`/`KAUTH_ACE_*`/`KAUTH_FILEOP_*` 对齐，`task_info.h`/`thread_info.h`/`host_info.h`/`task_policy.h` 全量信息类别/LP64 计数/QoS 层级、`cs_blobs.h` 代码签名摘要与恒定时间 `ct_eq_slice`/`compute_cs_cdhash`、`OSSerializeBinary` `0xd3`/`0xd4` 与 `mach-o`/`kmod` 加载重定位常量、`pexpert/i386/boot.h` `boot_args`/EFI 内存类型与 x86_64 控制寄存器/MSR 常量、`wait.h`/`resource.h`/`time.h` 全套等待状态宏/资源策略/系统时钟，`mman.h`/`uio.h`/`ipc.h`/`sem.h`/`msg.h` 全量内存映射/散聚读写/SysV IPC 对齐，`i386/thread_status.h` 与 `mach/vm_*.h` x86_64 线程态/虚拟内存语义、`netinet/{ip,ip6,icmp6}.h`/`net/{route,bpf}.h` IPv6/路由套接字/BPF 过滤常量、`IOTypes.h`/`IOMemoryDescriptor.h`/`IODMACommand.h`/`IOReportTypes.h` IOKit DMA/内存/遥测规范、`i386/{cpuid,trap,lapic}.h` CPUID/异常向量/x2APIC 常量、`dirent.h`/`attr.h`/`clonefile.h`/`snapshot.h` 目录属性/写时复制克隆/快照标志、`event.h`/`ulock.h`/`proc.h` 全套 `EVFILT_*`/`EV_*`/`NOTE_*`/`UL_*`/`P_*`，`trustcache.h`/`CoreEntitlements`/`img4`/`libDER` 信任缓存与 ASN.1 DER 解析、`{notify,exc,mach_exc,mach_port,task,thread_act,vm_map,mach_vm,mach_host,host_priv,clock,processor,processor_set,mach_voucher,mach_eventlink}.defs` 全量 MIG 例程/应答 ID、APFS 快照/Reaper/EFI Jumpstart/Fusion/Seal 与 TN1150 HFS+ 日志/热文件规范、XPC Wire v5 全 26 类标签与嵌套容器编解码、`{ptrace,persona,work_interval,guarded}.h`/`exc_guard.h` 守护异常编码、`{ioccom,reboot,acct,quota,poll,file}.h` 全套宏/标志，以及 `{sync_policy,clock_types,memory_object_types,policy}.h` Mach 同步/时钟/UPL 页表标志、PCIe 扩展能力与 xHCI 1.2 总线规范、`IOGraphicsTypes`/`IOHIDUsageTables` 像素与 Evdev-HID 键码映射、`{kdebug,kdebug_triage,kcdata}.h` 追踪分诊/崩溃字典与 `{sys_domain,kern_control,kern_event}.h`/BSM `audit` 全套内核事件/审计码对齐，并完成 NVMe 1.4/2.0 全量控制器/Admin/NVM/CQE 状态与 SPC-4/SBC-3 SCSI + ACS-4 ATA 块协议、VirtIO-GPU 1.2 2D/3D/Blob/UUID + VESA EDID 1.4 与 Intel Gen9.5/Gen12 GMBUS/DP AUX/Universal Plane/GGTT PTE、`netinet/udp.h` 与 `net/{if_utun,if_ipsec,pktap,dlil,if_types}.h` 全套 `UTUN_*`/`IPSEC_*`/`PKTAP_*`/`IFT_*`、`mach-o/{fat,fixup-chains,stab}.h` Fat64/链式修正/调试符号与 `acpi/Acpi.h` RSDP/XSDT/FADT/MADT/DMAR 纯安全解析、`net/{necp,network_agent,content_filter}.h` 完整 NECP/NetAgent/ContentFilter 协议，以及 `sys/{posix_sem,posix_shm,pipe,filedesc,shm,ipc,msg,aio,signal}.h` 全套 POSIX/SysV IPC、动态管道与文件描述符标志对齐。

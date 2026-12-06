# RXNU (`x86_64`) 全 Rust 内核与模块化驱动总蓝图及路线图

## 1. 项目定位与核心设计决策

**RXNU** 是面向 `x86_64` 架构从零构建的全 Rust 现代混合内核（对标重构 Apple XNU：Mach + BSD + IOKit），在彻底甩掉内核态历史 C/C++ 包袱的同时，对用户态保持原版 macOS 二进制级兼容。

### 六大架构基石

1. **用户层二进制级兼容（Mach-O + `IOKit.framework` 原生运行）**

   * 完整保留 `x86_64` Syscall 分类编码（`%rax >> 24`：`0x01` Mach Trap、`0x02` BSD/POSIX、`0x03` Machine-Dependent）、用户态只读共享页 `Commpage`（`0x0000_7fff_ffe0_0000`）与 `dyld` 共享缓存映射（BSD `#294` / `#536`）。

   * 完整实现 MIG `iokit` 子系统（编号 `2800`–`2890`，核心含 `2862` `io_service_open_extended`、`2863` `io_connect_map_memory_into_task`、`2865` `io_connect_method`、`2866` `io_connect_async_method`、`2872` `io_connect_method_var_output`、`2878`/`2881` 二进制属性与匹配查询）以及极低延迟寄存器直通入口 **Mach Trap `#100` (`iokit_user_client_trap`)**。

   * 纯 Rust 实现 `OSSerialize`（XML 与 `kOSSerializeBinarySignature = 0x000000d3` 二进制格式）双向编解码，对外与 `IOKitUser` 无缝对话，对内不暴露任何 C++ 对象。

2. **Framekernel 框内核安全隔离（借鉴 Asterinas OSTD）**

   * 将所有 `unsafe` 硬件特权指令、页表管理、上下文切换、MMIO 映射、IOMMU/DMA 与异常恢复收敛在极小的可审计可信计算基 **`rxnu-hal`** 中。

   * 上层 `rxnu-mach`、`rxnu-bsd`、`rio-kit` 驱动框架以及全部内置/动态驱动模块统一运行在 Ring 0，并在编译器级别强制开启 `#![forbid(unsafe_code)]`，兼顾微内核级内存安全与宏内核级零上下文切换性能。

3. **无 C/C++ 包袱的编译期泛型驱动架构 `rio-kit`**

   * 彻底废除 `libkern` C++ 运行时、`OSObject` 手工引用计数、`OSMetaClass` 虚表与 `OSDynamicCast`。

   * 采用泛型 `Bus` Trait（关联 `Device` 与 `MatchRule`）与 `Driver<B: Bus>` Trait，在编译期消除跨总线类型误配。

4. **热插拔生命周期安全（借鉴 Linux Rust `Devres` + `Revocable`）**

   * 设备相关的 `IoMem` 与硬件资源统一封装进基于世代/RCU 读锁保护的 `Revocable<T>` 与 `Devres<T>`。当 PCIe/USB 外设发生热拔出或解绑时，底层同步吊销访问凭证，正在执行的读端安全排空，后续访问立即返回 `Err(HalError::Revoked)`，从根源消灭 Use-After-Free。

5. **快慢双路径混合并发模型（替代 `IOWorkLoop` + `IOCommandGate`）**

   * **同步零分配快径**：高频同步 `IOConnectCallMethod` 与 Trap `#100` 直接持 `RevocableGuard` 无锁执行（如写 NVMe/GPU Doorbell 寄存器）。

   * **每设备无栈异步慢径**：耗时硬件探测、DMA 传输等待、MSI-X 中断下半部与 `IOConnectCallAsyncMethod` 统一运行在内核多核无栈 `async/await` 执行器上，完成后自动向用户态 `wake_port` 投递 `OSNotificationHeader64` 消息。

6. **同工具链原生 `.rkext` ELF 动态驱动模块（借鉴 Theseus）**

   * 绑定固定 `rustc` 工具链与 `rio-kit` 接口 AST 指纹（`ABI_FINGERPRINT`），支持编译期静态内置与运行期动态加载 `ET_REL` ELF64 `.rkext` 模块，经白名单符号重定位与 `W^X` 页权限收紧后直接传递 Rust `Arc<dyn Trait>`，零 FFI 胶水开销。

## 2. 仓库目录拓扑与安全域边界

```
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
| ----- | ----- | ----- | ----- | 
| `0x0000_0000_0000_0000` .. `0x0000_0000_ffff_ffff` | 4 GiB | Unmapped (`__PAGEZERO`) | 拦截用户态空指针访问 | 
| `0x0000_0001_0000_0000` .. `0x0000_7fff_fdff_ffff` | \~128 TiB | User `R/W/X` (SMEP/SMAP 隔离) | Mach-O 可执行体、堆、栈、`dyld` Shared Region | 
| `0x0000_7fff_ffe0_0000` .. `0x0000_7fff_ffe0_3fff` | 16 KiB | User `R--` (`_COMM_PAGE64_BASE_ADDRESS`) | 内核实时更新的 TSC 时间基准、原子特征位与版本签名 | 
| `0xffff_8000_0000_0000` .. `0xffff_807f_ffff_ffff` | 512 GiB | Kernel `RW- NX` (`PHYS_DIRECT_MAP_BASE`) | 物理内存高半核线性直映窗口（含 MMIO 受控映射） | 
| `0xffff_ff7f_8000_0000` .. `0xffff_ff7f_ffff_ffff` | 2 GiB | Kernel `R-X` / `R--` (`RKEXT_LOAD_BASE`) | `.rkext` 动态 ELF 模块重定位映射窗口（兼容 32 位 PC 相对偏移） | 
| `0xffff_ff80_0000_0000` .. `0xffff_ffff_ffff_efff` | 512 GiB | Kernel `R-X` / `RW- NX` (`KERNEL_VM_BASE`) | 对齐 XNU `VM_MIN_KERNEL_ADDRESS`，承载 `rxnu` 内核 ELF 段与内核堆 | 

## 4. 五阶段里程碑路线图（M1 – M5）

### 阶段 M1：双入口 EFI 引导与最小可信基 `rxnu-hal` 闭环（当前阶段）

* **目标**：打通从 UEFI 固件启动高半核 ELF64 内核全链路，完成 `rxnu-hal` 核心硬件安全原语，并在 `#![forbid(unsafe_code)]` 的 `rxnu-kernel` 中通过 QEMU Q35 + OVMF 实机级仿真自检。

* **核心交付物**：

  1. `rxnu-boot-proto`：`RustBootInfo`（物理内存图、ACPI RSDP、PCIe MCFG/ECAM 探测、GOP 帧缓冲、BootArchive 切片、高半核偏移）。

  2. `rxnu-boot-uefi` + `rxnu-boot-oc-shim`：原生 UEFI `.efi` 引导器（含极简零外部依赖或轻量化 ELF64 加载器与 4 级页表构建）及 OpenCore `boot_args` 转换器。

  3. `rxnu-hal`：串口与 GOP 早期控制台、GDT/TSS/IDT 异常与缺页捕获、`SYSCALL` MSR 初始化与 XNU 系统调用号解码器（区分 Mach `0x01` / BSD `0x02` / Mdep `0x03` / Trap `#100`）、物理页帧分配器、4 级页表 `Pmap`、内核堆分配器、边界安全 `IoMem`、`Revocable<T>` 热插拔吊销原语、受控 `DmaBuffer<T>`、TSC 时间基准计算器与无栈 `async/await` 内核执行器。

  4. `rxnu-kernel`：100% Safe Rust 内核入口与自动化 M1 内核自检套件（QEMU 启动自动运行并通过串口输出验证报告）。

### 阶段 M2：Mach IPC、动态 `.rkext` 加载器与 `rio-kit` 总线/驱动底座

* **目标**：构建类型化 `IpcSpace` 与 `KernelObject` 句柄系统；实现 `rxnu-osserialize`（XML + Binary `0xd3` 格式）；实现 `rxnu-rkext-loader` 加载首个编译为 `.rkext` 的 `bus-pcie` 与 `drv-virtio` / `drv-nvme` Safe Rust 驱动，生成内存态 `IORegistry` 设备树。

### 阶段 M3：`IOConnectCall` 全链路二进制协议面打通

* **目标**：完成 MIG `2800` 子系统路由与编解码器（`2804`/`2881` 匹配、`2862` 打开连接、`2863` 共享内存映射、`2865` 同步调用、`2866` 异步 `wake_port` 通知、`2872` 变长输出）与 Mach Trap `#100` 快路径，实现 Inband (`<=4096B`) 与 OOL (`>4096B` VM COW) 零拷贝传递。

### 阶段 M4：BSD 子系统、Mach-O / `dyld` 与原生 `IOKit.framework` 用户态点亮

* **目标**：实现 `Commpage` 映射、Mach-O 64 位加载器、BSD 核心系统调用、`shared_region_map_and_slide_2_np` (`#536`) 与模块化 VFS（Ramdisk / VirtioFS），启动真实 macOS 用户态测试二进制及原版 `ioreg` 完成跨态 `IOConnectCallMethod` 实测。

### 阶段 M5：`launchd` 完整用户态生态、原生 Rust APFS 与真机硬件扩展

* **目标**：完善 `kqueue` / `kevent_qos` / Mach Voucher 支撑 `libdispatch` 与 PID 1 `launchd`，实现纯 Rust APFS 卷驱动、XHCI USB 及图形帧缓冲/加速驱动，适配物理 `x86_64` PC / Intel Mac 硬件。

# 阶段 M1 详细实施规划：双入口引导与最小可信计算基 (`rxnu-hal`)

## 1. 阶段 M1 范围与工程目标

阶段 M1 聚焦建立 **RXNU Framekernel** 的地基：**上承 UEFI / OpenCore 固件引导，下控 `x86_64` CPU/MMU/IO/时钟硬件，向上暴露 100% `#![forbid(unsafe_code)]` 的内核安全原语接口**，并通过真实 **QEMU Q35 + OVMF (64-bit UEFI)** 全链路引导测试与主机单元测试双重验证。

## 2. 模块拆解与接口规格

### M1.1 `boot/rxnu-boot-proto`（零依赖引导契约，`#![no_std]`）

* **职责**：定义引导器与内核之间唯一共享的 `#[repr(C)]` 数据结构，隔离固件差异。

* **核心类型**：

  * `BootSource`：`NativeUefi` | `OpenCoreBootArgs`

  * `PhysMemRegion` & `PhysMemKind`：标准化物理内存区段（`Usable`、`BootloaderReclaimable`、`KernelAndModules`、`AcpiReclaimable`、`Mmio`、`Reserved`）

  * `FramebufferInfo`：物理基址、宽高、Stride、像素格式（RGB/BGR）

  * `PlatformTables`：ACPI RSDP 物理地址、SMBIOS 物理地址、PCIe ECAM (`MCFG`) 物理基址与起止 Bus 号

  * `BootArchiveSlice`：预装入内存的初始 `.rkext` 驱动归档物理基址与长度

  * `RustBootInfo`：包含魔法字 `0x5258_4E55_424F_4F54` (`"RXNUBOOT"`)、高半核物理直映偏移 `phys_direct_map_offset = 0xffff_8000_0000_0000`、内核虚拟基址 `kernel_virt_base = 0xffff_ff80_0000_0000` 及上述全部硬件表。

### M1.2 `boot/rxnu-boot-oc-shim`（OpenCore / `boot.efi` 兼容垫片，`#![no_std]`）

* **职责**：对齐 XNU `pexpert/pexpert/i386/boot.h` 中的 `struct boot_args`（Revision 0 / Version 2），将 EFI 内存描述符表、`VideoV1`、`deviceTreeP`、`pciConfigSpaceBaseAddress`、`kaddr`/`ksize`/`kslide` 与启动命令行无损转换为 `RustBootInfo`。

### M1.3 `boot/rxnu-boot-uefi`（纯 Rust 原生 UEFI 引导器，`x86_64-unknown-uefi`）

* **职责**：

  1. 初始化 UEFI 系统表与串口早期调试输出，扫描配置表定位 **ACPI 2.0 RSDP**（并进一步解析 `XSDT` 提取 `MCFG` PCIe ECAM 基址）与 **GOP Framebuffer**。

  2. 通过 UEFI SimpleFileSystem 读取 ESP 分区中的 `\EFI\RXNU\KERNEL.ELF`（及可选 `\EFI\RXNU\INITRD.RKX`）。

  3. 内置紧凑安全的 **ELF64 `PT_LOAD` 解析加载器**，按段属性分配物理页并拷贝清零 `.bss`。

  4. 构建初始 4 级页表（恒等映射过渡页 + `0xffff_8000_0000_0000` 物理直映大页 + `0xffff_ff80_0000_0000` 高半核内核段映射）。

  5. 调用 `ExitBootServices` 冻结内存图，填入 `RustBootInfo`，切换 `CR3` 与高半核内核栈，跳转至 `rxnu-kernel` 入口符号 `_start(&'static RustBootInfo) -> !`。

### M1.4 `tcb/rxnu-hal`（最小 `unsafe` 硬件抽象底座，对标 OSTD）

内部按最小权限封装 `unsafe` 并附带 `// SAFETY:` 证明注释，对外仅导出安全 API：

1. **`console`**：COM1 `16550` 串口输出与 GOP 像素控制台日志器（接入 `log` / `fmt::Write`）。

2. **`arch::gdt` & `arch::idt`**：Ring 0 / Ring 3 代码数据段描述符、带独立 IST 双重错误栈的 64 位 TSS、256 项 IDT（#GP、#PF、#DF、#UD 及 APIC 定时器中断入口）。

3. **`arch::syscall`**：配置 `IA32_EFER.SCE`、`IA32_STAR`、`IA32_LSTAR`、`IA32_FMASK`；提供与 XNU `osfmk/mach/i386/syscall_sw.h` 完全一致的 **`SyscallDecoder`**（精确解析 `MachTrap`、`MachIokitTrap100`、`UnixSyscall`、`MachDep`、`Diag`）。

4. **`mm::frame` & `mm::heap` & `mm::pmap`**：

   * 基于 `RustBootInfo` 可用区段的物理帧分配器 `FrameAllocator`（自动避开内核镜像、页表、零页与引导信息区）。

   * 支持 4KiB / 2MiB 页映射、权限修改（`R`、`W`、`X`、`User`、`Global`、`Uncacheable`、`WriteCombining`）与 TLB 刷新的安全页表接口 `Pmap`。

   * 内核全局堆分配器（支撑 `alloc::vec::Vec`、`Arc`、`BTreeMap`、`Box`）。

5. **`io::iomem` & `sync::revocable`**：

   * `IoMem`：绑定物理区间与长度的编译期/运行期边界检查读写器（`read_u32`、`write_u32`、`read_u64`、`write_u64`）。

   * `Revocable<T>`：基于原子状态位与活跃读者引用计数的热插拔吊销容器（支持 `try_access() -> Option<RevocableGuard<'_, T>>` 与同步排空等待的 `revoke()`），直接为 M2 `rio-kit` PCIe 热插拔提供零 UAF 保障。

6. **`dma`**：面向 IOMMU 隔离语义设计的 `DmaCoherent<T: Pod>` 安全一致性 DMA 缓冲区（自动分配清零物理连续帧并返回 `IovaAddr` 与安全切片访问）。

7. **`time`**：读取 CPUID `0x15`/`0x16` 或 PIT 通道 2 硬件门控精确校准 `x86_64` TSC 频率，并计算供用户态 `Commpage` (`0x0000_7fff_ffe0_0000`) 使用的 `nt_scale` 与单调纳秒时钟 `monotonic_ns()`。

8. **`executor`**：轻量多任务无栈协程执行器 `KernelExecutor`（支持任务投递 `spawn`、`Waker` 原子唤醒与轮询调度），为 M2/M3 的驱动 `probe` 与 `IOConnectCallAsyncMethod` 提供原生异步运行时。

### M1.5 `kernel/rxnu-kernel`（100% `#![forbid(unsafe_code)]` 安全内核入口）

* **职责**：通过 `rxnu_hal::entry!` 宏接收安全封装后的 `&HalContext`，一行 `unsafe` 都不写地完成：

  1. 打印引导信息摘要（物理内存总量、ACPI RSDP、PCIe ECAM、GOP 分辨率）。

  2. 依次运行 **M1 七项自动化内核自检（Self-Test Suite）**：

     * `[TEST 1]` 物理帧分配/回收与内核堆动态容器（`Vec`/`Arc`/`BTreeMap`）压力验证；

     * `[TEST 2]` 4 级页表 `Pmap` 动态映射、读写验证与解映射；

     * `[TEST 3]` XNU `x86_64` Syscall 号段解码器验证（验证 `mach_msg2_trap` `-47`、`iokit_user_client_trap` `-100`、BSD `shared_region_map_and_slide_2_np` `536`、Mdep TLS `#3`）；

     * `[TEST 4]` `IoMem` 边界检查与越界拦截验证；

     * `[TEST 5]` `Revocable<IoMem>` 正常并发读取与热拔出 `revoke()` 吊销排空验证；

     * `[TEST 6]` `DmaCoherent<T>` 页对齐分配与零初始化安全读写验证；

     * `[TEST 7]` TSC 纳秒单调时钟与 `CommpageTimeSpec` 参数生成，以及内核 `async/await` 多协程协作唤醒执行验证。

  3. 全部通过后向 QEMU `isa-debug-exit` 端口发送干净退出码，实现 CI 级无人值守闭环验证。

## 3. 阶段 M1 验收标准（Definition of Done）

* $$
  x
  $$

  `rxnu-boot-uefi` 在 `--target x86_64-unknown-uefi` 下零警告编译产出 `rxnu-boot-uefi.efi`；

* $$
  x
  $$

  `rxnu-kernel` 在 `--target x86_64-unknown-none` 下以 `#![forbid(unsafe_code)]` 零警告编译产出高半核 `rxnu-kernel` ELF64 镜像；

* $$
  x
  $$

  主机侧 `cargo test` 对协议、Syscall 解码、`Revocable` 与 OpenCore `boot_args` 垫片全部通过；

* $$
  x
  $$

  `scripts/run_qemu_m1.sh` 调用 **QEMU Q35 + OVMF UEFI 固件** 真实引导 ESP 镜像，成功从 UEFI 过渡至高半核 Safe Rust 内核，7 项 M1 内核自检全部输出 `[PASS]`。

## 4. 阶段 M1 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m1.sh` 实测串口日志输出：

```
[rxnu-boot] UEFI x86_64 Pure-Rust Bootloader starting...
[rxnu-boot] ACPI RSDP=0xf77e014, PCIe ECAM=0xb0000000 (bus 0..=255), GOP=1280x800
[rxnu-boot] Loaded \EFI\RXNU\KERNEL.ELF (81568 bytes)
[rxnu-boot] ExitBootServices OK! PML4=0xda18000, Entry=0xffffff8000200000 -> Jumping to RXNU High-Half!
================================================================
 RXNU (x86_64) Framekernel — Stage M1 TCB Bootstrap (`rxnu-hal`)
================================================================
[rxnu-hal] GDT, 64-bit TSS (IST1 #DF), IDT & SYSCALL MSRs initialized.
[rxnu-hal] FrameAllocator, W^X Pmap (PML4=0xda18000) & 4 MiB Kernel Heap initialized.
[rxnu-hal] TSC calibrated at 2699 MHz (Commpage nt_scale=0x5ed4cadf).

[rxnu-kernel] Entered 100% #![forbid(unsafe_code)] High-Half Kernel!
[rxnu-kernel] BootSource=NativeUefi, KernelVirt=0xffffff8000200000 (84 KiB), UsableRAM=247 MiB
[rxnu-kernel] ACPI RSDP=0xf77e014, PCIe ECAM=0xb0000000 (bus 0..=255), Cmdline="serial=com1 rxnu.selftest=1"

--- Running Stage M1 Verification Suite (7 Subsystems) ---
[PASS 1/7] FrameAllocator LIFO recycling & Kernel Heap (Vec/Arc/BTreeMap)
[PASS 2/7] Pmap 4-level dynamic mapping, W^X enforcement & Commpage VA check
[rxnu-hal] Live IDT check: caught #BP (int3) at RIP=0xffffff8000201b70, resuming cleanly.
[PASS 3/7] IDT live #BP trap recovery & XNU Mach/BSD/IOKit-Trap-100 ABI decoder
[PASS 4/7] IoMem register read/write & alignment/bounds trap prevention
[PASS 5/7] Revocable<IoMem> lock-free fast-path & hot-unplug revocation
[PASS 6/7] DmaCoherent<T> 4KiB-aligned zeroed allocation (IOVA=0x500000)
[PASS 7/7] KernelExecutor async/await (6 polls, elapsed=795007 ns, generation=1)
----------------------------------------------------------
[M1 COMPLETE] All 7 Stage M1 subsystems verified in Safe Rust!







```

# 阶段 M2 详细模块设计：Mach IPC、`OSSerialize`、`.rkext` 动态加载器与 `rio-kit` PCIe 驱动

## 1. 阶段 M2 核心目标与架构闭环

阶段 M2 在 M1 最小可信硬件基座（`rxnu-hal`）之上，构建 **100% `#![forbid(unsafe_code)]` 的内核通信、属性序列化、动态模块链接与泛型驱动框架底座**，并在 **QEMU Q35 + OVMF** 真机级仿真中跑通：

1. 从 UEFI ESP 分区加载独立编译的原生 Rust 驱动包 `\EFI\RXNU\INITRD.RKX`（`ET_REL` ELF64 可重定位模块）；

2. 在高半核 `.rkext` 映射窗（`0xFFFF_FF7F_8000_0000`）完成 ABI 指纹校验、白名单符号绑定、`x86_64` ELF 重定位与 `W^X` 页权限收紧（`RW-` → `R-X` / `R--`）；

3. 通过 `bus-pcie` 访问真实 ACPI `MCFG` ECAM 配置空间（Q35 `0xb000_0000`），枚举总线上所有物理/虚拟 PCIe 功能设备并构建 `IORegistry` 设备树；

4. 动态加载的 `.rkext` 驱动自动匹配并绑定 Q35 PCIe 控制器（如 Intel ICH9 AHCI `8086:2922` / VirtIO 设备），读取 BAR 寄存器并通过 `rxnu-mach` `IpcSpace` + `rxnu-osserialize` 完成服务匹配查询、`UserClient` 打开与同步/异步方法调用闭环。

## 2. 四大核心子系统详细规格

### M2.1 `kernel/rxnu-osserialize`（字节级兼容 XNU 属性编解码器，`#![forbid(unsafe_code)]`）

* **对标源码**：`xnu/libkern/libkern/OSSerializeBinary.h`、`OSSerializeBinary.cpp` 与 `IOKitUser/IOCFSerialize.c`。

* **核心类型 `OsValue`**：

  * `Dict(Vec<(String, OsValue)>)`（保持插入顺序，键自动编码为 `kOSSerializeSymbol`）

  * `Array(Vec<OsValue>)`、`Set(Vec<OsValue>)`

  * `Symbol(String)`、`String(String)`、`Data(Vec<u8>)`

  * `Number { value: u64, bit_width: u8 }`（支持 `8`、`16`、`32`、`64` 位宽）

  * `Bool(bool)`

* **二进制线格式实现细节**：

  * 头部签名固定 4 字节 `[0xD3, 0x00, 0x00, 0x00]`（`kOSSerializeBinarySignature`）。

  * 所有 Tag Word 与 Payload 严格按 4 字节（`uint32_t`）小端对齐填充；`Number` 固定跟随 8 字节小端 `u64`；`Symbol` 包含末尾 `\0`（长度记为 `len + 1`）。

  * 完整实现先序对象索引表 `objsArray`（支持解码 `IOKitUser` 发来的 `kOSSerializeObject | tagIdx` 引用去重）及嵌套集合栈 `kOSSerializeEndCollection (0x8000_0000)` 弹出状态机。

  * 同时内置轻量级 XML `<dict><key>...</key>...</dict>` 解析器，兼容旧版 `io_service_get_matching_services` 字符串调用。

### M2.2 `kernel/rxnu-mach`（类型化能力句柄与 Mach IPC 核心，`#![forbid(unsafe_code)]`）

* **设计革新**：彻底摒弃 XNU `ipc_port` 中裸指针 `ip_kobject` 强转与手工引用计数锁顺序难题。

* **核心组件**：

  1. **`PortName(u32)`**：采用 `(slot_index: 24 bits, generation: 8 bits)` 编码（排除 `MACH_PORT_NULL = 0` 与 `MACH_PORT_DEAD = !0`），防止句柄释放后被新端口立即复用引发 ABA 越权。

  2. **`IpcPort` & `KernelObject`**：每个端口持有不可伪造的 `KernelObject` 强类型枚举（`None` 用户消息队列、`Host`、`Task`、`IoService(Arc<RegistryEntry>)`、`IoIterator(Arc<RegistryIterator>)`、`IoUserClient(Arc<dyn UserClient>)`、`IoMemoryEntry`）。

  3. **`IpcSpace`**：每进程（`MachTask`）独立的端口命名空间表，精确维护 `send_refs`、`send_once_refs` 与 `has_receive`，当最后一个 `Send` 权释放时自动触发 `NoSenders` / `UserClient::client_close` 资源回收钩子。

  4. **Mach 消息信封 `MachMessage`**：对齐 `mach_msg_header_t`（`msgh_bits`、`msgh_size`、`msgh_remote_port`、`msgh_local_port`、`msgh_id`），支持端口权限转移（`MoveSend`、`CopySend`、`MakeSend`、`MakeSendOnce`）与内核 `kobject` 同步分发。

### M2.3 `kernel/rio-kit` + `drivers/bus-pcie`（泛型驱动框架与 PCIe ECAM 总线，`#![forbid(unsafe_code)]`）

* **编译期泛型总线**：

  * `pub trait Bus`：关联具象设备载荷 `type Device` 与匹配规则 `type MatchRule`。

  * `pub trait Driver<B: Bus>`：声明静态/动态匹配规则切片与异步 `probe` 方法，无需任何 `Any::downcast` 或 `OSDynamicCast` 即可直接拿到强类型 `&PciDevice`。

* **多平面 `IoRegistry`**：

  * 维护全局设备注册树（节点拥有唯一单调 `registry_entry_id: u64`，起始 `0x1_0000_0100` 对齐 XNU `IORegistryEntry::getRegistryEntryID`），支持 `IOService` 与 `IODeviceTree` 平面父子边遍历。

  * 原生对接 `rxnu-osserialize`：支持标准 IOKit 匹配字典语义（`IOProviderClass`、`IONameMatch`、`IOPCIMatch`、`IOPCIPrimaryMatch`、`IOPropertyMatch`）并返回可迭代的 `RegistryIterator`。

* **`drivers/bus-pcie`**：

  * 通过 `rxnu-hal::io::IoMem` 安全映射 ACPI `MCFG` 报告的 PCIe ECAM 物理窗口（Q35 为 `0xb000_0000`），扫描 Bus/Device/Function，解析 Vendor/Device ID、Class/Subclass/ProgIF、Header Type 与 32/64-bit Memory BAR 基址及容量，为每个物理功能创建 `PciDevice` 并发布至 `IoRegistry`，自动触发已注册及后续动态加载的 `Driver<PciBus>` 绑定。

### M2.4 `kernel/rxnu-rkext-loader` + `drivers/drv-q35-ahci-rkext`（原生 ELF64 动态模块加载）

* **职责划分（严守 Framekernel TCB 边界）**：

  * **`rxnu-rkext-loader`（`#![forbid(unsafe_code)]`）**：100% Safe Rust 解析 ELF64 `ET_REL` 头、节表（`.text`、`.rodata`、`.data`、`.bss`、`.rela.*`、`.symtab`、`.strtab` 及自定义元数据节 `.rkext.meta`），校验 64 位 `ABI_FINGERPRINT` 魔法头，对照**内核符号白名单表**计算重定位补丁列表（偏移、写入宽度、目标虚拟地址），绝不直接操作裸指针。

  * **`rxnu-hal::kmod`（最小受控 TCB 原语）**：接收 `rxnu-rkext-loader` 验证完毕的分段字节与重定位补丁数组，在 `0xFFFF_FF7F_8000_0000` 分配 4KiB 对齐物理页，先以 `PagePerms::KERNEL_RW` 拷贝节内容并应用重定位值，随后立即调用 `Pmap::set_perms_4k` 将代码页切换为 `PagePerms::KERNEL_RX`（只读可执行）、只读数据页切换为 `PagePerms::KERNEL_RO`，刷新 TLB 后返回类型安全的模块入口句柄！

* **真实 `.rkext` 动态构建与加载闭环**：

  * `drivers/drv-q35-ahci-rkext` 以 `#![forbid(unsafe_code)]` 编写，使用 `rustc --emit=obj` / `ld.lld -r` 产出标准 `ET_REL` ELF64 模块文件 `q35_ahci.rkext`，由 `run_qemu_m2.sh` 放入 UEFI ESP `\EFI\RXNU\INITRD.RKX`。

  * 内核启动后从 `BootArchiveSlice` 读取该 `.rkext` 字节流，动态链接进高半核并注册到 `PciBus`，自动探测绑定 QEMU Q35 板载 **Intel ICH9 AHCI SATA 控制器 (`8086:2922`, Class `01:06:01`)**，通过 `Revocable<IoMem>` 读取真实硬件 `ABAR (BAR5)` 的 `CAP` / `GHC` / `PI` / `VS`（AHCI 版本 `1.0200` / `0x00010200`）寄存器，并暴露 `UserClient` 供 `IpcSpace` 调用查询！

## 3. 阶段 M2 验收标准（Definition of Done）

* $$
  x
  $$

  新增的所有内核与驱动 crate（`rxnu-osserialize`、`rxnu-mach`、`rio-kit`、`rxnu-rkext-loader`、`bus-pcie`、`drv-q35-ahci-rkext`）全部开启 `#![forbid(unsafe_code)]` 且零警告编译；

* $$
  x
  $$

  主机单元测试覆盖 `OSSerializeBinary` 双向编解码（含引用回指与嵌套字典/数组）、`IpcSpace` 权限生命周期与 ABA 防护、`IoRegistry` 属性匹配及 ELF64 `ET_REL` 解析校验；

* $$
  x
  $$

  QEMU Q35 + OVMF 引导实测：成功从 ESP 读取 `\EFI\RXNU\INITRD.RKX`，完成 `W^X` 动态重定位加载，枚举 Q35 PCIe ECAM 设备，动态 `.rkext` 驱动成功绑定 `8086:2922` AHCI 控制器、读取真实硬件 BAR5 寄存器，并通过 `IpcSpace` + `OSSerializeBinary` 完成服务发现与 `UserClient` 调用自检。

## 4. 阶段 M2 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m2.sh` 实测串口日志输出（含 UEFI 装载 `INITRD.RKX`、PCIe ECAM 扫描、`W^X` 动态重定位 `drv_q35_ahci`、绑定 `8086:2922` 读取真实 `ABAR=0xc1084000` 及完整 `IOConnectCall` + Trap `#100` 闭环）：

```
[rxnu-boot] UEFI x86_64 Pure-Rust Bootloader starting...
[rxnu-boot] ACPI RSDP=0xf77e014, PCIe ECAM=0xb0000000 (bus 0..=255), GOP=1280x800
[rxnu-boot] Loaded \EFI\RXNU\KERNEL.ELF (191368 bytes)
[rxnu-boot] Loaded \EFI\RXNU\INITRD.RKX (2777712 bytes)
[rxnu-boot] ExitBootServices OK! PML4=0xd730000, Entry=0xffffff8000200000 -> Jumping to RXNU High-Half!
================================================================
 RXNU (x86_64) Framekernel — Stage M2 TCB Bootstrap (`rxnu-hal`)
================================================================
[rxnu-hal] GDT, 64-bit TSS (IST1 #DF), IDT & SYSCALL MSRs initialized.
[rxnu-hal] FrameAllocator, W^X Pmap (PML4=0xd730000) & 8 MiB Kernel Heap initialized.
[rxnu-hal] TSC calibrated at 2702 MHz (Commpage nt_scale=0x5ebdc58b).

[rxnu-kernel] Entered 100% #![forbid(unsafe_code)] High-Half Kernel!
[rxnu-kernel] BootSource=NativeUefi, KernelVirt=0xffffff8000200000, UsableRAM=245 MiB, Initrd=2777712 bytes

--- [Phase 1] Stage M1 TCB Regression Checks ---
[rxnu-hal] Live IDT check: caught #BP (int3) at RIP=0xffffff8000200e4d, resuming cleanly.
[M1 REGRESSION PASS] TCB memory, W^X Pmap, IDT, Revocable, DMA & Async Executor OK

--- [Phase 2] Stage M2 Subsystem & Dynamic .rkext Hardware Suite ---
[M2 PASS 1/5] rxnu-osserialize Binary (0x000000D3, 100 bytes) & XML codecs verified
[M2 PASS 2/5] rxnu-mach generational IpcSpace, ABA defense & wake_port queue verified
[M2 PASS 3/5] bus-pcie scanned ECAM 0xb0000000: 6 functions registered, matched pci8086,2922@1f,2 (entry_id=0x100000106)
[rxnu-rkext-loader] Loaded 'drv_q35_ahci' (org.rxnu.driver.Q35AhciRkext) at 0xffffff7fc0000000 (300 KiB, entry=0xffffff7fc0000a50) with strict W^X
[rkext] Q35AhciDriver (.rkext) bound 8086:2922 ABAR=0xc1084000 VS=0x00010000 Ports=6 Slots=32 PI=0x3f DMA=0x1d55000
[rkext] drv-q35-ahci-rkext initialized via ELF relocation (bound 1 AHCI device(s))
[M2 PASS 4/5] Native ELF64 .rkext dynamically relocated, W^X locked & bound to live PCIe hardware
[M2 PASS 5/5] Full IOKit workflow verified: OSSerialize match -> IOServiceOpen -> IOConnectCall & Trap #100 (AHCI VS=0x00010000) -> IOServiceClose
================================================================
[M2 COMPLETE] All Stage M1 + M2 subsystems & live .rkext PCIe driver verified!
================================================================






```

# 第三部分：阶段 M3 详细设计与验收记录（MIG `2800` 线协议、OOL/共享内存、异步 `wake_port` 与 CPL=3 `SYSCALL`）

## 1. 阶段 M3 核心目标

阶段 M3 打通**用户态 `IOKit.framework` (`IOKitUser/IOKitLib.c`) 与高半核动态 `.rkext` 驱动之间的最后一公里二进制线协议（Wire ABI）与真实 Ring 3 ↔ Ring 0 硬件特权级切换**，在不破坏上层 100% `#![forbid(unsafe_code)]` 红线的前提下完成四大闭环：

* **MIG `2800` (`iokit` KernelServer) 二进制编解码路由服务器（`kernel/rxnu-mig-iokit`）**：逐字节对齐 `xnu/osfmk/device/device.defs` 中经 `gcc -E -D__LP64__=1 -DIOKIT=1 -DKERNEL_SERVER=1` 核验的 15 个核心例程（`2802`、`2803`、`2804`、`2816`、`2857`、`2862`、`2863`、`2864`、`2865`、`2866`、`2867`、`2871`、`2872`、`2878`、`2881`，应答 `msgh_id = req_id + 100`）。

* **Mach VM OOL 零拷贝（`> 4096B`）与 `IOConnectMapMemory64`（MIG `2863`）跨特权级共享内存（`kernel/rxnu-mach::vm`）**：管理每个 `MachTask` 的用户态地址空间（起始 `0x0000_0002_0000_0000`，自动插入 4KiB Guard Page），严格执行 `IOUserClient.cpp:5174` 安全校验（拒绝 `0 < ool_input_size <= 4096`），并将 `.rkext` 驱动导出的物理页（`SharedMemGrant`）以 `PTE_USER` 直接映射进用户态页表实现零系统调用共享直读。

* **`IOConnectCallAsyncMethod`（MIG `2866`）异步通知闭环**：提取 Complex 请求中的 `wake_port` 描述符与 `io_async_ref64_t`（`[u64; 8]`），将 `.rkext` 驱动 `call_async` Future 投递至 `KernelExecutor`；完成时向 `wake_port` 投递精确对齐 `OSMessageNotification.h` 的 `msgh_id = 53`、`type = 150` `OSNotificationHeader64` + `__attribute__((packed))` `IOAsyncCompletionContent` 消息（`result: i32` 后无 4B 对齐空洞直接紧跟 `u64` 数组）。

* **真实 CPL=3 Ring 3 ↔ Ring 0 `SYSCALL` / `SYSRETQ` 硬件陷入分发（`tcb/rxnu-hal::arch`）**：在 `IA32_LSTAR` 中利用 `swapgs` + `IA32_KERNEL_GS_BASE` 零寄存器污染切换至 32 KiB Ring 0 内核栈，构造 `SyscallFrame`（处理 `%r10` 第 4 参数约定）回调 Safe Rust 分发器，支持 Mach Trap `#100`（`iokit_user_client_trap`）、Mach Trap `#31`/`#47`（`mach_msg_trap` / `mach_msg2_trap`）与 BSD `#1`（`SYS_exit`）。

## 2. 阶段 M3 关键模块实现规格

| 模块 Crate | `#![forbid(unsafe_code)]` | 阶段 M3 新增职责与核心数据结构 | 
| ----- | ----- | ----- | 
| `tcb/rxnu-hal` | 否（最小 TCB） | `swapgs` `syscall_entry_stub`、`SyscallFrame`、`execute_ring3_trampoline`（CPL=3 机器码 `W^X` 装载与 `sysretq` 切入）、`PagePerms::USER_{RX,RO,RW}`、`copy_{from,to}_mapped_vaddr` | 
| `kernel/rxnu-mach` | **是** | 24B `MachMsgHeaderWire`、12B `MachPortDescriptorWire`、16B `MachOolDescriptor64Wire`、紧凑 `OSNotificationHeader64` 编解码器、`TaskVmSpace` 与 `MachTaskContext` | 
| `kernel/rio-kit` | **是** | ABI 升级至 `0x5258_4E55_4D33_0300`；`UserClient` 新增 `SharedMemGrant` / `client_memory_for_type`、`register_notification_port` 与 6 参数 `call_trap` | 
| `kernel/rxnu-mig-iokit` | **是** | `IokitMigServer` 15 例程二进制解包/回包路由器与 `client_wire` 客户端报文构造/解析器 | 
| `drivers/drv-q35-ahci-rkext` | **是**（动态 ELF64 `.rkext`） | 新增 4KiB 共享遥测物理页（魔数 `0x4148_4349_5348_4D33` `"AHCISHM3"`）、异步端口扫描 Selector `2` 与 `> 4096B` OOL FNV-1a 校验 Selector `3` | 

## 3. 阶段 M3 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m3.sh`（通过 8 个宿主 crate 共 12 项单元测试，构建 `q35_ahci.rkext` 与 `rxnu-kernel` v0.3.0，并在 QEMU Q35 中完成真实 CPL=3 用户态 `syscall` 全链路验证，退出码 `33`）：

```
--- [Phase 3] Stage M3 MIG 2800 Wire, OOL/Shared-VM, Async wake_port & CPL=3 SYSCALL Suite ---
[M3 PASS 1/5] MIG 2800 wire router (2881->2802->2871->2878 OOL @ 0x200000000->2862) verified (entry=0x100000108)
[M3 PASS 2/5] IOConnectMapMemory64 (MIG 2863) mapped .rkext phys 0x1d56000 -> user VA 0x200002000 (magic=0x4148434953484d33)
[M3 PASS 3/5] 8192B OOL zero-copy input (FNV1a=0x9f0a668eb5572325) & 5120B var_output OOL (MIG 2865/2872) verified
[M3 PASS 4/5] IOConnectCallAsyncMethod (MIG 2866) -> KernelExecutor -> wake_port (msgh_id=53, 100B packed, PI=0x3f) verified
[M3 PASS 5/5] Live CPL=3 Ring 3 SYSCALL/SYSRETQ verified: SHM read + Trap #100 (0x155aa) + mach_msg2 #47 MIG 2865 (GHC=0x80000000) -> SYS_exit(0x33)
================================================================
[M3 COMPLETE] All Stage M1 + M2 + M3 subsystems & live CPL=3 SYSCALL -> .rkext verified!
================================================================





```

# 第四部分：阶段 M4 详细设计与验收记录（`rxnu-bsd` VFS、`Commpage`、`Mach-O` + `dyld` 动态加载与 `#536` 共享缓存）

## 1. 阶段 M4 核心目标

阶段 M4 构建 100% `#![forbid(unsafe_code)]` 的 **`kernel/rxnu-bsd` 子系统**，严格对齐原版 Apple XNU（`bsd/kern/mach_loader.c`、`bsd/kern/kern_exec.c`、`osfmk/i386/cpu_capabilities.h` 与 `osfmk/mach/shared_region.h`）的用户态进程引导 ABI，打通从 VFS `execve` 到原生 `Mach-O` + `/usr/lib/dyld` 用户态进程自主调用 IOKit 驱动的完整闭环：

* **全局 64 位 `Commpage` v14 实时映射（`0x0000_7FFF_FFE0_0000`）**：按字节对齐 `_COMM_PAGE64_SIGNATURE_STRING`（`"commpage 64-bit\0"`）、`_COMM_PAGE_VERSION = 14`、CPU 拓扑/页移位常量及 TSC 纳秒换算快照（`nt_tsc_base`、`nt_scale`、`nt_shift = 32`、`nt_generation = 2`），以 `PagePerms::USER_RO_COMMPAGE` 映射供 CPL=3 零系统调用直读。

* **双阶段 `Mach-O` (`0xFEEDFACF`) + `/usr/lib/dyld` 加载器与标准 `execve` 栈**：支持 `MH_EXECUTE | MH_PIE` ASLR 随机化偏移、`__PAGEZERO` 空指针保护区、`__TEXT` (`USER_RX`) 与 `__DATA` + `.bss` 零扩展页 (`USER_RW`)；当检测到 `LC_LOAD_DYLINKER` 时严格遵循 XNU `mach_loader.c:2822` 语义，自动串联加载 VFS 中的 `/usr/lib/dyld` (`MH_DYLINKER`)，构造 16 字节对齐初始用户栈 `[mh_execute_header, argc, argv..., NULL, envp..., NULL, apple..., NULL]` 并切入 `_dyld_start`。

* **`dyld` Shared Region 映射与指针滑动重定位（BSD `#294` + `#536`）**：在 `SHARED_REGION_BASE_X86_64 = 0x0000_7FF8_0000_0000` 实现 `shared_region_check_np` (`#294`) 与 `shared_region_map_and_slide_2_np` (`#536`，解析 12B `shared_file_np` 与 48B `shared_file_mapping_slide_np`)，自动对标记 `VM_PROT_SLIDE (0x20)` 的共享缓存数据页执行 `+sf_slide` 64 位指针重定位。

* **三分类系统调用统一路由与 BSD `RFLAGS.CF` 错误进位约定**：完整打通 Mach Traps（`#26` `mach_reply_port`、`#27` `thread_self_trap`、`#28` `task_self_trap`、`#29` `host_self_trap`、`#31`/`#47` `mach_msg`、`#100` `iokit_user_client_trap`）、BSD/POSIX 系统调用（`#1` `exit`、`#3` `read`、`#4` `write`、`#5` `open`、`#6` `close`、`#20` `getpid`、`#197` `mmap`、`#199` `lseek`、`#202` `sysctl`、`#294`、`#327` `issetugid`、`#500` `getentropy`、`#536`，错误时自动置位 `RFLAGS.CF = 1`）以及 Mdep `#3`（`thread_fast_set_cthread_self64` 用户态 `%gs` TLS 基址切换）。

## 2. 阶段 M4 新增与升级模块清单

| 模块路径 | `#![forbid(unsafe_code)]` | 阶段 M4 核心职责 | 
| ----- | ----- | ----- | 
| `tcb/rxnu-hal/src/arch.rs` | 否（最小 TCB） | 新增 `SyscallAction::ReturnBsdError` (`RFLAGS.CF = 1`)、`set_active_syscall_user_gs_base` (`swapgs` 安全 `%gs` TLS 写入) 与 `run_mapped_ring3_process` | 
| `kernel/rxnu-mach/src/vm.rs` | **是** | 新增 `VmProt`、`map_fixed_range`（支持 `.bss` 零填充与 `W^X`）、`map_anonymous_or_file` 与 `read_user_cstring` | 
| `kernel/rxnu-bsd/src/commpage.rs` | **是** | 64 位 `Commpage` v14 镜像生成与 `0x0000_7FFF_FFE0_0000` 全局映射管理 | 
| `kernel/rxnu-bsd/src/vfs.rs` | **是** | `RamFs` 内存文件系统、`/dev/console` & `/dev/null` 设备节点及每进程 POSIX `FdTable` | 
| `kernel/rxnu-bsd/src/macho.rs` | **是** | 64 位 `Mach-O` 段/命令解析器、PIE 段装载器与 `MH_EXECUTE` / `MH_DYLINKER` 构造器 | 
| `kernel/rxnu-bsd/src/shared_region.rs` | **是** | `0x0000_7FF8_0000_0000` 共享缓存地址池及 BSD `#294` / `#536` 滑动重定位实现 | 
| `kernel/rxnu-bsd/src/{proc,syscall}.rs` | **是** | `BsdProcess`、`execve` 16B 对齐用户栈构建器与 `XnuSyscallRouter` 全分类路由器 | 

## 3. 阶段 M4 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m4.sh`（通过 9 个可测 crate 共 14 项宿主机单测，并在 QEMU Q35 真实 CPL=3 用户态走通 `execve("/sbin/iokit_diag")` → `/usr/lib/dyld` → Commpage v14 → `%gs` TLS → `#294`/`#536` 映射并调用 `dyld_shared_cache` → 动态获取 Mach 端口 → MIG `2881`/`2802`/`2862`/`2865`/`2816` & Trap `#100` 查询 `.rkext` AHCI 硬件 → `write(stdout)` → `exit(0)`，共完成 19 次硬件 `SYSCALL`/`SYSRETQ` 往返，退出码 `33`）：

```
--- [Phase 4] Stage M4 BSD/VFS, Commpage, Mach-O + dyld, #536 SharedCache & User Process Suite ---
[M4 PASS 1/5] Global 64-bit Commpage v14 mapped at 0x7fffffe00000 (phys=0x1d62000, nt_scale=0x5eadf4e0)
[M4 PASS 2/5] rxnu-bsd RamFs VFS mounted (/dev/console, /usr/lib/dyld, dyld_shared_cache_x86_64, /sbin/iokit_diag)
[M4 PASS 3/5] execve loaded PIE Mach-O '/sbin/iokit_diag' @ 0x100010000 + dyld @ 0x108000000 (entry=0x108000200, rsp=0x7fff5fbff700)
  [user PID=1001 /sbin/iokit_diag] dyld + SharedCache + Commpage + IOKit AHCI OK!
[M4 PASS 4/5] CPL=3 PID=1001 exited with code 0 (MachTraps=9, BsdSyscalls=9, MdepTraps=1)
[M4 PASS 5/5] Verified dyld TLS gs:[0]=0xd11dcafe64000001, #536 SharedCache @ 0x7ff800200000 (rebased 'SHCACHE4'), & User IOKit AHCI VS=0x00010000 PI=0x3f
================================================================
[M4 COMPLETE] All Stage M1..M4 subsystems & live Mach-O + dyld Ring 3 process verified!
================================================================




```

# 第五部分：阶段 M5 详细设计与收官验收记录（`rxnu-apfs`、`IOFramebuffer` GOP、`kqueue`/`kevent_qos`、Voucher/Bootstrap 与 PID 1 `launchd` 闭环）

## 1. 阶段 M5 核心目标

阶段 M5 作为 RXNU 五阶段总体路线图（`v0.5.0`）的收官里程碑，在继续严守上层内核与驱动 **100% `#![forbid(unsafe_code)]`** 与零编译警告的前提下，补齐现代 macOS 多进程守护体系与图形显示栈的核心基础设施：

* **纯 Rust APFS 只读容器与卷驱动（`kernel/rxnu-apfs`）**：完整实现 `obj_phys_t` **Fletcher-64** 块校验防篡改、`nx_superblock_t` (`"NXSB"`)、双层 `omap_phys_t` 对象映射 B-Tree、`apfs_superblock_t` (`"APSB"`) 与 FS Root B-Tree（`INODE = 3`、`FILE_EXTENT = 8`、`DIR_REC = 9`），将 `"Macintosh HD"` 卷直接挂载为根文件系统。

* **UEFI GOP `AppleGOPFramebuffer`（`IOFramebuffer`）显卡驱动（`drivers/drv-gop-fb`）**：将固件移交的线性帧缓冲（`1280x800x32bpp`，物理基址 `0xc0000000`）注册进 `IoRegistry`，同时支持 `Revocable<IoMem>` 安全矩形绘制与 `IOConnectMapMemory64`（MIG `2863`）`USER_RW` 零拷贝显存直映。

* **`kqueue` / `kevent64` / `kevent_qos` 事件通知引擎与 Mach Voucher / Bootstrap 跨进程 IPC**：实现 BSD `#362` `kqueue`、`#369` `kevent64`（48B）与 `#374` `kevent_qos`（72B，含 `EVFILT_MACHPORT`、`EVFILT_USER`、`EVFILT_PROC`、`EVFILT_TIMER`）；打通 Mach Trap `#70`/`#72` Voucher 配方存取，以及 MIG `3409` `task_get_special_port` (`TASK_BOOTSTRAP_PORT = 4`)、`404` `bootstrap_register` 与 `405` `bootstrap_look_up` 跨任务名字服务。

* **多进程可重入 CPL=3 `posix_spawn` (`#244`) + `wait4` (`#7`) 编排闭环**：从挂载的 APFS `"Macintosh HD"` 卷直接 `execve` 启动 **PID 1 `/sbin/launchd`**，由其在 CPL=3 注册 `"org.rxnu.launchd.ipc"`、创建 Voucher 与 `kevent_qos` 监听后，通过 `posix_spawn` 拉起子进程 **PID 2 `/sbin/gfx_compositor`**（自动命中 `#294` 快速复用 `dyld_shared_cache`、查询 Bootstrap 端口、映射真实 GOP 显存直写 `0x0000ffaa` 像素并向 PID 1 发送 `"GFX\x01"` 完成报文），最后由 PID 1 `wait4` 回收并经 `kevent_qos` 收割消息退出。

## 2. 阶段 M5 新增与升级模块清单

| 模块路径 | `#![forbid(unsafe_code)]` | 阶段 M5 核心职责 | 
| ----- | ----- | ----- | 
| `tcb/rxnu-hal/src/arch.rs` | 否（最小 TCB） | 4 槽嵌套系统调用内核栈与 `enter_ring3_reentrant` 现场保存/恢复（支撑 `posix_spawn` 父子进程嵌套 Ring 3 切换）；新增 Trap `#70` / `#72` 常量 | 
| `kernel/rxnu-apfs` | **是** | Fletcher-64 块校验器、`ApfsVolume::mount_container_volume0`（`NXSB` → `omap` → `APSB` → FS B-Tree）与 `ApfsImageBuilder` | 
| `drivers/drv-gop-fb` | **是** | `AppleGOPFramebuffer`（`IOFramebufferUserClient`）模式查询、安全矩形填充与 `IOConnectMapMemory64` 用户态可写显存页授权 | 
| `kernel/rxnu-mach` | **是** | 共享 `IpcPort` 跨进程消息队列、`BootstrapSpace`、`KernelObject::{Bootstrap, Voucher}` 与多进程槽位 VA 隔离 | 
| `kernel/rxnu-mig-iokit` | **是** | 新增 MIG `3409` `task_get_special_port`、`404` `bootstrap_register` 与 `405` `bootstrap_look_up` 线协议路由 | 
| `kernel/rxnu-bsd` | **是** | `kqueue.rs`（48B/72B 线结构）、`#7` `wait4`、`#244` `posix_spawn`、`#362`/`#369`/`#374`、APFS VFS 挂载及 `launchd` / `gfx_compositor` 原生镜像 | 

## 3. 阶段 M5 收官实测验收记录（QEMU Q35 + OVMF 64-bit UEFI + GOP）

运行 `./scripts/run_qemu_m5.sh`（通过全部 10 个可测 crate 共 17 项宿主机单测，零警告构建 14 个工作区 crate，并在 QEMU Q35 + OVMF + GOP 虚拟机内一次性通过阶段 M1..M5 全套硬件与多进程闭环测试，退出码 `33`）：

```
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

## 第六至第十部分：阶段 M6–M10 生产化演进设计与 `v1.0.0` 全栈验收记录

在完成阶段 M1–M5（`v0.5.0`）架构原型闭环后，RXNU 通过阶段 **M6 → M10** 完成了面向真实多核硬件与现代 Darwin 用户态工具链的生产化演进，最终达成 **`v1.0.0`** 里程碑：

### 6. 阶段 M6（`v0.6.0`）：每进程独立 `CR3` 页表隔离、ACPI MADT 双核 SMP、PCIe MSI 与 LAPIC 抢占调度

* **`UserPmap` 每进程独立四级页表（`tcb/rxnu-hal::mm`）**：清空用户态低半区 `PML4[0..256]`（硬件级强制 `0..4GiB` `__PAGEZERO` 空指针保护），共享高半区内核映射与全局 64 位 `Commpage`，进程退出 `Drop` 时 100% 回收全部页表物理帧（实测 `frames 3186 -> 3186` 零泄漏）。

* **多核 SMP 与抢占式调度（`tcb/rxnu-hal::apic` + `rxnu-bsd::sched`）**：解析真实 ACPI `MADT` 表，通过 `0x8000` 16-bit→64-bit 跳板与 `INIT-SIPI-SIPI` 唤醒 AP Core #1 并完成跨核 IPI `Vector 0x41` 算力投递；编程 PCIe MSI `Capability 0x05`（`Vector 0x30`）；利用 `LAPIC` 周期定时器（`Vector 0x20`）对 6 个共享相同虚拟基址 `0x1_0001_0000` 的 CPU 密集型 Ring 3 进程实施超过 1,030 次硬件抢占上下文切换。

### 7. 阶段 M7（`v0.7.0`）：`.rkext` 真实 SATA H2D/PRDT DMA、CRC32 GPT 分区表与双层 CoW APFS 崩溃一致性落盘

* **真实 AHCI DMA 扇区引擎（`drivers/drv-q35-ahci-rkext`）**：配置端口 `PxCLB`/`PxFB`，构造 H2D Register FIS (`0x27`) 与 PRDT 散聚表，执行硬件 `READ_DMA_EXT (0x25)`、`WRITE_DMA_EXT (0x35)` 与 `FLUSH_CACHE_EXT (0xEA)`。

* **块设备层与写时复制持久化（`rxnu-storage` + `rxnu-apfs`）**：通过 CRC32 校验解析 UEFI GPT 分区表（识别 Apple APFS GUID `7C3457EF-0000-11AA-AA11-00306543ECAC`），支持高度为 2 的多层 B-Tree 查找，并实现先刷数据/索引/omap/APSB、经 `FLUSH` 屏障最后原子落盘块 `0` `NXSB`（`xid 200 -> 201`）的崩溃一致性写时复制事务。

### 8. 阶段 M8（`v0.8.0`）：Mach VM `#PF` 按需缺页与硬件写时复制、POSIX 信号、管道/伪终端与 `bsdthread`/`ulock`

* **自愈 `#PF` 异常链（`rxnu-hal::arch` + `rxnu-mach::vm`）**：实现零预分配的 `DemandZero` 惰性映射与只读共享 `SharedCowFrame` 硬件写时复制分裂（实测原共享模板页 `'COW_ORIG'` 完好无损）。

* **完整 POSIX 进程间通信与多线程（`rxnu-bsd`）**：实现 168 字节 `UContextWire` 用户栈信号帧投递与 `#184` `sigreturn` 恢复；实现 XNU `%rax`/`%rdx` 双寄存器返回 `#42` `pipe`、`#90` `dup2` 及带 ONLCR/ECHO 行规程的 `/dev/ptmx` ↔ `/dev/ttys000` 伪终端；实现同 `CR3` 多线程 `#360` `bsdthread_create` 与 `#515/#516` `__ulock_wait`/`__ulock_wake` 阻塞唤醒。

### 9. 阶段 M9（`v0.9.0`）：`LC_DYLD_EXPORTS_TRIE` + `LC_DYLD_CHAINED_FIXUPS` 动态链接器、`libSystem.B.dylib` 与 `/bin/rxsh` 管道 Shell

* **现代 macOS 动态链接协议（`rxnu-bsd::macho` + `tools/elf2macho`）**：完整实现 ULEB128 压缩前缀树 `LC_DYLD_EXPORTS_TRIE (0x80000033)` 与 4 字节步进链式重定位/绑定 `LC_DYLD_CHAINED_FIXUPS (0x80000034, DYLD_CHAINED_PTR_64 = 2)`，将 `rustc` 编译生成的 ELF64 `R_X86_64_RELATIVE` 与导入表无缝转换为原生 Darwin `MH_DYLIB` / `MH_EXECUTE | MH_PIE`。

* **纯 Rust 用户态自举（`userspace/`）**：构建真实导出 22 个系统 API 的 `/usr/lib/libSystem.B.dylib`、`/bin/uname` 与 `/bin/rxsh`，在两个独立 `CR3` 进程间完整跑通 `/bin/rxsh -c "uname -a | wc -c"` 管道流（精确输出 `92` 字节）。

### 10. 阶段 M10（`v1.0.0`）：Intel VT-d IOMMU 硬件 DMA 隔离、PCIe `drv-virtio-net`、TCP/IP BSD Socket（`kqueue` 联动）与 HID 输入栈

* **Intel VT-d 二级 DMA 重映射（`tcb/rxnu-hal::iommu`）**：解析 ACPI `"DMAR"` 表（`0xFED9_0000`），为 PCIe 网卡（`DID=1`, `IOVA=0xD000_0000`）与 PCIe 键盘（`DID=2`, `IOVA=0xD010_0000`）构建隔离的三级/四级二级页表并开启硬件 `GCMD.TE=1`，实测非恒等 IOVA 外设以太网 ARP 收发零故障（`FSTS=0x0`）。

* **TCP/IP 协议栈、BSD Socket 与 HID 子系统（`rxnu-net` + `drv-virtio-net` + `drv-hid-input`）**：100% `#![forbid(unsafe_code)]` 实现 Ethernet/ARP/IPv4/ICMP/UDP/TCP 三次握手与流状态机、全套 Darwin `AF_INET` Socket 系统调用（`#29/#30/#97/#98/#104/#105/#106/#133/#134`）、`kqueue` `EVFILT_READ`/`EVFILT_WRITE` 动态唤醒及 `IOHIDSystem` `/dev/hid0` 输入事件队列，并通过 CPL=3 `/bin/net_hid_diag` 完成端到端闭环验证（QEMU 退出码 `33`）。

## 第十一部分：第三阶段无头服务器生产化演进与 `v2.0.0` 里程碑总结（阶段 M11–M14）

在达成 `v1.0.0`（阶段 M1–M10）架构闭环的基础上，RXNU 通过阶段 **M11 → M14** 完成了无头服务器核心路径的深度生产化重构，全面达成 **`v2.0.0`** 里程碑：

### 11. 阶段 M11（`v1.1.0`）：对称双核 SMP 工作窃取（Work-Stealing）、`SleepMutex`/`WaitQueue` 与 PCIe MSI-X 异步中断唤醒

* **非屏蔽中断睡眠原语（`tcb/rxnu-hal::sync`）**：引入中断安全的 `WaitQueue` 与不长期关闭 `RFLAGS.IF` 的异步 `SleepMutex<T>`（`lock_async().await`），在锁竞争时按 FIFO 挂起协程并在 `Drop` 时精确唤醒下一等待者。

* **双核工作窃取与 MSI-X 异步网络唤醒（`rxnu-bsd::sched` + `bus-pcie` + `drv-virtio-net`）**：构建每核独立双端运行队列 `SmpWorkStealingEngine`（本核前端弹出、空闲 AP Core #1 经跨核 IPI `Vector 0x42` 从尾端并发窃取任务，实测 24 项重负载任务跨核窃取 21–23 次、摘要 100% 一致）；编程 PCIe MSI-X `Capability 0x11`（`Vector 0x31`）驱动 `wait_for_msi_vector(0x31).await` 零忙轮询接收以太网帧。

### 12. 阶段 M12（`v1.2.0`）：`drv-nvme` 多队列 PCIe NVMe 1.4 驱动、APFS Space Manager 块回收与 VFS 统一页面缓存（UBC）

* **零 `unsafe` 多队列 PCIe NVMe 驱动（`drivers/drv-nvme`）**：在活跃 Intel VT-d IOMMU（`DID=3`, 非恒等 `IOVA=0xD020_0000`）与 MSI-X（`Vector 0x32`）下热绑定 PCIe NVMe 控制器（`Class 01:08:02`），完成 Admin Queue `Identify`、创建深度 16 的 I/O Submission/Completion Queue #1，以及零 VT-d 故障（`FSTS=0`）的读写与 `FLUSH` 屏障。

* **APFS 空间回收器与 4KiB 统一页面缓存（`rxnu-apfs` + `rxnu-bsd::ubc`）**：在 `rxnu-apfs` 中实现 `commit_unlink_file_cow` 文件删除事务与 `reclaimed_pool` 物理块回收复用（在 `NXSB` 原子提交后安全回收旧盘区并在后续事务零增长复用，经 NVMe 冷重挂载验证 `xid=403`）；在 VFS 中引入可变常规文件与 4KiB 页粒度 `UnifiedBufferCache`（自动维护读写命中与覆写/截断/删除缓存失效一致性）。

### 13. 阶段 M13（`v1.3.0`）：Darwin POSIX 文件系统全集、`poll`/`fcntl` 与 `fork()` 硬件写时复制进程克隆

* **硬件级 `fork()` 写时复制（`rxnu-hal::arch` + `rxnu-mach::vm` + `rxnu-bsd::proc`）**：实现 `#2` `fork` 双寄存器返回契约（父进程 `(child_pid, 0)`，子进程 `(parent_pid, 1)`），`fork_cow_isolated_cr3` 将父进程全部可写页面封装为只读 `SharedCowFrame` 同步映射至父子独立 `CR3` 页表，并在 Ring 3 写入时通过硬件 `#PF`（Vector 14）按 4KiB 页实时按需分裂（实测父子各自触发 `CoWFaults=2` 且退出后物理帧 100% 回收）。

* **完整 POSIX 目录/元数据系统调用与增强 `/bin/rxsh`**：补齐 `#10 unlink`、`#12 chdir`、`#15 chmod`、`#33 access`、`#92 fcntl`（`F_GETFL`/`F_SETFL`/`O_NONBLOCK`/`F_GETPATH`）、`#128 rename`、`#136 mkdir`、`#137 rmdir`、`#230 poll`、`#304 getcwd`、144 字节 Darwin ABI `#338/#339/#340 stat64/fstat64/lstat64` 与 `#344 getdirentries64`，将 `libSystem.B.dylib` 导出表扩展至 33 个符号并在 CPL=3 `/bin/rxsh -c posix-suite` 中一次性通过验证。

### 14. 阶段 M14（`v2.0.0`）：生产级 TCP 传输引擎（滑动窗口 / 乱序重组 / 自适应 RTO）、RFC 1035 DNS 与 `/sbin/rxsshd` 远程加密守护进程

* **生产级 TCP 与 RFC 1035 DNS（`kernel/rxnu-net`）**：实现 TCP 滑动窗口流控（`snd_una`/`snd_wnd`/`rcv_wnd`）、基于 `BTreeMap<u32, Vec<u8>>` 的乱序到达分段重组队列（逆序到达分段自动拼接并推进 `rcv_nxt`）、RFC 6298 Jacobson/Karels 自适应 `SRTT`/`RTTVAR`/`RTO` 指数退避超时重传定时器，以及支持 `0xC0` 压缩指针的 RFC 1035 UDP DNS `A` 记录编解码器。

* **纯 Rust 远程命令守护进程 `/sbin/rxsshd`（`userspace/bin-rxsshd`）**：在硬件 `LAPIC` 定时器（`Vector 0x20`）抢占调度与双独立 `CR3` 隔离下，并发运行 `/sbin/rxsshd` 守护进程（监听 UDP `:5353` 与 TCP `:2222`）及客户端进程，完成实时 DNS 域名解析（`rxnu-q35.local -> 127.0.0.1`）、`RXSSH-2.0` 挑战-响应密钥流加密与 64 位 MAC 认证，跨 TCP 套接字远程执行 `"uname -a"` 并精确校验 92 字节输出与消息认证码（QEMU 退出码 `33`）。
## 第十二部分：第四阶段全栈生产级演进与 `v3.0.0` 正式版总结（阶段 M15–M20）

在完成无头服务器基线 `v2.0.0`（阶段 M1–M14）后，RXNU 通过第四阶段 **M15 → M20** 彻底解除了内核并发模型、物理存储/外设/网卡驱动、用户态动态库与密码学安全链路的工程瓶颈，正式达成日常工作级操作系统 **`v3.0.0` GA（General Availability）**：

### 15. 阶段 M15（`v2.1.0`）：异步抢占式进程表（`fork` + 原地 `execve` + `BlockedWait4`）、多 Arena 动态内核堆与按需流式 `rxnu-apfs`

* **真正异步并发的进程生命周期（`rxnu-bsd::sched` + `proc`）**：彻底解耦抢占调度下的 `#2 fork`，子进程推入调度运行队列与父进程异步并行推进；新增原地替换用户地址空间的 `#59 execve`（`execve_replace_image`，保留 PID/打开文件表/当前目录）、支持 `BlockedWait4` 睡眠唤醒与 `WNOHANG` 的 `#7 wait4`、定时器轮睡眠唤醒 `#240 nanosleep`（`SleepingUntilNs`），以及 `#73 munmap`、`#74 mprotect`、`#201 ftruncate`、`#153/#154 pread/pwrite` 与 `#116 gettimeofday`。
* **16 MiB+ 动态多 Arena 内核堆与零全盘拷贝 `ApfsStreamingVolume`**：`tcb/rxnu-hal::mm` 支持按需动态分配物理帧段扩展内核堆；`rxnu-apfs` 新增容量上限固定（LRU 置换）的按需 4KiB 块读取器 `ApfsStreamingVolume`，支持任意 GB/TB 级磁盘卷零全盘内存拷贝随机流式读取。

### 16. 阶段 M16（`v2.2.0`）：`drv-nvme` 64 KiB `PRP2`/`PRP List` 散聚 DMA、USB 3.0 `bus-xhci` HID 驱动与 CMOS RTC/ACPI 电源管理

* **跨页 NVMe 散聚大块 DMA（`drivers/drv-nvme`）**：在 Intel VT-d `DID=3`（`IOVA=0xD020_0000..0xD021_6000`）下支持双页直传 `PRP2`（8 KiB）与 4KiB `PRP List` 指针数组，单条 NVMe I/O 命令最高吞吐 **64 KiB（128 扇区）** 且 `VT-d FSTS=0`。
* **`#![forbid(unsafe_code)]` USB 3.0 xHCI 主控与硬件实时钟/ACPI（`drivers/bus-xhci` + `tcb/rxnu-hal`）**：绑定 PCIe `Class 0C:03:30` xHCI 控制器（VT-d `DID=4` `IOVA=0xD030_0000`，MSI-X `Vector 0x33`），完成 `HCRST`、`DCBAAP`/`CRCR`/`ERST` 环配置、`Enable Slot`、`Address Device` 及 `EP0 GET_DESCRIPTOR`，成功枚举 USB HID Boot Keyboard（`0627:0001`）；同时读取 MC146818 CMOS RTC 真实 UTC 挂钟并解析 UEFI ACPI `"FACP"`（FADT `PM1a=0x604`、`PM_TMR=0x608` 3.579545 MHz 硬件计时器与 `S5` 软关机）。

### 17. 阶段 M17（`v2.3.0`）：`#![forbid(unsafe_code)]` Intel `e1000e` 千兆物理网卡驱动、DHCPv4 动态租约、ICMP `ping` 与 TCP AIMD 拥塞控制

* **物理千兆网卡驱动（`drivers/drv-intel-e1000e`）**：100% `#![forbid(unsafe_code)]` 驱动 Intel `82574L` PCIe 千兆以太网控制器（`8086:10d3`，VT-d `DID=5` `IOVA=0xD040_0000`，MSI-X `Vector 0x34`），管理 16 槽硬件 RX/TX 描述符环并建立 `1000 Mbps` 链路。
* **完整外网接入与拥塞控制（`kernel/rxnu-net`）**：在 `e1000e` 物理链路上跑通 **RFC 2131 DHCPv4 `DISCOVER → OFFER → REQUEST → ACK`** 四步租约握手（动态获取 `10.0.3.15`、网关 `10.0.3.2`、DNS `10.0.3.3`）、**RFC 792 ICMPv4 Echo `ping`**（实测网关往返时延 ~250 µs），以及 **RFC 5681 TCP 拥塞窗口控制**（慢启动指数增长 + AIMD 线性拥塞避免 + 超时乘性减半）。

### 18. 阶段 M18（`v2.4.0`）：完备化 `libSystem.B.dylib`（线程安全 `_mmap` 块堆分配器）、完整 `termios` 作业控制与 8×16 像素字体 VT100 帧缓冲终端

* **零 GOT 线程安全用户态堆与扩展导出表（`userspace/libsystem-darwin`）**：内置基于 `AtomicU32` 自旋锁与 64KiB `_mmap` Arena 的自由链表块分配器（`_malloc`/`_calloc`/`_realloc`/`_free`，支持块切分与相邻空闲块合并），同步补齐 `_tcgetattr`/`_tcsetattr`/`_tcgetpgrp`/`_tcsetpgrp`/`_isatty`/`_ioctl`/`_setpgid`/`_getpgrp`/`_setsid`/`_kill`/`_sigaction`/`_lseek`/`_rmdir`/`_access`/`_chmod`。
* **POSIX 终端行规程与图形控制台（`rxnu-bsd::ipc_tty` + `drivers/drv-gop-fb`）**：实现 72 字节 `DarwinTermios`（`ICANON` 退格行编辑与 Raw 原始模式透传、`ISIG` `Ctrl-C` 向控制终端前台进程组 `fg_pgid` 广播 `SIGINT`）；在 `1280×800×32bpp` UEFI GOP 物理显存（`0xC000_0000`）上实现内置 95 字符 **8×16 点阵字库**、`160×49` 字符网格、16 色 ANSI SGR 与整屏滚屏的 `Vt100FramebufferConsole`。

### 19. 阶段 M19（`v2.5.0`）：通用 POSIX Shell `/bin/rxsh`、17 合一纯 Rust `/bin/corebox`（含 USTAR `tar`）与模态编辑器 `/bin/rxvi`

* **通用词法语法 Shell 引擎（`userspace/bin-rxsh`）**：支持脚本文件执行（`/bin/rxsh script.sh`）、引号/注释/`$?` 展开、任意多级 `$PATH` 并发管道（`cmd1 | cmd2 | cmd3`）、输入/覆盖/追加文件重定向（`<`、`>`、`>>`）、内建 `cd`/`pwd`/`wait`/`exit` 以及后台异步作业 `&`。
* **日常开发工具箱（`bin-corebox` + `bin-rxvi`）**：`/bin/corebox` 原生集成 `ls`、`cat`、`cp`、`mv`、`rm`、`mkdir`、`head`、`tail`、`wc`、`grep`、`find`、IEEE POSIX.1 512B USTAR `tar`（`-cf`/`-tf`/`-xf`）、`ps`、`top`、`df`、`free`、`kill`、`echo`；`/bin/rxvi` 基于 Raw `termios` 与动态堆缓冲实现 `Normal`（`h/j/k/l/0/$/x/dd/i/a/o`）、`Insert` 与 `Ex`（`:w`/`:q`/`:wq`/`:q!`）模态文件编辑。

### 20. 阶段 M20（`v3.0.0` GA）：`#![forbid(unsafe_code)]` 现代密码学引擎 `rxnu-crypto`、`RXSSH-3.0` 安全远程终端与 `/bin/netbox` 网络套件

* **零 `unsafe` 标准现代密码学子系统（`kernel/rxnu-crypto`）**：100% `#![no_std]` + `#![forbid(unsafe_code)]` 原生实现并通过 NIST FIPS / IETF RFC 官方测试向量校验的 **FIPS 180-4 SHA-256 / SHA-512**、**RFC 2104 HMAC-SHA256**、**RFC 5869 HKDF-SHA256**、**RFC 8439 ChaCha20-Poly1305 AEAD**（常数时间认证标签比对）、**RFC 7748 X25519** 前向安全椭圆曲线密钥交换与 **RFC 8032 Ed25519** 数字签名/验签。
* **生产级远程加密终端与网络诊断套件（`bin-rxsshd` + `bin-netbox` + 63 符号 `libSystem.B.dylib`）**：导出第 63 个系统符号 `_getentropy (#500)`；`/sbin/rxsshd` 升级支持 `RXSSH-3.0`（双端随机 `X25519` ECDH + `Ed25519` 主机公钥签名验签 + `HKDF-SHA256` 双向会话密钥派生 + `ChaCha20-Poly1305` AEAD 加密认证）与 `:8088` HTTP/1.1 服务；新增 `/bin/netbox` 提供 `ifconfig`、经 PCIe `e1000e` 硬件收发的实时 `ping`、`rxcurl` HTTP/1.1 客户端与 `dig`，在双核 QEMU Q35 全硬件外设环境下一次性通过全部 M1–M20 共 20 个阶段联调验收（退出码 `33`）。

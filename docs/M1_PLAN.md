# 阶段 M1 详细实施规划：双入口引导与最小可信计算基 (`rxnu-hal`)

## 1. 阶段 M1 范围与工程目标

阶段 M1 聚焦建立 **RXNU Framekernel** 的地基：**上承 UEFI / OpenCore 固件引导，下控 `x86_64` CPU/MMU/IO/时钟硬件，向上暴露 100% `#![forbid(unsafe_code)]` 的内核安全原语接口**，并通过真实 **QEMU Q35 + OVMF (64-bit UEFI)** 全链路引导测试与主机单元测试双重验证。

---

## 2. 模块拆解与接口规格

### M1.1 `boot/rxnu-boot-proto`（零依赖引导契约，`#![no_std]`）
- **职责**：定义引导器与内核之间唯一共享的 `#[repr(C)]` 数据结构，隔离固件差异。
- **核心类型**：
  - `BootSource`：`NativeUefi` | `OpenCoreBootArgs`
  - `PhysMemRegion` & `PhysMemKind`：标准化物理内存区段（`Usable`、`BootloaderReclaimable`、`KernelAndModules`、`AcpiReclaimable`、`Mmio`、`Reserved`）
  - `FramebufferInfo`：物理基址、宽高、Stride、像素格式（RGB/BGR）
  - `PlatformTables`：ACPI RSDP 物理地址、SMBIOS 物理地址、PCIe ECAM (`MCFG`) 物理基址与起止 Bus 号
  - `BootArchiveSlice`：预装入内存的初始 `.rkext` 驱动归档物理基址与长度
  - `RustBootInfo`：包含魔法字 `0x5258_4E55_424F_4F54` (`"RXNUBOOT"`)、高半核物理直映偏移 `phys_direct_map_offset = 0xffff_8000_0000_0000`、内核虚拟基址 `kernel_virt_base = 0xffff_ff80_0000_0000` 及上述全部硬件表。

### M1.2 `boot/rxnu-boot-oc-shim`（OpenCore / `boot.efi` 兼容垫片，`#![no_std]`）
- **职责**：对齐 XNU `pexpert/pexpert/i386/boot.h` 中的 `struct boot_args`（Revision 0 / Version 2），将 EFI 内存描述符表、`VideoV1`、`deviceTreeP`、`pciConfigSpaceBaseAddress`、`kaddr`/`ksize`/`kslide` 与启动命令行无损转换为 `RustBootInfo`。

### M1.3 `boot/rxnu-boot-uefi`（纯 Rust 原生 UEFI 引导器，`x86_64-unknown-uefi`）
- **职责**：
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
   - 基于 `RustBootInfo` 可用区段的物理帧分配器 `FrameAllocator`（自动避开内核镜像、页表、零页与引导信息区）。
   - 支持 4KiB / 2MiB 页映射、权限修改（`R`、`W`、`X`、`User`、`Global`、`Uncacheable`、`WriteCombining`）与 TLB 刷新的安全页表接口 `Pmap`。
   - 内核全局堆分配器（支撑 `alloc::vec::Vec`、`Arc`、`BTreeMap`、`Box`）。
5. **`io::iomem` & `sync::revocable`**：
   - `IoMem`：绑定物理区间与长度的编译期/运行期边界检查读写器（`read_u32`、`write_u32`、`read_u64`、`write_u64`）。
   - `Revocable<T>`：基于原子状态位与活跃读者引用计数的热插拔吊销容器（支持 `try_access() -> Option<RevocableGuard<'_, T>>` 与同步排空等待的 `revoke()`），直接为 M2 `rio-kit` PCIe 热插拔提供零 UAF 保障。
6. **`dma`**：面向 IOMMU 隔离语义设计的 `DmaCoherent<T: Pod>` 安全一致性 DMA 缓冲区（自动分配清零物理连续帧并返回 `IovaAddr` 与安全切片访问）。
7. **`time`**：读取 CPUID `0x15`/`0x16` 或 PIT 通道 2 硬件门控精确校准 `x86_64` TSC 频率，并计算供用户态 `Commpage` (`0x0000_7fff_ffe0_0000`) 使用的 `nt_scale` 与单调纳秒时钟 `monotonic_ns()`。
8. **`executor`**：轻量多任务无栈协程执行器 `KernelExecutor`（支持任务投递 `spawn`、`Waker` 原子唤醒与轮询调度），为 M2/M3 的驱动 `probe` 与 `IOConnectCallAsyncMethod` 提供原生异步运行时。

### M1.5 `kernel/rxnu-kernel`（100% `#![forbid(unsafe_code)]` 安全内核入口）
- **职责**：通过 `rxnu_hal::entry!` 宏接收安全封装后的 `&HalContext`，一行 `unsafe` 都不写地完成：
  1. 打印引导信息摘要（物理内存总量、ACPI RSDP、PCIe ECAM、GOP 分辨率）。
  2. 依次运行 **M1 七项自动化内核自检（Self-Test Suite）**：
     - `[TEST 1]` 物理帧分配/回收与内核堆动态容器（`Vec`/`Arc`/`BTreeMap`）压力验证；
     - `[TEST 2]` 4 级页表 `Pmap` 动态映射、读写验证与解映射；
     - `[TEST 3]` XNU `x86_64` Syscall 号段解码器验证（验证 `mach_msg2_trap` `-47`、`iokit_user_client_trap` `-100`、BSD `shared_region_map_and_slide_2_np` `536`、Mdep TLS `#3`）；
     - `[TEST 4]` `IoMem` 边界检查与越界拦截验证；
     - `[TEST 5]` `Revocable<IoMem>` 正常并发读取与热拔出 `revoke()` 吊销排空验证；
     - `[TEST 6]` `DmaCoherent<T>` 页对齐分配与零初始化安全读写验证；
     - `[TEST 7]` TSC 纳秒单调时钟与 `CommpageTimeSpec` 参数生成，以及内核 `async/await` 多协程协作唤醒执行验证。
  3. 全部通过后向 QEMU `isa-debug-exit` 端口发送干净退出码，实现 CI 级无人值守闭环验证。

---

## 3. 阶段 M1 验收标准（Definition of Done）

- [x] `rxnu-boot-uefi` 在 `--target x86_64-unknown-uefi` 下零警告编译产出 `rxnu-boot-uefi.efi`；
- [x] `rxnu-kernel` 在 `--target x86_64-unknown-none` 下以 `#![forbid(unsafe_code)]` 零警告编译产出高半核 `rxnu-kernel` ELF64 镜像；
- [x] 主机侧 `cargo test` 对协议、Syscall 解码、`Revocable` 与 OpenCore `boot_args` 垫片全部通过；
- [x] `scripts/run_qemu_m1.sh` 调用 **QEMU Q35 + OVMF UEFI 固件** 真实引导 ESP 镜像，成功从 UEFI 过渡至高半核 Safe Rust 内核，7 项 M1 内核自检全部输出 `[PASS]`。


---

## 4. 阶段 M1 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m1.sh` 实测串口日志输出：

```text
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

# 阶段 M2 详细模块设计：Mach IPC、`OSSerialize`、`.rkext` 动态加载器与 `rio-kit` PCIe 驱动

## 1. 阶段 M2 核心目标与架构闭环

阶段 M2 在 M1 最小可信硬件基座（`rxnu-hal`）之上，构建 **100% `#![forbid(unsafe_code)]` 的内核通信、属性序列化、动态模块链接与泛型驱动框架底座**，并在 **QEMU Q35 + OVMF** 真机级仿真中跑通：
1. 从 UEFI ESP 分区加载独立编译的原生 Rust 驱动包 `\EFI\RXNU\INITRD.RKX`（`ET_REL` ELF64 可重定位模块）；
2. 在高半核 `.rkext` 映射窗（`0xFFFF_FF7F_8000_0000`）完成 ABI 指纹校验、白名单符号绑定、`x86_64` ELF 重定位与 `W^X` 页权限收紧（`RW-` → `R-X` / `R--`）；
3. 通过 `bus-pcie` 访问真实 ACPI `MCFG` ECAM 配置空间（Q35 `0xb000_0000`），枚举总线上所有物理/虚拟 PCIe 功能设备并构建 `IORegistry` 设备树；
4. 动态加载的 `.rkext` 驱动自动匹配并绑定 Q35 PCIe 控制器（如 Intel ICH9 AHCI `8086:2922` / VirtIO 设备），读取 BAR 寄存器并通过 `rxnu-mach` `IpcSpace` + `rxnu-osserialize` 完成服务匹配查询、`UserClient` 打开与同步/异步方法调用闭环。



## 2. 四大核心子系统详细规格

### M2.1 `kernel/rxnu-osserialize`（字节级兼容 XNU 属性编解码器，`#![forbid(unsafe_code)]`）
- **对标源码**：`xnu/libkern/libkern/OSSerializeBinary.h`、`OSSerializeBinary.cpp` 与 `IOKitUser/IOCFSerialize.c`。
- **核心类型 `OsValue`**：
  - `Dict(Vec<(String, OsValue)>)`（保持插入顺序，键自动编码为 `kOSSerializeSymbol`）
  - `Array(Vec<OsValue>)`、`Set(Vec<OsValue>)`
  - `Symbol(String)`、`String(String)`、`Data(Vec<u8>)`
  - `Number { value: u64, bit_width: u8 }`（支持 `8`、`16`、`32`、`64` 位宽）
  - `Bool(bool)`
- **二进制线格式实现细节**：
  - 头部签名固定 4 字节 `[0xD3, 0x00, 0x00, 0x00]`（`kOSSerializeBinarySignature`）。
  - 所有 Tag Word 与 Payload 严格按 4 字节（`uint32_t`）小端对齐填充；`Number` 固定跟随 8 字节小端 `u64`；`Symbol` 包含末尾 `\0`（长度记为 `len + 1`）。
  - 完整实现先序对象索引表 `objsArray`（支持解码 `IOKitUser` 发来的 `kOSSerializeObject | tagIdx` 引用去重）及嵌套集合栈 `kOSSerializeEndCollection (0x8000_0000)` 弹出状态机。
  - 同时内置轻量级 XML `<dict><key>...</key>...</dict>` 解析器，兼容旧版 `io_service_get_matching_services` 字符串调用。

### M2.2 `kernel/rxnu-mach`（类型化能力句柄与 Mach IPC 核心，`#![forbid(unsafe_code)]`）
- **设计革新**：彻底摒弃 XNU `ipc_port` 中裸指针 `ip_kobject` 强转与手工引用计数锁顺序难题。
- **核心组件**：
  1. **`PortName(u32)`**：采用 `(slot_index: 24 bits, generation: 8 bits)` 编码（排除 `MACH_PORT_NULL = 0` 与 `MACH_PORT_DEAD = !0`），防止句柄释放后被新端口立即复用引发 ABA 越权。
  2. **`IpcPort` & `KernelObject`**：每个端口持有不可伪造的 `KernelObject` 强类型枚举（`None` 用户消息队列、`Host`、`Task`、`IoService(Arc<RegistryEntry>)`、`IoIterator(Arc<RegistryIterator>)`、`IoUserClient(Arc<dyn UserClient>)`、`IoMemoryEntry`）。
  3. **`IpcSpace`**：每进程（`MachTask`）独立的端口命名空间表，精确维护 `send_refs`、`send_once_refs` 与 `has_receive`，当最后一个 `Send` 权释放时自动触发 `NoSenders` / `UserClient::client_close` 资源回收钩子。
  4. **Mach 消息信封 `MachMessage`**：对齐 `mach_msg_header_t`（`msgh_bits`、`msgh_size`、`msgh_remote_port`、`msgh_local_port`、`msgh_id`），支持端口权限转移（`MoveSend`、`CopySend`、`MakeSend`、`MakeSendOnce`）与内核 `kobject` 同步分发。

### M2.3 `kernel/rio-kit` + `drivers/bus-pcie`（泛型驱动框架与 PCIe ECAM 总线，`#![forbid(unsafe_code)]`）
- **编译期泛型总线**：
  - `pub trait Bus`：关联具象设备载荷 `type Device` 与匹配规则 `type MatchRule`。
  - `pub trait Driver<B: Bus>`：声明静态/动态匹配规则切片与异步 `probe` 方法，无需任何 `Any::downcast` 或 `OSDynamicCast` 即可直接拿到强类型 `&PciDevice`。
- **多平面 `IoRegistry`**：
  - 维护全局设备注册树（节点拥有唯一单调 `registry_entry_id: u64`，起始 `0x1_0000_0100` 对齐 XNU `IORegistryEntry::getRegistryEntryID`），支持 `IOService` 与 `IODeviceTree` 平面父子边遍历。
  - 原生对接 `rxnu-osserialize`：支持标准 IOKit 匹配字典语义（`IOProviderClass`、`IONameMatch`、`IOPCIMatch`、`IOPCIPrimaryMatch`、`IOPropertyMatch`）并返回可迭代的 `RegistryIterator`。
- **`drivers/bus-pcie`**：
  - 通过 `rxnu-hal::io::IoMem` 安全映射 ACPI `MCFG` 报告的 PCIe ECAM 物理窗口（Q35 为 `0xb000_0000`），扫描 Bus/Device/Function，解析 Vendor/Device ID、Class/Subclass/ProgIF、Header Type 与 32/64-bit Memory BAR 基址及容量，为每个物理功能创建 `PciDevice` 并发布至 `IoRegistry`，自动触发已注册及后续动态加载的 `Driver<PciBus>` 绑定。

### M2.4 `kernel/rxnu-rkext-loader` + `drivers/drv-q35-ahci-rkext`（原生 ELF64 动态模块加载）
- **职责划分（严守 Framekernel TCB 边界）**：
  - **`rxnu-rkext-loader`（`#![forbid(unsafe_code)]`）**：100% Safe Rust 解析 ELF64 `ET_REL` 头、节表（`.text`、`.rodata`、`.data`、`.bss`、`.rela.*`、`.symtab`、`.strtab` 及自定义元数据节 `.rkext.meta`），校验 64 位 `ABI_FINGERPRINT` 魔法头，对照**内核符号白名单表**计算重定位补丁列表（偏移、写入宽度、目标虚拟地址），绝不直接操作裸指针。
  - **`rxnu-hal::kmod`（最小受控 TCB 原语）**：接收 `rxnu-rkext-loader` 验证完毕的分段字节与重定位补丁数组，在 `0xFFFF_FF7F_8000_0000` 分配 4KiB 对齐物理页，先以 `PagePerms::KERNEL_RW` 拷贝节内容并应用重定位值，随后立即调用 `Pmap::set_perms_4k` 将代码页切换为 `PagePerms::KERNEL_RX`（只读可执行）、只读数据页切换为 `PagePerms::KERNEL_RO`，刷新 TLB 后返回类型安全的模块入口句柄！
- **真实 `.rkext` 动态构建与加载闭环**：
  - `drivers/drv-q35-ahci-rkext` 以 `#![forbid(unsafe_code)]` 编写，使用 `rustc --emit=obj` / `ld.lld -r` 产出标准 `ET_REL` ELF64 模块文件 `q35_ahci.rkext`，由 `run_qemu_m2.sh` 放入 UEFI ESP `\EFI\RXNU\INITRD.RKX`。
  - 内核启动后从 `BootArchiveSlice` 读取该 `.rkext` 字节流，动态链接进高半核并注册到 `PciBus`，自动探测绑定 QEMU Q35 板载 **Intel ICH9 AHCI SATA 控制器 (`8086:2922`, Class `01:06:01`)**，通过 `Revocable<IoMem>` 读取真实硬件 `ABAR (BAR5)` 的 `CAP` / `GHC` / `PI` / `VS`（AHCI 版本 `1.0200` / `0x00010200`）寄存器，并暴露 `UserClient` 供 `IpcSpace` 调用查询！



## 3. 阶段 M2 验收标准（Definition of Done）

* \[x\] 新增的所有内核与驱动 crate（`rxnu-osserialize`、`rxnu-mach`、`rio-kit`、`rxnu-rkext-loader`、`bus-pcie`、`drv-q35-ahci-rkext`）全部开启 `#![forbid(unsafe_code)]` 且零警告编译；
* \[x\] 主机单元测试覆盖 `OSSerializeBinary` 双向编解码（含引用回指与嵌套字典/数组）、`IpcSpace` 权限生命周期与 ABA 防护、`IoRegistry` 属性匹配及 ELF64 `ET_REL` 解析校验；
* \[x\] QEMU Q35 + OVMF 引导实测：成功从 ESP 读取 `\EFI\RXNU\INITRD.RKX`，完成 `W^X` 动态重定位加载，枚举 Q35 PCIe ECAM 设备，动态 `.rkext` 驱动成功绑定 `8086:2922` AHCI 控制器、读取真实硬件 BAR5 寄存器，并通过 `IpcSpace` + `OSSerializeBinary` 完成服务发现与 `UserClient` 调用自检。


## 4. 阶段 M2 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m2.sh` 实测串口日志输出（含 UEFI 装载 `INITRD.RKX`、PCIe ECAM 扫描、`W^X` 动态重定位 `drv_q35_ahci`、绑定 `8086:2922` 读取真实 `ABAR=0xc1084000` 及完整 `IOConnectCall` + Trap `#100` 闭环）：

```text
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

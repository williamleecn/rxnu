# 阶段 M3 详细设计：MIG `2800` 二进制线协议、Mach VM OOL 零拷贝/`IOConnectMapMemory64`、异步 `wake_port` 通知与 `SYSCALL` 陷入分发

## 1. 阶段 M3 核心目标

阶段 M3 打通**用户态 `IOKit.framework` (`IOKitUser/IOKitLib.c`) 与内核动态 `.rkext` 驱动之间的最后一公里二进制线协议（Wire ABI）与 Ring 3 ↔ Ring 0 硬件特权级切换**。完成后，未修改的 macOS 64 位 Mach 消息字节流与寄存器级 `syscall` 陷入可直接驱动高半核 Safe Rust 驱动模块。

## 2. 精确对标 XNU 源码的四层模块规格

### M3.1 `tcb/rxnu-hal::arch::syscall`（真实 Ring 3 ↔ Ring 0 `SYSCALL` / `SYSRETQ` 分发）
- **`x86_64` macOS `syscall` 寄存器约定**（源自 `xnu/osfmk/i386/idt64.s` 与 `libsyscall`）：
  - `%rax`：系统调用分类与编号（`0x0100_002F` = `mach_msg2_trap` `#47`、`0x0100_001F` = `mach_msg_trap` `#31`、`0x0100_0064` = `iokit_user_client_trap` `#100`、`0x0200_0001` = BSD `SYS_exit`）。
  - 参数寄存器：`%rdi` (`arg0`), `%rsi` (`arg1`), `%rdx` (`arg2`), **`%r10` (`arg3`，因 `syscall` 指令用 `%rcx` 保存用户态返回 `%rip`)**, `%r8` (`arg4`), `%r9` (`arg5`)。
  - `IA32_LSTAR` 入口通过 `swapgs` 零寄存器污染切换至 `IA32_KERNEL_GS_BASE` 指向的 Per-CPU Scratch（保存用户态 `%rsp` 并切入 32 KiB Ring 0 内核栈），保存 `%rcx` (User RIP)、`%r11` (User RFLAGS) 与全部被调用者保护寄存器，调用 Safe Rust 注册的全局分发器 `SyscallDispatchFn(&SyscallFrame) -> SyscallAction`，返回值写入 `%rax` 后恢复用户栈并执行 `swapgs` + `sysretq` 返回 CPL=3。
- **真实 Ring 3 硬件陷入验证支持**：
  - `Pmap` 新增 `PagePerms::USER_RX`、`PagePerms::USER_RO` 与 `PagePerms::USER_RW`（启用 `PTE_USER` 位并在中间级页表自动传播），`arch::execute_ring3_trampoline` 在严格遵守 `W^X` 的前提下装载用户态机器码至 `0x0000_0001_0000_0000` 并通过 `sysretq` 切入真实 CPL=3 (`CS=0x2b`, `SS=0x23`) 执行原生 `syscall` 指令。

### M3.2 `kernel/rxnu-mach::vm` & `wire`（Mach 消息二进制信封与 OOL / 共享内存 VM 空间）
- **Mach 二进制线格式编解码器**（对齐 `xnu/osfmk/mach/message.h` `__LP64__`）：
  - `MachMsgHeaderWire`（24 字节）：`msgh_bits: u32`（含 `MACH_MSGH_BITS_COMPLEX = 0x8000_0000`）、`msgh_size: u32`、`msgh_remote_port: u32`、`msgh_local_port: u32`、`msgh_voucher_port: u32`、`msgh_id: i32`。
  - Complex 消息体：`msgh_descriptor_count: u32`（4 字节），紧跟描述符数组：
    - `mach_msg_port_descriptor_t`（12 字节，`type = 0`）：`name: u32`, `pad1: u32`, `pad2: u16`, `disposition: u8`, `desc_type: u8`。
    - `mach_msg_ool_descriptor64_t`（16 字节，`type = 1`）：`address: u64`, `deallocate: u8`, `copy: u8`, `pad1: u8`, `desc_type: u8`, `size: u32`。
  - `NDR_record_t`（8 字节）：`[0, 0, 0, 0, 1, 0, 0, 0]`（`int_rep = 1` 小端标记）。
  - 标准 MIG 错误应答 `mig_reply_error_t`（36 字节）：`Header(24B, msgh_id = req_id + 100)` + `NDR(8B)` + `RetCode: i32`。
- **`TaskVmSpace`（零拷贝 OOL 与 `IOConnectMapMemory64` 映射管理）**：
  - 管理每个 `MachTask` 的用户态虚拟内存区间（起点 `0x0000_0002_0000_0000`，相邻分配间自动插入 4KiB Guard Page）：
    1. **OOL Zero-Copy (`CowBuffer`)**：当 `IOConnectCallMethod` 传入 `ool_input` (`> 4096B`) 或接收 `io_registry_entry_get_properties_bin` / `io_connect_method_var_output` 输出时，直接在 `TaskVmSpace` 建立只读共享 `Arc<Vec<u8>>` 与硬件 `USER_RO` 页表映射，并严格执行 `IOUserClient.cpp:5174` 安全门禁（拒绝 `0 < ool_size <= 4096` 的非法 OOL 请求）。
    2. **`IOConnectMapMemory64` (MIG `2863`)**：调用驱动 `UserClient::client_memory_for_type` 获取 `SharedMemGrant`（物理帧列表与读写权限），通过 `rxnu-hal::Pmap` 直接将驱动物理页以 `PTE_USER` 映射进目标进程的 `TaskVmSpace`，实现 CPL=3 用户态指令零系统调用直读 `.rkext` 共享页！

### M3.3 `kernel/rxnu-mig-iokit`（完整 MIG `2800` 二进制协议路由服务器，`#![forbid(unsafe_code)]`）
精确实现 `xnu/osfmk/device/device.defs` 中 `IOKit.framework` 依赖的 15 个核心例程（经 `gcc -E -D__LP64__=1 -DIOKIT=1 -DKERNEL_SERVER=1` 逐号核验，应答 `msgh_id = req_id + 100`）：

| `msgh_id` | MIG 例程名 (`device.defs`) | 线协议输入输出特征与处理逻辑 |
| :--- | :--- | :--- |
| `2802` / `2803` | `io_iterator_next` / `io_iterator_reset` | 输入 `io_iterator_t` Port；Complex 应答返回下一个匹配的 `io_object_t` Port 描述符 |
| `2804` / `2857` / `2881` | `io_service_get_matching_services[_ool/_bin]` | 支持内联 XML 字符串、OOL 大字典及现代 `0xD3` 二进制字典匹配，返回 `io_iterator_t` Port |
| `2816` | `io_service_close` | 关闭并释放 `io_connect_t` 会话句柄，引用归零自动触发 `.rkext` `UserClient::client_close` |
| `2862` | `io_service_open_extended` | Complex 请求（携带 `owningTask` Port + 可选 OOL 属性），返回 `io_connect_t` Port 描述符 + `result` |
| `2863` / `2864` | `io_connect_map_memory_into_task` / `unmap` | 调用驱动 `client_memory_for_type`，在目标 `TaskVmSpace` 映射/解映射物理共享页并返回用户态 `mach_vm_address_t` 与 `size` |
| `2865` | `io_connect_method` | 64 位统一同步入口：同时解码 `scalar_input` (`<=16` × `u64`)、`inband_input` (`<=4096B`) 与 `ool_input` (`>4096B` 零拷贝视图)，校验 `MethodSpec` 后执行 `call_sync`，回填 `inband_output`、`scalar_output` 与 `ool_output` |
| `2866` + `2867` | `io_connect_async_method` + `set_notification_port_64` | Complex 请求提取 `wake_port` 描述符与 `io_async_ref64_t` (`[u64; 8]`)，将驱动 `call_async` Future 投递至 `KernelExecutor`；完成时向 `wake_port` 投递 `msgh_id = 53` (`kOSNotificationMessageID`)、`type = 150` (`kIOAsyncCompletionNotificationType`) 的 `OSNotificationHeader64` + `__attribute__((packed))` `IOAsyncCompletionContent` 消息（`result: i32` 后无 4B 对齐空洞直接紧跟 `u64` 数组） |
| `2871` / `2878` | `get_registry_entry_id` / `get_properties_bin` | 返回 64 位 `entry_id` 或通过 OOL 描述符零拷贝返回 `OSSerializeBinary` 属性字节流 |
| `2872` | `io_connect_method_var_output` | 支持 `kIOConnectMethodVarOutputSize (-3)` 变长输出，自动在目标任务 `TaskVmSpace` 分配只读 OOL 缓冲区返回指针与长度 |

### M3.4 升级 `rio-kit` 与动态驱动 `drv-q35-ahci-rkext`（`#![forbid(unsafe_code)]`）
- `RIO_KIT_ABI_FINGERPRINT` 升级为 `0x5258_4E55_4D33_0300`（M3 ABI）。
- `drv-q35-ahci-rkext` 新增：
  1. **共享遥测物理页（`SharedMemGrant`）**：响应 `IOConnectMapMemory64(memory_type = 0)`，将驱动维护的 4KiB 物理页（偏移 `0` 为魔数 `0x4148_4349_5348_4D33` `"AHCISHM3"`，紧跟实时 `ABAR` `VS`/`CAP`/`PI` 快照与调用计数）直接共享映射进用户态地址空间。
  2. **Selector `2` (`K_AHCI_METHOD_ASYNC_PORT_SCAN`)**：真实异步 `call_async` 方法——先通过 `YieldOnce` 协作式挂起协程，由 `KernelExecutor` 唤醒后通过 `Revocable<IoMem>` 读取 HBA `PI` 与 Port 0 `PxSSTS` 状态寄存器，将 `[VS, PI, SSTS]` 打包为 100 字节 `OSNotificationHeader64` 投递至用户 `wake_port`。
  3. **Selector `3` (`K_AHCI_METHOD_BULK_OOL_CHECKSUM`)**：零拷贝消费 `> 4096B`（实测 `8192B`）OOL 输入计算 64-bit FNV-1a 校验和，并生成 `5120B`（`> 4096B`）变长诊断报告以验证 `2865` `ool_output` 与 `2872` `var_output`。

## 3. 阶段 M3 验收标准（Definition of Done）

- [x] `rxnu-mig-iokit` 及升级后的所有内核与 `.rkext` crate 保持 100% `#![forbid(unsafe_code)]` 且零警告编译；
- [x] 主机侧 8 个可测 crate 共 12 项单元测试全部通过（覆盖 MIG `2800` 二进制包编解码、`OSNotificationHeader64` `packed` 内存布局与 `TaskVmSpace` OOL 管理）；
- [x] QEMU Q35 + OVMF 全链路验证通过（含真实 **CPL=3 Ring 3 用户态执行硬件 `syscall` 指令** 直读 `IOConnectMapMemory64` 共享物理页、触发 Mach Trap `#100` 快路径、触发 `mach_msg2_trap` `#47` 完成 MIG `2865` 实时 `ABAR` `GHC` 寄存器读取并通过 `SYS_exit(0x33)` 安全返回 Ring 0）。

## 4. 阶段 M3 实测验收记录（QEMU Q35 + OVMF 64-bit UEFI）

运行 `./scripts/run_qemu_m3.sh` 实测串口输出：

```text
[rxnu-boot] UEFI x86_64 Pure-Rust Bootloader starting...
[rxnu-boot] ACPI RSDP=0xf77e014, PCIe ECAM=0xb0000000 (bus 0..=255), GOP=1280x800
[rxnu-boot] Loaded \EFI\RXNU\KERNEL.ELF (279984 bytes)
[rxnu-boot] Loaded \EFI\RXNU\INITRD.RKX (2807624 bytes)
[rxnu-boot] ExitBootServices OK! PML4=0xd707000, Entry=0xffffff8000200000 -> Jumping to RXNU High-Half!
================================================================
 RXNU (x86_64) Framekernel -- Stage M3 TCB Bootstrap (`rxnu-hal`)
================================================================
[rxnu-hal] GDT, 64-bit TSS (IST1 #DF), IDT & SYSCALL MSRs initialized.
[rxnu-hal] FrameAllocator, W^X Pmap (PML4=0xd707000) & 8 MiB Kernel Heap initialized.
[rxnu-hal] TSC calibrated at 2699 MHz (Commpage nt_scale=0x5ed4867f).

[rxnu-kernel] Entered 100% #![forbid(unsafe_code)] High-Half Kernel (v0.3.0)!
[rxnu-kernel] BootSource=NativeUefi, KernelVirt=0xffffff8000200000, UsableRAM=244 MiB, Initrd=2807624 bytes

--- [Phase 1] Stage M1 TCB Regression Checks ---
[rxnu-hal] Live IDT check: caught #BP (int3) at RIP=0xffffff800020137d, resuming cleanly.
[M1 REGRESSION PASS] TCB memory, W^X Pmap, IDT, Revocable, DMA & Async Executor OK

--- [Phase 2] Stage M2 Subsystem & Dynamic .rkext Hardware Suite ---
[M2 PASS 1/5] rxnu-osserialize Binary (0x000000D3, 100 bytes) & XML codecs verified
[M2 PASS 2/5] rxnu-mach generational IpcSpace, ABA defense & wake_port queue verified
[M2 PASS 3/5] bus-pcie scanned ECAM 0xb0000000: 6 functions registered, matched pci8086,2922@1f,2 (entry_id=0x100000106)
[rxnu-rkext-loader] Loaded 'drv_q35_ahci' (org.rxnu.driver.Q35AhciRkext) at 0xffffff7fc0000000 (300 KiB, entry=0xffffff7fc0001170) with strict W^X
[rkext] Q35AhciDriver (.rkext M3) bound 8086:2922 ABAR=0xc1084000 VS=0x00010000 SHM=0x1d56000
[rkext] drv-q35-ahci-rkext (M3) initialized via ELF relocation (bound 1 AHCI device(s))
[M2 PASS 4/5] Native ELF64 .rkext dynamically relocated, W^X locked & bound to live PCIe hardware
[M2 PASS 5/5] Full IOKit workflow verified: OSSerialize match -> IOServiceOpen -> IOConnectCall & Trap #100 (AHCI VS=0x00010000) -> IOServiceClose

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

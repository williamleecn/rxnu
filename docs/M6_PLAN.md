# 阶段 M6 详细设计：每进程独立 `CR3` 页表隔离、ACPI MADT 多核 SMP 唤醒、LAPIC 定时器抢占式调度与 PCIe MSI 中断

## 1. 阶段 M6 核心目标

阶段 M6（`v0.6.0`）将 RXNU 从单核协作式/槽位复用原型推进到**真正具备硬件地址空间隔离与硬件时钟抢占能力的多核 SMP 内核架构**：
1. **每进程独立 `CR3` 四级硬件页表（`UserPmap`）**：解除 4 槽虚拟地址偏移限制，任意数量的并发进程均可在完全相同的规范虚拟地址（如 `0x1_0001_0000` 代码段、`0x1_0800_0000` `dyld`、`0x7FFF_5FC0_0000` 用户栈）下运行而互不干扰，同时自动清除低 4GiB 恒等映射（真正保护 `__PAGEZERO` 空指针区）并安全共享高半区内核页表、全局 `Commpage` 与 `dyld_shared_cache` 物理页，进程退出 `Drop` 时 100% 回收页表物理帧。
2. **ACPI `MADT` 多核拓扑解析、SMP AP 唤醒与跨核 IPI 执行（`rxnu-hal::apic`）**：解析 `"APIC"` 表发现全部逻辑核心与 I/O APIC，通过 `0x8000` 16位→64位长模式引导跳板与 `INIT-SIPI-SIPI` 协议唤醒从核（AP），加载内核 GDT/IDT/LAPIC 并通过跨核处理器间中断（IPI `Vector 0x41`）在物理从核上执行真实任务。
3. **Local APIC 硬件周期定时器（`IDT Vector 0x20`）与真抢占式多进程时间片轮转调度（`rxnu-bsd::sched`）**：在 CPL=3 开启 `RFLAGS.IF = 1`，允许硬件定时器中断打断正在纯用户态循环计算且不主动发起任何系统调用的进程，完整保存 15 个通用寄存器、`RIP/RSP/RFLAGS`、`%gs` TLS 基址并切换 `CR3` 至下一就绪进程继续执行。
4. **PCIe MSI（Capability `0x05`）硬件中断使能与分发（`bus-pcie` + `IDT Vector 0x30`）**：在 `100% #![forbid(unsafe_code)]` 的 `bus-pcie` 中遍历 PCIe Capability 链表编程 32/64 位 MSI 地址与向量寄存器并屏蔽传统 `INTx` 引脚，打通免轮询中断通知链路。

## 2. 验收标准与双核 QEMU Q35 实测日志
- [x] 全上层内核与驱动 crate 继续保持 `100% #![forbid(unsafe_code)]` 与零编译警告；
- [x] 10 个可测 crate 共 19 项宿主机单元测试全部通过；
- [x] QEMU Q35 `-smp 2` + OVMF + GOP 端到端实测通过（`./scripts/run_qemu_m6.sh`，退出码 `33`）：

```text
--- [Phase 6] Stage M6 Isolated CR3 UserPmap, ACPI MADT SMP, PCIe MSI & Preemptive LAPIC Scheduler Suite ---
[M6 PASS 1/5] ACPI MADT=2 CPUs, SMP Online=2 cores (AP#1 woke via 0x8000 SIPI -> 64-bit Long Mode, IPI 0x41 res=0x8dda1a434ebc9e36)
[M6 PASS 2/5] PCIe MSI enabled on 00:1f.2 (cap=0x80, addr=0xfee00000, vec=0x30) & live IRQ callback verified
[M6 PASS 3/5] Spawned 6 isolated-CR3 processes (PID 201..206) all sharing canonical VA 0x100010000 (__PAGEZERO unmapped)
[M6 PASS 4/5] LAPIC Timer (vec 0x20) preemptively scheduled 6 processes: TimerTicks=1031, ContextSwitches=1036, Syscalls=32
[M6 PASS 5/5] Verified 6x400k isolated-CR3 iterations at identical VA 0x100012408 & clean UserPmap reclamation (frames 3179 -> 3179)
================================================================
[M6 COMPLETE] All Stage M1..M6 RXNU subsystems, Dual-Core SMP IPI, PCIe MSI & 6-Proc Preemptive CR3 Suite verified!
================================================================
```

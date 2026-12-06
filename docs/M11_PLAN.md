# 阶段 M11 详细设计（`v1.1.0`）：全对称多核 Per-CPU 工作窃取调度器、可睡眠 `SleepMutex`/`WaitQueue` 与 PCIe MSI-X 中断驱动异步 I/O

## 1. 核心架构目标

1. **内核态等待队列 `WaitQueue` 与非关中断可睡眠 `SleepMutex<T>`（`tcb/rxnu-hal::sync`）**：
   - 提供可在硬件中断处理函数中安全调用 `wake_one()` / `wake_all()` 的 `WaitQueue`；
   - 提供不屏蔽本地中断的 `SleepMutex<T>`，支持异步 `lock_async().await` 挂起让出执行器并在锁释放时精准唤醒等待任务。
2. **全对称双核 Per-CPU 运行队列与跨核工作窃取调度器（`rxnu-bsd::sched::SmpWorkStealingScheduler` + `rxnu-hal::apic`）**：
   - 每个物理核心维护独立 `PerCpuRunQueue`，本地入队/出队从队列头部操作，空闲核心从最繁忙对端核心队列尾部窃取任务（Chase-Lev 风格双端窃取）；
   - 通过 `IRQ_VECTOR_SMP_WORK_STEAL (0x42)` 唤醒 AP Core #1 与 BSP Core #0 并行拉取并窃取计算负载。
3. **PCIe MSI-X（`Capability 0x11`）硬件表编程与中断驱动异步网络收发（`bus-pcie` + `drv-virtio-net`）**：
   - 在 `PciDevice::enable_msix_entry` 中解析 MSI-X Table BIR/Offset 并映射配置 16 字节表项，将 `virtio-net-pci` `rxq`/`txq` 绑定至硬件 MSI-X `Vector 0x31`；
   - 网络收包从纯自旋轮询升级为 `wait_for_msi_vector(0x31).await` + `KernelExecutor` 异步中断唤醒。

## 2. 验收标准
- [x] 全部上层 crate 100% 保持 `#![forbid(unsafe_code)]` 且零编译警告；
- [x] 宿主机单元测试覆盖 `SleepMutex`/`WaitQueue` 竞争唤醒与 `SmpWorkStealingScheduler` 跨队列窃取；
- [x] 双核 QEMU Q35 + Intel VT-d + VirtIO MSI-X 实测通过（`./scripts/run_qemu_m11.sh`，退出码 `33`）。

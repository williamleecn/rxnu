# 阶段 M10 详细设计（`v1.0.0` 正式里程碑）：Intel VT-d IOMMU DMA 硬件隔离、PCIe `drv-virtio-net`、纯 Rust TCP/IP 网络栈 + BSD Socket API（`kqueue` 联动）与 HID 输入子系统

## 1. 阶段 M10 核心目标

阶段 M10（`v1.0.0`）完成 RXNU 纯 Rust `x86_64` Framekernel 第二阶段生产化演进的全部剩余能力，补齐硬件级 DMA 安全边界、完整 TCP/IP 网络栈、BSD Socket 系统调用与 HID 输入栈：
1. **ACPI `DMAR` 解析与 Intel VT-d IOMMU 二级 DMA 重映射引擎（`tcb/rxnu-hal::iommu`）**：
   - 解析真实 ACPI `"DMAR"` 表（`DRHD` 硬件单元寄存器基址 `0xFED9_0000`）；
   - 自适应硬件 `CAP_REG.SAGAW`（39-bit 三级 / 48-bit 四级二级页表），构建独立 `Domain ID >= 1` 的 Root Table / Context Table / Second-Level Page Table，将外设非恒等 `IOVA`（如 `0xD000_0000`、`0xD010_0000`）精确映射至授权的 `DmaCoherent` 物理页，开启硬件 `GCMD.TE` 实时拦截并翻译所有外设 PCIe DMA 读写。
2. **纯 Rust 网络协议栈（`kernel/rxnu-net`）与 PCIe `drv-virtio-net` 现代 MMIO 驱动**：
   - `rxnu-net`（`#![forbid(unsafe_code)]`）：完整实现 Ethernet II、ARP（含网关 ARP 缓存表）、IPv4（RFC 1071 校验和）、ICMPv4 Echo、UDP 数据报队列以及完整 **TCP 三次握手（`SYN` → `SYN|ACK` → `ACK`）、有序字节流（`PSH|ACK`）与四次挥手（`FIN|ACK`）状态机**；
   - `drv-virtio-net`（`#![forbid(unsafe_code)]`）：基于 PCIe VirtIO 1.0 Modern MMIO（`1af4:1041`，`VIRTIO_F_VERSION_1 | VIRTIO_F_ACCESS_PLATFORM`）与 VT-d 非恒等 `IOVA = 0xD000_0000` 驱动真实 QEMU Q35 网卡，与 SLIRP 虚拟网关 `10.0.2.2` 完成硬件 DMA 级以太网 ARP 请求/应答收发。
3. **Darwin `x86_64` BSD Socket 系统调用（`#29/#30/#97/#98/#104/#105/#106/#133/#134`）与 `kqueue` `EVFILT_READ`/`EVFILT_WRITE` 联动**：
   - 支持 16 字节 Darwin `struct sockaddr_in`（`sin_len = 16, sin_family = AF_INET`），无缝支持 `read`/`write`/`close` 及 `kevent64`/`kevent_qos` 可读可写事件唤醒；
   - 在 `/usr/lib/libSystem.B.dylib` 中导出全套 Socket 与 `kqueue` C ABI 符号。
4. **PCIe VirtIO-Keyboard HID 输入驱动（`drivers/drv-hid-input`）与 `/dev/hid0` + `IOHIDSystem`**：
   - 绑定 PCIe `1af4:1052`（读取硬件名 `"QEMU Virtio Keyboard"`，通过 VT-d `IOVA = 0xD010_0000` 挂载 `eventq` DMA 环），向 `IoRegistry` 注册 `IOHIDSystem` 并通过 `/dev/hid0` 投递结构化键鼠事件。

## 2. 验收标准（Definition of Done）
- [x] 新增 `rxnu-net`、`drv-virtio-net`、`drv-hid-input` 及全部上层 crate 100% 强制 `#![forbid(unsafe_code)]` 且零警告；
- [x] 宿主机单元测试覆盖 ACPI `DMAR` 解析、IPv4/UDP/TCP 校验和与三次握手状态机、BSD Socket + `kqueue` 事件通知；
- [x] 双核 QEMU Q35 + `intel-iommu` + `virtio-net-pci (iommu_platform=on)` + `virtio-keyboard-pci (iommu_platform=on)` + 双 SATA 盘端到端测试（`./scripts/run_qemu_m10.sh`）退出码 `33` 全绿通过。

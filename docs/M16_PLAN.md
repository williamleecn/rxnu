# RXNU 阶段 M16 详细设计（`v2.2.0`）

## 1. 阶段目标
在保持 100% `#![forbid(unsafe_code)]` Framekernel TCB 隔离与 Darwin `x86_64` ABI 兼容的前提下，补齐真实物理桌面/工作站外设与固件时间电源底座：

1. **`drv-nvme` 跨页 `PRP2` 与 4KiB `PRP List` 散聚大块 DMA（单命令最高 64 KiB）**：
   - 将 Intel VT-d `DID=3`（`IOVA=0xD020_0000..0xD021_6000`）扩展至 22 个 4KiB DMA 页，新增专用 `PRP List` 页（`+0x5000`）与 16 页数据散聚窗口（`+0x6000..+0x16000`）。
   - 严格遵循 NVMe 1.4 规范第 4.1.1 节：`<= 4 KiB` 使用单 `PRP1`；`4 KiB < len <= 8 KiB` 直接填写 `PRP2` 第二页指针；`8 KiB < len <= 64 KiB` 将 `PRP2` 指向 `PRP List` 并在单条 NVMe I/O 命令内原子完成最高 128 扇区读写。
2. **`#![forbid(unsafe_code)]` USB 3.0 `drivers/bus-xhci` 主控制器与 HID 键盘枚举（`Class 0C:03:30`）**：
   - 绑定 PCIe xHCI 控制器（QEMU `1b36:000d`），挂载至独立 Intel VT-d 域 `DID=4`（`IOVA=0xD030_0000`）与 MSI-X `Vector 0x33`。
   - 完成 `HCRST` 复位、`DCBAAP`、Command Ring、Interrupter 0 Event Ring（`ERST`/`ERDP`/`IMAN`）初始化、Root Hub `PORTSC` 端口复位与速率协商、`Enable Slot`（TRB Type 9）、`Address Device`（TRB Type 11），以及通过 `EP0` 控制传输读取 18 字节 USB 设备描述符与 34 字节 HID 键盘配置描述符（`0627:0001`，`Class 03:01:01`）。
3. **CMOS RTC 硬件实时挂钟（UTC Epoch）与 ACPI FADT 电源接口（`tcb/rxnu-hal`）**：
   - 读取 `0x70`/`0x71` MC146818 CMOS RTC（处理 UIP 同步、BCD/二进制与世纪寄存器），在引导时锚定真实 UTC Unix 秒级纪元并驱动 `#116 gettimeofday`。
   - 解析 UEFI ACPI `"FACP"`（FADT）表，提取 `PM1a_CNT_BLK`（Q35 `0x0604`）、24/32 位 3.579545 MHz `PM_TMR_BLK`（`0x0608`）硬件计时器与 `RESET_REG`（`0xCF9`）。

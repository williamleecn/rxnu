# 阶段 M12 详细设计（`v1.2.0`）：零 `unsafe` PCIe NVMe 多队列存储驱动、`rxnu-apfs` Space Manager 位图回收与 VFS 统一页面缓存（UBC）

## 1. 核心架构目标

1. **纯安全 Rust 多队列 PCIe NVMe 1.4 驱动（`drivers/drv-nvme`，`#![forbid(unsafe_code)]`）**：
   - 匹配 PCIe Class `01:08:02`（NVM Express），映射 64 位 `BAR 0` 门铃与控制寄存器；
   - 分配独立 Intel VT-d `Domain ID = 3`（非恒等 `IOVA = 0xD020_0000`），并支持运行期热挂载设备后的 VT-d Context Cache / IOTLB 刷新；
   - 建立 Admin Queue（`QID=0`）完成 `Identify Controller` / `Identify Namespace 1`，创建绑定硬件 **MSI-X `Vector 0x32`** 的 I/O Completion Queue（`QID=1`）与 I/O Submission Queue（`QID=1`），实现完整 `BlockDevice`（NVM Read `0x02`、Write `0x01`、Flush `0x00`）。
2. **`rxnu-apfs` Space Manager 空闲块位图分配器、文件删除事务与目录枚举**：
   - 引入 `SpaceManagerBitmap` 精确追踪全卷 4KiB 物理块占用，在覆盖写或 `commit_unlink_file_cow` 删除文件时自动回收旧数据区Extent物理块并支持循环复用；
   - 支持动态多叶节点分裂与 `list_directory` 目录项查询。
3. **VFS 可写常规文件与统一页面缓存（`rxnu-bsd::ubc::UnifiedBufferCache`）**：
   - 将 `VfsEntry::RegularFile` 升级为可读写截断文件（支持 `O_CREAT`、`O_WRONLY`、`O_RDWR`、`O_TRUNC`、`O_APPEND`），通过 4KiB 页粒度 `UnifiedBufferCache` 统一加速 `read`/`write` 与 `mmap` 映射一致性。

## 2. 验收标准
- [x] `drv-nvme`、`rxnu-apfs`、`rxnu-bsd` 100% 强制 `#![forbid(unsafe_code)]` 且零警告；
- [x] 宿主机单测验证 `SpaceManagerBitmap` 块回收复用、`commit_unlink_file_cow` 与 `UnifiedBufferCache` 命中/失效一致性；
- [x] 双核 QEMU Q35 挂载真实 `-device nvme`（GPT + APFS `NvmeWorkHD`）通过 VT-d `DID=3` + MSI-X `0x32` 完成 CoW 写入、删除块回收与冷重挂载校验（退出码 `33`）。

# 阶段 M7 详细设计：`q35_ahci.rkext` 真实 SATA DMA 扇区引擎、`rxnu-storage` GPT 分区层与多层可写 CoW `rxnu-apfs`

## 1. 阶段 M7 核心目标

阶段 M7（`v0.7.0`）打通从用户态/VFS → 多层可写 APFS 事务引擎 → 通用块设备与 GPT 分区切片 → 动态 `.rkext` AHCI HBA 硬件 DMA 物理磁盘扇区的完整持久化存储栈（全程 `100% #![forbid(unsafe_code)]`）：
1. **`drivers/drv-q35-ahci-rkext` 真实 SATA H2D FIS + PRDT 散聚 DMA 读写引擎**：在动态重定位的 `.rkext` 驱动内配置 AHCI 端口 `PxCLB`、`PxFB` 与命令表 `CFIS`（`FIS_TYPE_REG_H2D = 0x27`）+ `PRDT` 物理页描述符，新增 Selector `4`（`ATA_CMD_READ_DMA_EXT = 0x25`）与 Selector `5`（`ATA_CMD_WRITE_DMA_EXT = 0x35` + `ATA_CMD_FLUSH_CACHE_EXT = 0xEA`）。
2. **`kernel/rxnu-storage`**：校验 LBA `0` Protective MBR (`0xEE`) 与 LBA `1` `"EFI PART"` 主 GPT 头及分区表 **IEEE CRC32** 校验和，识别 Apple APFS 分区类型 GUID（`7C3457EF-0000-11AA-AA11-00306543ECAC`）并构造强制 LBA 边界隔离的 `PartitionSlice`。
3. **`kernel/rxnu-apfs` 多层 B-Tree 索引遍历与 Copy-on-Write（`CoW`）可写事务提交**：支持内部索引节点（`btn_level >= 1`）递归检索叶子节点，实现 `commit_write_file_cow` 写时复制事务引擎（先刷 CoW 数据块/多层 B-Tree/`omap`/`APSB`，最后原子更新 Block `0` `NXSB` + `FLUSH`）。

## 2. 验收标准与 QEMU Q35 + 双 SATA 盘实测日志
- [x] 新增 `rxnu-storage` 及升级后的 `rxnu-apfs`、`drv-q35-ahci-rkext` 100% 保持 `#![forbid(unsafe_code)]` 且零警告编译；
- [x] 11 个可测 crate 共 22 项宿主机单元测试全部通过；
- [x] QEMU Q35 + 双 SATA 盘实测与宿主机磁盘文件落盘二次校验全部通过（`./scripts/run_qemu_m7.sh`，退出码 `33`）：

```text
--- [Phase 7] Stage M7 .rkext SATA H2D/PRDT DMA, UEFI GPT Partition & Multi-Level CoW APFS Disk Suite ---
[M7 PASS 1/5] q35_ahci.rkext SATA Port 1 DMA parsed CRC32 GPT: part0='RXNU DataHD' (Apple APFS GUID, LBA 64..=527)
[M7 PASS 2/5] Mounted multi-level APFS 'DataHD' (xid=200, B-Tree height=2, Fletcher-64 OK) via 16 SATA DMA reads
[M7 PASS 3/5] Committed APFS Copy-on-Write tx (xid=200 -> 201) to physical SATA Port 1 (10 4KiB DMA writes + FLUSH)
[M7 PASS 4/5] Cold SATA DMA re-mount verified xid=201, '/var/db/cow_journal.log' (39B) & untouched '/etc/storage.conf'
[M7 PASS 5/5] Mounted '/Volumes/DataHD' into VFS & verified PartitionSlice LBA out-of-bounds DMA guard
================================================================
[M7 COMPLETE] All Stage M1..M7 RXNU subsystems & live SATA DMA -> GPT -> CoW APFS disk persistence verified!
================================================================
Host disk persistence check PASSED: found 'COW_PERSISTED_ON_SATA_PORT1_M7_XID_201' on target/apfs_sata_m7.img!
```

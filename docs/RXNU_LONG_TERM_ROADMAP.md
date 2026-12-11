# RXNU 纯 Rust x86_64 框内核（Framekernel）长期演进路线图（v0.1.0 → v9.0.0 GA）

RXNU 是一个基于 **Framekernel（框内核）** 架构从零构建的 x86_64 操作系统内核：将 100% `unsafe` 硬件特权操作严格收敛于最小可信计算基（`tcb/rxnu-hal` 与 `boot/`），而在全部上层内核子系统（Mach IPC/VM、IORegistry/MIG 2800、BSD VFS/进程/线程/信号/网络栈、HFS+/APFS/FAT32 文件系统、PCIe/NVMe/xHCI/e1000e/igc/VirtIO-GPU 驱动、密码学与 AMFI 代码签名引擎）强制开启 `#![forbid(unsafe_code)]`，并在 4 核 QEMU Q35 + Intel VT-d IOMMU 硬件平台上原生引导未经修改的 **Apple macOS 15.2 (`24C101`) `BaseSystem.dmg`**（PID 1 `/sbin/launchd` 及官方系统守护进程与命令行工具链）。

## 一、全生命周期里程碑总览（Phase I → Phase X）

| 阶段 | 里程碑范围 | 版本跨度 | 核心架构交付与实机验证成果 | 状态 |
| :--- | :--- | :--- | :--- | :--- |
| Phase I | M1 → M5 | v0.1.0 → v1.0.0 GA | UEFI 高半核引导、W^X Pmap、ELF64 `.rkext` 动态重定位驱动、MIG 2800 OOL IPC、Commpage v14、APFS 只读挂载与 Ring 3 PID 1 闭环 | 已完成 ✅ |
| Phase II | M6 → M10 | v1.1.0 → v2.0.0 GA | 4 核 ACPI MADT SMP、隔离 CR3 `UserPmap`、SATA CoW APFS、`#PF` 按需分页/写时复制、Chained Fixups 动态链接、Intel VT-d IOMMU 与 VirtIO-Net TCP/IP | 已完成 ✅ |
| Phase III | M11 → M15 | v2.1.0 → v3.0.0 GA | SMP 工作窃取、MSI-X 异步中断、PCIe NVMe 1.4 多队列与 APFS 空间回收、POSIX `fork()` 硬件 CoW、TCP 滑动窗口/RTO 与抢占式 `fork+execve+wait4` | 已完成 ✅ |
| Phase IV | M16 → M20 | v3.1.0 → v4.0.0 GA | NVMe 64 KiB PRP-List SG-DMA、USB 3.0 xHCI、Intel `e1000e` 千兆网卡 + DHCPv4、8x16 VT100 GOP 终端、`rxsh`/`corebox`/`rxvi` 与 `rxnu-crypto` AEAD SSH | 已完成 ✅ |
| Phase V | M21 → M26 | v4.1.0 → v4.6.0 | 512B FXSAVE64 SSE4.2 上下文、VMA 区间树 + 共享文件页缓存、原生加载 Apple `dyld-1241.17` + `libSystem` + `CoreFoundation`，跑通官方 `/bin/bash` 与 `/usr/bin/curl` HTTPS TLS 1.3 | 已完成 ✅ |
| Phase VI | M27 → M30 | v4.7.0 → v5.0.0 GA | 跨核 Vector `0x43` TLB Shootdown、Universal Fat Mach-O (`0xCAFEBABE`)、可读写 VFAT LFN、USB 3.0 BOT/SCSI 大容量存储与 Intel `igc` 2.5GbE 驱动 | 已完成 ✅ |
| Phase VII | M31 → M35 | v5.1.0 → v6.0.0 GA | TCB 安全加固、原生 HFS+ v4 流式卷 + CoW 覆盖层、跨任务 Mach `ipc_kmsg` 权限移交、XNU `workqueue` / `EVFILT_WORKLOOP` 协议，成功由未经修改的 Apple PID 1 `/sbin/launchd` 接管系统引导 | 已完成 ✅ |
| Phase VIII | M36 → M40 | v6.1.0 → v7.0.0 GA | HFS+ `com.apple.decmpfs`（zlib/LZVN）透明解压、POSIX 共享内存、Firmlinks（`/System/Volumes/Data`）、72B `termios` 作业控制、原生 `/usr/sbin/sshd`、Mach-O `LC_CODE_SIGNATURE` 校验与 `IOSurfaceRoot` | 已完成 ✅ |
| Phase IX | M41 → M45 | v7.1.0 → v8.0.0 GA | Darwin `getattrlist*`、`os_log` Firehose + `opendirectoryd`/`configd`、`IOStorageFamily` + `diskarbitrationd`/`diskutil`/`lsof`、双栈 IPv6 + `dig` + 实机 `:22` SSH 登录、PCIe `virtio-gpu-pci` VT-d 零拷贝 `IOSurface` 扫描输出与 `AMFI`/`codesign -v`/`spctl` 信任链 | 已完成 ✅ |
| Phase X | M46 → M50 | v8.1.0 → v9.0.0 GA | 原生 `/usr/libexec/logd` + `codesign_allocate` 原地重签名、4 核物理 AP Ring 3 真并发用户线程执行、SATA/NVMe 持久化可读写 APFS 数据卷、VirtIO-GPU 双缓冲光标合成器 + HID 输入栈、Seatbelt `Sandbox` MAC 策略引擎 | 已规划就绪 🚀 |

## 二、第九阶段（Phase IX：M41 → M45，v7.1.0 → v8.0.0 GA）完成实录

第九阶段完成了从内核子系统兼容到 **macOS 15.2 核心守护进程生态、块存储管理栈、双栈 IPv6 网络诊断/SSH 闭环、PCIe VirtIO-GPU 2D VT-d 硬件零拷贝显示以及 AMFI 代码签名信任链** 的全面收官，工作区宿主机测试从 `97` 项增长至 **`118/118` 全绿通过**，全部源码文件严格保持 `<= 1,000` 行（最大文件 `988` 行）、`0` 内联 `src/` 测试、`0` 编译警告。

### 1. Stage M41（`v7.1.0`，Tag `50e2d77`）：Darwin 属性打包器、按页 SHA-256 `#PF` 验签与 SMP `workloop` 收敛
- **VFS `getattrlist` 全家桶**：完整实现 `#220 getattrlist`、`#228 fgetattrlist`、`#476 getattrlistat` 与 `#461 getattrlistbulk` 的 XNU 位序打包引擎（卷属性、目录项属性、8 字节游标与 `FSOPT_PACK_INVAL_ATTRS`），消除 `/bin/df` 与 `Finder`/基础工具属性查询错误。
- **IORegistry MIG `2856` 对齐修复**：依据 `#pragma pack(4)` 修复 `io_service_get_state` 56 字节响应帧布局，使 `/usr/sbin/ioreg` 全树遍历零报错。
- **按需缺页 `#PF` SHA-256 代码页校验（`VerifiedCodePageSource`）**：对携带 `LC_CODE_SIGNATURE` 的 Mach-O 可执行映射在每次 4 KiB 缺页调入时执行 `ubc_cs_page_validate` 逐页哈希校验，篡改页即时拦截并返回 `SIGKILL`/` codesign` 违规标记。

### 2. Stage M42（`v7.2.0`，Tag `10e5913`）：Unified Logging Firehose、零拷贝 `NamedMemoryEntry` 与 `opendirectoryd` / `configd`
- **Darwin 统一日志内核通道**：实现 `#533 SYS_LOG_DATA`、`/dev/oslog` Firehose 共享环形缓冲区（`LOGBUFFERMAP`、`LOGFLUSHED`、`LOGREGISTER`）、`/dev/oslog_stream` 以及 `kern.msgbuf` / `kern.oslog_ring` `sysctl` 导出。
- **Mach 信号量与零拷贝共享内存对象**：补齐 `MachSemaphore` 陷阱、`TASK_AUDIT_TOKEN` 统一审计令牌与 `MIG 4817/4811/4813/4821`（`mach_make_memory_entry_64` / `mach_vm_remap`）。
- **核心 XPC 守护进程实机在线**：在 4 核 `BaseSystem` 中由 PID 1 `launchd` 按需拉起原生 `opendirectoryd` 与 `configd`，实机跑通 `/usr/bin/dscl . -read /Users/root`、`/usr/sbin/scutil`、`/usr/bin/id` 与 `/usr/bin/logger`。

### 3. Stage M43（`v7.3.0`，Tag `b35a59e`）：`IOStorageFamily` 存储树、GPT 块设备、`#336 proc_info` 与 `diskutil` / `lsof`
- **完整 Apple `IOStorageFamily` 注册表拓扑**：构建 `IOBlockStorageDevice -> IOBlockStorageDriver -> IOMedia (disk0/disk1) -> AppleGUIDPartitionScheme -> IOMedia (disk0s1/disk0s2/disk1s1)` 层次、`IOMediaIcon` 属性、递归父节点迭代器 `MIG 2833` 及 92 字节 `#pragma pack(4)` `MIG 2889`。
- **`/dev/disk*` 原始块设备与进程内省**：生成带 IEEE 802.3 CRC-32 校验的 GPT 分区包络并支持 `DKIOC*` `ioctl`；完善 `#336 proc_info`（FD/Vnode/Socket/Pipe/Kqueue 详情）、`MIG 200..219/4000/4009` `host_statistics64` 与 XNU `mk_timer` 陷阱（`#91..#95`）。
- **官方磁盘与诊断工具链实机闭环**：`diskarbitrationd` 常驻在线，`/usr/sbin/diskutil info /`、`/usr/sbin/diskutil list`、`/usr/sbin/gpt -r show /dev/disk0`、`/usr/sbin/lsof -p 1` 与 `/usr/bin/hostinfo` 全部以退出码 `0` 输出精确硬件与内核指标。

### 4. Stage M44（`v7.4.0`，Tag `fc1b25b`）：`PF_SYSTEM`、双栈 IPv6、阻塞式 `psynch` 票据同步与原生 `:22` SSH 登录闭环
- **双栈 IPv6 与 `PF_SYSTEM` 套接字**：实现 `AF_SYSTEM`（`SYSPROTO_CONTROL` / `SYSPROTO_EVENT`）、`AF_INET6`（`::1` 与 KAME 嵌入式 scope `fe80::`、`SIOCGIFINFO_IN6`、RFC 4443 ICMPv6 回显、Darwin 12 字节对齐 `cmsghdr` `IPV6_PKTINFO`/`IPV6_HOPLIMIT`）、`pcblist_n` TCP/UDP PCB 导出及 `SCM_RIGHTS` 跨进程文件描述符传递。
- **`libpthread` 阻塞式 `psynch` 互斥锁/条件变量修复**：对照 [libpthread/src/pthread_mutex.c](https://raw.githubusercontent.com/apple-oss-distributions/libpthread/main/src/pthread_mutex.c) 与 [libpthread/src/pthread_cond.c](https://raw.githubusercontent.com/apple-oss-distributions/libpthread/main/src/pthread_cond.c)，实现 `BlockedPsynch` 阻塞等待队列（保持 `seq.lgenval == seq.ugenval` `PTHRW_INC` 票据守恒）及 `#361 bsdthread_terminate` 线程汇合信号量唤醒。
- **网络工具与实机 SSH `:22` 端到端登录**：实机通过 `/sbin/ping6 -c 1 ::1`、`/usr/sbin/netstat -rn` / `-an -p tcp`、多线程 BIND9 `/usr/bin/dig @10.0.3.2 -p 15353 rxnu-m44.test +short`（解析返回 `10.0.3.44`），以及原生 `/usr/bin/ssh -p 22 root@127.0.0.1` Ed25519 免密登录原生 `/usr/sbin/sshd`（`sshd-session` 执行远端命令返回 `RXNU_M44_LIVE_SSH_PORT22_OK`）。

### 5. Stage M45（`v8.0.0` GA）：PCIe VirtIO-GPU 2D VT-d 零拷贝显示、AMFI 信任链与 `EVFILT_WORKLOOP` 同步所有者闭环
- **PCIe `virtio-gpu-pci` (`1af4:1050`) + Intel VT-d Domain `7` 零拷贝 `IOSurface` 扫描输出**：在 `drivers/drv-virtio-gpu` 中实现 VirtIO 1.0 Modern PCI Capabilities 解析、`VIRTIO_F_VERSION_1_HI` + `VIRTIO_F_ACCESS_PLATFORM_HI` 特性协商与 `controlq` Virtqueue 驱动；通过 Intel VT-d Domain `7`（`IOVA = 0xD070_0000` / `0xD080_0000`）将 `IOSurfaceRoot` 分配的物理帧零拷贝映射至 GPU，完整执行 `GET_DISPLAY_INFO (1280x800) -> RESOURCE_CREATE_2D -> RESOURCE_ATTACH_BACKING -> SET_SCANOUT -> TRANSFER_TO_HOST_2D -> RESOURCE_FLUSH`（实机验证 `flushes=1 cmds=6 VT-d FSTS=0x0`）。
- **AppleMobileFileIntegrity (`AMFI`) 与 `v0x20400` Mach-O 代码签名验证闭环**：对照 [xnu/osfmk/mach/host_special_ports.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/host_special_ports.h) 与 [Security/codedirectory.h](https://raw.githubusercontent.com/apple-oss-distributions/Security/main/OSX/libsecurity_codesigning/lib/codedirectory.h)，实现 `AppleMobileFileIntegrity` IORegistry 服务、`HOST_AMFID_PORT = 18` MIG 验签服务、`#381 __mac_syscall("AMFI", 90, ...)` `dyld` 策略求值（[dyld/DyldProcessConfig.cpp](https://raw.githubusercontent.com/apple-oss-distributions/dyld/main/dyld/DyldProcessConfig.cpp)）以及 88 字节 `v0x20400` `CS_CodeDirectory`（含 `execSegBase`/`execSegLimit`/`CS_EXECSEG_MAIN_BINARY`）签名构造器；实机运行 `/usr/bin/codesign -v -v /usr/local/bin/ls_amfi_signed` 输出 `valid on disk` 与 `satisfies its Designated Requirement`，`/usr/sbin/spctl --status` 输出 `assessments enabled`。
- **XNU `EVFILT_WORKLOOP` 同步所有者与 `dq_state` 精确守卫**：对照 [xnu/bsd/kern/kern_event.c](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/kern/kern_event.c)（`filt_wlprocess`）与 [libdispatch/src/event/event_kevent.c](https://raw.githubusercontent.com/apple-oss-distributions/libdispatch/main/src/event/event_kevent.c)、[libdispatch/src/inline_internal.h](https://raw.githubusercontent.com/apple-oss-distributions/libdispatch/main/src/inline_internal.h)，在 `KqueueInstance` 与 `workq_sched` 中补齐 `NOTE_WL_SYNC_WAKE` 同步所有者互斥以及 `&dq->dq_state`（`DISPATCH_QUEUE_ROLE_BASE_WLH`、`DISPATCH_QUEUE_ENQUEUED`、`DLOCK_OWNER_MASK`）投递前原子核验，彻底根除高并发 XPC 客户端退出时的 `Invalid wlh state` 竞态。

## 三、第十阶段（Phase X：M46 → M50，v8.1.0 → v9.0.0 GA）架构规划

在 `v8.0.0` GA 达成单核/时间片多核 `BaseSystem` 全守护进程与零拷贝 GPU 2D 扫描输出的基础上，**第十阶段（Phase X：`M46 -> M50`，`v8.1.0 -> v9.0.0` GA）** 聚焦于五大生产级深水区目标：**原生 `logd` 与原地 `codesign -f -s -` 工具链闭环、4 核物理 AP Ring 3 真并行用户态调度、SATA/NVMe 持久化可读写 APFS 数据卷、VirtIO-GPU 双缓冲光标与 VirtIO-Input 交互式显示输入栈，以及 Seatbelt `Sandbox` MAC 强制访问控制引擎**。

| 阶段 | 目标版本 | 核心子系统与架构设计 | 三道门禁实机验收指标 |
| :--- | :--- | :--- | :--- |
| Stage M46 | `v8.1.0` | **原生 `/usr/libexec/logd` 统一日志守护进程与纯 Rust `/usr/bin/codesign_allocate`**：打通 `com.apple.logd` / `com.apple.logd.events` XPC 端点与 Firehose 消费闭环，消除各守护进程 `failed lookup: name = com.apple.logd` 告警；提供纯 Rust Mach-O `LC_CODE_SIGNATURE` 空间分配器 `/usr/bin/codesign_allocate`（兼容 [Security/signerutils.cpp](https://raw.githubusercontent.com/apple-oss-distributions/Security/main/OSX/libsecurity_codesigning/lib/signerutils.cpp) `-i <in> -a x86_64 <size> -o <out>` 协议），使官方 `/usr/bin/codesign -f -s -` 可直接在运行中系统对任意 Mach-O 二进制执行原地重签名 | Gate 1..3 全绿；`launchctl list` 显示 `com.apple.logd` 在线；实机执行 `cp /bin/echo /tmp/echo_unsigned && /usr/bin/codesign -f -s - /tmp/echo_unsigned && /usr/bin/codesign -v -v /tmp/echo_unsigned` 退出码 `0` |
| Stage M47 | `v8.2.0` | **4 核物理 AP Ring 3 真并行用户态执行与 Mach 线程/虚拟内存统计**：在 `tcb/rxnu-hal` 为每个 AP（CPU#1..CPU#3）配置独立 64-bit TSS `RSP0`、Per-CPU `KERNEL_GS_BASE`、SYSCALL 入口内核栈与跨核抢占 IPI Vector `0x42`；在 `rxnu-bsd` 将全局调度锁细化为 Per-CPU RunQueue + 跨核 `UserPmap` 激活掩码，使 4 颗物理核心同时在 Ring 3 执行不同用户线程；补齐 Mach `task_threads`、`thread_info` 与 `/usr/bin/vm_stat` / `/usr/bin/top -l 1` 所需的 `HOST_VM_INFO64` 精细计数器 | Gate 1..3 全绿；4 核并发基准证明 CPU#0..CPU#3 同时在 CPL=3 并行推进用户指令；实机 `/usr/bin/vm_stat` 与 `/usr/bin/top -l 1 -n 5` 退出码 `0` |
| Stage M48 | `v8.3.0` | **SATA/NVMe `/System/Volumes/Data` 原生 APFS 持久化读写卷**：将 `/System/Volumes/Data`（`/dev/disk1s1`）从内存覆盖层升级为 `rxnu-apfs` 直连 AHCI SATA Port 1 块设备的实时 Copy-on-Write B-Tree 事务持久化挂载（支持文件创建、覆写、截断、目录树变更、符号链接、扩展属性 `xattr` 与 Fletcher-64 超级块原子推进），并实现 `fsctl(APFSIOC_GET_DEV_BY_ROLE)` 消除 `launchd` `select-boot-mode` `ENOTSUP` 报错 | Gate 1..3 全绿；在第一次 QEMU 启动中通过 Firmlink `/Users` 与 `/private/var/db` 写入文件及签名二进制并执行 `/sbin/reboot -q`，第二次冷启动同一块盘直接读取并验签通过 |
| Stage M49 | `v8.4.0` | **VirtIO-GPU 2D `cursorq` 硬件光标、双缓冲脏矩形合成器与 VirtIO-Input HID 事件环**：在 `drv-virtio-gpu` 新增第二条 Virtqueue（`cursorq`，`UPDATE_CURSOR` / `MOVE_CURSOR`）与多 `IOSurface` 双缓冲页面翻转/脏矩形增量刷新（`IOConnectCallMethod` 用户态提交接口）；新增 PCIe `virtio-input-pci` 键盘/平板绝对坐标驱动并与 `IOHIDSystem` 共享内存事件队列对接 | Gate 1..3 全绿；用户态图形合成测试进程通过 `IOSurface` + `AppleVirtIOGPUUserClient` 完成多帧双缓冲翻转、硬件光标移动及 VirtIO-Input 键鼠事件读取（`VT-d FSTS=0x0`） |
| Stage M50 | `v9.0.0` GA | **Darwin Seatbelt `Sandbox` MAC 策略引擎、`syspolicyd`/`taskgated` 端口委托与十阶段总验收**：在 `rxnu-bsd` 实现 `Sandbox` MAC 策略模块（`#381 __mac_syscall("Sandbox", ...)`：`sandbox_init`、`sandbox_check` 路径/网络/Mach 服务细粒度访问控制）、`HOST_SYSPOLICYD_PORT` (`29`) 与 `taskgated` 任务端口权限校验，完成 M1..M50 全量回归测试与五项架构铁律终审并发布 `v9.0.0` GA | Gate 1（`135+` 测试）、Gate 2（`exit 33`）、Gate 3（4 核 `BaseSystem` 全守护进程 + 沙箱受限进程越权拦截测试 `exit 33`）全部零警告通过 |

## 四、五项强制架构与工程铁律（全阶段持续执行）

1. **测试彻底外置（Rule 1）**：`src/*.rs` 内严禁出现任何 `#[cfg(test)]` 或 `#[test]`，100% 单元与集成测试均位于各 crate 的 `tests/*.rs`。
2. **千行文件上限（Rule 2）**：工作区所有 `.rs` 源码文件（不含 `target/` 与历史独立 `userspace/`）严格控制在 `<= 1,000` 行以内，超限前按职责拆分子模块。
3. **协议常量隔离（Rule 3）**：所有硬件寄存器偏移、MIG 消息 ID、BSD `ioctl`/`sysctl`/错误码与协议魔数统一收敛于 `consts.rs` 或 `*_consts.rs`。
4. **框内核 TCB 边界与零警告（Rule 4）**：100% `unsafe` 仅允许存在于 `tcb/rxnu-hal` 与 `boot/`，全部上层内核与驱动 crate 强制声明 `#![forbid(unsafe_code)]`，且在 `RUSTFLAGS="-D warnings"` 下保持 `0` 警告。
5. **大体积资产隔离与三道门禁（Rule 5）**：严禁将 `macos15_base/`、`*.dmg`、`*.img`、`*.pem`、`*.key`、`*.log` 纳入 Git 版本库；每一阶段提交打标前必须连续通过 **Gate 1（宿主机全工作区测试）**、**Gate 2（`run_qemu_m30.sh` 硬件回归 `exit 33`）** 与 **Gate 3（`run_qemu_v6_launchd.sh --verify` 4 核 `BaseSystem` 实机验收 `exit 33`）**。
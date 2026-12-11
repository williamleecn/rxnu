# RXNU 纯 Rust x86_64 框内核（Framekernel）长期演进路线图（v0.1.0 → v9.0.0 GA 全阶段收官实录）

RXNU 是一个基于 **Framekernel（框内核）** 架构从零构建的 x86_64 操作系统内核：将 100% `unsafe` 硬件特权操作严格收敛于最小可信计算基（`tcb/rxnu-hal` 与 `boot/`），而在全部上层内核子系统（Mach IPC/VM、IORegistry/MIG 2800、BSD VFS/进程/线程/信号/网络栈、HFS+/APFS/FAT32 文件系统、PCIe/NVMe/xHCI/e1000e/igc/VirtIO-GPU/VirtIO-Input 驱动、密码学、AMFI 代码签名引擎与 Darwin Seatbelt `Sandbox` MAC 强制访问控制引擎）强制开启 `#![forbid(unsafe_code)]`，并在 4 核 QEMU Q35 + Intel VT-d IOMMU 硬件平台上原生引导未经修改的 **Apple macOS 15.2 (`24C101`) `BaseSystem.dmg`**（PID 1 `/sbin/launchd` 及官方系统守护进程与命令行工具链）。

## 一、全生命周期十阶段里程碑总览（Phase I → Phase X，M1 → M50）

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
| Phase X | M46 → M50 | v8.1.0 → v9.0.0 GA | 原生 `/usr/libexec/logd` + `codesign_allocate` 原地重签名、4 核物理 AP Ring 3 真并发用户线程执行 + `/usr/bin/vm_stat`、SATA 持久化可读写 APFS `/System/Volumes/Data` + `xattr`、VirtIO-GPU `cursorq` 双缓冲脏矩形合成器 + VirtIO-Keyboard/Tablet、Darwin Seatbelt `Sandbox` MAC 策略引擎 + `/usr/bin/sandbox-exec` + `AppleSystemPolicy` | 已完成 ✅ |

## 二、第九阶段（Phase IX：M41 → M45，v7.1.0 → v8.0.0 GA）完成实录

第九阶段完成了从内核子系统兼容到 **macOS 15.2 核心守护进程生态、块存储管理栈、双栈 IPv6 网络诊断/SSH 闭环、PCIe VirtIO-GPU 2D VT-d 硬件零拷贝显示以及 AMFI 代码签名信任链** 的全面交付（Tag `3426723`）：

- **Stage M41（`v7.1.0`，Tag `50e2d77`）**：实现 `#220/#228/#476/#461 getattrlist*` 属性位序打包引擎、修复 `#pragma pack(4)` MIG `2856` `io_service_get_state` 56 字节对齐，并落地 `VerifiedCodePageSource` 按需缺页 `#PF` SHA-256 代码页篡改即时拦截。
- **Stage M42（`v7.2.0`，Tag `10e5913`）**：打通 `#533 SYS_LOG_DATA` 与 `/dev/oslog` Firehose 环形缓冲区，补齐 `MachSemaphore` 与 `MIG 4817/4811` 零拷贝共享内存对象，实机拉起原生 `opendirectoryd` 与 `configd`（跑通 `dscl`、`scutil`、`id`、`logger`）。
- **Stage M43（`v7.3.0`，Tag `b35a59e`）**：构建完整 `IOStorageFamily`（`IOMedia` `disk0/disk0s1/disk0s2`）拓扑与 GPT 原始块设备，完善 `#336 proc_info` 与 `mk_timer` 陷阱，实机跑通 `diskarbitrationd`、`diskutil info/list`、`gpt`、`lsof` 与 `hostinfo`。
- **Stage M44（`v7.4.0`，Tag `fc1b25b`）**：实现 `PF_SYSTEM`、双栈 IPv6（`::1` / `fe80::`、ICMPv6、12B 对齐 `cmsghdr`）与 `BlockedPsynch` 票据守恒阻塞互斥锁/条件变量，实机跑通 `ping6 ::1`、`netstat`、多线程 BIND9 `dig` 及 `:22` 端口 Ed25519 SSH 远端命令执行。
- **Stage M45（`v8.0.0` GA，Tag `3426723`）**：实现 PCIe `virtio-gpu-pci` (`1af4:1050`) Intel VT-d Domain `7` 零拷贝 `IOSurface` 1280x800 扫描输出、`AppleMobileFileIntegrity` (`HOST_AMFID_PORT = 18`) + `v0x20400` `CS_CodeDirectory` 签名验证闭环（`codesign -v -v` 与 `spctl --status`），以及 `EVFILT_WORKLOOP` `dq_state` 原子同步守卫。

## 三、第十阶段（Phase X：M46 → M50，v8.1.0 → v9.0.0 GA）完成实录

第十阶段完成了五大生产级深水区目标，并一并解决了 `v8.0` 实机诊断提出的 4 项性能与交互体验问题（静默 `/dev/console` 启动、QEMU `-accel` 自动探测 + 4 核物理 AP Ring 3 真并发 + 签名页哈希缓存、VFS `PathLruCache` `O(1)` 白名单快路径修复 + `DirLruCache` + `256 MiB` `DecmpfsLruCache`、以及串口 tick 轮询 + 前台作业控制 `Ctrl+C` `0x03 -> SIGINT` 实时打断 `/sbin/ping`）。全工作区宿主机测试增长至 **`145/145` 全绿通过**，全部非 `userspace/` `.rs` 源码文件严格保持 `<= 1,000` 行（最大文件 `992` 行）、`0` 内联 `src/` 测试、`0` 编译警告。

### 1. Stage M46（`v8.1.0`，Tag `558eb19`）：原生 `/usr/libexec/logd`、纯 Rust `/usr/bin/codesign_allocate` 原地重签名与 4 项性能/交互修复
- **原生 Apple `/usr/libexec/logd` 统一日志守护进程**：补齐 `/private/var/db/diagnostics` 与 `/private/var/db/uuidtext/dsc` 目录结构、`#338 fstat64_extended`、`#116 gettimeofday` 及 Mach 信号量超时语义；实机由 `launchctl` 加载 `com.apple.logd` 常驻在线，跑通 `/usr/bin/log config --status`（`System mode = DEFAULT`）与 `/usr/bin/log show --last 2m --style compact`。
- **纯 Rust `/usr/bin/codesign_allocate` 与官方 `codesign -f -s -` 原地重签名**：对照 [Security/signerutils.cpp](https://raw.githubusercontent.com/apple-oss-distributions/Security/main/OSX/libsecurity_codesigning/lib/signerutils.cpp) 实现支持单架构与 `0xCAFEBABE` Universal Fat Mach-O 的 `LC_CODE_SIGNATURE` 空间分配器，实机对 `/tmp/echo_m46` 执行 `codesign --remove-signature`、`codesign -f -s -`、`codesign -v -v` 并直接运行通过。
- **4 项 `v8.0` 提速与交互修复落地**：默认移除 `kern.bootargs` 中的 `-v` 消除 `launchd` 控制台刷屏；修复 `hfs_whiteouts` 非空时 `PathLruCache` 退化问题并新增目录项缓存 `DirLruCache`；在 LAPIC 定时器 tick 中轮询 COM1 UART FIFO 将 `0x03` 投递至活跃子进程组，实机验证 `Ctrl+C` 即时打断 `/sbin/ping 127.0.0.1` 并输出统计摘要。

### 2. Stage M47（`v8.2.0`，Tag `321974c`）：4 核物理 AP Ring 3 真并发用户态抢占调度与 `/usr/bin/vm_stat`
- **4 核物理 AP（`CPU#0..CPU#3`）Ring 3 真并行用户态执行（`ap_preempt.rs`）**：在 `tcb/rxnu-hal` 为每颗物理核心配置独立 64-bit GDT/TSS `RSP0`、Per-CPU SYSCALL 内核栈、LAPIC 抢占定时器与 Vector `0x42` 唤醒 IPI；在 `rxnu-bsd` 实现跨核任务认领、Per-CPU 活跃线程栈、跨核 CoW `#PF` Vector `0x43` TLB Shootdown 以及 `execve` 前兄弟线程安全排空（实机 `kern.smp_per_cpu_syscalls` 验证 `cpu0=573912 cpu1=324171 cpu2=197539 cpu3=108648` 四核并行推进）。
- **实时 Mach 虚拟内存/处理器集内省与纯 Rust `/usr/bin/vm_stat`**：实现 `HOST_VM_INFO64`、`HOST_CPU_LOAD_INFO`、`processor_set_tasks`、`MACH_TASK_BASIC_INFO` 与 `THREAD_BASIC_INFO` 实时内核采样，实机 `/usr/bin/vm_stat` 零误差输出物理空闲页、活跃页、CoW 页与文件缓存页统计。

### 3. Stage M48（`v8.3.0`，Tag `e2f3469`）：SATA `/System/Volumes/Data` 原生可读写 APFS CoW B-Tree 持久化卷与 `xattr`
- **`rxnu-apfs` 稀疏写时复制（CoW）事务与元数据块回收**：在 SATA Port 1（`/dev/disk1s1`，64 MiB GPT APFS 分区）格式化并挂载原生可读写 `Macintosh HD - Data` 卷，支持文件创建/覆写/截断、目录树增删、符号链接、跨目录原子 `rename`、`APFS_TYPE_XATTR` 扩展属性以及 `NXSB` Fletcher-64 超级块提交后的 `meta_reclaimed_pool` 元数据块循环复用。
- **APFS 卷角色发现与宿主机冷盘校验**：对照 [xnu/bsd/sys/fsctl.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/fsctl.h) 实现 `#242 fsctl` / `#245 ffsctl`（`APFSIOC_GET_DEV_BY_ROLE`、`APFSIOC_GET_VOLUME_INFO`、`FSIOC_SYNC_VOLUME`）、`#240 listxattr`、IORegistry `Role = ("Data")` / `VolGroupUUID` 以及纯 Rust `/usr/bin/xattr`；QEMU 关机后直接在宿主机校验物理磁盘镜像 LBA 64 `NXSB` 魔数、`o_xid=20` 及持久化的文件内容与 B-Tree `xattr` 载荷。

### 4. Stage M49（`v8.4.0`，Tag `8415397`）：VirtIO-GPU `cursorq` 硬件光标、双缓冲脏矩形合成器与 VirtIO-Keyboard/Tablet
- **VirtIO-GPU `cursorq`（Queue `#1`）硬件光标与双缓冲脏矩形 `IOSurface` 交换链**：对照 [qemu/hw/display/virtio-gpu.c](https://raw.githubusercontent.com/qemu/qemu/master/hw/display/virtio-gpu.c) 实现单 56 字节 `out_sg` 描述符 `VIRTIO_GPU_CMD_UPDATE_CURSOR` / `MOVE_CURSOR`（64x64 BGRA 硬件箭头光标）以及无撕裂双缓冲脏矩形增量刷新 `present_surface_damage_rect`（`PageFlips = 1`、`DamageRectFlushes = 1`、`VT-d FSTS=0x0`）。
- **多设备 PCIe `virtio-input-pci` (`1af4:1052`) 输入栈**：对照 [qemu/hw/input/virtio-input.c](https://raw.githubusercontent.com/qemu/qemu/master/hw/input/virtio-input.c) 同时绑定 `virtio-keyboard-pci`（VT-d `DID=2`）与 `virtio-tablet-pci`（VT-d `DID=8`，`EV_ABS` `0..32767 -> 1280x800` 绝对坐标映射并实时联动 VirtIO-GPU 硬件光标），导出 `kern.hid_input_summary` 与 `kern.virtio_gpu_summary`。

### 5. Stage M50（`v9.0.0` GA）：Darwin Seatbelt `Sandbox` MAC 策略引擎、`/usr/bin/sandbox-exec` 与 `AppleSystemPolicy`
- **100% `#![forbid(unsafe_code)]` Seatbelt `Sandbox` MAC 编译器与系统调用门控（`sandbox.rs` / `sandbox_mac.rs`）**：对照 [xnu/osfmk/mach/host_special_ports.h](https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/osfmk/mach/host_special_ports.h) 与 `sandbox/private.h` 实现 `#381 __mac_syscall("Sandbox", ...)`、SBPL `(version 1)` S-表达式策略编译器、5 种内置 Darwin 命名沙箱配置（`no-network`、`no-internet`、`no-write`、`no-write-except-temporary`、`pure-computation`）、HMAC 签名动态沙箱扩展令牌（`com.apple.app-sandbox.read-write` / `mach-lookup`）、`fork`/`posix_spawn`/`execve` 强制继承以及防 `/System/Volumes/Data` Firmlink 逃逸规范化路径校验。
- **`AppleSystemPolicy` 服务、`HOST_SYSPOLICYD_PORT` (`29`) / `HOST_SEATBELT_PORT` (`14`) 与纯 Rust `/usr/bin/sandbox-exec`**：在 IORegistry 挂载 `AppleSystemPolicy`（支持 `#381 __mac_syscall("ASP", ...)` 与 `AppleSystemPolicyUserClient`），预置通过官方 `/usr/bin/codesign -v -v` 验签的纯 Rust `/usr/bin/sandbox-exec`；在 4 核 `BaseSystem` 实机验证 `sandbox-exec -n no-network /usr/bin/curl` 网络阻断、`no-write-except-temporary` `/tmp` 放行与 `/Users` 拦截、自定义 SBPL Firmlink `/System/Volumes/Data/Users` 越权写入阻断、`mach-lookup` 策略拒绝以及 `sysctl kern.sandbox_summary`（`profiles=4 checks=7795 denials=5 syspolicyd_port=29`）。

## 四、五项强制架构与工程铁律终审结果（v9.0.0 GA）

1. **测试彻底外置（Rule 1 — 100% 达标）**：全仓 `src/*.rs` 内联 `#[cfg(test)]` / `#[test]` 数量为 **`0`**；`145/145` 项宿主机单元与集成测试 100% 位于各 crate 的 `tests/*.rs`。
2. **千行文件上限（Rule 2 — 100% 达标）**：全仓所有非 `userspace/` `.rs` 源码文件严格 `<= 1,000` 行（最大文件 `kernel/rxnu-bsd/src/sched/wait_sig.rs` 为 `992` 行，`0` 个超限文件）。
3. **协议常量隔离（Rule 3 — 100% 达标）**：所有硬件寄存器偏移、MIG 消息 ID、VirtIO/APFS/Seatbelt/`fsctl`/`proc_info` 协议常量统一隔离于 `consts.rs` 与 `*_consts.rs`。
4. **框内核 TCB 边界与零警告（Rule 4 — 100% 达标）**：`100%` 内核硬件 `unsafe` 收敛于 `tcb/rxnu-hal` 与 `boot/`，全部上层内核与驱动 crate 强制声明 `#![forbid(unsafe_code)]`，并在 `RUSTFLAGS="-D warnings"` 下保持 **`0` 编译警告**。
5. **大体积资产隔离与三道门禁（Rule 5 — 100% 达标）**：版本库严格隔离磁盘镜像、密钥证书与运行日志；`v9.0.0` GA 连续通过 **Gate 1（`145/145` 宿主机测试）**、**Gate 2（`run_qemu_m30.sh` 裸机硬件回归 `exit 33`）** 与 **Gate 3（`run_qemu_v6_launchd.sh --verify` 4 核 macOS 15.2 `BaseSystem` 全守护进程与 Seatbelt 沙箱实机总验收 `exit 33`）**。
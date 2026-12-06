# RXNU 阶段 M15 详细设计（`v2.1.0`）

## 1. 阶段目标
打通第四阶段内核核心分水岭，实现**真正全异步抢占式多核进程生命周期（`fork` + 原地 `execve` + 阻塞 `wait4` + `nanosleep`）**、**按需多 Arena 动态扩容内核堆**与**零全盘内存拷贝的流式 `ApfsStreamingVolume`**：
1. **按需多 Arena 动态扩容内核堆（`tcb/rxnu-hal::mm`）**：
   - 初始 16 MiB Slab/Bump 堆耗尽时自动通过 `alloc_contiguous_phys` 动态申请新物理 Arena，突破固定内核堆上限，并支持大块（`> 2048B`）空闲链表回收复用。
2. **全异步抢占进程表与完备虚拟内存控制（`rxnu-mach::vm` + `rxnu-bsd::sched/syscall`）**：
   - 在抢占式调度器中支持非阻塞 `#2 fork`（父子进程立即并入 `Ready` 队列在 `LAPIC` 定时器下并发运行）、原地替换镜像 `#59 execve`（清空旧用户区映射而保留 PID/FD/CWD）、阻塞式 `#7 wait4`（无僵尸子进程时挂起至 `BlockedWait4` 并在子进程 `_exit` 时精确唤醒）以及 `#240 nanosleep` 纳秒定时器挂起唤醒。
   - 新增 `#73 munmap`、`#74 mprotect`（硬件 PTE 权限重设与 `W^X` 校验）、`#116 gettimeofday`、`#153/#154 pread/pwrite` 与 `#201 ftruncate`。
3. **零全盘内存驻留的流式 `ApfsStreamingVolume`（`kernel/rxnu-apfs`）**：
   - 仅使用固定容量（64 页 = 256 KiB）的 4KiB LRU 块缓存按需读取 NVMe/SATA 上的 `NXSB`、`omap`、多层 B-Tree 与文件 Extent 物理块，支持任意超大分区与大文件分片流式读取 `stream_read_range`。

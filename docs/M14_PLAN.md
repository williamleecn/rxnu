# RXNU 阶段 M14 详细设计（`v2.0.0` 里程碑收官）

## 1. 阶段目标
完成 RXNU 第三阶段生产化收官里程碑（**`v2.0.0`**），将网络协议栈升级至具备**滑动窗口、乱序分段重组、自适应 Jacobson/Karels RTO 超时重传与 RFC 1035 UDP DNS 解析**的生产级内核传输引擎，并交付纯 Rust 远程加密认证守护进程 **`/sbin/rxsshd`**：
1. **生产级 TCP 传输引擎（`kernel/rxnu-net`）**：
   - **滑动窗口控制（Sliding Window）**：动态维护 `snd_una`、`snd_nxt`、`snd_wnd`（对端通告窗口）与 `rcv_wnd`（本端剩余接收缓冲窗口）。
   - **乱序分段重组队列（Out-of-Order Reassembly）**：当收到 `seq > rcv_nxt` 的乱序分段时缓存至 `ooo_segments: BTreeMap<u32, Vec<u8>>` 并回发累计重复 `ACK`；缺失分段到达后自动连续拼接并推进 `rcv_nxt`。
   - **自适应 Jacobson/Karels RTO 超时重传（RFC 6298）**：维护未确认队列 `unacked_queue`、平滑往返时延 `srtt_us`、`rttvar_us` 与指数退避 `rto_us`，由 `poll_retransmit_timers(now_us)` 在丢包超时后自动重传未确认报文。
2. **RFC 1035 UDP DNS 编解码器与非阻塞 `O_NONBLOCK` 套接字**：
   - 支持标准 DNS `A` 记录查询/响应编解码与 `0xC0` 标签压缩指针解析，配合 `fcntl(F_SETFL, O_NONBLOCK)` + `poll()` 返回精确 `EAGAIN`（`35`）。
3. **纯 Rust 远程命令守护进程 `/sbin/rxsshd`（`userspace/bin-rxsshd`）**：
   - 在硬件 `LAPIC` 定时器（Vector `0x20`）抢占调度与双独立 `CR3` 页表隔离下，并发运行 `/sbin/rxsshd` 守护进程（监听 UDP `:5353` + TCP `:2222`）与 `/sbin/rxsshd --client` 客户端，完成 DNS 域名解析（`rxnu-q35.local -> 127.0.0.1`）、`RXSSH-2.0` 挑战-响应密钥认证、流加密远程执行 `"uname -a"`（`92B, MAC OK`）端到端闭环验证。

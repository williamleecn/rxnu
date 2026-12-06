# RXNU 阶段 M17 详细设计（`v2.3.0`）

## 1. 阶段目标
在保持 100% `#![forbid(unsafe_code)]` Framekernel 隔离的前提下，为 RXNU 引入真实物理企业级千兆网卡驱动与完整自动网络配置/拥塞控制协议栈：

1. **`#![forbid(unsafe_code)]` Intel `e1000e`（`82574L` `8086:10d3`）PCIe 千兆以太网驱动（`drivers/drv-intel-e1000e`）**：
   - 挂载至独立 Intel VT-d 二级页表域 `DID=5`（非恒等 `IOVA=0xD040_0000..0xD040_B000`）与 PCIe MSI-X `Vector 0x34`（自动映射 `BAR3` MSI-X 表并配置 `IVAR` 队列向量路由）。
   - 读取 `RAL0`/`RAH0` 硬件 MAC 地址（`52:54:00:e1:00:0e`），初始化 16 槽硬件 RX 描述符环（`RDBAL`/`RDH`/`RDT`）与 16 槽硬件 TX 描述符环（`TDBAL`/`TDH`/`TDT`），确认千兆全双工链路（`STATUS.LU = 1`，`1000 Mb/s`）。
2. **RFC 2131 DHCPv4 四步握手租约协议（`kernel/rxnu-net`）**：
   - 完整实现 BOOTP + Magic Cookie（`0x63825363`）TLV 编解码器：`DHCPDISCOVER` -> `DHCPOFFER` -> `DHCPREQUEST` -> `DHCPACK`。
   - 通过物理 `e1000e` 网卡与 QEMU SLIRP DHCP 服务器实时交互，动态获取 `10.0.3.15/24`、默认网关 `10.0.3.2` 与 DNS 服务器 `10.0.3.3`。
3. **ICMPv4 Echo（`ping`）与 RFC 5681 TCP 慢启动 / AIMD 拥塞窗口控制**：
   - 实现标准 RFC 792 `ICMP Echo Request`（Type `8`）与 `Echo Reply`（Type `0`）帧构造、校验和验证及 `NetStack` 自动应答，并在 `e1000e` 链路上实测网关 `ping 10.0.3.2` 往返。
   - 在 TCP 传输引擎中引入 `cwnd` 与 `ssthresh` 状态机：连接建立后按 `MSS=1460` 执行慢启动指数增长，越过 `ssthresh` 后切换为拥塞避免线性增长（AIMD），RTO 超时后执行乘性减半（`ssthresh = max(flight/2, 2*MSS), cwnd = MSS`）。

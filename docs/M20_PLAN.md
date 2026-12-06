# RXNU 阶段 M20 实施规范（`v3.0.0` GA 正式版里程碑）

## 1. 阶段目标
完成第四阶段终局收官（`v3.0.0` General Availability）：
1. **`#![forbid(unsafe_code)]` 纯安全现代密码学引擎 `kernel/rxnu-crypto`**：
   - 零外部依赖、100% `#![no_std]` + `#![forbid(unsafe_code)]`，同时服务 Ring 0 内核与 Ring 3 Darwin 用户态。
   - **FIPS 180-4 / RFC 2104 / RFC 5869**：`SHA-256`、`SHA-512`、`HMAC-SHA256` 与 `HKDF-SHA256` 密钥派生。
   - **RFC 8439**：`ChaCha20` 流密码、`Poly1305` 一次性认证码与 `ChaCha20-Poly1305` AEAD（常数时间标签校验）。
   - **RFC 7748**：`X25519` 椭圆曲线前向安全密钥交换（5-limb Radix-$2^{51}$ $GF(2^{255}-19)$ 蒙哥马利阶梯）。
   - **RFC 8032**：`Ed25519` 扭曲爱德华曲线数字签名生成与验签。
2. **现代密码学远程终端 `/sbin/rxsshd`（`RXSSH-3.0`）**：
   - 100% 保留 M14 `RXSSH-2.0` 兼容回归路径，新增 `--v3-daemon` / `--v3-client` 生产握手模式。
   - 采用 `_getentropy`（`#500`，`libSystem.B.dylib` 第 63 个导出符号）生成双端临时 `X25519` 密钥对、`Ed25519` 主机身份签名验签、`HKDF-SHA256` 双向密钥派生与 `ChaCha20-Poly1305` AEAD 全程加密认证远程命令执行。
3. **生产级网络诊断与 HTTP/1.1 工具集 `/bin/netbox`**：
   - 提供 `ifconfig`（实时查询 `lo0` / `en0` VirtIO-Net / `en1` Intel `e1000e` 千兆网卡状态与收发包计数）、`ping`（经 PCIe `e1000e` `VT-d DID=5` 发送真实硬件 ICMP Echo 并测量微秒级 RTT）、`dig`（RFC 1035 DNS 查询）与 `rxcurl`（HTTP/1.1 客户端）。

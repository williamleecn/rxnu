# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXIX `M341 → M345`, `v68.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXIX (`M341 → M345`, `v68.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXIX (`v68.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXIX (`M341 → M345`, `v68.0.0` GA — 68th Major Release & `108/108` Darwin 25 CLI Landmark)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `9,014,872` B (`SHA-256 9c972aab5658dccc262f03d12412a189102d259812fb3b26d97f441c269bfa63`) |
| **Sequential Aqua Pipeline** | **`46`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 46`) adding Stage 44 `SCIM.app`, Stage 45 `TCIM.app`, Stage 46 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`108/108`** verified CLIs (`RC=0`), adding `#103..#108`: `fs_link_flock_pipe_p69`, `sysctl_kern_p69`, `uuencode_uudecode_vis_unvis_p69`, `csplit_look_getopt_mkfifo_p69`, `cjk_inputmethod_dlopen_p69`, `phase69_v68_lt400_tahoe_108cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file and `scripts/**/*.py` module |
| **Externalized Host Test Suite** | **`2,016/2,016`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXIX Stages (`44–46`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 44 | `SCIM.app` | Simplified Chinese Input Method under `/System/Library/Input Methods` (`WindowServer` / `gui/0`) |
| 45 | `TCIM.app` | Traditional Chinese Input Method under `/System/Library/Input Methods` (`WindowServer` / `gui/0`) |
| 46 | `Terminal.app` | `/bin/zsh 5.9` executing `108/108` Darwin 25 CLIs + dual-head VirtIO-GPU parity gate |

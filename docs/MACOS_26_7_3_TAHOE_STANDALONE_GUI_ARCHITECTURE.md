# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXVI `M326 → M330`, `v65.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXVI (`M326 → M330`, `v65.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXVI (`v65.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXVI (`M326 → M330`, `v65.0.0` GA — 65th Major Release & Universal `< 400`-Line Modularity Gate)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `8,981,080` B (`SHA-256 ae8858da5f0fb6d60254fdd27b1703cabeef1ac349d7334d27ab52fe7e3613df`) |
| **Sequential Aqua Pipeline** | **`40`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 40`, `3383.89s`, `4,098` dirty flushes, `16,328,591,344` B saved) adding Stage 38 `KeyboardAccessAgent.app`, Stage 39 `BackgroundTaskManagementAgent.app`, Stage 40 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`90/90`** verified CLIs (`RC=0`), adding `#85..#90`: `rlimit_rusage_prio_p66`, `sysctl_vm_swap_loadavg_p66`, `cut_tr_wc_pipeline_p66`, `cmp_uniq_tee_head_tail_p66`, `cfnetwork_scnetwork_framework_p66`, `phase66_v65_lt400_tahoe_90cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file (`1,755` non-`userspace` + `253` `userspace/`) and `70` `scripts/**/*.py` modules |
| **Externalized Host Test Suite** | **`1,919`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXVI Stages (`38–40`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 38 | `KeyboardAccessAgent.app` | `com.apple.KeyboardAccessAgent` (`37,696` B `x86_64`), mode `18`, `AppKit` `dlopen` + `atexit` loop, `100.0%` dual-head parity |
| 39 | `BackgroundTaskManagementAgent.app` | `com.apple.backgroundtaskmanagement.agent` (`225,152` B `x86_64`), mode `19`, `100.0%` dual-head parity |
| 40 | `Terminal.app` | `/bin/zsh 5.9` executing `90/90` Darwin 25 CLIs + IPv4/IPv6 HTTP `200 OK` + dual-head VirtIO-GPU parity gate |

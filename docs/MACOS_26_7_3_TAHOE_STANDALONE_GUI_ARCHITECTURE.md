# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXVII `M331 → M335`, `v66.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXVII (`M331 → M335`, `v66.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXVII (`v66.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXVII (`M331 → M335`, `v66.0.0` GA — 66th Major Release & Universal `< 400`-Line Modularity Gate)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `8,996,072` B (`SHA-256 fc9bb4e1578f2a8bc8bc6f9b1eca7cf5f3d2085467a9e11fc992b90072ef5919`) |
| **Sequential Aqua Pipeline** | **`42`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 42`) adding Stage 40 `Assistive Control.app`, Stage 41 `VoiceOver.app`, Stage 42 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`96/96`** verified CLIs (`RC=0`), adding `#91..#96`: `timer_cred_pgrp_p67`, `sysctl_kern_p67`, `sort_comm_paste_join_p67`, `fold_nl_rev_split_p67`, `screenreader_ax_dlopen_p67`, `phase67_v66_lt400_tahoe_96cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file and `scripts/**/*.py` module |
| **Externalized Host Test Suite** | **`1952`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXVII Stages (`40–42`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 40 | `Assistive Control.app` | `com.apple.inputmethod.AssistiveControl`, mode `20`, `LSBackgroundOnly`, non-whiteout |
| 41 | `VoiceOver.app` | `com.apple.VoiceOver`, mode `21`, `RXNUOVL1` whiteout unmasked via `/bin/mkdir -p`, `AppKit` `dlopen` + `atexit` loop |
| 42 | `Terminal.app` | `/bin/zsh 5.9` executing `96/96` Darwin 25 CLIs + dual-head VirtIO-GPU parity gate |

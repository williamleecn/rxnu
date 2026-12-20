# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXXII `M356 → M360`, `v71.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXXII (`M356 → M360`, `v71.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXXII (`v71.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXXII (`M356 → M360`, `v71.0.0` GA — 71st Major Release)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `9,028,624` B (`SHA-256 87f5a3c3d24d0b02b7e04d3bdcc126635e8768242257e2579e6752d24213d8d3`) |
| **Sequential Aqua Pipeline** | **`52`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 52`) adding Stage 50 `InstallAssistant`, Stage 51 `InstallAssistant_springboard`, Stage 52 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`126/126`** verified CLIs (`RC=0`), adding `#121..#126`: `sync_sig_p72`, `sysctl_kern_p72`, `core_posix_bin_p72`, `link_unlink_text_p72`, `hash_fs_diag_p72`, `phase72_v71_52stage_126cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file and `scripts/**/*.py` module |
| **Externalized Host Test Suite** | **`2,113/2,113`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXXII Stages (`50–52`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 50 | `InstallAssistant` | `50,096` B, mode `30`, `/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant`, `atexit_fallback`, non-whiteout |
| 51 | `InstallAssistant_springboard` | `37,616` B, mode `31`, `/Install macOS Tahoe.app/Contents/MacOS/InstallAssistant_springboard`, `atexit_fallback`, non-whiteout |
| 52 | `Terminal.app` | `/bin/zsh 5.9` executing `126/126` Darwin 25 CLIs + dual-head VirtIO-GPU parity gate |

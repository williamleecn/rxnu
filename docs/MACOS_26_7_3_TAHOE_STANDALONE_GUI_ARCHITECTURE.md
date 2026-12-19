# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXVIII `M336 → M340`, `v67.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXVIII (`M336 → M340`, `v67.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXVIII (`v67.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXVIII (`M336 → M340`, `v67.0.0` GA — 67th Major Release & Historic `102/102` Darwin 25 CLI Landmark)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `9,004,920` B (`SHA-256 7a19ab458ed3a02ec5630259577af7526633b418691067877b1027be7c415baf`) |
| **Sequential Aqua Pipeline** | **`44`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 44`) adding Stage 42 `JapaneseIM-RomajiTyping.app`, Stage 43 `KoreanIM.app`, Stage 44 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`102/102`** verified CLIs (`RC=0`), adding `#97..#102` (incl. `#100` centennial CLI): `mem_fs_sock_p68`, `sysctl_kern_p68`, `expand_unexpand_fmt_pr_p68`, `col_colrm_column_lam_rs_p68`, `im_inputmethod_dlopen_p68`, `phase68_v67_lt400_tahoe_102cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file and `scripts/**/*.py` module |
| **Externalized Host Test Suite** | **`1984`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXVIII Stages (`42–44`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 42 | `JapaneseIM-RomajiTyping.app` | `com.apple.JapaneseIM.RomajiTyping`, mode `22`, direct `AppKit`, parent `/System/Library/Input Methods` unmasked via `/bin/mkdir -p` |
| 43 | `KoreanIM.app` | `com.apple.KIM-Container`, mode `23`, direct `AppKit`, parent `/System/Library/Input Methods` unmasked via `/bin/mkdir -p` |
| 44 | `Terminal.app` | `/bin/zsh 5.9` executing `102/102` Darwin 25 CLIs + dual-head VirtIO-GPU parity gate |

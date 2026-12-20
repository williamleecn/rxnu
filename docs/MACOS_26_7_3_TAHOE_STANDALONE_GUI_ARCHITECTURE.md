# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXXIII `M361 → M365`, `v72.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXXIII (`M361 → M365`, `v72.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXXIII (`v72.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXXIII (`M361 → M365`, `v72.0.0` GA — 72nd Major Release)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `9,029,176` B (`SHA-256 082a50a08ebf62302bb1e51262f957ea3733d3e963c9ae03fd1d108e2a7bc4f0`) |
| **Sequential Aqua Pipeline** | **`54`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 54`) adding Stage 52 `NetAuthSysAgent`, Stage 53 `VoiceOver`, Stage 54 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`132/132`** verified CLIs (`RC=0`), adding `#127..#132`: `sockopt_pipe_p73`, `sysctl_kern_p73`, `shells_ed_kill_stty_p73`, `session_user_log_p73`, `fs_mount_admin_p73`, `phase73_v72_54stage_132cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file and `scripts/**/*.py` module |
| **Externalized Host Test Suite** | **`2,145/2,145`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXXIII Stages (`52–54`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 52 | `NetAuthSysAgent` | `225,920` B, mode `32`, `/System/Library/CoreServices/NetAuthAgent.app/Contents/MacOS/NetAuthSysAgent`, `atexit_fallback`, non-whiteout |
| 53 | `VoiceOver` | `40,768` B, mode `33`, `/System/Library/CoreServices/VoiceOver.app/Contents/MacOS/VoiceOver`, `atexit_fallback`, RXNUOVL1 whiteout-unmasked |
| 54 | `Terminal.app` | `/bin/zsh 5.9` executing `132/132` Darwin 25 CLIs + dual-head VirtIO-GPU parity gate |

# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXXI `M351 → M355`, `v70.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXXI (`M351 → M355`, `v70.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXXI (`v70.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXXI (`M351 → M355`, `v70.0.0` GA — Historic 70th Major Septuagesimal Release)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `9,024,144` B (`SHA-256 6a9f81b014415999ab4ebf17bef8155cfe898fdead4109586fe860177bb44dd7`) |
| **Sequential Aqua Pipeline** | **`50`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 50`) adding Stage 48 `check_afp.app`, Stage 49 `Python.app`, Stage 50 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`120/120`** verified CLIs (`RC=0`), adding `#115..#120`: `time_access_p71`, `sysctl_kern_p71`, `identity_session_cli_p71`, `utility_pipeline_p71`, `net_diag_dlopen_p71`, `phase71_v70_septuagesimal_50stage_120cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file and `scripts/**/*.py` module |
| **Externalized Host Test Suite** | **`2,080/2,080`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXXI Stages (`48–50`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 48 | `check_afp.app` | `48,624` B, mode `28`, explicit `ProgramArguments` for `/System/Library/Filesystems/AppleShare/check_afp.app/Contents/MacOS/check_afp` (`CFBundleExecutable='check-afp'` mismatch), `atexit_fallback` |
| 49 | `Python.app` | `31,488` B, mode `29`, `/usr/local/clt/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app`, `AppKit` `dlopen` + `atexit` hook |
| 50 | `Terminal.app` | `/bin/zsh 5.9` executing `120/120` Darwin 25 CLIs + dual-head VirtIO-GPU parity gate |

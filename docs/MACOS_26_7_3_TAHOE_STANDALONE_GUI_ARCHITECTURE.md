# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXX `M346 → M350`, `v69.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) graphical and command-line userland directly on 4-core QEMU Q35 hardware (`41` Intel VT-d IOMMU domains) under a strict pure-Rust **Framekernel** boundary (`#![forbid(unsafe_code)]` across upper `kernel/*` and `drivers/*` crates; `100%` of hardware `unsafe` isolated to `tcb/rxnu-hal/` and `boot/`).

## 1. Phase LXX (`M346 → M350`, `v69.0.0` GA) Verification Baseline

| Architectural Dimension | Live-Verified Phase LXX (`v69.0.0` GA) Baseline |
| :-- | :-- |
| **Release & Milestone Range** | **Phase LXX (`M346 → M350`, `v69.0.0` GA — 70th Phase & 350th Milestone Platinum Release)** |
| **Target Userland** | Official unmodified **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on GPT Partition 1 `Apple_APFS` |
| **Declarative Overlay (`rootfs_26/`)** | GPT Partition 2 `RXNUOVL1` (`4,147` declarative entries, `0` kernel-hardcoded plists) |
| **`0-ctl` Slim Kernel Binary** | `9,015,304` B (`SHA-256 3653408fd9ee93f125c8fad53a6599240eba0eaa76f578348eb322efdd7f992a`) |
| **Sequential Aqua Pipeline** | **`48`-Stage** `WindowServer` (`CompositorSW`, `gui/0`) suite (`--stages 48`) adding Stage 46 `JapaneseIM-KanaTyping.app`, Stage 47 `VietnameseIM.app`, Stage 48 `Terminal.app` |
| **Darwin 25 CLI & Toolchain Matrix** | **`114/114`** verified CLIs (`RC=0`), adding `#109..#114`: `sig_poll_iov_p70`, `sysctl_kern_p70`, `tar_egrep_fgrep_whoami_p70`, `banner_ul_tabs_what_whereis_p70`, `kana_viet_im_dlopen_p70`, `phase70_m350_v69_lt400_tahoe_114cli_audit` |
| **Universal `< 400`-Line Modularity** | **`<= 399` lines (`< 400` lines)** across every Rust `.rs` file and `scripts/**/*.py` module |
| **Externalized Host Test Suite** | **`2,048/2,048`** host unit & integration tests in `tests/*.rs` (`0` inline `#[test]` blocks) |

## 2. Phase LXX Stages (`46–48`)

| Stage | Bundle / Role | Notes |
| :-- | :-- | :-- |
| 46 | `JapaneseIM-KanaTyping.app` | `com.apple.JapaneseIM.KanaTyping` (`35,664` B, `4` required dylibs), direct `AppKit`, `/System/Library/Input Methods` unmasked via `/bin/mkdir -p` |
| 47 | `VietnameseIM.app` | `com.apple.VIM-Container` (`35,648` B, `4` required dylibs), direct `AppKit`, `/System/Library/Input Methods` unmasked via `/bin/mkdir -p` |
| 48 | `Terminal.app` | `/bin/zsh 5.9` executing `114/114` Darwin 25 CLIs + dual-head VirtIO-GPU parity gate |

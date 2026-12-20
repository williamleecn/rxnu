# RXNU macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`) Standalone Aqua Desktop Architecture (Phase LXXIV `M366 → M370`, `v73.0.0` GA)

RXNU executes unmodified official Apple **macOS 26.7.3 Tahoe** (`25G342` / Darwin `25.6.0`) on 4-core QEMU Q35 (`4608M` RAM) under a pure-Rust **Framekernel** boundary.

## 1. Phase LXXIV (`M366 → M370`, `v73.0.0` GA) Baseline

| Dimension | Baseline |
| :-- | :-- |
| **Release** | Phase LXXIV (`M366 → M370`, `v73.0.0` GA — 73rd Major Release) |
| **`0-ctl` Kernel** | `9,033,976` B (`SHA-256 94de61c026bbf0c3a4912ba3feb4533c05ee8b1d90478e3c6705d4f3756dad23`) |
| **Aqua Pipeline** | **`56`-Stage** (`--stages 56`): Stage 54 `KIM_Extension`, Stage 55 `VIM_Extension`, Stage 56 `Terminal.app` |
| **Darwin 25 CLIs** | **`138/138`** (`#133..#138`): `fd_dup_cloexec_p74`, `sysctl_kern_p74`, `zgrep_bzfgrep_compressed_p74`, `sha_digest_suite_p74`, `webdav_ax_dlopen_p74`, `phase74_v73_lt400_tahoe_138cli_audit` |
| **Modularity** | `<= 399` lines (`< 400` lines) per `.rs` / `scripts/**/*.py` (`2,177/2,177` host tests) |

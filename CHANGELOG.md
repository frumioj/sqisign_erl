# Changelog

## 0.1.0 (unreleased)

First release.

- `sqisign:keypair/1`, `sign/3` and `verify/4` for the three SQIsign
  parameter sets: `p324_3` (NIST level 1), `p500_27` (level 3) and
  `p664_17` (level 5). Detached signatures; messages are iodata.
- All cryptographic work runs on dirty CPU schedulers.
- `sizes/1`, `levels/0` and `backend/0` for metadata.
- Backends: `arm64` (default on 64-bit ARM), `ref` (default elsewhere) and
  `broadwell` (x86-64 with BMI2/ADX, opt-in), selected with
  `SQISIGN_BACKEND` at build time.
- Secret keys are plain binaries.
- Documents that SQIsign signatures are malleable (not strongly
  unforgeable, per the specification), so signature bytes must not be used
  as unique identifiers.
- Differential tests against sqisign-rs, an independent pure-Rust
  implementation (test only; needs cargo, skipped without it).
- Bundles SQIsign from https://github.com/frumioj/the-sqisign at commit
  4392da5 (upstream `main`).
- Requires OTP 27 or later, CMake 3.13 or later and a C11 compiler.

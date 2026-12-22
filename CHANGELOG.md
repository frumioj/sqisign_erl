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
- Secret keys are opaque handles to C memory: locked into RAM when allowed,
  excluded from core dumps on Linux, wiped by `destroy_secret_key/1` or on
  garbage collection. `import_secret_key/2` and `export_secret_key/1`
  convert to and from the encoded key; `save_secret_key/2` and
  `load_secret_key/2` move keys between memory and files in C (mode 0600,
  no overwriting, no symbolic links). Also `public_key/1`,
  `secret_key_info/1` and `info/0`.
- Key generation and signing run on a private thread stack that is wiped
  afterwards, removing the decoded key and intermediate values the C
  library leaves on the stack. They no longer use the dirty scheduler's
  stack.
- Documents that SQIsign signatures are malleable (not strongly
  unforgeable, per the specification), so signature bytes must not be used
  as unique identifiers.
- Hedged signing: `sign/3` derives the seed SQIsign signs with from the
  secret key, the public key, the message and 32 bytes of fresh randomness
  (SHAKE256, domain `SQIsign-hedged-v1`), and verifies each signature
  before returning it (`{error, verify_failed}` otherwise). A repeating or
  failed random number generator can then no longer produce two signatures
  with one commitment and different challenges, from which the secret key
  follows (arXiv 2612.05516, Theorem F). `sign/4` takes the randomness
  from the caller (`#{randomness => <<_:256>>}`). The NIF supplies the
  library's one draw of randomness through `c_src/hedge.c`, by building
  `prng.c` with `randombytes` renamed; the vendored sources are unchanged.
  Signatures are unchanged for verifiers.
- Differential tests against sqisign-rs, an independent pure-Rust
  implementation (test only; needs cargo, skipped without it).
- Bundles SQIsign from https://github.com/frumioj/the-sqisign at commit
  4392da5 (upstream `main`).
- Requires OTP 27 or later, CMake 3.13 or later and a C11 compiler.

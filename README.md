# sqisign

Erlang binding for [SQIsign](https://sqisign.org), a post-quantum signature
scheme with very small keys and signatures. It is a NIF over the SQIsign C
library, which is vendored as a git submodule in `vendor/the-sqisign`.

**Status: phase 1 of 4.** The NIF builds and loads with all three parameter
sets, and exposes `sizes/1` and `backend/0`. Key generation, signing and
verification come in phase 2.

| Level | NIST category | Public key | Secret key | Signature |
|---|---|---|---|---|
| `p324_3` | 1 | 83 B | 270 B | 200 B |
| `p500_27` | 3 | 129 B | 417 B | 306 B |
| `p664_17` | 5 | 169 B | 549 B | 406 B |

## Requirements

- Erlang/OTP and rebar3
- CMake 3.13 or later
- A C11 compiler

## Build

```sh
git clone --recurse-submodules <this repo>   # or: git submodule update --init
rebar3 compile
rebar3 eunit
```

`rebar3 compile` runs `make -C c_src`, which configures and builds the NIF with
CMake and copies it to `priv/sqisign_nif.so`.

### Backend

The SQIsign finite-field arithmetic has several implementations. Choose one
with `SQISIGN_BACKEND`:

| Backend | Default on | Notes |
|---|---|---|
| `arm64` | 64-bit ARM (Apple Silicon, aarch64 Linux) | |
| `ref` | everything else | portable C |
| `broadwell` | never | x86-64 assembly; needs BMI2 and ADX, so the built NIF only runs on CPUs that have them |

```sh
SQISIGN_BACKEND=ref rebar3 compile
```

`sqisign:backend()` reports which one is loaded.

## How the build links three parameter sets into one NIF

Each parameter set is a separate build of the C library. Two things in
`c_src/CMakeLists.txt` make it safe to link all three together:

- `SQISIGN_NAMESPACE_GENERIC_AS_VARIANT=1` gives every symbol a per-level
  prefix. Without it, all three levels define the same `sqisign_gen_*`
  big-integer symbols, whose sizes differ by level, and the linker silently
  uses one level's copy for all of them.
- The library's `common` code is built once for all levels, so its PRNG and
  memory helpers (`prng.c`, `mem.c`) are rebuilt once per level here.

`c_src/check_symbols.sh` runs after every build and fails it if any symbol is
defined in more than one linked library, or if the NIF has unresolved SQIsign
symbols (which macOS would otherwise only report when the NIF is loaded). The
NIF exports only `nif_init`.

## License

Apache-2.0; see [LICENSE](LICENSE). The NIF statically includes SQIsign
(Apache-2.0) and small third-party components (MIT, public domain); their
notices are in [NOTICE](NOTICE) and must ship with any binary distribution.

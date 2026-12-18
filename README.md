# sqisign

Erlang binding for [SQIsign](https://sqisign.org), a post-quantum signature
scheme with very small keys and signatures. It is a NIF over the SQIsign C
library, which is vendored as a git submodule in `vendor/the-sqisign`.

**Status: phase 3 of 4.** Key generation, signing and verification work for
all three parameter sets, with a full test suite. Packaging and docs come in
phase 4.

```erlang
{ok, Pk, Sk} = sqisign:keypair(p324_3),
{ok, Sig} = sqisign:sign(p324_3, <<"message">>, Sk),
true = sqisign:verify(p324_3, <<"message">>, Sig, Pk).
```

- Signatures are detached. Messages can be any iodata.
- `keypair/1`, `sign/3` and `verify/4` run on dirty CPU schedulers, so they
  never block normal schedulers.
- Invalid arguments (unknown level, non-iodata message, wrong-size secret key)
  raise `badarg`. `verify/4` returns `false` for a signature or public key of
  the wrong size, since those usually come from untrusted input.
- Secret keys are plain binaries. The VM may copy them and does not wipe them.

| Level | NIST category | Public key | Secret key | Signature |
|---|---|---|---|---|
| `p324_3` | 1 | 83 B | 270 B | 200 B |
| `p500_27` | 3 | 129 B | 417 B | 306 B |
| `p664_17` | 5 | 169 B | 549 B | 406 B |

### Performance

Median of 20 calls from Erlang, Apple M4, `arm64` backend (`scripts/bench.escript`):

| Level | keypair | sign | verify |
|---|---|---|---|
| `p324_3` | 5 ms | 15 ms | 1.8 ms |
| `p500_27` | 15 ms | 55 ms | 4.3 ms |
| `p664_17` | 34 ms | 103 ms | 10 ms |

These match the C library's own timings; the binding adds no measurable
overhead. Keygen and signing times vary by up to ~2x between calls, because
both use randomized search loops; verification time is steady.

Peak C stack use is about 190 KiB (p664_17 signing), within the default
dirty CPU scheduler stack of 320 KiB. Don't lower `+sssdcpu` below that.

## Tests

`rebar3 eunit` runs the whole suite (about 20 seconds):

| Module | Covers |
|---|---|
| `sqisign_tests` | sizes, levels, backend |
| `sqisign_sign_tests` | round trips at every level, tampering, wrong sizes, iodata, cross-level, `badarg` |
| `sqisign_kat_tests` | all 300 NIST KAT vectors verify; KAT secret keys sign verifiably; altered vectors are rejected |
| `sqisign_concurrency_tests` | many processes across levels and on one shared key; no `long_schedule` events on normal schedulers |
| `sqisign_fuzz_tests` | random and malformed signatures and keys, every byte of a valid signature and key replaced, edge encodings, random lengths |

The fuzz tests are seeded and print their seed. Reproduce a run with
`SQISIGN_FUZZ_SEED=<seed>`, and scale it with `SQISIGN_FUZZ_ITERS` (default 100):

```sh
SQISIGN_FUZZ_SEED=42 SQISIGN_FUZZ_ITERS=2000 rebar3 eunit --module=sqisign_fuzz_tests
```

Benchmarks: `rebar3 compile && scripts/bench.escript [Iterations]`.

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

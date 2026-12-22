# sqisign

Erlang binding for [SQIsign](https://sqisign.org), a post-quantum signature
scheme with very small keys and signatures. It is a NIF over the SQIsign C
library, which is bundled in `vendor/the-sqisign`.

```erlang
{ok, Pk, Sk} = sqisign:keypair(p324_3),
{ok, Sig} = sqisign:sign(p324_3, <<"message">>, Sk),
true = sqisign:verify(p324_3, <<"message">>, Sig, Pk).
```

| Level | NIST category | Public key | Secret key | Signature |
|---|---|---|---|---|
| `p324_3` | 1 | 83 B | 270 B | 200 B |
| `p500_27` | 3 | 129 B | 417 B | 306 B |
| `p664_17` | 5 | 169 B | 549 B | 406 B |

SQIsign is a candidate in NIST's additional post-quantum signatures process,
not a finalized standard; its encodings may change between versions. This
release bundles the round-3 implementation (see [CHANGELOG](CHANGELOG.md)).

## API

- `keypair(Level) -> {ok, PublicKey, SecretKey} | {error, keygen_failed}`
- `sign(Level, Message, SecretKey) -> {ok, Signature} | {error, sign_failed | destroyed}`
- `verify(Level, Message, Signature, PublicKey) -> boolean()`
- Secret keys (handles, see below): `import_secret_key/2`,
  `export_secret_key/1`, `save_secret_key/2`, `load_secret_key/2`,
  `public_key/1`, `secret_key_info/1`, `destroy_secret_key/1`
- `sizes(Level)`, `levels()`, `backend()`, `info()` for metadata

Behaviour:

- Signatures are detached. Messages can be any iodata.
- `keypair/1`, `sign/3` and `verify/4` run on dirty CPU schedulers and never
  block normal schedulers.
- Signing is randomized and hedged: the same message signed twice gives two
  different, equally valid signatures. The seed SQIsign signs with is
  derived from the secret key, the message and fresh randomness, so a
  repeating random number generator cannot leak the key, and each signature
  is verified before it is returned. `sign/4` takes the randomness from the
  caller, for deterministic signing in tests. See "Hedged signing" in the
  module documentation.
- Invalid arguments (unknown level, non-iodata message, anything but a
  secret key handle of the given level) raise `badarg`. `verify/4` returns `false` for a signature or public key of
  the wrong size, since those usually come from untrusted input.
- `{error, keygen_failed | sign_failed}` only happens if the library fails,
  which in practice means the OS random number generator failed.
  `{error, verify_failed}` means a signature failed its own check, which
  points to a fault while signing.
- Signatures are not unique; see below.
- Secret keys are handles to locked, wiped C memory, not binaries; see below.

### Signatures are not unique

SQIsign is existentially unforgeable (EUF-CMA) but not strongly unforgeable:
given a valid signature, anyone can make a different valid signature on the
same message under the same key, without the secret key. The specification
says so explicitly ([SQIsign v3.0](https://sqisign.org/spec/sqisign-20260901.pdf),
section 8.4.2); it is a property of the scheme, not of this binding.

A signature proves that the key holder signed the message, but its bytes do
not identify the signing event. Do not use signature bytes as a unique ID, a
deduplication or replay-protection key, or a transaction hash; use the public
key and message (or a nonce inside the message) instead.

### Secret keys

A secret key is an opaque handle. Its bytes stay in C memory:

- in their own page, locked into RAM when the system allows it (never
  swapped) and, on Linux, left out of core dumps;
- wiped by `destroy_secret_key/1`, or when the last reference to the handle
  is garbage collected;
- never in the VM unless you call `import_secret_key/2` or
  `export_secret_key/1`.

The handle prints as a reference, so keys cannot leak through logs, crash
dumps or stack traces. Sending it to another process copies only the
reference, and any number of processes can sign with it at once. It is
valid only on the node that created it.

Keygen and signing run the C library on a private 1 MiB thread stack that
is wiped afterwards, because the library leaves the decoded key and its
intermediate values on the stack. This costs about 0.3 ms per call.

Generate a key and keep it in a file (written and read in C; the file is
created with mode `0600` and never overwritten, and symbolic links are
refused):

```erlang
{ok, Pk, Sk} = sqisign:keypair(p664_17),
ok = sqisign:save_secret_key(Sk, "/etc/myapp/signing.key").

%% At startup:
{ok, Sk} = sqisign:load_secret_key(p664_17, "/etc/myapp/signing.key").
```

Or use keys kept elsewhere, such as a secrets manager:

```erlang
{ok, Sk} = sqisign:import_secret_key(p664_17, BytesFromVault),
%% ... and to store a new key:
{ok, Bytes} = sqisign:export_secret_key(Sk).
```

The encoding is SQIsign's own (the NIST API's), the same as the KAT files.

Not covered: the binaries passed to `import_secret_key/2` and returned by
`export_secret_key/1` are ordinary binaries the VM may copy and never wipes,
so drop them quickly; key files are not encrypted, and the OS file cache
holds them; CPU registers and caches are not cleared. If the locked-memory
limit (`ulimit -l`, often 64 KiB in containers) is too low, memory is used
unlocked: `sqisign:secret_key_info/1` shows whether a key is locked, and
`sqisign:info/0` counts failures.

Full documentation is generated with `rebar3 ex_doc`.

### Example

A complete program, as an escript. Save it as `example.escript` in any
directory, build the library once, and point `ERL_LIBS` at the build:

```sh
(cd /path/to/sqisign_erl && rebar3 compile)
ERL_LIBS=/path/to/sqisign_erl/_build/default/lib escript example.escript
```

```erlang
#!/usr/bin/env escript
main(_) ->
    Level = p324_3,

    %% Generate a key pair. Pk is a binary; Sk is an opaque handle.
    {ok, Pk, Sk} = sqisign:keypair(Level),

    %% Sign and verify a message.
    Msg = <<"hello, post-quantum world">>,
    {ok, Sig} = sqisign:sign(Level, Msg, Sk),
    true  = sqisign:verify(Level, Msg, Sig, Pk),
    false = sqisign:verify(Level, <<"tampered">>, Sig, Pk),
    io:format("signature: ~b bytes, verified~n", [byte_size(Sig)]),

    %% Store the key (mode 0600, never overwrites) and load it back.
    Path = "/tmp/example_" ++ os:getpid() ++ ".key",
    ok = sqisign:save_secret_key(Sk, Path),
    {ok, Sk2} = sqisign:load_secret_key(Level, Path),
    {ok, Sig2} = sqisign:sign(Level, Msg, Sk2),
    true = sqisign:verify(Level, Msg, Sig2, Pk),
    ok = file:delete(Path),

    %% Wipe the keys now rather than waiting for garbage collection.
    ok = sqisign:destroy_secret_key(Sk),
    ok = sqisign:destroy_secret_key(Sk2),
    {error, destroyed} = sqisign:sign(Level, Msg, Sk),
    io:format("ok~n").
```

### Elixir

The package works from Elixir as an ordinary dependency; call the Erlang
module directly:

```elixir
{:ok, pk, sk} = :sqisign.keypair(:p324_3)
{:ok, sig} = :sqisign.sign(:p324_3, "message", sk)
true = :sqisign.verify(:p324_3, "message", sig, pk)
{:ok, sk} = :sqisign.load_secret_key(:p324_3, "/etc/myapp/signing.key")
```

## Requirements

- Erlang/OTP 27 or later
- CMake 3.13 or later, a C11 compiler, `make` and `nm`
- Linux or macOS, on x86-64 or 64-bit ARM

The NIF is compiled when the package is compiled, so these are needed on the
build machine (as with any NIF built from source).

## Installation

From Hex, in `rebar.config`:

```erlang
{deps, [sqisign]}.
```

or in `mix.exs`:

```elixir
{:sqisign, "~> 0.1"}
```

From git, clone with submodules:

```sh
git clone --recurse-submodules https://github.com/frumioj/sqisign_erl.git
cd sqisign_erl
rebar3 compile
```

## Build options

Set these as environment variables when compiling (they are read by
`c_src/Makefile`, which rebar3 runs before compiling the Erlang code).

### Backend

`SQISIGN_BACKEND` selects the finite-field arithmetic:

| Backend | Default on | Notes |
|---|---|---|
| `arm64` | 64-bit ARM (Apple Silicon, aarch64 Linux) | assembly |
| `ref` | everything else | portable C |
| `broadwell` | never | x86-64 assembly; needs BMI2 and ADX, so a NIF built with it only runs on CPUs that have them (Intel Broadwell and later, AMD Zen and later) |

```sh
SQISIGN_BACKEND=broadwell rebar3 compile
```

`sqisign:backend()` reports which one is loaded. Each backend builds in its
own directory, so switching is cheap.

### Other variables

| Variable | Default | Purpose |
|---|---|---|
| `CMAKE` | `cmake` | CMake executable |
| `NM` | `nm` | `nm` used by the link checks |
| `ERTS_INCLUDE_DIR` | from `erl` | directory containing `erl_nif.h` |
| `SANITIZE` | (empty) | `address` builds with AddressSanitizer; for development only, see Tests |

## Stack size

SQIsign uses a lot of stack. Key generation and signing need the most (up
to about 230 KiB, level 5 signing); they run on the NIF's own 1 MiB thread
stacks, so they are not limited by the VM's settings. Verification runs on
the dirty CPU scheduler's stack: all levels together need about 160 KiB
there, half the default (`+sssdcpu 40`, 320 KiB on 64-bit systems).

**Do not lower `+sssdcpu` below 30 (240 KiB).** A stack overflow crashes the
whole VM.

## Performance

Median of 20 calls from Erlang, Apple M4, `arm64` backend
(`scripts/bench.escript`):

| Level | keypair | sign | verify |
|---|---|---|---|
| `p324_3` | 5 ms | 15 ms | 1.8 ms |
| `p500_27` | 15 ms | 55 ms | 4.3 ms |
| `p664_17` | 34 ms | 103 ms | 10 ms |

These match the C library's own timings. The binding adds about 0.3 ms to
keygen and signing for the wiped private stack (measured separately), and
nothing measurable to verification. Linux on the same hardware gives the same numbers. Keygen and
signing times vary by up to ~2x between calls, because both use randomized
search loops; verification time is steady. Calls run in parallel across
dirty CPU schedulers.

## Tests

`rebar3 eunit` runs the whole suite (about 20 seconds, or about a minute
with the differential tests):

| Module | Covers |
|---|---|
| `sqisign_tests` | sizes, levels, backend |
| `sqisign_sign_tests` | round trips at every level, tampering, wrong sizes, iodata, cross-level, `badarg` |
| `sqisign_key_tests` | secret key handles: reveal nothing, shared between processes, destroyed (also during signing), garbage collected, import/export; key files: mode, no overwrite, symbolic links, FIFOs, sizes, file names |
| `sqisign_hedged_tests` | `sign/4`: deterministic in key, message and randomness; equal randomness still separates messages; fresh randomness differs; option errors; known answers on the NIST KAT keys |
| `sqisign_kat_tests` | all 300 NIST KAT vectors verify; imported KAT secret keys sign verifiably; altered vectors are rejected |
| `sqisign_concurrency_tests` | many processes across levels and on one shared key; no `long_schedule` events on normal schedulers |
| `sqisign_differential_tests` | against [sqisign-rs](https://github.com/anchorageoss/sqisign-rs), an independent pure-Rust implementation: keys and signatures interoperate both ways, hedged signatures are byte-identical for the same randomness (the oracle derives the seed independently), and both verifiers agree on valid and mutated signatures, keys and messages |
| `sqisign_fuzz_tests` | random and malformed signatures and keys, every byte of a valid signature and key replaced, edge encodings, random lengths; the known malleable signature bits (see below) |

The KAT tests read the vectors from `vendor/the-sqisign/KAT`, so they need a
git checkout (the Hex package leaves the vectors out).

A replaced signature byte must make verification fail unless the change is
confined to a few high bits of the response matrix entries. Verification
does not constrain those bits, so changing them can leave the signature
valid; that is one instance of the malleability described above, and
`known_malleability_test_` checks it. If that test fails after updating the
SQIsign sources, the signature layout in the test needs updating.

The fuzz tests are seeded and print their seed. Keys come from the OS random
number generator, so a failure also prints the signature and public key. Repeat a run's
mutations with `SQISIGN_FUZZ_SEED=<seed>`, and scale it with `SQISIGN_FUZZ_ITERS` (default 100):

```sh
SQISIGN_FUZZ_SEED=42 SQISIGN_FUZZ_ITERS=2000 rebar3 eunit --module=sqisign_fuzz_tests
```

### Differential tests

`sqisign_differential_tests` drives sqisign-rs through a small Rust helper
(`test/sqisign_rs_oracle`, pinned to a sqisign-rs commit). The tests build
it with cargo on first use, into `_build/sqisign_rs_oracle`; the first
build fetches crates and takes about a minute. They are skipped if `cargo`
is not on the `PATH`, or with `SQISIGN_DIFFERENTIAL=skip`;
`SQISIGN_DIFFERENTIAL=require` makes a missing or failing oracle a test
failure, as in CI. They use the fuzz tests' `SQISIGN_FUZZ_SEED` and
`SQISIGN_FUZZ_ITERS`.

Verdicts are compared, not assumed, so the two implementations must also
agree on the malleable signature bits.

### AddressSanitizer (Linux)

```sh
rebar3 compile    # once without ASan, to fetch plugins
SANITIZE=address ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
  LD_PRELOAD="$(gcc -print-file-name=libasan.so)" rebar3 eunit
```

The Makefile keeps `LD_PRELOAD` away from CMake and the compiler, and the
tests keep it away from cargo. An ASan build makes the private stacks 64 MiB,
since ASan pads every stack frame. The whole suite passes under ASan.

### CI

`.github/workflows/ci.yml` runs the suite, differential tests included, on
Linux x86-64 (OTP 27, 28 and 29, `ref` and `broadwell`), Linux arm64 and macOS
arm64. It also runs the suite under ASan (without the differential tests),
and builds the Hex package and compiles it from a clean directory.

## How the build links three parameter sets into one NIF

Each parameter set is a separate build of the C library. Linking all three
into one module needs some care, because static libraries let clashing
symbols link silently:

- `SQISIGN_NAMESPACE_GENERIC_AS_VARIANT=1` gives every symbol a per-level
  prefix. Without it, all three levels define the same `sqisign_gen_*`
  big-integer symbols, whose sizes differ by level, and the linker silently
  uses one level's copy for all of them.
- The library's `common` code is built once for all levels, so its PRNG and
  memory helpers (`prng.c`, `mem.c`) are compiled once per level here and
  linked as objects.
- SQIsign builds with link-time optimization, so the NIF is linked with LTO
  too (GCC's LTO objects only resolve in an LTO link).

`c_src/check_symbols.sh` runs after every build and fails it if any symbol is
defined in more than one linked library, or if the NIF has unresolved SQIsign
symbols (shared objects may link with undefined symbols, which would then
only fail when the NIF is loaded). The NIF exports only `nif_init`.

## License

Apache-2.0; see [LICENSE](LICENSE). The NIF statically includes SQIsign
(Apache-2.0) and small third-party components (MIT, public domain); their
notices are in [NOTICE](NOTICE) and must ship with any binary distribution.

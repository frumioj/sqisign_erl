-module(sqisign).
-moduledoc """
Erlang binding for [SQIsign](https://sqisign.org), a post-quantum signature
scheme with very small keys and signatures.

```erlang
{ok, Pk, Sk} = sqisign:keypair(p324_3),
{ok, Sig} = sqisign:sign(p324_3, <<"message">>, Sk),
true = sqisign:verify(p324_3, <<"message">>, Sig, Pk).
```

## Parameter sets

Each parameter set (`t:level/0`) is named after its field prime:

| Level | NIST category | Public key | Secret key | Signature |
|---|---|---|---|---|
| `p324_3` | 1 | 83 bytes | 270 bytes | 200 bytes |
| `p500_27` | 3 | 129 bytes | 417 bytes | 306 bytes |
| `p664_17` | 5 | 169 bytes | 549 bytes | 406 bytes |

Keys and signatures are only valid with the level that produced them.

## Behaviour

- Signatures are detached: `sign/3` returns only the signature, and
  `verify/4` takes the message and signature separately. Messages can be any
  iodata.
- `keypair/1`, `sign/3` and `verify/4` run on dirty CPU schedulers and never
  block normal schedulers. They take from about 2 ms (level 1 verify) to
  about 100 ms (level 5 sign). Keygen and signing time varies by up to ~2x
  between calls.
- Signing is randomized and hedged: signing the same message twice gives
  two different, equally valid signatures, and each signature is checked
  before it is returned. See [Hedged signing](#module-hedged-signing).
- Invalid arguments raise `badarg`. `verify/4` instead returns `false` for a
  signature or public key of the wrong size, since those usually come from
  untrusted input.

## Signatures are not unique

SQIsign is existentially unforgeable (EUF-CMA) but not strongly unforgeable:
given a valid signature, anyone can make a different valid signature on the
same message under the same key, without the secret key. The specification
says so explicitly (SQIsign v3.0, section 8.4.2); this is a property of the
scheme, not of this binding. Signing is also randomized.

So a signature proves that the key holder signed the message, but its bytes
do not identify the signing event. Do not use signature bytes as a unique
ID, a deduplication or replay-protection key, or a transaction hash; use the
public key and message (or a nonce inside the message) instead.

## Hedged signing

Every random choice in a SQIsign signature comes from one 48-byte seed.
If two signatures ever shared that seed's commitment but had different
challenges, anyone holding both could compute the secret key, classically
and in polynomial time in about half of the cases (arXiv 2612.05516,
Theorem F). With seeds drawn straight from the system generator, a
generator that repeats (a restored VM snapshot, a cloned process, an
entropy failure) would cause exactly that.

So the seed is derived instead:

```
SHAKE256("SQIsign-hedged-v1" || u16be(len SK) || SK || u16be(len PK) || PK
         || u64be(len Msg) || Msg || Rnd)       first 48 bytes
```

with `SK` the encoded secret key, `PK` its public key and `Rnd` 32 bytes of
fresh system randomness. A repeated seed then needs a repeated message,
which gives the same challenge and the identical signature. The secret key
makes the seed unpredictable however bad `Rnd` is, and fresh `Rnd` means a
fault attack that replays a signing also needs the generator to repeat.
The signature is verified before it is returned, so a fault within one
signing gives `{error, verify_failed}`, not a signature.

The signatures are ordinary SQIsign signatures: verifiers see no
difference. sqisign-rs uses the same derivation
(`SigningKey::sign_hedged_with_randomness`), and the differential tests
check that the two produce identical signatures for the same `Rnd`.
`sign/4` takes `Rnd` from the caller, for deterministic signing in tests.

## Secret keys

A secret key is an opaque handle (`t:secret_key/0`) to key bytes held in C
memory, not a binary. The key bytes:

- live in their own memory page, locked into RAM when the system allows it
  (so never swapped) and, on Linux, left out of core dumps;
- are wiped by `destroy_secret_key/1`, or when the last reference to the
  handle is garbage collected;
- never enter the VM unless you call `import_secret_key/2` or
  `export_secret_key/1`. `save_secret_key/2` and `load_secret_key/2` move
  them between memory and a file in C.

The handle itself prints as a reference, so it cannot leak key bytes through
logs, crash dumps or stack traces. Sending it to another process copies only
the reference; the key stays where it is, and many processes can sign with
it at once. It is valid only on the node that created it.

Key generation and signing run the SQIsign library on a private thread
stack that is wiped afterwards, because the library leaves the decoded key
and its intermediate values on the stack.

Not covered: a binary passed to `import_secret_key/2` or returned by
`export_secret_key/1` is an ordinary binary that the VM may copy and never
wipes; the operating system's file cache holds key files; CPU registers and
caches are not cleared. If the system's locked-memory limit
(`RLIMIT_MEMLOCK`, often 64 KiB in containers) is too low, memory is used
unlocked; `secret_key_info/1` and `info/0` report this.
""".

-export([levels/0, sizes/1, backend/0, info/0]).
-export([keypair/1, sign/3, sign/4, verify/4]).
-export([import_secret_key/2, export_secret_key/1, public_key/1, secret_key_info/1,
         destroy_secret_key/1, save_secret_key/2, load_secret_key/2]).

-on_load(init/0).

-doc "A SQIsign parameter set: `p324_3` (NIST level 1), `p500_27` (level 3) or `p664_17` (level 5).".
-type level() :: p324_3 | p500_27 | p664_17.
-doc "Encoded sizes, in bytes, of a parameter set's keys and signatures.".
-type sizes() :: #{public_key := pos_integer(),
                   secret_key := pos_integer(),
                   signature := pos_integer()}.
-doc "The finite-field arithmetic implementation the NIF was built with.".
-type backend() :: ref | arm64 | broadwell.
-doc "An encoded public key; see `sizes/1` for its length.".
-type public_key() :: binary().
-doc """
A handle to a secret key held in locked, wiped C memory. See
[Secret keys](#module-secret-keys). Its encoding (`export_secret_key/1`) is
`sizes/1`'s `secret_key` bytes long and contains the public key.
""".
-opaque secret_key() :: reference().
-doc "Information about a secret key handle; see `secret_key_info/1`.".
-type secret_key_info() :: #{level := level(), memory_locked := boolean(), destroyed := boolean()}.
-doc "Library-wide counters; see `info/0`.".
-type info() :: #{live_secret_keys := non_neg_integer(),
                  mlock_failures := non_neg_integer(),
                  private_stack_bytes := pos_integer()}.
-doc "An encoded detached signature; see `sizes/1` for its length.".
-type signature() :: binary().

-export_type([level/0, sizes/0, backend/0, public_key/0, secret_key/0, signature/0,
              secret_key_info/0, info/0]).

-define(NOT_LOADED, erlang:nif_error({not_loaded, ?MODULE})).

-doc "All supported parameter sets, lowest security level first.".
-spec levels() -> [level()].
levels() ->
    [p324_3, p500_27, p664_17].

-doc """
Encoded sizes, in bytes, of keys and signatures for a parameter set.

```erlang
1> sqisign:sizes(p324_3).
#{signature => 200,public_key => 83,secret_key => 270}
```

Raises `badarg` for an unknown level.
""".
-spec sizes(level()) -> sizes().
sizes(_Level) ->
    ?NOT_LOADED.

-doc """
The arithmetic backend the NIF was built with.

`arm64` and `broadwell` are assembly implementations for 64-bit ARM and for
x86-64 CPUs with BMI2 and ADX; `ref` is portable C. The backend is chosen at
build time; see the README.
""".
-spec backend() -> backend().
backend() ->
    ?NOT_LOADED.

-doc """
Library-wide counters, mainly for monitoring and tests.

- `live_secret_keys`: secret key handles not yet garbage collected
  (destroyed ones included until then).
- `mlock_failures`: how many times memory for a key or a private stack could
  not be locked into RAM, usually because of the locked-memory limit
  (`ulimit -l`). It was used unlocked.
- `private_stack_bytes`: size of the private stack that key generation and
  signing run on.
""".
-spec info() -> info().
info() ->
    ?NOT_LOADED.

-doc """
Generate a key pair.

The secret key is created in locked memory and returned as a handle; its
bytes never enter the VM.

Returns `{error, keygen_failed}` only if the operating system's random number
generator fails. Raises `badarg` for an unknown level.
""".
-spec keypair(level()) -> {ok, public_key(), secret_key()} | {error, keygen_failed}.
keypair(_Level) ->
    ?NOT_LOADED.

-doc """
Sign a message, returning a detached signature.

The signature is hedged and checked before it is returned; see
[Hedged signing](#module-hedged-signing). Same as `sign/4` with no options.

`Level` must be the secret key's level: it states the level the caller
expects, so a key of another level is an error rather than a signature at an
unexpected level.

Returns:

- `{error, destroyed}` if the key was destroyed (a signature already in
  progress when the key is destroyed completes);
- `{error, verify_failed}` if the signature made did not verify, which
  points to a fault (hardware, or an attack) while signing;
- `{error, sign_failed}` if the library fails internally, which in practice
  means the operating system's random number generator failed.

Raises `badarg` for an unknown level, a message that is not iodata, a
`SecretKey` that is not a secret key handle, or a key of another level.
""".
-spec sign(level(), Message :: iodata(), secret_key()) ->
          {ok, signature()} | {error, sign_failed | verify_failed | destroyed}.
sign(Level, Message, SecretKey) ->
    sign_nif(Level, Message, SecretKey, <<>>).

-doc """
Sign a message, with options.

- `randomness`: the 32 bytes `Rnd` of the hedged seed (see
  [Hedged signing](#module-hedged-signing)) instead of fresh system
  randomness. The signature is then a function of the key, the message and
  `Rnd`. Any value is safe, a fixed one included, since the seed also
  depends on the secret key; with a fixed value signing is deterministic,
  which is meant for tests and known answers. Fresh randomness is the
  default because it also resists fault attacks.

Returns as `sign/3`. Raises `badarg` as `sign/3` does, and for unknown
options or `randomness` that is not a 32-byte binary.
""".
-spec sign(level(), Message :: iodata(), secret_key(), #{randomness => <<_:256>>}) ->
          {ok, signature()} | {error, sign_failed | verify_failed | destroyed}.
sign(Level, Message, SecretKey, Opts) when is_map(Opts) ->
    case maps:keys(Opts) -- [randomness] of
        [] -> ok;
        _ -> error(badarg)
    end,
    case Opts of
        #{randomness := <<Rnd:32/binary>>} -> sign_nif(Level, Message, SecretKey, Rnd);
        #{randomness := _} -> error(badarg);
        #{} -> sign_nif(Level, Message, SecretKey, <<>>)
    end;
sign(_Level, _Message, _SecretKey, _Opts) ->
    error(badarg).

-doc """
Check a detached signature.

Returns `true` only if `Signature` is a valid signature of `Message` (as its
flattened bytes, if iodata) under `PublicKey`. Returns `false` for anything
else, including a signature or public key of the wrong size, a malformed
public key, or a signature from a different level.

Raises `badarg` only for an unknown level or arguments of the wrong type.
""".
-spec verify(level(), Message :: iodata(), Signature :: signature(), PublicKey :: public_key()) -> boolean().
verify(_Level, _Message, _Signature, _PublicKey) ->
    ?NOT_LOADED.

-doc """
Make a secret key handle from an encoded secret key.

Use this for keys stored outside this library: a secrets manager, a
database, test vectors. The encoding is SQIsign's (the NIST API's), as
returned by `export_secret_key/1`.

`Bytes` itself is an ordinary binary that this library cannot wipe; drop
every reference to it as soon as possible. `load_secret_key/2` avoids it for
keys in files.

Raises `badarg` for an unknown level or a binary that is not exactly the
level's `secret_key` size (see `sizes/1`). The content is not validated: a
corrupt key produces invalid signatures.
""".
-spec import_secret_key(level(), Bytes :: binary()) -> {ok, secret_key()}.
import_secret_key(_Level, _Bytes) ->
    ?NOT_LOADED.

-doc """
The encoded secret key, as a binary.

This copies the key into the VM, where it is no longer protected: the VM may
copy the binary and never wipes it. Use it only to store a key elsewhere,
and prefer `save_secret_key/2` for files.

Returns `{error, destroyed}` if the key was destroyed. Raises `badarg` if
`SecretKey` is not a secret key handle.
""".
-spec export_secret_key(secret_key()) -> {ok, binary()} | {error, destroyed}.
export_secret_key(_SecretKey) ->
    ?NOT_LOADED.

-doc """
The public key of a secret key.

Returns `{error, destroyed}` if the key was destroyed. Raises `badarg` if
`SecretKey` is not a secret key handle.
""".
-spec public_key(secret_key()) -> {ok, public_key()} | {error, destroyed}.
public_key(_SecretKey) ->
    ?NOT_LOADED.

-doc """
A secret key's level, and whether its memory is locked into RAM and whether
it has been destroyed.

Raises `badarg` if `SecretKey` is not a secret key handle.
""".
-spec secret_key_info(secret_key()) -> secret_key_info().
secret_key_info(_SecretKey) ->
    ?NOT_LOADED.

-doc """
Wipe and free a secret key now.

Afterwards `sign/3`, `export_secret_key/1`, `public_key/1` and
`save_secret_key/2` return `{error, destroyed}` for this handle, in every
process that holds it. A signature already in progress completes. Destroying
a key twice is harmless.

Without this, a key is wiped when its handle is garbage collected, which may
be much later. Raises `badarg` if `SecretKey` is not a secret key handle.
""".
-spec destroy_secret_key(secret_key()) -> ok.
destroy_secret_key(_SecretKey) ->
    ?NOT_LOADED.

-doc """
Write a secret key to a new file.

The file is created with mode `0600` (further restricted by the umask) and
must not exist: an existing file or symbolic link at `Path` gives
`{error, eexist}`, so nothing is overwritten or followed. The key bytes go
from locked memory to the file without entering the VM. The file is not
encrypted; protect it as you would any key file.

Returns `{error, Reason}` with a POSIX error atom if the file cannot be
written, and `{error, destroyed}` if the key was destroyed. Raises `badarg`
if `SecretKey` is not a secret key handle or `Path` is not a valid file
name.
""".
-spec save_secret_key(secret_key(), Path :: file:name_all()) ->
          ok | {error, destroyed | file:posix()}.
save_secret_key(SecretKey, Path) ->
    save_secret_key_nif(SecretKey, path(Path)).

-doc """
Read a secret key from a file written by `save_secret_key/2` (or any file
holding just the encoded key).

The key bytes are read straight into locked memory without entering the VM.
A symbolic link at `Path` is refused (`{error, eloop}`), as is anything but
a regular file (`{error, not_regular_file}`) and a file of the wrong size for
`Level` (`{error, invalid_key_size}`). The file's content is not otherwise
validated.

Returns `{error, Reason}` with a POSIX error atom if the file cannot be
read. Raises `badarg` for an unknown level or if `Path` is not a valid file
name.
""".
-spec load_secret_key(level(), Path :: file:name_all()) ->
          {ok, secret_key()} | {error, invalid_key_size | not_regular_file | file:posix()}.
load_secret_key(Level, Path) ->
    load_secret_key_nif(Level, path(Path)).

sign_nif(_Level, _Message, _SecretKey, _Randomness) ->
    ?NOT_LOADED.

save_secret_key_nif(_SecretKey, _Path) ->
    ?NOT_LOADED.

load_secret_key_nif(_Level, _Path) ->
    ?NOT_LOADED.

%% A file name as the bytes the operating system expects.
path(Path) when is_binary(Path) ->
    Path;
path(Path) ->
    try unicode:characters_to_binary(filename:flatten(Path), unicode, file:native_name_encoding()) of
        Bin when is_binary(Bin) -> Bin;
        _ -> error(badarg)
    catch
        error:_ -> error(badarg)
    end.

%%--------------------------------------------------------------------
%% NIF loading
%%--------------------------------------------------------------------

-spec init() -> ok | {error, term()}.
init() ->
    erlang:load_nif(filename:join(priv_dir(), "sqisign_nif"), 0).

priv_dir() ->
    case code:priv_dir(sqisign) of
        {error, bad_name} ->
            %% Not loaded as an application (e.g. module loaded directly).
            filename:join([filename:dirname(code:which(?MODULE)), "..", "priv"]);
        Dir ->
            Dir
    end.

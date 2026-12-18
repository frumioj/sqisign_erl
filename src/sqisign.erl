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
- Signing is randomized: signing the same message twice gives two different,
  equally valid signatures.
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

## Secret keys

Secret keys are plain binaries. The VM may copy them (for example when they
are sent between processes) and never wipes those copies, and they can appear
in crash dumps and logs. Store and handle them accordingly.
""".

-export([levels/0, sizes/1, backend/0]).
-export([keypair/1, sign/3, verify/4]).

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
-doc "An encoded secret key; see `sizes/1` for its length. Contains the public key.".
-type secret_key() :: binary().
-doc "An encoded detached signature; see `sizes/1` for its length.".
-type signature() :: binary().

-export_type([level/0, sizes/0, backend/0, public_key/0, secret_key/0, signature/0]).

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
Generate a key pair.

Returns `{error, keygen_failed}` only if the operating system's random number
generator fails. Raises `badarg` for an unknown level.
""".
-spec keypair(level()) -> {ok, public_key(), secret_key()} | {error, keygen_failed}.
keypair(_Level) ->
    ?NOT_LOADED.

-doc """
Sign a message, returning a detached signature.

Returns `{error, sign_failed}` only if the library fails internally, which in
practice means the operating system's random number generator failed.

Raises `badarg` for an unknown level, a message that is not iodata, or a
secret key that is not a binary of exactly the level's `secret_key` size
(see `sizes/1`).
""".
-spec sign(level(), Message :: iodata(), secret_key()) -> {ok, signature()} | {error, sign_failed}.
sign(_Level, _Message, _SecretKey) ->
    ?NOT_LOADED.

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

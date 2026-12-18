%% @doc Erlang binding for SQIsign, a post-quantum signature scheme.
%%
%% Each parameter set is named after its field prime:
%%   p324_3  - NIST security level 1
%%   p500_27 - NIST security level 3
%%   p664_17 - NIST security level 5
%%
%% Signatures are detached: sign/3 returns only the signature, and verify/4
%% takes the message and signature separately.
%%
%% keypair/1, sign/3 and verify/4 run on dirty CPU schedulers, so they do not
%% block normal schedulers. They take milliseconds to tens of milliseconds;
%% see the README for timings.
%%
%% Secret keys are plain binaries. The VM may copy them and does not wipe
%% them; treat them accordingly.
-module(sqisign).

-export([levels/0, sizes/1, backend/0]).
-export([keypair/1, sign/3, verify/4]).

-on_load(init/0).

-type level() :: p324_3 | p500_27 | p664_17.
-type sizes() :: #{public_key := pos_integer(),
                   secret_key := pos_integer(),
                   signature := pos_integer()}.
-type backend() :: ref | arm64 | broadwell.
-type public_key() :: binary().
-type secret_key() :: binary().
-type signature() :: binary().

-export_type([level/0, sizes/0, backend/0, public_key/0, secret_key/0, signature/0]).

-define(NOT_LOADED, erlang:nif_error({not_loaded, ?MODULE})).

%% @doc All supported parameter sets, lowest security level first.
-spec levels() -> [level()].
levels() ->
    [p324_3, p500_27, p664_17].

%% @doc Encoded sizes, in bytes, of keys and signatures for a parameter set.
-spec sizes(level()) -> sizes().
sizes(_Level) ->
    ?NOT_LOADED.

%% @doc The arithmetic backend the NIF was built with.
-spec backend() -> backend().
backend() ->
    ?NOT_LOADED.

%% @doc Generate a key pair.
%%
%% Fails only if the operating system's random number generator fails.
%% Raises `badarg' for an unknown level.
-spec keypair(level()) -> {ok, public_key(), secret_key()} | {error, keygen_failed}.
keypair(_Level) ->
    ?NOT_LOADED.

%% @doc Sign a message, returning a detached signature.
%%
%% Raises `badarg' for an unknown level, a message that is not iodata, or a
%% secret key that is not a binary of exactly `secret_key' bytes for the
%% level (see sizes/1).
-spec sign(level(), Message :: iodata(), secret_key()) -> {ok, signature()} | {error, sign_failed}.
sign(_Level, _Message, _SecretKey) ->
    ?NOT_LOADED.

%% @doc Check a detached signature.
%%
%% Returns `false' for any invalid signature, including a signature or public
%% key of the wrong size, since both usually come from untrusted input.
%% Raises `badarg' only for an unknown level or arguments of the wrong type.
-spec verify(level(), Message :: iodata(), signature(), public_key()) -> boolean().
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

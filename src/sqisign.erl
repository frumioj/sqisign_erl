%% @doc Erlang binding for SQIsign, a post-quantum signature scheme.
%%
%% Each parameter set is named after its field prime:
%%   p324_3  - NIST security level 1
%%   p500_27 - NIST security level 3
%%   p664_17 - NIST security level 5
-module(sqisign).

-export([levels/0, sizes/1, backend/0]).

-on_load(init/0).

-type level() :: p324_3 | p500_27 | p664_17.
-type sizes() :: #{public_key := pos_integer(),
                   secret_key := pos_integer(),
                   signature := pos_integer()}.
-type backend() :: ref | arm64 | broadwell.

-export_type([level/0, sizes/0, backend/0]).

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

%% Differential tests against sqisign-rs, an independent pure-Rust SQIsign
%% implementation (see test/sqisign_rs_oracle).
%%
%% For every level:
%%
%% - Keys and signatures made by either implementation are accepted by the
%%   other, and each signs with the other's secret keys.
%% - Both decode a secret key to the same public key.
%% - Hedged signing (sign/4 with given randomness) gives byte-identical
%%   signatures in both implementations, for the C library's keys and the
%%   oracle's. The oracle derives the hedged seed itself (see its
%%   sign_hedged), so this checks the C derivation against an independent
%%   one.
%% - Both verifiers give the same verdict on the same inputs: valid
%%   signatures, every byte of a signature and public key replaced, random
%%   bit flips, noise, random lengths and changed messages. Neither verdict
%%   is assumed, so this also covers the signature bits that verification
%%   does not constrain (see sqisign_fuzz_tests): both must treat them alike.
%%
%% The oracle is built with cargo on first use (into _build/sqisign_rs_oracle;
%% the first build fetches crates and takes about a minute). Without cargo
%% the tests are skipped. SQISIGN_DIFFERENTIAL=require turns a missing cargo
%% or a failed build into a failure (CI sets it); SQISIGN_DIFFERENTIAL=skip
%% skips the tests. Runs are seeded like the fuzz tests (SQISIGN_FUZZ_SEED,
%% SQISIGN_FUZZ_ITERS).
-module(sqisign_differential_tests).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 600).
-define(BUILD_TIMEOUT, 900000).

differential_test_() ->
    case oracle() of
        {ok, Exe} ->
            Seed = seed(),
            Iters = iters(),
            {inparallel,
             [{atom_to_list(Level) ++ " seed=" ++ integer_to_list(Seed),
               {timeout, ?TIMEOUT, fun() -> with_oracle(Exe, fun(O) -> level(O, Level, Seed, Iters) end) end}}
              || Level <- sqisign:levels()]};
        {skip, Why} ->
            case os:getenv("SQISIGN_DIFFERENTIAL") of
                "require" -> error({differential_oracle_unavailable, Why});
                _ -> [{"skipped: " ++ Why, fun() -> ok end}]
            end
    end.

level(O, Level, Seed, Iters) ->
    _ = rand:seed(exsss, {Seed, erlang:phash2(Level), 2}),
    #{public_key := PkLen, signature := SigLen} = sqisign:sizes(Level),

    %% 1. Interoperability, both directions.
    %% Secret keys cross between the implementations as bytes: a Rust key
    %% is imported into a C handle, a C key exported for Rust.
    {RPk, RSkBytes} = rs_keypair(O, Level),
    {ok, RSk} = sqisign:import_secret_key(Level, RSkBytes),
    {ok, CPk, CSk} = sqisign:keypair(Level),
    {ok, CSkBytes} = sqisign:export_secret_key(CSk),
    ?assertEqual({ok, RPk}, rs_public_key(O, Level, RSkBytes)),
    ?assertEqual({ok, RPk}, sqisign:public_key(RSk)),
    ?assertEqual({ok, CPk}, rs_public_key(O, Level, CSkBytes)),
    Msgs = [<<>>, <<"differential">>, rand:bytes(1 + rand:uniform(4096))],
    Sigs = lists:append(
        [begin
             {ok, CSigC} = sqisign:sign(Level, M, CSk),       % C key, C signer
             {ok, CSigR} = sqisign:sign(Level, M, RSk),       % Rust key, C signer
             {ok, RSigR} = rs_sign(O, Level, RSkBytes, M),         % Rust key, Rust signer
             {ok, RSigC} = rs_sign(O, Level, CSkBytes, M),         % C key, Rust signer
             Cases = [{c_key_c_sig, CPk, CSigC}, {rs_key_c_sig, RPk, CSigR},
                      {rs_key_rs_sig, RPk, RSigR}, {c_key_rs_sig, CPk, RSigC}],
             [begin
                  ?assertEqual({Name, true, true}, {Name, c_verify(Level, M, S, P), rs_verify(O, Level, M, S, P)}),
                  {M, S, P}
              end || {Name, P, S} <- Cases]
         end || M <- Msgs]),

    %% 1b. Hedged signing: the same signature from both, for each key,
    %% message and randomness.
    Rnds = [<<0:256>>, list_to_binary(lists:seq(0, 31)), rand:bytes(32)],
    [begin
         {ok, CHedged} = sqisign:sign(Level, M, Sk, #{randomness => Rnd}),
         ?assertEqual({hedged, KeyName, M, Rnd, {ok, CHedged}},
                      {hedged, KeyName, M, Rnd, rs_sign_hedged(O, Level, SkBytes, M, Rnd)}),
         ?assert(c_verify(Level, M, CHedged, Pk))
     end || {KeyName, Sk, SkBytes, Pk} <- [{rs_key, RSk, RSkBytes, RPk}, {c_key, CSk, CSkBytes, CPk}],
            M <- Msgs, Rnd <- Rnds],

    %% 2. Same verdicts on mutated inputs, starting from a C and a Rust
    %% signature (Sigs holds four per message; these have non-empty messages).
    [{M1, S1, P1}, {M2, S2, P2}] = [lists:nth(6, Sigs), lists:nth(11, Sigs)],
    Same = fun(What, M, S, P) ->
                   C = c_verify(Level, M, S, P),
                   R = rs_verify(O, Level, M, S, P),
                   Ctx = {Level, {seed, Seed}, What, {msg, binary:encode_hex(M)},
                          {sig, binary:encode_hex(S)}, {pk, binary:encode_hex(P)}},
                   ?assertEqual({Ctx, C}, {Ctx, R})
           end,
    lists:foreach(
      fun({Tag, M, S, P}) ->
              [Same({Tag, sig_byte, I}, M, replace_byte(S, I), P) || I <- lists:seq(0, SigLen - 1)],
              [Same({Tag, pk_byte, I}, M, S, replace_byte(P, I)) || I <- lists:seq(0, PkLen - 1)],
              loop(Iters, fun(I) ->
                  Same({Tag, sig_bits, I}, M, flip_bits(S, 1 + rand:uniform(3)), P),
                  Same({Tag, noise_sig, I}, M, rand:bytes(SigLen), P),
                  Same({Tag, noise_pk, I}, M, S, rand:bytes(PkLen)),
                  Same({Tag, len_sig, I}, M, rand:bytes(rand:uniform(2 * SigLen) - 1), P),
                  Same({Tag, msg, I}, flip_bits(M, 1), S, P)
              end)
      end, [{c_sig, M1, S1, P1}, {rs_sig, M2, S2, P2}]).

%% C side.

c_verify(Level, M, S, P) -> sqisign:verify(Level, M, S, P).

%% Rust side: a port to the oracle, one request per line.

with_oracle(Exe, Fun) ->
    Port = open_port({spawn_executable, Exe},
                     [{line, 1 bsl 20}, binary, use_stdio, exit_status,
                      %% An ASan test run preloads libasan into the VM.
                      {env, [{"LD_PRELOAD", false}]}]),
    try Fun(Port) after close_port(Port) end.

%% port_close/1 raises badarg if the port has already exited.
close_port(Port) ->
    try port_close(Port) catch error:badarg -> ok end.

call(Port, Words) ->
    Line = lists:join(" ", [case W of
                                B when is_binary(B) -> ["x", binary:encode_hex(B, lowercase)];
                                _ -> W
                            end || W <- Words]),
    true = port_command(Port, [Line, "\n"]),
    receive
        {Port, {data, {eol, Reply}}} -> binary:split(Reply, <<" ">>, [global]);
        {Port, {exit_status, St}} -> error({oracle_exited, St, Words})
    after 120000 -> error({oracle_timeout, Words})
    end.

rs_level(p324_3) -> "1";
rs_level(p500_27) -> "3";
rs_level(p664_17) -> "5".

unhex(<<"x", Hex/binary>>) -> binary:decode_hex(Hex).

rs_keypair(O, Level) ->
    [<<"ok">>, Pk, Sk] = call(O, ["keypair", rs_level(Level)]),
    {unhex(Pk), unhex(Sk)}.

rs_sign(O, Level, Sk, M) ->
    case call(O, ["sign", rs_level(Level), Sk, M]) of
        [<<"ok">>, Sig] -> {ok, unhex(Sig)};
        [<<"error">> | Why] -> {error, Why}
    end.

rs_sign_hedged(O, Level, Sk, M, Rnd) ->
    case call(O, ["sign_hedged", rs_level(Level), Sk, M, Rnd]) of
        [<<"ok">>, Sig] -> {ok, unhex(Sig)};
        [<<"error">> | Why] -> {error, Why}
    end.

rs_verify(O, Level, M, S, P) ->
    case call(O, ["verify", rs_level(Level), P, M, S]) of
        [<<"true">>] -> true;
        [<<"false">>] -> false
    end.

rs_public_key(O, Level, Sk) ->
    case call(O, ["public_key", rs_level(Level), Sk]) of
        [<<"ok">>, Pk] -> {ok, unhex(Pk)};
        [<<"error">> | Why] -> {error, Why}
    end.

%% Building the oracle.

oracle() ->
    case {os:getenv("SQISIGN_DIFFERENTIAL"), os:find_executable("cargo")} of
        {"skip", _} -> {skip, "SQISIGN_DIFFERENTIAL=skip"};
        {_, false} -> {skip, "cargo not found"};
        {_, Cargo} ->
            Root = project_root(),
            Manifest = filename:join([Root, "test", "sqisign_rs_oracle", "Cargo.toml"]),
            Target = filename:join([Root, "_build", "sqisign_rs_oracle"]),
            Args = ["build", "--release", "--locked", "--quiet",
                    "--manifest-path", Manifest, "--target-dir", Target],
            case run(Cargo, Args) of
                {0, _} -> {ok, filename:join([Target, "release", "sqisign_rs_oracle"])};
                {St, Out} ->
                    io:format(user, "~ncargo build of the differential oracle failed (~p):~n~ts~n", [St, Out]),
                    {skip, "cargo build failed"}
            end
    end.

run(Exe, Args) ->
    Port = open_port({spawn_executable, Exe},
                     [{args, Args}, exit_status, stderr_to_stdout, binary,
                      {env, [{"LD_PRELOAD", false}]}]),
    collect(Port, []).

collect(Port, Acc) ->
    receive
        {Port, {data, D}} -> collect(Port, [Acc, D]);
        {Port, {exit_status, St}} -> {St, iolist_to_binary(Acc)}
    after ?BUILD_TIMEOUT -> close_port(Port), {timeout, iolist_to_binary(Acc)}
    end.

%% rebar3 runs eunit from the project root; also look upward from this
%% module's location.
project_root() ->
    Rel = filename:join(["test", "sqisign_rs_oracle", "Cargo.toml"]),
    {ok, Cwd} = file:get_cwd(),
    Starts = [Cwd, filename:dirname(code:which(?MODULE))],
    case [D || S <- Starts, D <- [find_up(S, Rel)], D =/= false] of
        [Dir | _] -> Dir;
        [] -> error({oracle_not_found, Rel, Starts})
    end.

find_up(Dir, Rel) ->
    case filelib:is_regular(filename:join(Dir, Rel)) of
        true -> Dir;
        false ->
            case filename:dirname(Dir) of
                Dir -> false;
                Parent -> find_up(Parent, Rel)
            end
    end.

%% Mutations.

replace_byte(Bin, Pos) ->
    <<Pre:Pos/binary, Old, Post/binary>> = Bin,
    <<Pre/binary, ((Old + rand:uniform(255)) rem 256), Post/binary>>.

flip_bits(Bin, 0) -> Bin;
flip_bits(Bin, N) ->
    Bit = rand:uniform(bit_size(Bin)) - 1,
    <<Pre:Bit/bits, B:1, Post/bits>> = Bin,
    flip_bits(<<Pre:Bit/bits, (1 - B):1, Post/bits>>, N - 1).

loop(N, F) -> lists:foreach(F, lists:seq(1, N)).

seed() ->
    case os:getenv("SQISIGN_FUZZ_SEED") of
        false -> erlang:unique_integer([positive]) bxor erlang:system_time();
        S -> list_to_integer(S)
    end.

iters() ->
    case os:getenv("SQISIGN_FUZZ_ITERS") of
        false -> 100;
        S -> list_to_integer(S)
    end.

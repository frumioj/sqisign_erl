%% Hedged signing (see "Hedged signing" in sqisign's module documentation):
%% sign/4 with given randomness is deterministic in key, message and
%% randomness; equal randomness still separates messages; fresh randomness
%% gives distinct signatures; bad options raise badarg; and known answers on
%% the NIST KAT keys pin the derivation. sqisign_differential_tests checks
%% the same signatures against an independent Rust derivation.
-module(sqisign_hedged_tests).

-include_lib("eunit/include/eunit.hrl").

%% Per level: signing at p664_17 takes ~100 ms, but many times that in the
%% ASan CI job, and level/1 signs about ten times.
-define(TIMEOUT, 300).

rnd(B) -> list_to_binary([(B + I) band 255 || I <- lists:seq(0, 31)]).

hedged_test_() ->
    [{atom_to_list(L), {timeout, ?TIMEOUT, fun() -> level(L) end}} || L <- sqisign:levels()].

level(Level) ->
    {ok, Pk, Sk} = sqisign:keypair(Level),
    M = <<"ICC Public Key Certificate">>,

    %% Deterministic in (key, message, randomness).
    {ok, A} = sqisign:sign(Level, M, Sk, #{randomness => rnd(1)}),
    {ok, B} = sqisign:sign(Level, M, Sk, #{randomness => rnd(1)}),
    ?assertEqual(A, B),
    ?assert(sqisign:verify(Level, M, A, Pk)),
    %% iodata is signed as its bytes
    ?assertEqual({ok, A}, sqisign:sign(Level, [<<"ICC ">>, "Public Key", [<<" Certificate">>]], Sk,
                                       #{randomness => rnd(1)})),

    %% A stuck generator: the same randomness for two messages still gives
    %% two signatures, each valid for its own message only.
    {ok, X} = sqisign:sign(Level, <<"message A">>, Sk, #{randomness => rnd(0)}),
    {ok, Y} = sqisign:sign(Level, <<"message B">>, Sk, #{randomness => rnd(0)}),
    ?assertNotEqual(X, Y),
    ?assert(sqisign:verify(Level, <<"message A">>, X, Pk)),
    ?assert(sqisign:verify(Level, <<"message B">>, Y, Pk)),
    ?assertNot(sqisign:verify(Level, <<"message B">>, X, Pk)),

    %% Other randomness, or fresh randomness, gives another signature.
    {ok, C} = sqisign:sign(Level, M, Sk, #{randomness => rnd(2)}),
    ?assertNotEqual(A, C),
    {ok, D} = sqisign:sign(Level, M, Sk, #{}),
    {ok, E} = sqisign:sign(Level, M, Sk),
    ?assertNotEqual(D, E),
    ?assertNotEqual(A, D),
    [?assert(sqisign:verify(Level, M, S, Pk)) || S <- [C, D, E]],

    %% Another key, same message and randomness: another signature.
    {ok, _, Sk2} = sqisign:keypair(Level),
    {ok, F} = sqisign:sign(Level, M, Sk2, #{randomness => rnd(1)}),
    ?assertNotEqual(A, F).

destroyed_test() ->
    {ok, _, Sk} = sqisign:keypair(p324_3),
    ok = sqisign:destroy_secret_key(Sk),
    ?assertEqual({error, destroyed}, sqisign:sign(p324_3, <<"m">>, Sk, #{randomness => rnd(0)})).

badarg_test_() ->
    {ok, _, Sk} = sqisign:keypair(p324_3),
    [?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, Sk, #{randomness => <<0:248>>})),
     ?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, Sk, #{randomness => <<0:264>>})),
     ?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, Sk, #{randomness => <<>>})),
     ?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, Sk, #{randomness => lists:duplicate(32, 0)})),
     ?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, Sk, #{randomness => rnd(0), other => 1})),
     ?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, Sk, #{other => 1})),
     ?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, Sk, [{randomness, rnd(0)}])),
     ?_assertError(badarg, sqisign:sign(p500_27, <<"m">>, Sk, #{randomness => rnd(0)})),
     ?_assertError(badarg, sqisign:sign(p324_3, not_iodata, Sk, #{randomness => rnd(0)}))].

%% Known answers: the first NIST KAT key and message of each level,
%% randomness 00 01 .. 1f; the SHA3-256 of the hedged signature.
known_answer_test_() ->
    [{atom_to_list(L), {timeout, ?TIMEOUT, fun() -> known_answer(L, Hex) end}}
     || {L, Hex} <- known_answers()].

known_answer(Level, Hex) ->
    [#{msg := Msg, pk := Pk, sk := SkBytes} | _] = sqisign_kat_tests:read_kat(Level),
    {ok, Sk} = sqisign:import_secret_key(Level, SkBytes),
    {ok, Sig} = sqisign:sign(Level, Msg, Sk, #{randomness => rnd(0)}),
    ?assert(sqisign:verify(Level, Msg, Sig, Pk)),
    ?assertEqual({Level, Hex}, {Level, binary:encode_hex(crypto:hash(sha3_256, Sig), lowercase)}).

known_answers() ->
    [{p324_3, <<"b359b809343691b82d6672dddeabc69cb67b45c4cee82023be12872bcd014c54">>},
     {p500_27, <<"00b0a2eef64b4e01163fc7b65e35c57d17fe9de3cb502b7a7583dea870bf495f">>},
     {p664_17, <<"90c1f19da2b3c47af4cbc5e8ced3332e742a06905d5dcac739f92003ca7bd83a">>}].

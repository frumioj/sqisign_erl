-module(sqisign_sign_tests).

-include_lib("eunit/include/eunit.hrl").

-define(LEVELS, [p324_3, p500_27, p664_17]).

%% Signing at p664_17 takes ~100 ms, so give generators room.
-define(TIMEOUT, 60).

%% One key pair per level, shared by the tests below.
keys() ->
    [begin {ok, Pk, Sk} = sqisign:keypair(L), {L, Pk, Sk} end || L <- ?LEVELS].

per_level_test_() ->
    {timeout, ?TIMEOUT, [{atom_to_list(L), fun() -> level_checks(L, Pk, Sk) end} || {L, Pk, Sk} <- keys()]}.

level_checks(Level, Pk, Sk) ->
    #{public_key := PkLen, secret_key := SkLen, signature := SigLen} = sqisign:sizes(Level),
    ?assertEqual(PkLen, byte_size(Pk)),
    {ok, SkBytes} = sqisign:export_secret_key(Sk),
    ?assertEqual(SkLen, byte_size(SkBytes)),
    ?assertEqual({ok, Pk}, sqisign:public_key(Sk)),

    Msg = <<"hello, post-quantum world">>,
    {ok, Sig} = sqisign:sign(Level, Msg, Sk),
    ?assertEqual(SigLen, byte_size(Sig)),
    ?assert(sqisign:verify(Level, Msg, Sig, Pk)),

    %% Signing is randomized: a second signature differs but also verifies.
    {ok, Sig2} = sqisign:sign(Level, Msg, Sk),
    ?assertNotEqual(Sig, Sig2),
    ?assert(sqisign:verify(Level, Msg, Sig2, Pk)),

    %% Any change to message, signature or key is rejected.
    ?assertNot(sqisign:verify(Level, <<Msg/binary, "!">>, Sig, Pk)),
    ?assertNot(sqisign:verify(Level, <<>>, Sig, Pk)),
    ?assertNot(sqisign:verify(Level, Msg, flip_bit(Sig, 0), Pk)),
    ?assertNot(sqisign:verify(Level, Msg, flip_bit(Sig, SigLen * 8 - 1), Pk)),
    ?assertNot(sqisign:verify(Level, Msg, Sig, flip_bit(Pk, 0))),
    {ok, OtherPk, _} = sqisign:keypair(Level),
    ?assertNot(sqisign:verify(Level, Msg, Sig, OtherPk)),

    %% Wrong-size signature or public key: invalid, not an exception.
    ?assertNot(sqisign:verify(Level, Msg, <<>>, Pk)),
    ?assertNot(sqisign:verify(Level, Msg, binary:part(Sig, 0, SigLen - 1), Pk)),
    ?assertNot(sqisign:verify(Level, Msg, <<Sig/binary, 0>>, Pk)),
    ?assertNot(sqisign:verify(Level, Msg, Sig, binary:part(Pk, 0, PkLen - 1))),
    ?assertNot(sqisign:verify(Level, Msg, Sig, <<>>)),

    %% A secret key is a handle: its bytes, or any binary, are badarg.
    ?assertError(badarg, sqisign:sign(Level, Msg, SkBytes)),
    ?assertError(badarg, sqisign:sign(Level, Msg, <<>>)),
    %% Importing a wrong-size secret key: badarg.
    ?assertError(badarg, sqisign:import_secret_key(Level, binary:part(SkBytes, 0, SkLen - 1))),
    ?assertError(badarg, sqisign:import_secret_key(Level, <<SkBytes/binary, 0>>)),
    ?assertError(badarg, sqisign:import_secret_key(Level, <<>>)).

messages_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        {ok, Pk, Sk} = sqisign:keypair(p324_3),
        Big = rand:bytes(1 bsl 20),
        Cases = [<<>>, <<0>>, Big,
                 %% A sub-binary that does not start at offset 0.
                 binary:part(Big, 7, 1000)],
        [begin
             {ok, Sig} = sqisign:sign(p324_3, M, Sk),
             ?assert(sqisign:verify(p324_3, M, Sig, Pk))
         end || M <- Cases],
        %% iodata is signed as its flattened bytes.
        IoList = [<<"ab">>, $c, [<<"de">>, [$f]]],
        {ok, Sig} = sqisign:sign(p324_3, IoList, Sk),
        ?assert(sqisign:verify(p324_3, <<"abcdef">>, Sig, Pk)),
        ?assert(sqisign:verify(p324_3, [<<"abc">>, "def"], Sig, Pk))
    end}.

%% A signature made at one level never verifies at another. (Levels have
%% different sizes, so this exercises the size check.)
cross_level_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        Ks = keys(),
        Msg = <<"cross level">>,
        Sigs = [begin {ok, Sig} = sqisign:sign(L, Msg, Sk), {L, Sig} end || {L, _, Sk} <- Ks],
        [?assertEqual(L1 =:= L2, sqisign:verify(L1, Msg, Sig, Pk))
         || {L1, Pk, _} <- Ks, {L2, Sig} <- Sigs]
    end}.

badarg_test_() ->
    {ok, Pk, Sk} = sqisign:keypair(p324_3),
    {ok, Sig} = sqisign:sign(p324_3, <<"m">>, Sk),
    [?_assertError(badarg, sqisign:keypair(nope)),
     ?_assertError(badarg, sqisign:keypair(<<"p324_3">>)),
     ?_assertError(badarg, sqisign:sign(nope, <<"m">>, Sk)),
     ?_assertError(badarg, sqisign:sign(p324_3, not_iodata, Sk)),
     ?_assertError(badarg, sqisign:sign(p324_3, [<<"m">>, 256], Sk)),
     ?_assertError(badarg, sqisign:sign(p324_3, <<"m">>, make_ref())),
     %% A key of another level, even if the caller asks for that level.
     ?_assertError(badarg, sqisign:sign(p500_27, <<"m">>, Sk)),
     ?_assertError(badarg, sqisign:verify(nope, <<"m">>, Sig, Pk)),
     ?_assertError(badarg, sqisign:verify(p324_3, not_iodata, Sig, Pk)),
     ?_assertError(badarg, sqisign:verify(p324_3, <<"m">>, binary_to_list(Sig), Pk)),
     ?_assertError(badarg, sqisign:verify(p324_3, <<"m">>, Sig, binary_to_list(Pk)))].

flip_bit(Bin, N) ->
    <<Pre:N/bits, B:1, Post/bits>> = Bin,
    <<Pre:N/bits, (1 - B):1, Post/bits>>.

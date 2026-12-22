%% Known-answer tests against the NIST KAT files shipped with SQIsign
%% (vendor/the-sqisign/KAT/PQCsignKAT_<sk bytes>_SQIsign_<level>.rsp).
%%
%% The KAT vectors were produced with a deterministic RNG, while the NIF uses
%% the operating system's RNG, so key generation and signing cannot reproduce
%% them byte for byte (the C test suite covers that). What we check instead:
%%   - every KAT signature verifies against its KAT public key;
%%   - KAT secret keys produce signatures that verify against the KAT public
%%     keys (so our secret key handling matches the reference encoding);
%%   - altered KAT messages and signatures are rejected.
-module(sqisign_kat_tests).

%% read_kat/1 is also used by sqisign_hedged_tests.
-export([read_kat/1]).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 120).
%% How many KAT secret keys per level to sign with (signing is the slow part).
-define(SIGN_SAMPLE, 10).

kat_test_() ->
    [{atom_to_list(Level), {timeout, ?TIMEOUT, fun() -> check_level(Level) end}}
     || Level <- sqisign:levels()].

check_level(Level) ->
    Vectors = read_kat(Level),
    ?assertEqual(100, length(Vectors)),
    #{public_key := PkLen, secret_key := SkLen, signature := SigLen} = sqisign:sizes(Level),
    lists:foreach(
      fun(#{count := Count, msg := Msg, pk := Pk, sk := Sk, sm := SM}) ->
              Ctx = {Level, count, Count},
              ?assertEqual({Ctx, PkLen}, {Ctx, byte_size(Pk)}),
              ?assertEqual({Ctx, SkLen}, {Ctx, byte_size(Sk)}),
              <<Sig:SigLen/binary, SMMsg/binary>> = SM,
              ?assertEqual({Ctx, Msg}, {Ctx, SMMsg}),
              ?assertEqual({Ctx, true}, {Ctx, sqisign:verify(Level, Msg, Sig, Pk)}),
              ?assertEqual({Ctx, false}, {Ctx, sqisign:verify(Level, <<Msg/binary, 0>>, Sig, Pk)}),
              ?assertEqual({Ctx, false}, {Ctx, sqisign:verify(Level, Msg, flip_last_bit(Sig), Pk)})
      end, Vectors),
    %% Sign with a sample of the KAT secret keys.
    lists:foreach(
      fun(#{count := Count, msg := Msg, pk := Pk, sk := SkBytes}) ->
              {ok, Sk} = sqisign:import_secret_key(Level, SkBytes),
              %% The handle gives back exactly the imported key and its public key.
              ?assertEqual({ok, SkBytes}, sqisign:export_secret_key(Sk)),
              ?assertEqual({ok, Pk}, sqisign:public_key(Sk)),
              {ok, Sig} = sqisign:sign(Level, Msg, Sk),
              ?assertEqual({Level, count, Count, true}, {Level, count, Count, sqisign:verify(Level, Msg, Sig, Pk)})
      end, lists:sublist(Vectors, ?SIGN_SAMPLE)).

flip_last_bit(Bin) ->
    N = bit_size(Bin) - 1,
    <<Pre:N/bits, B:1>> = Bin,
    <<Pre:N/bits, (1 - B):1>>.

%%--------------------------------------------------------------------
%% .rsp parsing
%%--------------------------------------------------------------------

read_kat(Level) ->
    #{secret_key := SkLen} = sqisign:sizes(Level),
    File = filename:join(kat_dir(), io_lib:format("PQCsignKAT_~b_SQIsign_~s.rsp", [SkLen, Level])),
    {ok, Data} = file:read_file(File),
    Records = re:split(Data, <<"\\r?\\n\\s*\\r?\\n">>, [trim]),
    [V || R <- Records, V <- [parse_record(R)], V =/= skip].

parse_record(Record) ->
    Fields = maps:from_list(
               [{K, V} || Line <- binary:split(Record, [<<"\n">>, <<"\r\n">>], [global, trim_all]),
                          [K, V] <- [re:split(Line, <<"\\s*=\\s*">>, [{parts, 2}])]]),
    case Fields of
        #{<<"count">> := C, <<"mlen">> := MLen, <<"msg">> := Msg, <<"pk">> := Pk,
          <<"sk">> := Sk, <<"smlen">> := SMLen, <<"sm">> := SM} ->
            V = #{count => binary_to_integer(C), msg => hex(Msg), pk => hex(Pk),
                  sk => hex(Sk), sm => hex(SM)},
            %% The file's own lengths must agree with its data.
            ?assertEqual(binary_to_integer(MLen), byte_size(maps:get(msg, V))),
            ?assertEqual(binary_to_integer(SMLen), byte_size(maps:get(sm, V))),
            V;
        _ ->
            %% The header line ("# SQIsign_p324_3") has no fields.
            skip
    end.

hex(<<>>) -> <<>>;
hex(Hex) -> binary:decode_hex(Hex).

%% The KAT files live in the vendored SQIsign tree. rebar3 runs eunit from
%% the project root, but look upward from this module's location too, so the
%% tests also run from other working directories.
kat_dir() ->
    Rel = filename:join(["vendor", "the-sqisign", "KAT"]),
    {ok, Cwd} = file:get_cwd(),
    Starts = [Cwd, filename:dirname(code:which(?MODULE))],
    case [D || S <- Starts, D <- [find_up(S, Rel)], D =/= false] of
        [Dir | _] -> Dir;
        [] -> error({kat_dir_not_found, Rel, Starts})
    end.

find_up(Dir, Rel) ->
    Candidate = filename:join(Dir, Rel),
    case filelib:is_dir(Candidate) of
        true -> Candidate;
        false ->
            case filename:dirname(Dir) of
                Dir -> false;
                Parent -> find_up(Parent, Rel)
            end
    end.

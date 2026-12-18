%% Randomized robustness tests for verify/4 (and sign/3's input checks).
%%
%% verify/4 sees untrusted input, so it must return false for anything that
%% is not a valid signature, and never crash the VM. Besides pure noise,
%% which the library mostly rejects at its first format check, these tests
%% replace each byte of a valid signature and public key in turn, which gets
%% deeper into verification.
%%
%% SQIsign is not strongly unforgeable (spec v3.0, section 8.4.2): anyone can
%% turn a valid signature into a different valid signature on the same
%% message. One visible case is that some high bits of the response matrix
%% entries are not covered by verification's canonical-form check, so
%% changing only those bits can leave a signature valid. The byte replacement
%% sweep allows that, and nothing else; known_malleability_test_ pins it.
%%
%% Runs are seeded. To reproduce a failure, set SQISIGN_FUZZ_SEED to the seed
%% printed in the failure. SQISIGN_FUZZ_ITERS scales the random-input loops.
-module(sqisign_fuzz_tests).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 300).

fuzz_test_() ->
    Seed = seed(),
    Iters = iters(),
    [{atom_to_list(Level) ++ " seed=" ++ integer_to_list(Seed),
      {timeout, ?TIMEOUT, fun() -> fuzz_level(Level, Seed, Iters) end}}
     || Level <- sqisign:levels()].

fuzz_level(Level, Seed, Iters) ->
    _ = rand:seed(exsss, {Seed, erlang:phash2(Level), 1}),
    #{public_key := PkLen, signature := SigLen, secret_key := SkLen} = sqisign:sizes(Level),
    {ok, Pk, Sk} = sqisign:keypair(Level),
    Msg = <<"fuzz">>,
    {ok, Sig} = sqisign:sign(Level, Msg, Sk),
    true = sqisign:verify(Level, Msg, Sig, Pk),
    Ctx = fun(What) -> {Level, {seed, Seed}, What} end,

    %% 1. Noise of exactly the right sizes, as signature and/or public key.
    loop(Iters, fun(I) ->
        ?assertEqual({Ctx({noise_sig, I}), false},
                     {Ctx({noise_sig, I}), sqisign:verify(Level, Msg, rand:bytes(SigLen), Pk)}),
        ?assertEqual({Ctx({noise_pk, I}), false},
                     {Ctx({noise_pk, I}), sqisign:verify(Level, Msg, Sig, rand:bytes(PkLen))}),
        ?assertEqual({Ctx({noise_both, I}), false},
                     {Ctx({noise_both, I}), sqisign:verify(Level, Msg, rand:bytes(SigLen), rand:bytes(PkLen))})
    end),

    %% 2. Every byte of the signature, replaced by a different random byte.
    %% Must be rejected unless only malleable bits changed. Keys come from
    %% the OS RNG, so the seed alone does not reproduce a failure; the
    %% failure context includes the signature and key.
    Free = malleable_bits(Level),
    [begin
         Mut = replace_byte(Sig, P),
         Changed = binary:at(Sig, P) bxor binary:at(Mut, P),
         OnlyFree = Changed band bnot maps:get(P, Free, 0) =:= 0,
         Accepted = sqisign:verify(Level, Msg, Mut, Pk),
         What = {sig_byte, P, {sig, binary:encode_hex(Mut)}, {pk, binary:encode_hex(Pk)}},
         ?assertEqual({Ctx(What), false}, {Ctx(What), Accepted andalso not OnlyFree})
     end || P <- lists:seq(0, SigLen - 1)],

    %% 3. Every byte of the public key, replaced by a different random byte.
    [?assertEqual({Ctx({pk_byte, P}), false},
                  {Ctx({pk_byte, P}), sqisign:verify(Level, Msg, Sig, replace_byte(Pk, P))})
     || P <- lists:seq(0, PkLen - 1)],

    %% 4. Edge-case encodings: all zeros, all ones.
    [?assertEqual({Ctx(Name), false}, {Ctx(Name), sqisign:verify(Level, Msg, S, P)})
     || {Name, S, P} <- [{zero_sig, zeros(SigLen), Pk}, {ones_sig, ones(SigLen), Pk},
                         {zero_pk, Sig, zeros(PkLen)}, {ones_pk, Sig, ones(PkLen)},
                         {zero_both, zeros(SigLen), zeros(PkLen)}]],

    %% 5. Random lengths: false for verify, badarg for importing a secret key.
    loop(Iters, fun(I) ->
        Len = rand:uniform(2 * SigLen) - 1,
        ?assertEqual({Ctx({len_sig, I, Len}), false},
                     {Ctx({len_sig, I, Len}), sqisign:verify(Level, Msg, rand:bytes(Len), Pk)}),
        SkBad = rand:uniform(2 * SkLen) - 1,
        case SkBad of
            SkLen -> ok;
            _ -> ?assertError(badarg, sqisign:import_secret_key(Level, rand:bytes(SkBad)))
        end
    end),

    %% The original signature still verifies after all of the above.
    ?assert(sqisign:verify(Level, Msg, Sig, Pk)).

%% Spec-documented malleability: flipping these bits of a fresh signature
%% always gives another valid signature. If this fails after updating the
%% SQIsign sources, the signature layout in malleable_bits/1 is out of date.
known_malleability_test_() ->
    [{atom_to_list(Level), {timeout, ?TIMEOUT, fun() ->
         {ok, Pk, Sk} = sqisign:keypair(Level),
         Msg = <<"malleable">>,
         {ok, Sig} = sqisign:sign(Level, Msg, Sk),
         [begin
              Mut = flip_bit(Sig, Bit),
              ?assertNotEqual(Sig, Mut),
              ?assertEqual({Level, Bit, true}, {Level, Bit, sqisign:verify(Level, Msg, Mut, Pk)})
          end || Bit <- always_malleable_bits(Level)]
     end}} || Level <- sqisign:levels()].

%% Signature layout: an encoded Fp2 element, then the four entries of the
%% 2x2 response matrix, each a little-endian integer of EntryBytes bytes of
%% which verification constrains the low RespBits + 2 bits (it checks the
%% matrix equals NormalizeMatrix(M, RespBits + 2)). The values are each
%% level's FP2_ENCODED_BYTES, RESPONSE_BYTES and RESPONSE_BITS from
%% src/precomp/ref/<level>/include/encoded_sizes.h.
layout(p324_3) -> {82, 25, 196};
layout(p500_27) -> {128, 38, 302};
layout(p664_17) -> {168, 51, 400}.

%% Bit offsets (into the signature) of bit B of matrix entry E.
entry_bit(Level, E, B) ->
    {Fp2Bytes, EntryBytes, RespBits} = layout(Level),
    (Fp2Bytes + E * EntryBytes) * 8 + RespBits + B.

%% Observed on every level and on all KAT signatures: bit RespBits + 1 of
%% entries 1, 2 and 3 can always be flipped; bit RespBits of entries 0 and 2
%% sometimes can.
always_malleable_bits(Level) -> [entry_bit(Level, E, 1) || E <- [1, 2, 3]].
sometimes_malleable_bits(Level) -> [entry_bit(Level, E, 0) || E <- [0, 2]].

%% Byte position => mask of bits that may change without invalidating.
%% Signature bytes store bit 0 as the least significant bit.
malleable_bits(Level) ->
    lists:foldl(fun(Bit, Acc) ->
                    maps:update_with(Bit div 8, fun(M) -> M bor (1 bsl (Bit rem 8)) end,
                                     1 bsl (Bit rem 8), Acc)
                end, #{}, always_malleable_bits(Level) ++ sometimes_malleable_bits(Level)).

%% Flips bit N, numbering bits within each byte from the least significant.
flip_bit(Bin, N) ->
    Pos = N div 8,
    <<Pre:Pos/binary, B, Post/binary>> = Bin,
    <<Pre/binary, (B bxor (1 bsl (N rem 8))), Post/binary>>.

replace_byte(Bin, Pos) ->
    <<Pre:Pos/binary, Old, Post/binary>> = Bin,
    New = (Old + rand:uniform(255)) rem 256,   % never equal to Old
    <<Pre/binary, New, Post/binary>>.

zeros(N) -> binary:copy(<<0>>, N).
ones(N) -> binary:copy(<<255>>, N).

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

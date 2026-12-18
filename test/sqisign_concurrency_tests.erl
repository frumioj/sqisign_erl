%% Concurrency and scheduling.
%%
%% SQIsign keeps its PRNG state in thread-local storage, and the NIF runs on
%% several dirty CPU scheduler threads at once. These tests run many
%% processes in parallel, across all levels, and check that every result is
%% correct and that no work lands on normal schedulers.
-module(sqisign_concurrency_tests).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 300).

%% Many processes, mixed levels, each doing keypair + sign + verify, then
%% every signature is checked by the parent against every public key.
mixed_levels_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        Procs = 4 * erlang:system_info(dirty_cpu_schedulers),
        Levels = sqisign:levels(),
        Jobs = [{N, lists:nth(1 + N rem length(Levels), Levels)} || N <- lists:seq(1, Procs)],
        Results = pmap(fun({N, Level}) ->
                               {ok, Pk, Sk} = sqisign:keypair(Level),
                               Msg = <<"job ", (integer_to_binary(N))/binary>>,
                               {ok, Sig} = sqisign:sign(Level, Msg, Sk),
                               true = sqisign:verify(Level, Msg, Sig, Pk),
                               {Level, Msg, Pk, Sig}
                       end, Jobs),
        %% All key pairs are distinct (each thread's PRNG is seeded separately).
        Pks = [Pk || {_, _, Pk, _} <- Results],
        ?assertEqual(length(Pks), length(lists:usort(Pks))),
        %% Each signature verifies only with its own key and message.
        [?assertEqual(I =:= J, sqisign:verify(L1, M1, S1, P2))
         || {I, {L1, M1, _, S1}} <- enumerate(Results),
            {J, {L2, _, P2, _}} <- enumerate(Results),
            L1 =:= L2]
    end}.

%% Many processes signing with the same secret key at the same time.
shared_key_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        Procs = 4 * erlang:system_info(dirty_cpu_schedulers),
        {ok, Pk, Sk} = sqisign:keypair(p324_3),
        Msg = <<"same key, many signers">>,
        Sigs = pmap(fun(_) -> {ok, Sig} = sqisign:sign(p324_3, Msg, Sk), Sig end,
                    lists:seq(1, Procs)),
        ?assertEqual(Procs, length(lists:usort(Sigs))),
        [?assert(sqisign:verify(p324_3, Msg, Sig, Pk)) || Sig <- Sigs]
    end}.

%% No call may occupy a normal scheduler for long. With the work on dirty
%% schedulers, the calling processes are descheduled while it runs.
%% Only events for our own worker processes count; anything else on the
%% node (code loading, GC of unrelated processes) is ignored.
no_long_schedule_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        _ = sqisign:levels(),   % make sure the NIF is loaded before monitoring
        Parent = self(),
        Previous = erlang:system_monitor(),
        Workers = [spawn_link(fun() -> receive go -> ok end, worker(Level), Parent ! {done, self()} end)
                   || Level <- sqisign:levels(), _ <- lists:seq(1, 3)],
        _ = erlang:system_monitor(self(), [{long_schedule, 10}]),
        try
            [W ! go || W <- Workers],
            [receive {done, W} -> ok end || W <- Workers]
        after
            restore_system_monitor(Previous)
        end,
        Ours = [Info || {monitor, Pid, long_schedule, Info} <- flush(), lists:member(Pid, Workers)],
        ?assertEqual([], Ours)
    end}.

worker(Level) ->
    {ok, Pk, Sk} = sqisign:keypair(Level),
    lists:foreach(fun(I) ->
                          Msg = integer_to_binary(I),
                          {ok, Sig} = sqisign:sign(Level, Msg, Sk),
                          true = sqisign:verify(Level, Msg, Sig, Pk)
                  end, lists:seq(1, 3)).

restore_system_monitor(undefined) -> erlang:system_monitor(undefined, []);
restore_system_monitor({Pid, Opts}) -> erlang:system_monitor(Pid, Opts).

flush() ->
    receive M -> [M | flush()] after 0 -> [] end.

%% Run F on every element in its own process; return results in order.
%% A crash in any worker fails the test with the worker's reason.
pmap(F, Xs) ->
    Parent = self(),
    Refs = [begin
                Ref = make_ref(),
                _ = spawn_link(fun() -> Parent ! {Ref, F(X)} end),
                Ref
            end || X <- Xs],
    [receive {Ref, R} -> R after ?TIMEOUT * 1000 -> error(timeout) end || Ref <- Refs].

enumerate(L) -> lists:zip(lists:seq(1, length(L)), L).

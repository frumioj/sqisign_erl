#!/usr/bin/env escript
%% Benchmark keypair/sign/verify for every level from Erlang.
%%
%% Usage (after rebar3 compile):
%%   scripts/bench.escript [Iterations]        (default 20)
%%
%% Reports wall-clock milliseconds per call: median, min and max, plus
%% single-process throughput. Timings include the NIF call and the move to a
%% dirty scheduler, i.e. what an Erlang caller sees.
-mode(compile).

main(Args) ->
    N = case Args of
            [] -> 20;
            [S] -> list_to_integer(S)
        end,
    Ebin = filename:join([filename:dirname(escript:script_name()), "..",
                          "_build", "default", "lib", "sqisign", "ebin"]),
    true = code:add_patha(Ebin),
    case code:ensure_loaded(sqisign) of
        {module, sqisign} -> ok;
        Err -> halt_with("could not load sqisign from ~s (run rebar3 compile first): ~p", [Ebin, Err])
    end,
    io:format("sqisign benchmark: backend=~p, OTP ~s, ~b iterations, ~b dirty CPU schedulers~n~n",
              [sqisign:backend(), erlang:system_info(otp_release), N,
               erlang:system_info(dirty_cpu_schedulers)]),
    io:format("~-8s ~-8s ~10s ~10s ~10s ~10s~n", ["level", "op", "median ms", "min ms", "max ms", "ops/s"]),
    lists:foreach(fun(Level) -> bench_level(Level, N) end, sqisign:levels()).

bench_level(Level, N) ->
    Msg = <<"benchmark message">>,
    {ok, Pk, Sk} = sqisign:keypair(Level),
    {ok, Sig} = sqisign:sign(Level, Msg, Sk),
    report(Level, keypair, times(N, fun() -> {ok, _, _} = sqisign:keypair(Level) end)),
    report(Level, sign, times(N, fun() -> {ok, _} = sqisign:sign(Level, Msg, Sk) end)),
    report(Level, verify, times(N, fun() -> true = sqisign:verify(Level, Msg, Sig, Pk) end)).

times(N, F) ->
    F(),   % warm-up
    [element(1, timer:tc(F, microsecond)) / 1000 || _ <- lists:seq(1, N)].

report(Level, Op, Ms) ->
    Sorted = lists:sort(Ms),
    Median = lists:nth(length(Sorted) div 2 + 1, Sorted),
    io:format("~-8s ~-8s ~10.2f ~10.2f ~10.2f ~10.1f~n",
              [Level, Op, Median, hd(Sorted), lists:last(Sorted), 1000 / Median]).

halt_with(Fmt, Args) ->
    io:format(standard_error, Fmt ++ "~n", Args),
    halt(1).

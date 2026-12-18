%% Secret key handles: what they reveal, sharing between processes,
%% destruction (also while signing), garbage collection, and key files.
-module(sqisign_key_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("kernel/include/file.hrl").

-define(TIMEOUT, 120).

%% A handle is a reference; neither printing nor serializing it reveals the key.
handle_reveals_nothing_test() ->
    {ok, Pk, Sk} = sqisign:keypair(p324_3),
    {ok, Bytes} = sqisign:export_secret_key(Sk),
    ?assert(is_reference(Sk)),
    Secret = binary:part(Bytes, byte_size(Pk), byte_size(Bytes) - byte_size(Pk)),
    ?assertEqual(nomatch, binary:match(term_to_binary(Sk), Secret)),
    ?assertEqual(nomatch, string:find(io_lib:format("~p ~w", [Sk, Sk]), binary:encode_hex(Secret))),
    %% Locking is best effort: a low RLIMIT_MEMLOCK (containers) prevents it.
    #{level := p324_3, destroyed := false, memory_locked := Locked} = sqisign:secret_key_info(Sk),
    ?assert(is_boolean(Locked)).

info_test() ->
    #{live_secret_keys := Live, mlock_failures := Failures, private_stack_bytes := Stack} = sqisign:info(),
    ?assert(is_integer(Live) andalso Live >= 0),
    ?assert(is_integer(Failures) andalso Failures >= 0),
    ?assert(Stack >= 1 bsl 20).

%% Handles work from any process; the key is not copied.
shared_between_processes_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        {ok, Pk, Sk} = sqisign:keypair(p324_3),
        Self = self(),
        [spawn_link(fun() -> Self ! {done, I, sqisign:sign(p324_3, <<I>>, Sk)} end) || I <- lists:seq(1, 4)],
        [receive {done, I, {ok, Sig}} -> ?assert(sqisign:verify(p324_3, <<I>>, Sig, Pk)) end
         || I <- lists:seq(1, 4)]
    end}.

destroy_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        {ok, _Pk, Sk} = sqisign:keypair(p324_3),
        with_temp_dir(fun(Dir) -> destroy_checks(Sk, filename:join(Dir, "destroyed.key")) end)
    end}.

destroy_checks(Sk, Path) ->
    Self = self(),
    Other = spawn_link(fun() -> receive go -> Self ! {other, sqisign:sign(p324_3, <<"m">>, Sk)} end end),
    ?assertEqual(ok, sqisign:destroy_secret_key(Sk)),
    ?assertEqual(ok, sqisign:destroy_secret_key(Sk)),   % idempotent
    ?assertMatch(#{destroyed := true, level := p324_3}, sqisign:secret_key_info(Sk)),
    ?assertEqual({error, destroyed}, sqisign:sign(p324_3, <<"m">>, Sk)),
    ?assertEqual({error, destroyed}, sqisign:export_secret_key(Sk)),
    ?assertEqual({error, destroyed}, sqisign:public_key(Sk)),
    ?assertEqual({error, destroyed}, sqisign:save_secret_key(Sk, Path)),
    ?assertNot(filelib:is_file(Path)),
    %% Destroyed for every process that holds the handle.
    Other ! go,
    receive {other, R} -> ?assertEqual({error, destroyed}, R) end,
    %% Level checks still apply to a destroyed key.
    ?assertError(badarg, sqisign:sign(p500_27, <<"m">>, Sk)).

%% Destroying a key while other processes sign with it: every signature
%% either completes validly or reports destroyed, and none succeed after.
destroy_while_signing_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        {ok, Pk, Sk} = sqisign:keypair(p324_3),
        Self = self(),
        Signer = fun Loop(N, Acc) ->
                         case sqisign:sign(p324_3, <<N:32>>, Sk) of
                             {ok, Sig} -> Loop(N + 1, [{N, Sig} | Acc]);
                             {error, destroyed} -> Self ! {signed, self(), Acc}
                         end
                 end,
        Pids = [spawn_link(fun() -> Signer(I * 1000000, []) end) || I <- lists:seq(1, 6)],
        timer:sleep(150),
        ok = sqisign:destroy_secret_key(Sk),
        Signed = lists:append([receive {signed, P, Acc} -> Acc end || P <- Pids]),
        [?assert(sqisign:verify(p324_3, <<N:32>>, Sig, Pk)) || {N, Sig} <- Signed],
        ?assertEqual({error, destroyed}, sqisign:sign(p324_3, <<"after">>, Sk))
    end}.

%% Keys are freed (and wiped) when their handles are garbage collected.
garbage_collected_test_() ->
    {timeout, ?TIMEOUT, fun() ->
        Self = self(),
        {Pid, Ref} = spawn_monitor(fun() ->
            Keys = [element(2, sqisign:import_secret_key(p324_3, binary:copy(<<7>>, 270)))
                    || _ <- lists:seq(1, 10)],
            Live = maps:get(live_secret_keys, sqisign:info()),
            Self ! {live, Live, length(Keys)}   % Keys stay reachable until here
        end),
        %% The count while the keys are alive includes them; once their
        %% process is gone it drops by at least 10. (Comparing with a count
        %% taken before would be racy: keys left by earlier tests may be
        %% collected meanwhile, which only lowers the count.)
        During = receive {live, L, 10} -> L end,
        ?assert(During >= 10),
        receive {'DOWN', Ref, process, Pid, _} -> ok end,
        ?assert(wait_until(fun() -> maps:get(live_secret_keys, sqisign:info()) =< During - 10 end))
    end}.

import_export_test() ->
    {ok, Pk, Sk} = sqisign:keypair(p500_27),
    {ok, Bytes} = sqisign:export_secret_key(Sk),
    {ok, Sk2} = sqisign:import_secret_key(p500_27, Bytes),
    ?assertNotEqual(Sk, Sk2),
    ?assertEqual({ok, Bytes}, sqisign:export_secret_key(Sk2)),
    ?assertEqual({ok, Pk}, sqisign:public_key(Sk2)),
    {ok, Sig} = sqisign:sign(p500_27, <<"m">>, Sk2),
    ?assert(sqisign:verify(p500_27, <<"m">>, Sig, Pk)),
    %% Bytes of one level are the wrong size for the others.
    ?assertError(badarg, sqisign:import_secret_key(p324_3, Bytes)),
    ?assertError(badarg, sqisign:import_secret_key(p664_17, Bytes)),
    ?assertError(badarg, sqisign:import_secret_key(nope, Bytes)),
    ?assertError(badarg, sqisign:import_secret_key(p500_27, binary_to_list(Bytes))),
    [?assertError(badarg, F(make_ref()))
     || F <- [fun sqisign:export_secret_key/1, fun sqisign:public_key/1,
              fun sqisign:secret_key_info/1, fun sqisign:destroy_secret_key/1]].

%%--------------------------------------------------------------------
%% Key files

files_test_() ->
    {timeout, ?TIMEOUT, fun() -> with_temp_dir(fun file_checks/1) end}.

file_checks(Dir) ->
    {ok, Pk, Sk} = sqisign:keypair(p664_17),
    {ok, Bytes} = sqisign:export_secret_key(Sk),
    Path = filename:join(Dir, "signing.key"),

        %% Save: a new file, mode 0600, exactly the key bytes.
        ?assertEqual(ok, sqisign:save_secret_key(Sk, Path)),
        {ok, #file_info{type = regular, mode = Mode, size = Size}} = file:read_file_info(Path),
        ?assertEqual(8#600, Mode band 8#777),
        ?assertEqual(byte_size(Bytes), Size),
        ?assertEqual({ok, Bytes}, file:read_file(Path)),

        %% Never overwrites.
        ?assertEqual({error, eexist}, sqisign:save_secret_key(Sk, Path)),

        %% Load: the same key.
        {ok, Sk2} = sqisign:load_secret_key(p664_17, Path),
        ?assertEqual({ok, Bytes}, sqisign:export_secret_key(Sk2)),
        {ok, Sig} = sqisign:sign(p664_17, <<"m">>, Sk2),
        ?assert(sqisign:verify(p664_17, <<"m">>, Sig, Pk)),

        %% The wrong level is the wrong size.
        ?assertEqual({error, invalid_key_size}, sqisign:load_secret_key(p324_3, Path)),

        %% Symbolic links: never followed, either way.
        Link = filename:join(Dir, "link.key"),
        ok = file:make_symlink(Path, Link),
        ?assertEqual({error, eloop}, sqisign:load_secret_key(p664_17, Link)),
        Dangling = filename:join(Dir, "dangling.key"),
        ok = file:make_symlink(filename:join(Dir, "nowhere.key"), Dangling),
        ?assertEqual({error, eexist}, sqisign:save_secret_key(Sk, Dangling)),
        ?assertNot(filelib:is_file(filename:join(Dir, "nowhere.key"))),

        %% Not regular files; missing files; files of the wrong size.
        ?assertEqual({error, not_regular_file}, sqisign:load_secret_key(p664_17, Dir)),
        Fifo = filename:join(Dir, "fifo"),
        case os:find_executable("mkfifo") of
            false -> ok;
            MkFifo ->
                "" = os:cmd(MkFifo ++ " " ++ Fifo),
                %% Must not block waiting for a writer.
                ?assertEqual({error, not_regular_file}, sqisign:load_secret_key(p664_17, Fifo))
        end,
        ?assertEqual({error, enoent}, sqisign:load_secret_key(p664_17, filename:join(Dir, "missing.key"))),
        ?assertEqual({error, enoent}, sqisign:save_secret_key(Sk, filename:join([Dir, "no", "such", "dir"]))),
        Short = filename:join(Dir, "short.key"),
        ok = file:write_file(Short, binary:part(Bytes, 0, 100)),
        ?assertEqual({error, invalid_key_size}, sqisign:load_secret_key(p664_17, Short)),

        %% File names: strings, binaries, deep lists, atoms, Unicode.
        Uni = [Dir, "/", ["cl", [233]], "_", 'key'],   % a deep list with an atom
        ?assertEqual(ok, sqisign:save_secret_key(Sk, Uni)),
        ?assertMatch({ok, _}, sqisign:load_secret_key(p664_17, unicode:characters_to_binary(filename:flatten(Uni), unicode,
                                                                    file:native_name_encoding()))),
        ?assertError(badarg, sqisign:save_secret_key(Sk, <<"bad", 0, "name">>)),
        ?assertError(badarg, sqisign:load_secret_key(p664_17, "")),
        ?assertError(badarg, sqisign:save_secret_key(<<"not a key">>, Path)),
        ?assertError(badarg, sqisign:load_secret_key(nope, Path)).

%%--------------------------------------------------------------------

with_temp_dir(F) ->
    Dir = temp_dir(),
    try F(Dir) after file:del_dir_r(Dir) end.

temp_dir() ->
    Base = case os:getenv("TMPDIR") of
               false -> "/tmp";
               T -> T
           end,
    Dir = filename:join(Base, "sqisign_key_tests_" ++ integer_to_list(erlang:unique_integer([positive]))
                              ++ "_" ++ os:getpid()),
    ok = file:make_dir(Dir),
    Dir.

wait_until(F) -> wait_until(F, 100).
wait_until(F, 0) -> F();
wait_until(F, N) ->
    erlang:garbage_collect(),
    case F() of
        true -> true;
        false -> timer:sleep(20), wait_until(F, N - 1)
    end.

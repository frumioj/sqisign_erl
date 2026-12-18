-module(sqisign_tests).

-include_lib("eunit/include/eunit.hrl").

%% Expected sizes, from vendor/the-sqisign/src/nistapi/<level>/api.h.
sizes_test_() ->
    [?_assertEqual(#{public_key => 83, secret_key => 270, signature => 200}, sqisign:sizes(p324_3)),
     ?_assertEqual(#{public_key => 129, secret_key => 417, signature => 306}, sqisign:sizes(p500_27)),
     ?_assertEqual(#{public_key => 169, secret_key => 549, signature => 406}, sqisign:sizes(p664_17))].

levels_match_sizes_test() ->
    [?assert(is_map(sqisign:sizes(L))) || L <- sqisign:levels()].

unknown_level_test_() ->
    [?_assertError(badarg, sqisign:sizes(Bad)) || Bad <- [p999_1, "p324_3", <<"p324_3">>, 1, undefined]].

backend_test() ->
    ?assert(lists:member(sqisign:backend(), [ref, arm64, broadwell])).

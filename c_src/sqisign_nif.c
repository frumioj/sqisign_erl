/* Erlang NIF for SQIsign. Phase 1: parameter-set metadata only. */
#include <string.h>

#include <erl_nif.h>

#include "variant.h"

static ERL_NIF_TERM atom_p324_3;
static ERL_NIF_TERM atom_p500_27;
static ERL_NIF_TERM atom_p664_17;
static ERL_NIF_TERM atom_public_key;
static ERL_NIF_TERM atom_secret_key;
static ERL_NIF_TERM atom_signature;

static const sqisign_nif_variant_t *
lookup_level(ERL_NIF_TERM level)
{
    if (enif_is_identical(level, atom_p324_3))
        return &sqisign_nif_p324_3;
    if (enif_is_identical(level, atom_p500_27))
        return &sqisign_nif_p500_27;
    if (enif_is_identical(level, atom_p664_17))
        return &sqisign_nif_p664_17;
    return NULL;
}

/* sizes(Level) -> #{public_key := N, secret_key := N, signature := N} */
static ERL_NIF_TERM
sizes_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    const sqisign_nif_variant_t *v = lookup_level(argv[0]);
    if (v == NULL)
        return enif_make_badarg(env);

    ERL_NIF_TERM keys[3] = { atom_public_key, atom_secret_key, atom_signature };
    ERL_NIF_TERM vals[3] = {
        enif_make_uint64(env, v->public_key_bytes),
        enif_make_uint64(env, v->secret_key_bytes),
        enif_make_uint64(env, v->signature_bytes),
    };
    ERL_NIF_TERM map;
    if (!enif_make_map_from_arrays(env, keys, vals, 3, &map))
        return enif_make_badarg(env);
    return map;
}

/* backend() -> ref | broadwell | arm64 */
static ERL_NIF_TERM
backend_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    (void)argv;
    return enif_make_atom(env, SQISIGN_NIF_BACKEND);
}

/* Sanity check that the linked library agrees with the level names. */
static int
check_variant(const sqisign_nif_variant_t *v, const char *expected_name)
{
    return strcmp(v->name, expected_name) == 0 && v->keypair != NULL && v->sign != NULL && v->verify != NULL;
}

static int
load(ErlNifEnv *env, void **priv_data, ERL_NIF_TERM load_info)
{
    (void)priv_data;
    (void)load_info;
    if (!check_variant(&sqisign_nif_p324_3, "SQIsign_p324_3") ||
        !check_variant(&sqisign_nif_p500_27, "SQIsign_p500_27") ||
        !check_variant(&sqisign_nif_p664_17, "SQIsign_p664_17"))
        return 1;

    atom_p324_3 = enif_make_atom(env, "p324_3");
    atom_p500_27 = enif_make_atom(env, "p500_27");
    atom_p664_17 = enif_make_atom(env, "p664_17");
    atom_public_key = enif_make_atom(env, "public_key");
    atom_secret_key = enif_make_atom(env, "secret_key");
    atom_signature = enif_make_atom(env, "signature");
    return 0;
}

/* No per-module state, so reloading the module is always safe. */
static int
upgrade(ErlNifEnv *env, void **priv_data, void **old_priv_data, ERL_NIF_TERM load_info)
{
    (void)old_priv_data;
    return load(env, priv_data, load_info);
}

static ErlNifFunc nif_funcs[] = {
    { "sizes", 1, sizes_nif, 0 },
    { "backend", 0, backend_nif, 0 },
};

ERL_NIF_INIT(sqisign, nif_funcs, load, NULL, upgrade, NULL)

/* Erlang NIF for SQIsign.
 *
 * keypair/sign/verify run on dirty CPU schedulers: they take 2-110 ms, far
 * over the ~1 ms a NIF may block a normal scheduler. Their peak stack use
 * (measured ~190 KiB for p664_17 sign) fits the default dirty CPU scheduler
 * stack (+sssdcpu 40 kilowords = 320 KiB on 64-bit).
 *
 * Every length is checked here before calling the library: the C API takes
 * raw pointers and trusts that keys and signatures have their exact size.
 */
#include <string.h>

#include <erl_nif.h>

#include "variant.h"

static ERL_NIF_TERM atom_p324_3;
static ERL_NIF_TERM atom_p500_27;
static ERL_NIF_TERM atom_p664_17;
static ERL_NIF_TERM atom_public_key;
static ERL_NIF_TERM atom_secret_key;
static ERL_NIF_TERM atom_signature;
static ERL_NIF_TERM atom_ok;
static ERL_NIF_TERM atom_error;
static ERL_NIF_TERM atom_true;
static ERL_NIF_TERM atom_false;
static ERL_NIF_TERM atom_keygen_failed;
static ERL_NIF_TERM atom_sign_failed;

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

/* keypair(Level) -> {ok, PublicKey, SecretKey} | {error, keygen_failed}
 * Dirty CPU. */
static ERL_NIF_TERM
keypair_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    const sqisign_nif_variant_t *v = lookup_level(argv[0]);
    if (v == NULL)
        return enif_make_badarg(env);

    /* The library writes straight into the result binaries, so the secret key
       exists only in its Erlang binary (and the library's own stack). */
    ERL_NIF_TERM pk_term, sk_term;
    unsigned char *pk = enif_make_new_binary(env, v->public_key_bytes, &pk_term);
    unsigned char *sk = enif_make_new_binary(env, v->secret_key_bytes, &sk_term);
    if (pk == NULL || sk == NULL)
        return enif_raise_exception(env, enif_make_atom(env, "enomem"));

    if (v->keypair(pk, sk) != 0) {
        /* Don't leave a partial secret key in a binary that becomes garbage. */
        memset(sk, 0, v->secret_key_bytes);
        return enif_make_tuple2(env, atom_error, atom_keygen_failed);
    }
    return enif_make_tuple3(env, atom_ok, pk_term, sk_term);
}

/* sign(Level, Message :: iodata(), SecretKey) -> {ok, Signature} | {error, sign_failed}
 * Dirty CPU. Raises badarg for an unknown level, non-iodata message, or a
 * secret key that is not a binary of the level's secret key size. */
static ERL_NIF_TERM
sign_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    const sqisign_nif_variant_t *v = lookup_level(argv[0]);
    ErlNifBinary msg, sk;
    if (v == NULL || !enif_inspect_iolist_as_binary(env, argv[1], &msg) ||
        !enif_inspect_binary(env, argv[2], &sk) || sk.size != v->secret_key_bytes)
        return enif_make_badarg(env);

    ERL_NIF_TERM sig_term;
    unsigned char *sig = enif_make_new_binary(env, v->signature_bytes, &sig_term);
    if (sig == NULL)
        return enif_raise_exception(env, enif_make_atom(env, "enomem"));

    unsigned long long siglen = 0;
    if (v->sign(sig, &siglen, msg.data, msg.size, sk.data) != 0 || siglen != v->signature_bytes)
        return enif_make_tuple2(env, atom_error, atom_sign_failed);
    return enif_make_tuple2(env, atom_ok, sig_term);
}

/* verify(Level, Message :: iodata(), Signature, PublicKey) -> boolean()
 * Dirty CPU. Signature and public key usually come from untrusted input, so
 * any binary is accepted and a wrong size is simply invalid (false). Raises
 * badarg only for an unknown level or arguments of the wrong type. */
static ERL_NIF_TERM
verify_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    const sqisign_nif_variant_t *v = lookup_level(argv[0]);
    ErlNifBinary msg, sig, pk;
    if (v == NULL || !enif_inspect_iolist_as_binary(env, argv[1], &msg) ||
        !enif_inspect_binary(env, argv[2], &sig) || !enif_inspect_binary(env, argv[3], &pk))
        return enif_make_badarg(env);

    if (sig.size != v->signature_bytes || pk.size != v->public_key_bytes)
        return atom_false;

    return v->verify(sig.data, sig.size, msg.data, msg.size, pk.data) == 0 ? atom_true : atom_false;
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
    atom_ok = enif_make_atom(env, "ok");
    atom_error = enif_make_atom(env, "error");
    atom_true = enif_make_atom(env, "true");
    atom_false = enif_make_atom(env, "false");
    atom_keygen_failed = enif_make_atom(env, "keygen_failed");
    atom_sign_failed = enif_make_atom(env, "sign_failed");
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
    { "keypair", 1, keypair_nif, ERL_NIF_DIRTY_JOB_CPU_BOUND },
    { "sign", 3, sign_nif, ERL_NIF_DIRTY_JOB_CPU_BOUND },
    { "verify", 4, verify_nif, ERL_NIF_DIRTY_JOB_CPU_BOUND },
};

ERL_NIF_INIT(sqisign, nif_funcs, load, NULL, upgrade, NULL)

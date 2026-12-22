/* Erlang NIF for SQIsign.
 *
 * Secret keys never enter the VM as bytes unless the caller asks
 * (import_secret_key/2, export_secret_key/1). They are resources: the encoded
 * key lives in its own locked page (secure.c), wiped by destroy_secret_key/1
 * or when the resource is garbage collected. A resource term prints as a
 * reference, so keys stay out of logs, crash dumps and stack traces.
 *
 * keypair and sign run the library on a private stack that is wiped
 * afterwards (secure_run_on_private_stack), because the library leaves the
 * decoded key and its intermediates on the stack. The calling dirty CPU
 * scheduler waits for it. verify uses no secrets and runs on the dirty CPU
 * scheduler's own stack (verification of p664_17 needs well under its
 * default 320 KiB).
 *
 * Every length is checked here before calling the library: the C API takes
 * raw pointers and trusts that keys and signatures have their exact size.
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <erl_nif.h>

#include "hedge.h"
#include "secure.h"
#include "variant.h"

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

/* Largest secret key of any level (549 bytes for p664_17), with room. */
#define MAX_SECRET_KEY_BYTES 1024
#define MAX_PATH_BYTES 4096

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
static ERL_NIF_TERM atom_verify_failed;
static ERL_NIF_TERM atom_destroyed;
static ERL_NIF_TERM atom_level;
static ERL_NIF_TERM atom_memory_locked;
static ERL_NIF_TERM atom_live_secret_keys;
static ERL_NIF_TERM atom_mlock_failures;
static ERL_NIF_TERM atom_private_stack_bytes;
static ERL_NIF_TERM atom_invalid_key_size;
static ERL_NIF_TERM atom_not_regular_file;

/* ------------------------------------------------------------------ */
/* Levels */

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

static ERL_NIF_TERM
level_atom(const sqisign_nif_variant_t *v)
{
    if (v == &sqisign_nif_p324_3)
        return atom_p324_3;
    if (v == &sqisign_nif_p500_27)
        return atom_p500_27;
    return atom_p664_17;
}

/* ------------------------------------------------------------------ */
/* Secret key resources */

typedef struct
{
    const sqisign_nif_variant_t *v;
    ErlNifMutex *lock;  /* guards mem and destroyed */
    secure_region_t mem; /* the encoded secret key */
    int destroyed;
    int counted; /* included in live_keys */
} secret_key_res_t;

static ErlNifResourceType *secret_key_type;
static long live_keys;

static void
secret_key_dtor(ErlNifEnv *env, void *obj)
{
    (void)env;
    secret_key_res_t *k = obj;
    secure_region_free(&k->mem);
    if (k->lock != NULL)
        enif_mutex_destroy(k->lock);
    if (k->counted)
        __atomic_sub_fetch(&live_keys, 1, __ATOMIC_RELAXED);
}

/* A new key resource with an uninitialised locked page for its bytes, or
 * NULL if memory runs out. The caller owns one reference. */
static secret_key_res_t *
secret_key_new(const sqisign_nif_variant_t *v)
{
    secret_key_res_t *k = enif_alloc_resource(secret_key_type, sizeof(*k));
    if (k == NULL)
        return NULL;
    memset(k, 0, sizeof(*k));
    k->v = v;
    k->lock = enif_mutex_create("sqisign_secret_key");
    if (k->lock == NULL || secure_region_alloc(&k->mem, v->secret_key_bytes, 0) != 0) {
        enif_release_resource(k);
        return NULL;
    }
    k->counted = 1;
    __atomic_add_fetch(&live_keys, 1, __ATOMIC_RELAXED);
    return k;
}

/* Hand the caller's reference to the VM. */
static ERL_NIF_TERM
secret_key_term(ErlNifEnv *env, secret_key_res_t *k)
{
    ERL_NIF_TERM t = enif_make_resource(env, k);
    enif_release_resource(k);
    return t;
}

static ERL_NIF_TERM
enomem(ErlNifEnv *env)
{
    return enif_raise_exception(env, enif_make_atom(env, "enomem"));
}

static ERL_NIF_TERM
error_tuple(ErlNifEnv *env, ERL_NIF_TERM reason)
{
    return enif_make_tuple2(env, atom_error, reason);
}

/* Copy the key's bytes out under its lock. Returns 0, or -1 if destroyed. */
static int
secret_key_copy(secret_key_res_t *k, unsigned char *out, size_t offset, size_t n)
{
    int rc = -1;
    enif_mutex_lock(k->lock);
    if (!k->destroyed) {
        memcpy(out, k->mem.base + offset, n);
        rc = 0;
    }
    enif_mutex_unlock(k->lock);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Metadata */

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

/* info() -> #{live_secret_keys, mlock_failures, private_stack_bytes} */
static ERL_NIF_TERM
info_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    (void)argv;
    ERL_NIF_TERM keys[3] = { atom_live_secret_keys, atom_mlock_failures, atom_private_stack_bytes };
    ERL_NIF_TERM vals[3] = {
        enif_make_long(env, __atomic_load_n(&live_keys, __ATOMIC_RELAXED)),
        enif_make_ulong(env, secure_mlock_failures()),
        enif_make_uint64(env, secure_private_stack_bytes()),
    };
    ERL_NIF_TERM map;
    if (!enif_make_map_from_arrays(env, keys, vals, 3, &map))
        return enif_make_badarg(env);
    return map;
}

/* ------------------------------------------------------------------ */
/* Key generation and signing, on a private stack */

struct keypair_job
{
    const sqisign_nif_variant_t *v;
    unsigned char *pk;
    unsigned char *sk; /* the new key's locked page */
    int rc;
};

static void
keypair_job_run(void *p)
{
    struct keypair_job *j = p;
    j->rc = j->v->keypair(j->pk, j->sk);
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

    ERL_NIF_TERM pk_term;
    unsigned char *pk = enif_make_new_binary(env, v->public_key_bytes, &pk_term);
    secret_key_res_t *k = secret_key_new(v);
    if (pk == NULL || k == NULL) {
        if (k != NULL)
            enif_release_resource(k);
        return enomem(env);
    }

    /* The library writes the secret key straight into its locked page. */
    struct keypair_job j = { v, pk, k->mem.base, -1 };
    if (secure_run_on_private_stack(keypair_job_run, &j) != 0 || j.rc != 0) {
        enif_release_resource(k); /* the destructor wipes the page */
        return error_tuple(env, atom_keygen_failed);
    }
    return enif_make_tuple3(env, atom_ok, pk_term, secret_key_term(env, k));
}

struct sign_job
{
    secret_key_res_t *key;
    const unsigned char *msg;
    size_t msg_len;
    unsigned char *sig;
    const unsigned char *rnd; /* HEDGE_RANDOMNESS_BYTES, or NULL for fresh */
    int destroyed;
    int verify_failed;
    int rc;
};

static void
sign_job_run(void *p)
{
    struct sign_job *j = p;
    const sqisign_nif_variant_t *v = j->key->v;
    /* A copy on this stack, so the key's lock is held only for the copy and
       destroy_secret_key/1 never waits for a signature. The stack, copy
       included, is wiped when this returns. The encoding starts with the
       public key. */
    unsigned char sk[MAX_SECRET_KEY_BYTES];
    unsigned char rnd[HEDGE_RANDOMNESS_BYTES];
    j->rc = -1;
    if (secret_key_copy(j->key, sk, 0, v->secret_key_bytes) != 0) {
        j->destroyed = 1;
        return;
    }
    if (j->rnd != NULL)
        memcpy(rnd, j->rnd, sizeof(rnd));
    else if (hedge_fresh_randomness(rnd) != 0)
        return;

    /* The library's single draw of randomness gets the hedged seed (hedge.h).
       Signing counts only if it took exactly that draw. */
    hedge_arm(sk, v->secret_key_bytes, sk, v->public_key_bytes, j->msg, j->msg_len, rnd);
    unsigned long long siglen = 0;
    int rc = v->sign(j->sig, &siglen, j->msg, j->msg_len, sk);
    if (!hedge_disarm())
        rc = -1;
    if (rc == 0 && siglen != v->signature_bytes)
        rc = -1;

    /* Verify before release: a fault that changed the challenge or the
       response must not produce a signature. */
    if (rc == 0 && v->verify(j->sig, siglen, j->msg, j->msg_len, sk) != 0) {
        j->verify_failed = 1;
        rc = -1;
    }
    if (rc != 0)
        secure_wipe(j->sig, v->signature_bytes);
    j->rc = rc;
}

/* sign_nif(Level, Message :: iodata(), SecretKey, Randomness :: binary()) ->
 *     {ok, Signature} | {error, sign_failed | verify_failed | destroyed}
 * Dirty CPU. Randomness is <<>> for fresh randomness from the system, or
 * HEDGE_RANDOMNESS_BYTES chosen by the caller. Raises badarg for an unknown
 * level, a non-iodata message, a SecretKey that is not a secret key handle,
 * one of another level, or randomness of another size. */
static ERL_NIF_TERM
sign_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    const sqisign_nif_variant_t *v = lookup_level(argv[0]);
    ErlNifBinary msg, rnd;
    secret_key_res_t *k;
    if (v == NULL || !enif_inspect_iolist_as_binary(env, argv[1], &msg) ||
        !enif_get_resource(env, argv[2], secret_key_type, (void **)&k) || k->v != v ||
        !enif_inspect_binary(env, argv[3], &rnd) || (rnd.size != 0 && rnd.size != HEDGE_RANDOMNESS_BYTES))
        return enif_make_badarg(env);

    ERL_NIF_TERM sig_term;
    unsigned char *sig = enif_make_new_binary(env, v->signature_bytes, &sig_term);
    if (sig == NULL)
        return enomem(env);

    /* The resource, the message and the randomness stay alive: argv holds
       them until we return, and we return only after the thread is joined. */
    struct sign_job j = { k, msg.data, msg.size, sig, rnd.size ? rnd.data : NULL, 0, 0, -1 };
    if (secure_run_on_private_stack(sign_job_run, &j) != 0)
        return error_tuple(env, atom_sign_failed);
    if (j.destroyed)
        return error_tuple(env, atom_destroyed);
    if (j.verify_failed)
        return error_tuple(env, atom_verify_failed);
    if (j.rc != 0)
        return error_tuple(env, atom_sign_failed);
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

/* ------------------------------------------------------------------ */
/* Key handle operations */

static int
get_key(ErlNifEnv *env, ERL_NIF_TERM t, secret_key_res_t **k)
{
    return enif_get_resource(env, t, secret_key_type, (void **)k);
}

/* import_secret_key(Level, Binary) -> {ok, SecretKey}
 * Raises badarg for an unknown level or a binary of the wrong size. The
 * caller's binary is not (cannot be) wiped. */
static ERL_NIF_TERM
import_secret_key_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    const sqisign_nif_variant_t *v = lookup_level(argv[0]);
    ErlNifBinary bin;
    if (v == NULL || !enif_inspect_binary(env, argv[1], &bin) || bin.size != v->secret_key_bytes)
        return enif_make_badarg(env);

    secret_key_res_t *k = secret_key_new(v);
    if (k == NULL)
        return enomem(env);
    memcpy(k->mem.base, bin.data, bin.size);
    return enif_make_tuple2(env, atom_ok, secret_key_term(env, k));
}

/* export_secret_key(SecretKey) -> {ok, Binary} | {error, destroyed} */
static ERL_NIF_TERM
export_secret_key_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    secret_key_res_t *k;
    if (!get_key(env, argv[0], &k))
        return enif_make_badarg(env);

    ErlNifBinary bin;
    if (!enif_alloc_binary(k->v->secret_key_bytes, &bin))
        return enomem(env);
    if (secret_key_copy(k, bin.data, 0, bin.size) != 0) {
        enif_release_binary(&bin);
        return error_tuple(env, atom_destroyed);
    }
    return enif_make_tuple2(env, atom_ok, enif_make_binary(env, &bin));
}

/* public_key(SecretKey) -> {ok, PublicKey} | {error, destroyed}
 * The secret key encoding starts with the public key. */
static ERL_NIF_TERM
public_key_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    secret_key_res_t *k;
    if (!get_key(env, argv[0], &k))
        return enif_make_badarg(env);

    ERL_NIF_TERM pk_term;
    unsigned char *pk = enif_make_new_binary(env, k->v->public_key_bytes, &pk_term);
    if (pk == NULL)
        return enomem(env);
    if (secret_key_copy(k, pk, 0, k->v->public_key_bytes) != 0)
        return error_tuple(env, atom_destroyed);
    return enif_make_tuple2(env, atom_ok, pk_term);
}

/* secret_key_info(SecretKey) -> #{level, memory_locked, destroyed} */
static ERL_NIF_TERM
secret_key_info_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    secret_key_res_t *k;
    if (!get_key(env, argv[0], &k))
        return enif_make_badarg(env);

    enif_mutex_lock(k->lock);
    int destroyed = k->destroyed, locked = k->mem.locked;
    enif_mutex_unlock(k->lock);

    ERL_NIF_TERM keys[3] = { atom_level, atom_memory_locked, atom_destroyed };
    ERL_NIF_TERM vals[3] = { level_atom(k->v), locked ? atom_true : atom_false, destroyed ? atom_true : atom_false };
    ERL_NIF_TERM map;
    if (!enif_make_map_from_arrays(env, keys, vals, 3, &map))
        return enif_make_badarg(env);
    return map;
}

/* destroy_secret_key(SecretKey) -> ok
 * Wipes and frees the key now. Idempotent. */
static ERL_NIF_TERM
destroy_secret_key_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    secret_key_res_t *k;
    if (!get_key(env, argv[0], &k))
        return enif_make_badarg(env);

    enif_mutex_lock(k->lock);
    if (!k->destroyed) {
        secure_region_free(&k->mem);
        k->destroyed = 1;
    }
    enif_mutex_unlock(k->lock);
    return atom_ok;
}

/* ------------------------------------------------------------------ */
/* Key files (dirty I/O) */

static ERL_NIF_TERM
errno_atom(ErlNifEnv *env, int e)
{
    const char *name;
    switch (e) {
        case ENOENT: name = "enoent"; break;
        case EACCES: name = "eacces"; break;
        case EPERM: name = "eperm"; break;
        case EEXIST: name = "eexist"; break;
        case ELOOP: name = "eloop"; break;
        case EISDIR: name = "eisdir"; break;
        case ENOTDIR: name = "enotdir"; break;
        case ENOSPC: name = "enospc"; break;
        case EROFS: name = "erofs"; break;
        case ENAMETOOLONG: name = "enametoolong"; break;
        case EMFILE: name = "emfile"; break;
        case ENFILE: name = "enfile"; break;
        case EINVAL: name = "einval"; break;
#ifdef EDQUOT
        case EDQUOT: name = "edquot"; break;
#endif
        default: name = "eio"; break;
    }
    return enif_make_atom(env, name);
}

/* A NUL-terminated copy of a binary path, or 0 if it does not fit or
 * contains a NUL. */
static int
get_path(ErlNifEnv *env, ERL_NIF_TERM t, char out[MAX_PATH_BYTES])
{
    ErlNifBinary b;
    if (!enif_inspect_binary(env, t, &b) || b.size == 0 || b.size >= MAX_PATH_BYTES ||
        memchr(b.data, 0, b.size) != NULL)
        return 0;
    memcpy(out, b.data, b.size);
    out[b.size] = 0;
    return 1;
}

static int
write_all(int fd, const unsigned char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* save_secret_key(SecretKey, Path :: binary()) -> ok | {error, Reason}
 * Dirty I/O. Creates a new file, mode 0600; fails with eexist if the path
 * exists (a symbolic link included), so it never overwrites or follows. */
static ERL_NIF_TERM
save_secret_key_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    secret_key_res_t *k;
    char path[MAX_PATH_BYTES];
    if (!get_key(env, argv[0], &k) || !get_path(env, argv[1], path))
        return enif_make_badarg(env);

    unsigned char buf[MAX_SECRET_KEY_BYTES];
    size_t n = k->v->secret_key_bytes;
    if (secret_key_copy(k, buf, 0, n) != 0)
        return error_tuple(env, atom_destroyed);

    ERL_NIF_TERM result = atom_ok;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        result = error_tuple(env, errno_atom(env, errno));
    } else {
        if (write_all(fd, buf, n) != 0 || fsync(fd) != 0) {
            result = error_tuple(env, errno_atom(env, errno));
            close(fd);
            unlink(path); /* we created it: remove the partial file */
        } else if (close(fd) != 0) {
            result = error_tuple(env, errno_atom(env, errno));
            unlink(path);
        }
    }
    secure_wipe(buf, sizeof(buf));
    return result;
}

/* load_secret_key(Level, Path :: binary()) -> {ok, SecretKey} | {error, Reason}
 * Dirty I/O. Reads straight into the key's locked page. Refuses a symbolic
 * link (eloop) and anything but a regular file of the level's size. */
static ERL_NIF_TERM
load_secret_key_nif(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[])
{
    (void)argc;
    const sqisign_nif_variant_t *v = lookup_level(argv[0]);
    char path[MAX_PATH_BYTES];
    if (v == NULL || !get_path(env, argv[1], path))
        return enif_make_badarg(env);

    /* O_NONBLOCK: opening a FIFO must not block; it is then refused below. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return error_tuple(env, errno_atom(env, errno));

    ERL_NIF_TERM result;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        result = error_tuple(env, errno_atom(env, errno));
    } else if (!S_ISREG(st.st_mode)) {
        result = error_tuple(env, atom_not_regular_file);
    } else if ((size_t)st.st_size != v->secret_key_bytes) {
        result = error_tuple(env, atom_invalid_key_size);
    } else {
        secret_key_res_t *k = secret_key_new(v);
        if (k == NULL) {
            close(fd);
            return enomem(env);
        }
        size_t got = 0;
        int err = 0;
        while (got < v->secret_key_bytes) {
            ssize_t r = read(fd, k->mem.base + got, v->secret_key_bytes - got);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0) {
                err = r < 0 ? errno : 0;
                break;
            }
            got += (size_t)r;
        }
        if (got != v->secret_key_bytes) {
            enif_release_resource(k); /* wipes the partial key */
            result = err ? error_tuple(env, errno_atom(env, err)) : error_tuple(env, atom_invalid_key_size);
        } else {
            result = enif_make_tuple2(env, atom_ok, secret_key_term(env, k));
        }
    }
    close(fd);
    return result;
}

/* ------------------------------------------------------------------ */
/* Loading */

/* Sanity check that the linked library agrees with the level names. */
static int
check_variant(const sqisign_nif_variant_t *v, const char *expected_name)
{
    return strcmp(v->name, expected_name) == 0 && v->keypair != NULL && v->sign != NULL && v->verify != NULL &&
           v->secret_key_bytes <= MAX_SECRET_KEY_BYTES && v->public_key_bytes <= v->secret_key_bytes;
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

    /* TAKEOVER: on a code upgrade, keys made by the old library stay valid
       and get this library's destructor. */
    secret_key_type = enif_open_resource_type(env, NULL, "sqisign_secret_key", secret_key_dtor,
                                              ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
    if (secret_key_type == NULL)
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
    atom_verify_failed = enif_make_atom(env, "verify_failed");
    atom_destroyed = enif_make_atom(env, "destroyed");
    atom_level = enif_make_atom(env, "level");
    atom_memory_locked = enif_make_atom(env, "memory_locked");
    atom_live_secret_keys = enif_make_atom(env, "live_secret_keys");
    atom_mlock_failures = enif_make_atom(env, "mlock_failures");
    atom_private_stack_bytes = enif_make_atom(env, "private_stack_bytes");
    atom_invalid_key_size = enif_make_atom(env, "invalid_key_size");
    atom_not_regular_file = enif_make_atom(env, "not_regular_file");
    return 0;
}

static int
upgrade(ErlNifEnv *env, void **priv_data, void **old_priv_data, ERL_NIF_TERM load_info)
{
    (void)old_priv_data;
    return load(env, priv_data, load_info);
}

static ErlNifFunc nif_funcs[] = {
    { "sizes", 1, sizes_nif, 0 },
    { "backend", 0, backend_nif, 0 },
    { "info", 0, info_nif, 0 },
    { "keypair", 1, keypair_nif, ERL_NIF_DIRTY_JOB_CPU_BOUND },
    { "sign_nif", 4, sign_nif, ERL_NIF_DIRTY_JOB_CPU_BOUND },
    { "verify", 4, verify_nif, ERL_NIF_DIRTY_JOB_CPU_BOUND },
    { "import_secret_key", 2, import_secret_key_nif, 0 },
    { "export_secret_key", 1, export_secret_key_nif, 0 },
    { "public_key", 1, public_key_nif, 0 },
    { "secret_key_info", 1, secret_key_info_nif, 0 },
    { "destroy_secret_key", 1, destroy_secret_key_nif, 0 },
    { "save_secret_key_nif", 2, save_secret_key_nif, ERL_NIF_DIRTY_JOB_IO_BOUND },
    { "load_secret_key_nif", 2, load_secret_key_nif, ERL_NIF_DIRTY_JOB_IO_BOUND },
};

ERL_NIF_INIT(sqisign, nif_funcs, load, NULL, upgrade, NULL)

/* Compiled once per SQIsign level, with SQISIGN_VARIANT and
   SQISIGN_NIF_VARIANT set by CMake. api.h maps crypto_sign_* to that level's
   namespaced symbols. */
#include <api.h>

#include "variant.h"

#ifndef SQISIGN_NIF_VARIANT
#error "SQISIGN_NIF_VARIANT must be defined"
#endif

const sqisign_nif_variant_t SQISIGN_NIF_VARIANT = {
    .name = CRYPTO_ALGNAME,
    .public_key_bytes = CRYPTO_PUBLICKEYBYTES,
    .secret_key_bytes = CRYPTO_SECRETKEYBYTES,
    .signature_bytes = CRYPTO_BYTES,
    .keypair = crypto_sign_keypair,
    .sign = crypto_sign_signature,
    .verify = crypto_sign_verify,
};

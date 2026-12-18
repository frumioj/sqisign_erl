#ifndef SQISIGN_NIF_VARIANT_H
#define SQISIGN_NIF_VARIANT_H

#include <stddef.h>

/* One SQIsign parameter set as seen by the NIF: its encoded sizes and its
   NIST-API entry points. Defined once per level in variant.c. */
typedef struct {
    const char *name;
    size_t public_key_bytes;
    size_t secret_key_bytes;
    size_t signature_bytes;
    int (*keypair)(unsigned char *pk, unsigned char *sk);
    int (*sign)(unsigned char *sig, unsigned long long *siglen,
                const unsigned char *m, unsigned long long mlen,
                const unsigned char *sk);
    int (*verify)(const unsigned char *sig, unsigned long long siglen,
                  const unsigned char *m, unsigned long long mlen,
                  const unsigned char *pk);
} sqisign_nif_variant_t;

extern const sqisign_nif_variant_t sqisign_nif_p324_3;
extern const sqisign_nif_variant_t sqisign_nif_p500_27;
extern const sqisign_nif_variant_t sqisign_nif_p664_17;

#endif

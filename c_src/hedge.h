/* Hedged signing: the seed SQIsign signs with, bound to the key, the
 * message and fresh randomness.
 *
 * Every random choice in a SQIsign signature comes from one 48-byte seed,
 * which the library takes in a single randombytes() call (prng_seed()). The
 * NIF builds prng.c with randombytes renamed to sqisign_nif_randombytes, so
 * that call lands here. While a sign job has armed the hedge on its thread,
 * it returns
 *
 *   SHAKE256( "SQIsign-hedged-v1"
 *           || u16be(len sk) || sk || u16be(len pk) || pk
 *           || u64be(len msg) || msg || rnd )            truncated to 48 bytes
 *
 * once, and fails every later request on that thread until disarmed, so a
 * library that drew its randomness differently would fail to sign rather
 * than bypass the hedge. Unarmed (key generation), it is the system
 * randombytes(). sqisign-rs's SigningKey::sign_hedged_with_randomness uses
 * the same derivation.
 */
#ifndef SQISIGN_NIF_HEDGE_H
#define SQISIGN_NIF_HEDGE_H

#include <stddef.h>

#define HEDGE_RANDOMNESS_BYTES 32
#define HEDGE_SEED_BYTES 48

/* Fill rnd from the system generator. 0 on success, -1 on failure. */
int hedge_fresh_randomness(unsigned char rnd[HEDGE_RANDOMNESS_BYTES]);

/* Derive the seed and arm the calling thread's hedge with it. */
void hedge_arm(const unsigned char *sk, size_t sk_len, const unsigned char *pk, size_t pk_len,
               const unsigned char *msg, size_t msg_len, const unsigned char rnd[HEDGE_RANDOMNESS_BYTES]);

/* Wipe the calling thread's seed and return to the system generator.
 * Returns 1 if, since hedge_arm, the seed was taken once and nothing else
 * was asked for; else 0. */
int hedge_disarm(void);

/* What prng.c calls in place of randombytes(). */
int sqisign_nif_randombytes(unsigned char *x, unsigned long long xlen);

#endif

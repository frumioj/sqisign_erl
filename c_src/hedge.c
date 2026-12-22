/* Hedged signing; see hedge.h. */
#include <stdint.h>
#include <string.h>

#include <fips202.h>

#include "hedge.h"
#include "secure.h"

/* The system generator, from SQIsign's randombytes_system.c. */
int randombytes(unsigned char *x, unsigned long long xlen);

static const char hedge_domain[] = "SQIsign-hedged-v1";

enum hedge_state
{
    HEDGE_IDLE = 0, /* the system generator */
    HEDGE_ARMED,    /* the seed, once */
    HEDGE_SPENT     /* fail */
};

/* Per thread: each sign job runs on its own thread (secure.c), and the
 * library's PRNG state is thread-local too. */
static _Thread_local struct
{
    enum hedge_state state;
    int good; /* seed draws */
    int bad;  /* refused draws */
    unsigned char seed[HEDGE_SEED_BYTES];
} hedge;

int
hedge_fresh_randomness(unsigned char rnd[HEDGE_RANDOMNESS_BYTES])
{
    return randombytes(rnd, HEDGE_RANDOMNESS_BYTES) == 0 ? 0 : -1;
}

static void
absorb_framed(shake256incctx *h, const unsigned char *p, size_t n, int len_bytes)
{
    unsigned char len[8];
    uint64_t v = (uint64_t)n;
    for (int i = len_bytes - 1; i >= 0; i--) {
        len[i] = (unsigned char)(v & 0xff);
        v >>= 8;
    }
    shake256_inc_absorb(h, len, (size_t)len_bytes);
    shake256_inc_absorb(h, p, n);
}

void
hedge_arm(const unsigned char *sk, size_t sk_len, const unsigned char *pk, size_t pk_len,
          const unsigned char *msg, size_t msg_len, const unsigned char rnd[HEDGE_RANDOMNESS_BYTES])
{
    shake256incctx h;
    shake256_inc_init(&h);
    shake256_inc_absorb(&h, (const unsigned char *)hedge_domain, sizeof(hedge_domain) - 1);
    absorb_framed(&h, sk, sk_len, 2);
    absorb_framed(&h, pk, pk_len, 2);
    absorb_framed(&h, msg, msg_len, 8);
    shake256_inc_absorb(&h, rnd, HEDGE_RANDOMNESS_BYTES);
    shake256_inc_finalize(&h);
    shake256_inc_squeeze(hedge.seed, HEDGE_SEED_BYTES, &h);
    shake256_inc_ctx_release(&h);
    secure_wipe(&h, sizeof(h));
    hedge.state = HEDGE_ARMED;
    hedge.good = 0;
    hedge.bad = 0;
}

int
hedge_disarm(void)
{
    int taken = hedge.good == 1 && hedge.bad == 0;
    secure_wipe(hedge.seed, sizeof(hedge.seed));
    hedge.state = HEDGE_IDLE;
    return taken;
}

int
sqisign_nif_randombytes(unsigned char *x, unsigned long long xlen)
{
    switch (hedge.state) {
    case HEDGE_IDLE:
        return randombytes(x, xlen);
    case HEDGE_ARMED:
        if (xlen != HEDGE_SEED_BYTES) {
            secure_wipe(hedge.seed, sizeof(hedge.seed));
            hedge.state = HEDGE_SPENT;
            hedge.bad++;
            return -1;
        }
        memcpy(x, hedge.seed, HEDGE_SEED_BYTES);
        secure_wipe(hedge.seed, sizeof(hedge.seed));
        hedge.state = HEDGE_SPENT;
        hedge.good++;
        return 0;
    default:
        hedge.bad++;
        return -1;
    }
}

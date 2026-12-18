/* Memory for secrets: locked, wiped, kept out of core dumps; and a way to
 * run a function on a private stack that is wiped afterwards. */
#ifndef SQISIGN_NIF_SECURE_H
#define SQISIGN_NIF_SECURE_H

#include <stddef.h>

/* Anonymous mapping, optionally with an inaccessible guard region below it. */
typedef struct
{
    unsigned char *base; /* usable memory */
    size_t size;         /* usable size, a whole number of pages */
    unsigned char *map;  /* whole mapping, guard included */
    size_t map_size;
    int locked; /* mlock succeeded */
} secure_region_t;

/* Wipe memory in a way the compiler cannot remove. */
void secure_wipe(void *p, size_t n);

/* Map at least `size` bytes, plus `guard` inaccessible bytes below them.
 * Locking into RAM is best effort: on failure (typically RLIMIT_MEMLOCK) the
 * region is still returned, with locked = 0, and the failure is counted.
 * Returns 0 on success, -1 if the memory could not be mapped. */
int secure_region_alloc(secure_region_t *r, size_t size, size_t guard);

/* Wipe, unlock and unmap. Safe on a zeroed or already freed region. */
void secure_region_free(secure_region_t *r);

/* Run fn(arg) on a new thread whose stack is a private secure region,
 * wait for it, then wipe and unmap the whole stack. Returns 0 if fn ran,
 * -1 if the stack or thread could not be created. */
int secure_run_on_private_stack(void (*fn)(void *), void *arg);

/* Size of the private stacks. */
size_t secure_private_stack_bytes(void);

/* Counters for info/0. */
unsigned long secure_mlock_failures(void);

#endif

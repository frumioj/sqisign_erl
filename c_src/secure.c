/* See secure.h.
 *
 * SQIsign keeps every intermediate value of key generation and signing in
 * fixed-size integers on the stack (it never allocates), and does not wipe
 * them, nor the decoded secret key. Running those calls on a stack we own
 * and wiping all of it afterwards removes every secret the library leaves
 * behind, without changing the library. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1 /* MAP_ANONYMOUS, madvise flags on glibc */
#endif

#include "secure.h"

#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if !defined(MAP_ANONYMOUS) && defined(MAP_ANON)
#define MAP_ANONYMOUS MAP_ANON
#endif

/* SQIsign signing peaks at ~230 KiB of stack (p664_17, measured); 1 MiB
 * leaves ample room, including glibc's thread descriptor and static TLS,
 * which it places at the top of a caller-provided stack. AddressSanitizer
 * pads every frame, so give it far more. */
#if defined(__SANITIZE_ADDRESS__)
#define SQISIGN_NIF_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SQISIGN_NIF_ASAN 1
#endif
#endif
#ifdef SQISIGN_NIF_ASAN
#define PRIVATE_STACK_BYTES ((size_t)64 << 20)
#else
#define PRIVATE_STACK_BYTES ((size_t)1 << 20)
#endif

static unsigned long mlock_failures;

void
secure_wipe(void *p, size_t n)
{
    if (p == NULL || n == 0)
        return;
    memset(p, 0, n);
    /* The memory is an input to an opaque asm statement that may read it,
       so the memset cannot be removed as a dead store. */
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

static size_t
page_size(void)
{
    long ps = sysconf(_SC_PAGESIZE);
    return ps > 0 ? (size_t)ps : 4096;
}

static size_t
round_up(size_t n, size_t to)
{
    return (n + to - 1) / to * to;
}

int
secure_region_alloc(secure_region_t *r, size_t size, size_t guard)
{
    size_t ps = page_size();
    memset(r, 0, sizeof(*r));
    size = round_up(size == 0 ? 1 : size, ps);
    guard = round_up(guard, ps);

    void *map = mmap(NULL, size + guard, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED)
        return -1;
    r->map = map;
    r->map_size = size + guard;
    r->base = r->map + guard;
    r->size = size;

    if (guard > 0 && mprotect(r->map, guard, PROT_NONE) != 0) {
        munmap(r->map, r->map_size);
        memset(r, 0, sizeof(*r));
        return -1;
    }
#ifdef MADV_DONTDUMP
    (void)madvise(r->map, r->map_size, MADV_DONTDUMP); /* Linux: not in core dumps */
#endif
#ifdef MADV_WIPEONFORK
    (void)madvise(r->map, r->map_size, MADV_WIPEONFORK); /* Linux: zero in a forked child */
#endif
    if (mlock(r->base, r->size) == 0)
        r->locked = 1;
    else
        __atomic_add_fetch(&mlock_failures, 1, __ATOMIC_RELAXED);
    return 0;
}

void
secure_region_free(secure_region_t *r)
{
    if (r->map == NULL)
        return;
    secure_wipe(r->base, r->size);
    if (r->locked)
        (void)munlock(r->base, r->size);
    (void)munmap(r->map, r->map_size);
    memset(r, 0, sizeof(*r));
}

struct trampoline
{
    void (*fn)(void *);
    void *arg;
};

static void *
trampoline(void *p)
{
    struct trampoline *t = p;
    t->fn(t->arg);
    return NULL;
}

int
secure_run_on_private_stack(void (*fn)(void *), void *arg)
{
    secure_region_t stack;
    /* The guard page sits below the stack, which grows down on every
       platform this builds for: an overflow faults instead of running into
       other memory. */
    if (secure_region_alloc(&stack, PRIVATE_STACK_BYTES, page_size()) != 0)
        return -1;

    int ok = 0;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) == 0) {
        struct trampoline t = { fn, arg };
        pthread_t tid;
        if (pthread_attr_setstack(&attr, stack.base, stack.size) == 0 &&
            pthread_create(&tid, &attr, trampoline, &t) == 0) {
            pthread_join(tid, NULL);
            ok = 1;
        }
        pthread_attr_destroy(&attr);
    }
    /* The thread has exited and been joined, so nothing uses the stack. */
    secure_region_free(&stack);
    return ok ? 0 : -1;
}

size_t
secure_private_stack_bytes(void)
{
    return PRIVATE_STACK_BYTES;
}

unsigned long
secure_mlock_failures(void)
{
    return __atomic_load_n(&mlock_failures, __ATOMIC_RELAXED);
}

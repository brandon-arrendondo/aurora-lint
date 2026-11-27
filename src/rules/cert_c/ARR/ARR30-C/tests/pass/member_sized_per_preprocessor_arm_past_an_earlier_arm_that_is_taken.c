/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A member's arm behind an earlier arm whose test holds at the access is never the one built
 *
 * A chain takes its first true arm. Code under `#ifdef B` takes the
 * `#elif defined(B)` arm unless A is defined as well, and then the
 * `#if defined(A)` arm: the `#else` and its two entries are never built
 * with it, so index 5 is within sixteen either way. Likewise an `#else`
 * after an `#ifdef C` is never built under `#ifdef C`.
 */
struct chained {
#if defined(A)
    int k1[16];
#elif defined(B)
    int k1[16];
#else
    int k1[2];
#endif
};

struct after_c {
#ifdef C
    int k2[8];
#elif defined(D)
    int k2[1];
#else
    int k2[1];
#endif
};

static struct chained ch;
static struct after_c ac;

#ifdef B
void under_b(void)
{
    ch.k1[5] = 1;
}
#endif

#ifdef C
void under_c(void)
{
    ac.k2[7] = 1;
}
#endif

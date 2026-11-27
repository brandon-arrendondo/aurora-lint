/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A member's arm says nothing of an access past a #define or #undef of the name it tests
 * Expect: count=2
 *
 * Each arm around a declaration is tested where the declaration is. When
 * the file defines A after it, the `#ifndef A` arm and its four entries
 * are the ones built, and code under the later `#ifdef A` still sees
 * them, so index 10 is past the end. The `#undef` is the same the other
 * way round: the `#ifdef B` arm with its four entries is built, then B
 * goes away before the `#ifndef B` access.
 */
struct defined_after {
#ifndef A
    int k1[4];
#else
    int k1[16];
#endif
};

#define B

struct undefined_after {
#ifdef B
    int k2[4];
#else
    int k2[16];
#endif
};

static struct defined_after da;
static struct undefined_after ua;

#define A
#undef B

#ifdef A
void under_a(void)
{
    da.k1[10] = 1; /* Expect: here */
}
#endif

#ifndef B
void without_b(void)
{
    ua.k2[10] = 1; /* Expect: here */
}
#endif

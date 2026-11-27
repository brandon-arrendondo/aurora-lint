/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A member's later or nested arm is not the one a build takes unless every earlier arm is false
 * Expect: count=3
 *
 * A chain takes its first true arm. Code under `#ifdef B` may be built
 * with A defined as well, which takes the `#if defined(A)` arm and its
 * four entries, so index 10 is past the end there. The same holds for an
 * `#else`: under `#ifdef B` alone the `#ifndef A` arm may be the one, with
 * its two entries. And where the access's tests pick the first arm, a
 * later arm whose test also holds is never taken.
 */
struct chained {
#if defined(A)
    int k1[4];
#elif defined(B)
    int k1[16];
#endif
};

struct nested {
#ifndef A
    int k2[2];
#else
#ifdef B
    int k2[8];
#endif
#endif
};

struct shadowed {
#if defined(A)
    int k3[4];
#elif defined(A) && defined(B)
    int k3[16];
#endif
};

static struct chained ch;
static struct nested ne;
static struct shadowed sh;

#ifdef B
void under_b(void)
{
    ch.k1[10] = 1; /* Expect: here */
    ne.k2[5] = 1; /* Expect: here */
}
#endif

#if defined(A) && defined(B)
void under_a_and_b(void)
{
    sh.k3[10] = 1; /* Expect: here */
}
#endif

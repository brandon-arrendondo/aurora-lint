/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A member's later or nested arm sizes an access whose tests rule out every earlier arm
 *
 * Under `defined(B) && !defined(A)` the `#if defined(A)` arm is false, so
 * the `#elif defined(B)` arm and its sixteen entries are the ones built.
 * Under `defined(A) && defined(B)` the `#ifndef A` arm is false and the
 * nested `#ifdef B` holds, so the eight entries are. And where the
 * access's tests pick the first arm, that arm's size is the one.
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
    int k3[8];
#elif defined(A) && defined(B)
    int k3[2];
#endif
};

static struct chained ch;
static struct nested ne;
static struct shadowed sh;

#if defined(B) && !defined(A)
void under_b_only(void)
{
    ch.k1[10] = 1;
}
#endif

#if defined(A) && defined(B)
void under_a_and_b(void)
{
    ne.k2[5] = 1;
    sh.k3[5] = 1;
}
#endif

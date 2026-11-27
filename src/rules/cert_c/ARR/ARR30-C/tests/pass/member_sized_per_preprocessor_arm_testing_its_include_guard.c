/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A member's arm that tests the include guard's own name, read after the guard defines it
 *
 * The guard's `#ifndef H` is read before its `#define H`, so it says H is
 * undefined; the `#define H` after it runs wherever the guard's arm does,
 * so every arm read after it sees H defined. The `#ifdef H` arm and its
 * sixteen entries are the ones built, and so are the `defined(H) &&
 * defined(W)` arm's under `#if defined(W)`.
 */
#ifndef MEMBER_GUARD_H
#define MEMBER_GUARD_H

struct by_guard {
#ifdef MEMBER_GUARD_H
    int k1[16];
#else
    int k1[4];
#endif
};

struct by_guard_and_w {
#if defined(MEMBER_GUARD_H) && defined(W)
    int k2[16];
#else
    int k2[4];
#endif
};

static struct by_guard g;
static struct by_guard_and_w gw;

#if defined(MEMBER_GUARD_H) && defined(MEMBER_GUARD_H)
void under_the_guard(void)
{
    g.k1[10] = 1;
}
#endif

#if defined(W)
void under_w(void)
{
    gw.k2[10] = 1;
}
#endif

#endif

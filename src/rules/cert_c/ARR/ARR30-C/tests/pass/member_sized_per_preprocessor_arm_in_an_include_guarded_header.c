/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A member sized per arm inside an include guard, and an #undef no build runs
 *
 * The guard's `#define` of its own name is not a name the member's arms
 * test, so it leaves the arm that every build compiling the access takes
 * decided: under `#ifdef WIDE` the member has sixteen entries. Nor does an
 * `#undef WIDE` inside `#if 0`, which no build runs.
 */
#ifndef GUARDED_HEADER_H
#define GUARDED_HEADER_H

struct table {
#ifdef WIDE
    int k[16];
#else
    int k[4];
#endif
};

static struct table t;

#if 0
#undef WIDE
#endif

#ifdef WIDE
void wide(void)
{
    t.k[10] = 1;
}
#endif

#endif

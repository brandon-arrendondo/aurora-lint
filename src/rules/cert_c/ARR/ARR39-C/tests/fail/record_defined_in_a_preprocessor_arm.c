/*
 * Rule: ARR39-C
 * Source: synthetic
 * Status: FAIL - Should trigger ARR39-C violation
 * Expect: count=3
 *
 * A struct defined in a preprocessor arm is complete wherever a later use
 * compiles, whether or not the use is in that arm: the compatibility idiom
 * that defines a struct only when no header did, and a definition only
 * some configurations take. A file-scope pointer keeps its file-scope type
 * in a function whose block defines its own struct of the same tag.
 */

#include <stddef.h>

#ifndef HAVE_STRUCT_COMPAT
struct compat {
    long a;
    long b;
};
#endif

#ifdef WANT_OPTIONAL
struct optional {
    long a;
    long b;
};
#endif

struct outer {
    long a;
    long b;
};

struct outer *outer_items;

struct compat *compat_step(struct compat *c, size_t n)
{
    return c + n * sizeof(long); /* Expect: here */
}

struct optional *optional_step(struct optional *o, size_t n)
{
    return o + n * sizeof(long); /* Expect: here */
}

struct outer *outer_step(size_t n)
{
    struct outer {
        char c;
    };
    return outer_items + n * sizeof(long); /* Expect: here */
}

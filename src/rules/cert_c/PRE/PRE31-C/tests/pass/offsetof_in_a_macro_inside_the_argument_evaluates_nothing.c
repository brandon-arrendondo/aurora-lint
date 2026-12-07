/*
 * Rule: PRE31-C
 * Status: PASS - Should NOT trigger PRE31-C violation
 * Reason: offsetof(type, member) expands to an integer constant expression
 * (C11 7.19p3), so a project macro that computes a size from it evaluates
 * nothing at run time, under every preset. Here no definition of offsetof
 * is in the scan, so it is <stddef.h>'s.
 */

#include <assert.h>

struct level { int segments; };
struct structure { int levels; struct level level[1]; };

#define SZ_STRUCTURE(N) (offsetof(struct structure, level) + (N) * sizeof(struct level))

void check(long bytes, int levels)
{
    assert(bytes == (long)SZ_STRUCTURE(levels + 2));
}

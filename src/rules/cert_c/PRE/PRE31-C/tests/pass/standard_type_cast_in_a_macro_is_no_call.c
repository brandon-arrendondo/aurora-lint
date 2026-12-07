/*
 * Rule: PRE31-C
 * Status: PASS - Should NOT trigger PRE31-C violation
 * Reason: `(size_t)(x)` in a macro body is a cast. size_t is reserved to the
 * implementation (C11 7.1.3), so no function of the program has the name,
 * even where a fortified C library definition written through a macro,
 * like glibc's `__fortify_function size_t __NTH (f (...))`, reads as a
 * function named size_t.
 */

#include <assert.h>

typedef unsigned long size_t;
size_t conversions(char *dst, const char *src, size_t len);
#define __NTH(fct) fct
#define __fortify_function extern __inline __attribute__ ((__always_inline__))

__fortify_function size_t
__NTH (wrapped_conversions (char *dst, const char *src, size_t len))
{
  return conversions (dst, src, len);
}

#define ROUNDED(x) ((size_t)(x) + 1)

void check(long bytes, int n)
{
    assert(bytes == (long)ROUNDED(n));
}

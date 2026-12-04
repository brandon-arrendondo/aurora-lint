/*
 * Rule: ARR38-C
 * Source: regression
 * Status: FAIL - memcpy/memmove reads more bytes from the source than it holds, though the destination has room
 * Expect: count=10
 *
 * `memcpy(d, s, n)` reads `n` bytes from `s` whether or not `d` has room
 * for them, so a copy that fits its destination still reads past a
 * shorter source. The size may be a constant, a variable the text
 * resolves, or one whose largest value at the call is known.
 */
#include <stdlib.h>
#include <string.h>

void constant_size(void)
{
    char dst[256];
    char src[16] = "abc";
    memcpy(dst, src, 200); /* Expect: here */
}

void destination_too_small_as_well(void)
{
    char dst[8];
    char src[16] = "abc";
    memcpy(dst, src, 16); /* Expect: here */
}

void variable_size(void)
{
    char dst[256];
    char src[16] = "abc";
    size_t n = 200;
    memcpy(dst, src, n); /* Expect: here */
}

void bounded_size_past_the_source(int flag)
{
    char dst[256];
    char src[16] = "abc";
    int n = flag ? 10 : 100;
    memmove(dst, src, n); /* Expect: here */
}

void heap_source(void)
{
    char dst[256];
    char *src = malloc(16);
    size_t n = 64;
    if (src) {
        memcpy(dst, src, n); /* Expect: here */
        free(src);
    }
}

/* The allocation is stored after a null initializer. */
void allocated_after_declaration(void)
{
    char dst[256];
    char *src = NULL;
    src = malloc(16);
    if (src) {
        memcpy(dst, src, 200); /* Expect: here */
        free(src);
    }
}

#define SOURCE_LENGTH 16

void macro_lengths(void)
{
    char dst[256];
    char src[SOURCE_LENGTH] = "abc";
    memcpy(dst, src, SOURCE_LENGTH * 2); /* Expect: here */
}

/* Some configuration compiles the copy with the shorter arm. */
void shorter_in_the_first_arm(void)
{
    char dst[256];
#if defined(SHORT_SOURCE)
    char src[16] = "abc";
#else
    char src[256] = "abc";
#endif
    memcpy(dst, src, 200); /* Expect: here */
}

/* The copy sits in the arm that declares the shorter array. */
void copy_inside_the_shorter_arm(void)
{
    char dst[256];
#if defined(SHORT_SOURCE)
    char src[16] = "abc";
    memcpy(dst, src, 200); /* Expect: here */
#else
    char src[256] = "abc";
    memcpy(dst, src, 100);
#endif
}

size_t next_length(void);

/* The guard admits lengths past the source. */
void guarded_by_more_than_the_source(void)
{
    char dst[256];
    char src[16] = "abc";
    size_t n = next_length();
    if (n <= 20)
        memcpy(dst, src, n); /* Expect: here */
}

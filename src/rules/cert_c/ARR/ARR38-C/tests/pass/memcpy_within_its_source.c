/*
 * Rule: ARR38-C
 * Source: regression
 * Status: PASS - memcpy/memmove reads no more bytes than the source holds
 *
 * A size no larger than the source, a size bounded by the source's own
 * size, the length of a string the source holds, and a source whose
 * elements are wider than a byte, whose element count is not its size in
 * bytes: 20 bytes of an eight-`int` array are within it. A size stored
 * to again before the copy is read at the copy; a source named in an
 * inner block is that block's; and a pointer reallocated, stored to again
 * or advanced since its allocation is not sized by that allocation. A
 * size tested against `sizeof` the source, or a function-like macro of it,
 * is within the source where that test governs the copy; a size whose only
 * bound is its type's own maximum has no bound the code set; and a copy in
 * one arm of a conditional is compiled only with that arm's array.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void source_exactly(void)
{
    char dst[256];
    char src[16] = "abc";
    memcpy(dst, src, 16);
}

void guarded_by_the_source(char *dst, size_t n)
{
    char src[16] = "abc";
    if (n <= sizeof src)
        memcpy(dst, src, n);
}

void string_length(void)
{
    char dst[256];
    char src[16] = "abc";
    memcpy(dst, src, strlen(src));
}

void wider_elements(void)
{
    int dst[64];
    int src[8] = {0};
    size_t n = 20;
    memcpy(dst, src, n);
}

void size_stored_again(void)
{
    char dst[256];
    char src[16] = "abc";
    size_t n = 200;
    n = 10;
    memcpy(dst, src, n);
}

void outer_source_after_an_inner_one(void)
{
    char dst[256];
    char src[256] = "abc";
    {
        char src[16] = "x";
        (void)src;
    }
    memcpy(dst, src, 200);
}

void reallocated_source(void)
{
    char dst[256];
    char *src = malloc(16);
    char *grown = realloc(src, 256);
    if (!grown)
        return;
    src = grown;
    memcpy(dst, src, 200);
    free(src);
}

void advanced_source(char *dst)
{
    char *start = malloc(16);
    char *src = start;
    src++;
    memcpy(dst, src, 10);
    free(start);
}

void narrow_size_guarded_by_the_source(char *dst, uint8_t n)
{
    char src[16] = "abc";
    if (n <= sizeof src)
        memcpy(dst, src, n);
}

#define ELEMENTS(a) (sizeof(a) / sizeof((a)[0]))

void narrow_size_checked_by_element_count(char *dst, uint8_t n)
{
    char src[16] = "abc";
    if (n >= ELEMENTS(src))
        return;
    memcpy(dst, src, n);
}

size_t next_length(void);

void clamped_then_guarded_by_the_source(char *dst)
{
    char src[16] = "abc";
    size_t n = next_length();
    if (n > 64)
        n = 64;
    if (n <= sizeof(src))
        memcpy(dst, src, n);
}

void bounded_only_by_its_type(char *dst, uint16_t n)
{
    char src[16] = "abc";
    memcpy(dst, src, n);
}

void copy_inside_the_longer_arm(void)
{
    char dst[256];
#if defined(SHORT_SOURCE)
    char src[16] = "abc";
    memcpy(dst, src, 16);
#else
    char src[256] = "abc";
    memcpy(dst, src, 200);
#endif
}

#if defined(LARGE_RECORDS)
#define RECORD_LENGTH 256
#define RECORD_COPY 200
#else
#define RECORD_LENGTH 16
#define RECORD_COPY 8
#endif

void lengths_from_one_configuration(char *dst)
{
    char src[RECORD_LENGTH] = "abc";
    memcpy(dst, src, RECORD_COPY);
}

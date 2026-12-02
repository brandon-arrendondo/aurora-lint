/*
 * Rule: ARR38-C
 * Source: regression
 * Status: PASS - memcpy/memmove reads no more bytes than the source holds
 *
 * A size no larger than the source, a size bounded by the source's own
 * size, the length of a string the source holds, and a source whose
 * elements are wider than a byte, whose element count is not its size in
 * bytes: 20 bytes of an eight-`int` array are within it.
 */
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

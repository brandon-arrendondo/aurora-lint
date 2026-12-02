/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL under the default and strict presets
 * Expect: default=violation strict=violation count=1
 *
 * The source alone, a 40-byte allocation, would fit the 60-byte destination,
 * but the count adds a second string's length: it is not bounded by the
 * source's own size, and the two strings together overrun the destination.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void join(const wchar_t *tail)
{
    wchar_t *src = (wchar_t *)malloc(40);
    char *dst = (char *)malloc(60);
    if (src == NULL || dst == NULL) {
        free(src);
        free(dst);
        return;
    }
    src[0] = L'\0';
    memcpy(dst, src, (wcslen(src) + wcslen(tail) + 1) * sizeof(wchar_t)); /* Expect: here */
    free(src);
    free(dst);
}

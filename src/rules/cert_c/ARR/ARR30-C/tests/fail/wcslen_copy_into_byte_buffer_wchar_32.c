/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL under the default and strict presets
 * Settings: wchar_t_bits=32
 * Expect: default=violation strict=violation count=1
 *
 * A 32-bit wchar_t is four bytes wide, so copying ten wide characters takes
 * 40 bytes: too many for a 30-byte allocation, which a 16-bit wchar_t would
 * fit, and exactly right for a 40-byte one.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void thirty_bytes(void)
{
    wchar_t src[10] = L"abcdefghi";
    wchar_t *dst = (wchar_t *)malloc(30);
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t)); /* Expect: here */
    free(dst);
}

void forty_bytes(void)
{
    wchar_t src[10] = L"abcdefghi";
    wchar_t *dst = (wchar_t *)malloc(40);
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t));
    free(dst);
}

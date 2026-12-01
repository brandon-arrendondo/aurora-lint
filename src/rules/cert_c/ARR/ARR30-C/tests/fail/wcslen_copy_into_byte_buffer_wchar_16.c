/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL under the default and strict presets
 * Settings: wchar_t_bits=16
 * Expect: default=violation strict=violation count=2
 *
 * A 16-bit wchar_t is two bytes wide, so copying ten wide characters takes
 * 20 bytes: too many for a 10-byte allocation, and exactly right for a
 * 20-byte one. A destination allocated in wchar_t units is sized at the same
 * width as the copy, so the width cancels and eleven elements overflow ten.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void ten_bytes(void)
{
    wchar_t src[10] = L"abcdefghi";
    wchar_t *dst = (wchar_t *)malloc(10);
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t)); /* Expect: here */
    free(dst);
}

void twenty_bytes(void)
{
    wchar_t src[10] = L"abcdefghi";
    wchar_t *dst = (wchar_t *)malloc(20);
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t));
    free(dst);
}

void eleven_into_ten_elements(void)
{
    wchar_t src[11] = L"abcdefghij";
    wchar_t *dst = (wchar_t *)malloc(10 * sizeof(wchar_t));
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t)); /* Expect: here */
    free(dst);
}

void ten_into_ten_elements(void)
{
    wchar_t src[10] = L"abcdefghi";
    wchar_t *dst = (wchar_t *)malloc(10 * sizeof(wchar_t));
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t));
    free(dst);
}

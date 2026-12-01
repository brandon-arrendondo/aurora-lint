/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL under the default and strict presets
 * Expect: default=violation strict=violation count=1
 *
 * The source is a 40-byte allocation, so a string filling it copies 40
 * bytes, whatever the width of wchar_t: more than the 20-byte destination
 * holds.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void copy_out(void)
{
    wchar_t *src = (wchar_t *)malloc(40);
    char *dst = (char *)malloc(20);
    if (src == NULL || dst == NULL) {
        free(src);
        free(dst);
        return;
    }
    src[0] = L'\0';
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t)); /* Expect: here */
    free(src);
    free(dst);
}

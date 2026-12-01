/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS under the default and strict presets
 * Expect: default=clean strict=clean
 *
 * The source is a 40-byte allocation, so wcslen stops inside it and the copy
 * takes at most 40 bytes, whatever the width of wchar_t: it fits the
 * 160-byte destination. The source's size is a byte count, not a count of
 * wide characters.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void copy_out(void)
{
    wchar_t *src = (wchar_t *)malloc(40);
    char *dst = (char *)malloc(160);
    if (src == NULL || dst == NULL) {
        free(src);
        free(dst);
        return;
    }
    src[0] = L'\0';
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t));
    free(src);
    free(dst);
}

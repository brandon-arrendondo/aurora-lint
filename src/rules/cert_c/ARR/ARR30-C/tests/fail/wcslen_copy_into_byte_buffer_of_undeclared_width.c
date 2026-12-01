/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL under the default and strict presets
 * Expect: default=violation strict=violation count=1
 *
 * With wchar_t_bits undeclared, a defect at some width wchar_t may have is
 * reported. Under the default preset's lp64 a wchar_t is no wider than a
 * long long, eight bytes, so ten wide characters may take 80 bytes, more
 * than this 40-byte allocation holds. The strict preset fixes no width for
 * long long, so nothing bounds a wchar_t there. The message names the copy
 * as 10 * sizeof(wchar_t) bytes rather than a byte count it cannot know.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void forty_bytes(void)
{
    wchar_t src[10] = L"abcdefghi";
    wchar_t *dst = (wchar_t *)malloc(40);
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t)); /* Expect: here */
    free(dst);
}

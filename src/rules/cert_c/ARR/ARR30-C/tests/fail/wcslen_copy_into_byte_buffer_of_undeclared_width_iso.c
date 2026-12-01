/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL under the default and strict presets
 * Settings: data_model=iso
 * Expect: default=violation strict=violation count=1
 *
 * ISO C fixes no width for long long, so with wchar_t_bits undeclared
 * nothing bounds a wchar_t, and ten wide characters may take more than any
 * fixed number of bytes. Under lp64 the same copy fits (the lp64 fixture of
 * the same name). Declaring wchar_t_bits decides it.
 */

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

void eighty_bytes(void)
{
    wchar_t src[10] = L"abcdefghi";
    wchar_t *dst = (wchar_t *)malloc(80);
    if (dst == NULL) {
        return;
    }
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t)); /* Expect: here */
    free(dst);
}

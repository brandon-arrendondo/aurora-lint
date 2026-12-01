/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS under the default and strict presets
 * Settings: data_model=lp64
 * Expect: default=clean strict=clean
 *
 * With wchar_t_bits undeclared, lp64 still bounds a wchar_t: it is an
 * integer type, no wider than a long long, eight bytes. Ten wide characters
 * take at most 80 bytes and fit this 80-byte allocation at every width lp64
 * allows. Companion to the iso fixture of the same copy, which overflows.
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
    memcpy(dst, src, (wcslen(src) + 1) * sizeof(wchar_t));
    free(dst);
}

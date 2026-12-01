/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - `s[w]` under `w < strlen(s)` reads inside `s`
 *
 * `strlen` stops at the terminator, which lies inside the array, so a
 * guard comparing the index with the length of the very string it reads
 * bounds the index by the array's size less one. A length kept in a local
 * set once from `strlen` of that string does the same.
 */
#include <string.h>

void use(char *);

void copy_by_length(const char *src)
{
    char in[256];
    char out[512];
    strncpy(in, src, sizeof in - 1);
    in[sizeof in - 1] = '\0';
    size_t len = strlen(in), w = 0;
    while (w < len && w < sizeof(out) - 1) {
        out[w] = in[w];
        ++w;
    }
    out[w] = '\0';
    use(out);
}

void copy_by_call(const char *src)
{
    char in[256];
    char out[512];
    strncpy(in, src, sizeof in - 1);
    in[sizeof in - 1] = '\0';
    for (size_t w = 0; w < strlen(in); w++)
        out[w] = in[w];
    use(out);
}

/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - the length bounding `w` is another, longer string's
 * Expect: count=1
 *
 * `strlen(big)` can reach 63, past the eight elements of `small`: a length
 * bounds an index only into the string it measures.
 */
#include <string.h>

char use(char);

void copy_by_other_length(const char *src)
{
    char small[8] = "abc";
    char big[64];
    strncpy(big, src, sizeof big - 1);
    big[sizeof big - 1] = '\0';
    size_t len = strlen(big), w = 0;
    while (w < len) {
        use(small[w]); /* Expect: here */
        ++w;
    }
}

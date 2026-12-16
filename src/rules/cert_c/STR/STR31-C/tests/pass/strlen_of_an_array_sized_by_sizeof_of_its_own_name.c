/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - `strlen` of an array sized by `sizeof` of its own name
 *         gets no range from that size, and nothing loops
 *
 * `sizeof label` in `label`'s own brackets names an earlier declaration of
 * `label` that the scan does not see, so the array's size is unknown.
 */
#include <string.h>

char label[sizeof label];

size_t label_length(void)
{
    return strlen(label);
}

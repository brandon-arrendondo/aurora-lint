/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - a 0 after the loop ends no string
 *
 * After a loop bounded by `i < n`, `slots[i] = 0` nulls a pointer one past
 * the copied ones and `bytes[i] = 0` clears an `unsigned char`: neither is
 * a string terminator, so the off-by-one terminator check does not read
 * them. Whether the slot is inside its array is ARR30-C's question.
 */
#include <stddef.h>

void null_the_slot_after_the_last(char **slots, char **from, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        slots[i] = from[i];
    slots[i] = 0;
}

void clear_the_byte_after_the_last(unsigned char *bytes, const unsigned char *in, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        bytes[i] = in[i] ^ 0x20;
    bytes[i] = 0;
}

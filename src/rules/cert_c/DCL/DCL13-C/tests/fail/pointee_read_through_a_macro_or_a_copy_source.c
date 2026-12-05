/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - The pointee is only read: as the source of a copy, or by
 * a macro that hands it on to callees that read only
 * Expect: count=4
 *
 * A member array passed as the source of `memcpy` (or a macro that wraps
 * it) is read. A function-like macro whose replacement list passes its
 * argument's array member to a parameter declared pointer to `const`, and
 * a scalar member to an `int`, writes nothing through it.
 */

#include <string.h>

#define copy_bytes(d, s, n) memcpy((d), (s), (n))

struct buf { unsigned char data[16]; int n; };

int checksum(const unsigned char *p, int n);
void report(const char *msg, int n);

#define CSUM(b) checksum((b)->data, (b)->n)
#define LOG_LEN(b, msg) report(msg, (b)->n)

void copy_out(struct buf *b, unsigned char *out) /* Expect: here */
{
    memcpy(out, b->data, sizeof(b->data));
}

int summed_by_a_macro(struct buf *b) /* Expect: here */
{
    return CSUM(b);
}

void logged_by_a_macro(struct buf *b) /* Expect: here */
{
    LOG_LEN(b, "len");
}

void copy_out_through_a_macro(struct buf *b, unsigned char *out) /* Expect: here */
{
    copy_bytes(out, b->data, 16);
}

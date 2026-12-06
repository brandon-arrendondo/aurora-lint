/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A loop does not prove its counter within the dimension
 * Expect: count=23
 *
 * A loop's bound credits the access its counter indexes only as far as the
 * tool can prove it: a bound that resolves to a value no larger than the
 * dimension, a counter that starts at zero or more and only steps up, and
 * nothing but the loop's own statements writing it. Here the bound is a
 * parameter, a member, or a value read in, written with or without spaces;
 * a floating bound the counter passes below; or a count kept past the
 * array's size. Or the counter may be written by something the loop does
 * not name: through a pointer to it, by a call handed its address, by a
 * call that may write a counter at file scope, or by the function's own
 * recursive call, which writes its `static` counter, or, once a call was
 * handed its address before the loop and may have kept it, by a call or a
 * store through a pointer from elsewhere in the loop. Or it counts down, or
 * the body steps it before the access, or the body declares another
 * object of the counter's name, which the access indexes instead. Or a
 * guard before the loop caps a bound that a call may write afterwards:
 * one whose address it was handed, or one at file scope. An access in the condition is
 * bounded only by a comparison already tested to its left. The length of
 * the string in the array indexed bounds it only while the body leaves
 * the name on that array. A conditional clamps a count only to the larger
 * of its arms. A count clamped to the byte size of an array of wider
 * elements is past its element count.
 */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int a3[3];
int g;

struct table {
    int cells[10];
    size_t used;
};

void setp(int *p);
void bump(void);
size_t read_count(void);

void bound_is_a_parameter(int n)
{
    for (int i = 0; i < n; i++)
        a3[i] = 0; /* Expect: here */
}

void bound_is_a_member(struct table *t)
{
    for (size_t i = 0; i < t->used; i++)
        t->cells[i] = 0; /* Expect: here */
}

void bound_read_in_unspaced(void)
{
    size_t n = read_count();
    for (size_t i = 0; i<n; i++)
        a3[i] = 0; /* Expect: here */
}

void floating_bound(void)
{
    for (int i = 0; i < 3.5; i++)
        a3[i] = 0; /* Expect: here */
}

void clamped_past_the_array(size_t n)
{
    int dst[32];
    if (n > 64)
        n = 64;
    for (size_t i = 0; i < n; i++)
        dst[i] = 0; /* Expect: here */
}

void written_through_a_pointer(void)
{
    int i;
    int *pi = &i;
    for (i = 0; i < 3; i++) {
        (*pi)++;
        a3[i] = 0; /* Expect: here */
    }
}

void handed_to_a_call(void)
{
    for (int i = 0; i < 3; i++) {
        setp(&i);
        a3[i] = 0; /* Expect: here */
    }
}

void address_kept_then_a_call(void)
{
    int i;
    setp(&i);
    for (i = 0; i < 3; i++) {
        bump();
        a3[i] = 0; /* Expect: here */
    }
}

void address_kept_then_a_store(int *q)
{
    int i;
    setp(&i);
    for (i = 0; i < 3; i++) {
        *q = 1;
        a3[i] = 0; /* Expect: here */
    }
}

void file_scope_counter_and_a_call(void)
{
    for (g = 0; g < 3; g++) {
        bump();
        a3[g] = 0; /* Expect: here */
    }
}

int static_counter_and_recursion(int depth)
{
    static int s;
    for (s = 0; s < 3; s++) {
        if (depth > 0)
            static_counter_and_recursion(depth - 1);
        a3[s] = 0; /* Expect: here */
    }
    return 0;
}

void counts_down_under_less_than(void)
{
    for (int i = 2; i < 3; i--)
        a3[i] = 0; /* Expect: here */
}

void stepped_in_the_body_first(void)
{
    for (int i = 0; i < 3; i++) {
        i++;
        a3[i] = 0; /* Expect: here */
    }
}

void read_before_its_test(void)
{
    int i;
    for (i = 0; a3[i] && i < 3; i++) /* Expect: here */
        g++;
}

void copy_unbounded(const char *src, size_t len)
{
    char out[16];
    for (size_t i = 0; i < len; i++)
        out[i] = src[i]; /* Expect: here */
    (void)out;
}

void copy_clamped_too_far(const char *src, size_t len)
{
    char out[16];
    if (len > sizeof(out) * 2)
        len = sizeof(out) * 2;
    for (size_t i = 0; i < len; i++)
        out[i] = src[i]; /* Expect: here */
    (void)out;
}

void own_length_of_an_array_rebound(const char *src)
{
    size_t i;
    char *s = malloc(10);
    char *big = malloc(200);
    if (!s || !big)
        return;
    memset(s, 'A', 9);
    s[9] = '\0';
    for (i = 0; i < strlen(s); i++) {
        s = big;
        s[i] = src[i]; /* Expect: here */
    }
}

void clamped_to_the_larger_arm(unsigned char *out, unsigned long left)
{
    unsigned char block[16];
    unsigned long take, i;
    memset(block, 0, sizeof block);
    take = left > 16 ? 32 : left;
    for (i = 0; i < take; i++)
        out[i] ^= block[i]; /* Expect: here */
}

unsigned long total_of_wide_cells(size_t want)
{
    long cells[16] = {1, 2, 3};
    unsigned long total = 0;
    if (want > sizeof(cells))
        want = sizeof(cells);
    for (size_t i = 0; i < want; i++)
        total += (unsigned long)cells[i]; /* Expect: here */
    return total;
}

void another_counter_in_the_body(int n)
{
    for (int i = 0; i < 3; i++) {
        int i = n;
        a3[i] = 0; /* Expect: here */
    }
}

void bump_bound(size_t *n);
size_t file_bound;
void set_file_bound(void);

int bound_written_through_its_address(size_t n)
{
    if (n > 3)
        return -1;
    bump_bound(&n);
    for (size_t i = 0; i < n; i++)
        a3[i] = 0; /* Expect: here */
    return 0;
}

int bound_written_through_a_pointer(size_t n)
{
    size_t *pn = &n;
    if (n > 3)
        return -1;
    *pn = 100;
    for (size_t i = 0; i < n; i++)
        a3[i] = 0; /* Expect: here */
    return 0;
}

int file_bound_written_by_a_call(void)
{
    if (file_bound > 3)
        return -1;
    set_file_bound();
    for (size_t i = 0; i < file_bound; i++)
        a3[i] = 0; /* Expect: here */
    return 0;
}

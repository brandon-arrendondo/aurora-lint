/*
 * Rule: ARR30-C
 * Source: synthetic (controls for the strlen guard credit)
 * Status: FAIL - No guard proves the copy and its terminator fit
 * Expect: count=8
 *
 * Each copy follows a length test that leaves an overflow possible: one
 * byte short, on another buffer, on the other branch, against a buffer the
 * copy does not write, or with the source changed after the test.
 */

#include <stdio.h>
#include <string.h>

void off_by_one(void)
{
    char data[512] = "x";
    char dst[16];
    if (strlen(data) <= sizeof(dst))
        strcpy(dst, data); /* Expect: here */
    puts(dst);
}

void guard_on_another_buffer(void)
{
    char data[512] = "x";
    char dst[16];
    char other[600];
    if (strlen(data) < sizeof(other))
        strcpy(dst, data); /* Expect: here */
    puts(dst);
    puts(other);
}

void source_replaced_after_guard(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) >= sizeof(dst))
        return;
    src = other;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_lengthened_after_guard(char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof(dst))
        return;
    strcat(src, "more");
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void copy_on_the_long_branch(const char *src)
{
    char dst[16];
    if (strlen(src) < sizeof(dst))
        puts("short");
    else
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void rejection_falls_through(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof(dst))
        puts("long");
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void inner_buffer_shadows_the_guarded_one(const char *src)
{
    char dst[16];
    if (strlen(src) < sizeof(dst)) {
        char dst[4];
        strcpy(dst, src); /* Expect: here */
        puts(dst);
    }
    puts(dst);
}

void one_disjunct_does_not_bound(const char *src)
{
    char dst[16];
    if (strlen(src) < sizeof(dst) || src[0] == 'x')
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}

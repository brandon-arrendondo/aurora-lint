/*
 * Rule: ARR30-C
 * The stores write a character other than the terminator: a terminator
 * store into a character array is STR31-C's, which has this file's
 * terminator form.
 * Source: synthetic (reductions of benchmark safe cases)
 * Status: PASS - A guard evaluated before each copy proves it fits
 *
 * strcpy writes strlen(src) + 1 bytes. Each copy below is reached only where
 * strlen(src) + 1 <= sizeof(dst) holds for the same two objects, and nothing
 * between the guard and the copy changes either one.
 */

#include <stdio.h>
#include <string.h>

void copy_in_guard(const char *src)
{
    char dst[16];
    if (strlen(src) < sizeof(dst))
        strcpy(dst, src);
    else
        dst[0] = 'x';
    puts(dst);
}

void copy_larger_buffer_in_guard(void)
{
    char data[512] = "x";
    char dst[16];
    if (strlen(data) < sizeof(dst))
        strcpy(dst, data);
    else
        dst[0] = 'x';
    puts(dst);
}

void copy_after_rejecting_long_source(void)
{
    char data[512] = "x";
    char dst[16];
    if (strlen(data) >= sizeof(dst))
        return;
    strcpy(dst, data);
    puts(dst);
}

void room_on_the_left(const char *src)
{
    char dst[16];
    if (sizeof dst > strlen(src))
        strcpy(dst, src);
    puts(dst);
}

void terminator_counted(const char *src)
{
    char dst[16];
    if (strlen(src) + 1 <= sizeof dst)
        strcpy(dst, src);
    puts(dst);
}

void room_less_one(const char *src)
{
    char dst[16];
    if (strlen(src) <= sizeof(dst) - 1)
        strcpy(dst, src);
    puts(dst);
}

void negated_rejection(const char *src)
{
    char dst[16];
    if (!(strlen(src) >= sizeof(dst)))
        strcpy(dst, src);
    puts(dst);
}

void one_conjunct(const char *src)
{
    char dst[16];
    if (src && strlen(src) < sizeof(dst))
        strcpy(dst, src);
    puts(dst);
}

int one_disjunct_rejects(const char *src)
{
    char dst[16];
    if (src == NULL || strlen(src) >= sizeof(dst))
        return -1;
    strcpy(dst, src);
    puts(dst);
    return 0;
}

void room_less_one_strictly(const char *src)
{
    char dst[16];
    if (strlen(src) < sizeof(dst) - 1)
        strcpy(dst, src);
    puts(dst);
}

void room_less_one_on_the_left(const char *src)
{
    char dst[16];
    if (sizeof dst - 1 > strlen(src))
        strcpy(dst, src);
    puts(dst);
}

void rejection_against_room_less_one(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof(dst) - 1)
        return;
    strcpy(dst, src);
    puts(dst);
}

void unrelated_preprocessor_arm_before_the_guard(const char *src)
{
    char dst[16];
#ifdef TRACE
    puts("copy");
#endif
    if (strlen(src) >= sizeof dst)
        return;
    strcpy(dst, src);
    puts(dst);
}

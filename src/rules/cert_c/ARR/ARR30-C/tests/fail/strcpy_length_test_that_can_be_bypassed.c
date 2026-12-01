/*
 * Rule: ARR30-C
 * Source: synthetic (controls for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=13
 *
 * Each copy follows a strlen/sizeof test that looks sufficient but is not:
 * offset arithmetic that wraps in size_t, a guard only some configurations
 * compile, a goto that reaches the copy past the guard, a later conjunct or
 * an alias that changes the source after the test.
 */

#include <stdio.h>
#include <string.h>

void size_side_offset_wraps(void)
{
    char data[512] = "x";
    char dst[16];
    if (strlen(data) >= sizeof(dst) - 20)
        return;
    strcpy(dst, data); /* Expect: here */
    puts(dst);
}

void negative_literal_on_the_size_side(void)
{
    char data[512] = "x";
    char dst[16];
    if (strlen(data) >= sizeof(dst) + -20)
        return;
    strcpy(dst, data); /* Expect: here */
    puts(dst);
}

void zero_length_array(void)
{
    char data[512] = "x";
    char dst[0];
    if (strlen(data) <= sizeof(dst) - 1)
        strcpy(dst, data); /* Expect: here */
    puts(dst);
}

void length_side_offset_past_the_bound(const char *src)
{
    char dst[16];
    if (strlen(src) + 0xFFFFFFFF < sizeof dst)
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void length_side_subtraction_wraps(const char *src)
{
    char dst[16];
    if (strlen(src) - 1 < sizeof dst - 1)
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void guard_compiled_out(void)
{
    char data[512] = "x";
    char dst[16];
#if 0
    if (strlen(data) >= sizeof dst)
        return;
#endif
    strcpy(dst, data); /* Expect: here */
    puts(dst);
}

void guard_in_one_configuration(void)
{
    char data[512] = "x";
    char dst[16];
#ifdef CHECK_LEN
    if (strlen(data) >= sizeof dst)
        return;
#endif
    strcpy(dst, data); /* Expect: here */
    puts(dst);
}

void goto_into_the_guarded_branch(int k)
{
    char data[512] = "x";
    char dst[16];
    if (k)
        goto copy;
    if (strlen(data) < sizeof dst) {
copy:
        strcpy(dst, data); /* Expect: here */
    }
    puts(dst);
}

void goto_past_the_rejection(int k, const char *src)
{
    char dst[16];
    if (k)
        goto copy;
    if (strlen(src) >= sizeof dst)
        return;
copy:
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_replaced_later_in_the_condition(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) < sizeof dst && (src = other) != 0)
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_lengthened_later_in_the_condition(char *src)
{
    char dst[16];
    if (strlen(src) < sizeof dst && strcat(src, "0123456789abcdefgh"))
        strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_replaced_through_its_address(const char *src, const char *other)
{
    const char **alias = &src;
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    *alias = other;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_buffer_written_through_an_alias(char *src)
{
    char *alias = src;
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    alias[strlen(src)] = 'x';
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

/*
 * Rule: ARR30-C
 * Source: synthetic (controls for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=6
 *
 * A macro in type position may change the source between the test and the
 * copy, and a rejecting arm that may fall through, leaves only in one
 * configuration, may break out to the copy, or calls a function the file
 * defines under a standard noreturn name, does not keep its writes from it.
 */

#include <stdio.h>
#include <string.h>

#define T src = big; (void)
#define src_t src = big; (void)

static const char big[64] = "a string far longer than sixteen bytes";

void source_replaced_by_a_macro_in_type_position(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    T x;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_replaced_by_a_macro_named_like_a_type(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    src_t x;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void rejection_that_may_fall_through(const char *src, int k)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        src = big;
        if (k)
            return;
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void rejection_that_leaves_in_one_configuration(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        src = big;
#ifdef STRICT
        return;
#endif
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void rejection_that_may_break_out_of_its_loop(const char *src, int k)
{
    char dst[16];
    for (;;) {
        if (strlen(src) >= sizeof dst) {
            src = big;
            if (k)
                break;
            return;
        }
        break;
    }
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void exit(int);

void rejection_calls_a_redefined_exit(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        exit(1);
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void exit(int code) { (void)code; }

/*
 * Rule: ARR30-C
 * Source: synthetic (controls for the strlen guard credit)
 * Status: FAIL - The length test is not a guard the copy can rely on
 * Expect: count=6
 *
 * Between each length test and its copy, the source is changed in a way the
 * AST does not spell out: through a macro, or by inline asm.
 */

#include <stdio.h>
#include <string.h>

#define SOURCE_ALIAS src
#define GLOBAL_SOURCE (*source_slot)
#define RESET_SOURCE (src = other)
#define SOURCE_NAME src

const char *global_source;
const char **source_slot = &global_source;

void source_replaced_through_a_macro_alias(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    SOURCE_ALIAS = other;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_replaced_through_a_macro_dereference(const char *other)
{
    char dst[16];
    if (strlen(global_source) >= sizeof dst)
        return;
    GLOBAL_SOURCE = other;
    strcpy(dst, global_source); /* Expect: here */
    puts(dst);
}

void source_replaced_by_a_macro_statement(const char *src, const char *other)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    RESET_SOURCE;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_moved_by_a_macro_compound_assignment(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    SOURCE_NAME -= 8;
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_written_by_an_asm_output(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    __asm__("" : "=r"(src));
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

void source_buffer_under_an_asm_memory_clobber(char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    __asm__ volatile("" ::: "memory");
    strcpy(dst, src); /* Expect: here */
    puts(dst);
}

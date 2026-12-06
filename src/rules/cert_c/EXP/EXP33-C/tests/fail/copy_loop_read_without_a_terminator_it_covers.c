/*
 * Rule: EXP33-C
 * Source: aurora-lint
 * Status: FAIL - a string read of a buffer a copy loop may leave unterminated
 * Expect: count=29
 *
 * A copy loop that may run no pass leaves the buffer unwritten. A store
 * after it covers the elements below only when it writes the element the
 * loop stopped at: a terminator at a fixed index the loop may not reach,
 * one in only one arm of the preprocessor, no terminator at all, or a
 * loop that can skip the element store or starts past element 0 leaves
 * the read reaching an indeterminate element.
 *
 * The store must name the loop's own counter and array: a counter the
 * loop declares ends with it, so the store's is another variable, and an
 * array the loop body declares again is not the one read after it. A
 * function-like macro in the loop, or between the reset and a while loop,
 * may step the counter or skip the store, and a counter whose address is
 * taken may be stepped through the pointer. A counter with static
 * storage may be stepped by any function the loop calls, a call to a
 * name the file does not declare may be a header's macro, and a pointer
 * points at no array the loop fills. Whether the counter is automatic is
 * read from the declaration it resolves to, not from a same-named
 * variable elsewhere in the function. A `goto` into the loop body, or to a
 * label between the reset and the loop, skips the reset. A store of a
 * value that may not be zero at the stop index is no terminator, for any
 * reader that stops only at one: a macro one build defines as another
 * character, a local that hides a zero enumerator of the same name, a
 * local initialized with zero that the function writes again or hands
 * on by address, or the element the loop read last when the loop could
 * also stop on its bound.
 */

#include <stdio.h>
#include <string.h>

size_t no_terminator(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    return strlen(dst); /* Expect: here */
}

size_t terminator_at_a_fixed_index(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 8 && src[i]; i++)
        dst[i] = src[i];
    dst[15] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t terminator_in_one_arm(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
#ifdef TERMINATE
    dst[i] = '\0';
#endif
    return strlen(dst); /* Expect: here */
}

size_t store_skipped_on_some_pass(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++) {
        if (src[i] == ' ')
            continue;
        dst[i] = src[i];
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t loop_starts_past_the_first_element(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 1; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t while_steps_before_it_stores(const char *src)
{
    char dst[16];
    size_t i = 0;
    while (i < 14 && src[i]) {
        i++;
        dst[i] = src[i];
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t counter_declared_by_the_loop(const char *src)
{
    char dst[16];
    size_t i = 5;
    for (size_t i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t array_declared_again_in_the_loop(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++) {
        char dst[16];
        dst[i] = src[i];
        (void)dst;
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

#define STEP(n) ((n)++)

size_t macro_steps_the_counter(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++) {
        dst[i] = src[i];
        STEP(i);
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t macro_between_reset_and_loop(const char *src)
{
    char dst[16];
    size_t i = 0;
    STEP(i);
    while (i < 15 && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t counter_stepped_through_a_pointer(const char *src)
{
    char dst[16];
    size_t i;
    size_t *step = &i;
    for (i = 0; i < 15 && src[i]; i++) {
        dst[i] = src[i];
        *step += 1;
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

static size_t shared_index;
void advance_cursor(void);

size_t static_counter_and_a_call(const char *src)
{
    char dst[16];
    for (shared_index = 0; shared_index < 15 && src[shared_index]; shared_index++) {
        dst[shared_index] = src[shared_index];
        advance_cursor();
    }
    dst[shared_index] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t undeclared_name_called_in_the_loop(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++) {
        dst[i] = src[i];
        SKIP_SEPARATORS(src, i);
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t uninitialized_pointer(const char *src)
{
    char *dst;
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

static size_t global_cursor;
void step_cursor(void);

size_t same_name_declared_in_a_closed_block(const char *src)
{
    char dst[16];
    {
        size_t global_cursor = 0;
        (void)global_cursor;
    }
    for (global_cursor = 0; global_cursor < 15 && src[global_cursor]; global_cursor++) {
        dst[global_cursor] = src[global_cursor];
        step_cursor();
    }
    dst[global_cursor] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t same_name_a_block_prototype_parameter(const char *src)
{
    char dst[16];
    void visit(size_t global_cursor);
    for (global_cursor = 0; global_cursor < 15 && src[global_cursor]; global_cursor++) {
        dst[global_cursor] = src[global_cursor];
        step_cursor();
    }
    dst[global_cursor] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t goto_into_the_loop_body(const char *src, int resume)
{
    char dst[16];
    size_t i = 3;
    if (resume)
        goto copy;
    for (i = 0; i < 15 && src[i]; i++) {
    copy:
        dst[i] = src[i];
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t goto_past_the_reset(const char *src, int resume)
{
    char dst[16];
    size_t i = 3;
    if (resume)
        goto again;
    i = 0;
again:;
    while (i < 15 && src[i]) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    return strlen(dst); /* Expect: here */
}

size_t store_of_a_nonzero_character(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 'x';
    return strlen(dst); /* Expect: here */
}

size_t store_of_a_variable(const char *src, char c)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = c;
    return strlen(dst); /* Expect: here */
}

int compare_a_string_without_its_terminator(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '.';
    return strcmp(dst, src); /* Expect: here */
}

void print_a_string_without_its_terminator(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '.';
    printf("%s\n", dst); /* Expect: here */
}

#ifdef DOTTED
#define END_MARK '.'
#else
#define END_MARK '\0'
#endif

size_t terminator_macro_another_character_in_one_build(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = END_MARK;
    return strlen(dst); /* Expect: here */
}

enum { STOP = 0 };

size_t local_hides_a_zero_enumerator(const char *src)
{
    char dst[16];
    size_t i;
    int STOP = '.';
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = STOP;
    return strlen(dst); /* Expect: here */
}

size_t zero_local_written_again(const char *src)
{
    char dst[16];
    size_t i;
    char end = 0;
    end = '.';
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = end;
    return strlen(dst); /* Expect: here */
}

void set_end(char *end);

size_t zero_local_handed_on_by_address(const char *src)
{
    char dst[16];
    size_t i;
    char end = 0;
    set_end(&end);
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = end;
    return strlen(dst); /* Expect: here */
}

size_t element_read_last_by_a_loop_with_a_bound(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = src[i];
    return strlen(dst); /* Expect: here */
}

size_t element_of_another_array_than_the_loop_tested(const char *src, const char *other)
{
    char dst[16];
    size_t i;
    for (i = 0; src[i]; i++)
        dst[i] = src[i];
    dst[i] = other[i];
    return strlen(dst); /* Expect: here */
}

#define CLOSING_CHAR '\0'
#ifdef QUOTED_OUTPUT
#undef CLOSING_CHAR
#define CLOSING_CHAR '"'
#endif

size_t terminator_one_build_redefined_before_its_use(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = CLOSING_CHAR;
    return strlen(dst); /* Expect: here */
}

/*
 * Rule: EXP33-C
 * Source: aurora-lint
 * Status: PASS - a copy loop and the terminator after it write every element a string read reaches
 *
 * A loop that writes d[i] on every pass while counting i up by one from 0,
 * followed at once by a store to d[i], leaves every element up to that
 * store written, whether the loop ran or not: the string read stops at
 * the terminator. A comment between the loop and the store changes
 * nothing, nor does a call to a function the file declares when the
 * counter is the function's own automatic variable. The terminator is
 * any constant worth zero, whatever its spelling: a literal, a cast or
 * parenthesized one, a constant expression, a macro every build defines
 * as zero, an enumerator, a file-scope constant, false or NULL, a const
 * local initialized with zero, or a local initialized with zero that
 * nothing writes before the store: passing it by value to a declared
 * function, a write after the store and one in the operand of sizeof
 * leave it zero. It is also the element the loop's one exit test read
 * (`s[i]`, `*(s + i)`, or `(c = s[i])` with the store `d[i] = c`), which
 * was zero when the loop stopped. A macro every build defines as zero
 * counts though an `#if 0` group or a definition a later `#undef`
 * retires gives it another value, and so does one zero where it is
 * used, whatever a definition after the use gives it. A name nothing in reach
 * defines (a macro of a header the scan does not read) has a value the
 * scan cannot see, which is no proof the terminator is missing.
 *
 * A store of any other value still writes the element the loop stopped
 * at: a read of a count of the elements up to it reads only written ones,
 * as does a string read once a later write stores the terminator.
 */

#include <stdbool.h>
#include <string.h>

size_t copy_with_for(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < sizeof dst - 1 && src[i] != '\0'; i++)
        dst[i] = src[i];
    dst[i] = '\0';
    return strlen(dst);
}

size_t copy_with_for_block(const char *src)
{
    char dst[16];
    int i;
    for (i = 0; i < 15 && src[i]; ++i) {
        dst[i] = src[i];
    }
    dst[i] = 0;
    return strlen(dst);
}

size_t copy_with_while(const char *src)
{
    char dst[16];
    size_t i = 0;
    while (i < sizeof dst - 1 && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
    return strlen(dst);
}

size_t copy_with_while_reset(const char *src)
{
    char dst[16];
    size_t i;
    size_t n = strlen(src);
    i = 0;
    while (i < n && i < 15) {
        dst[i] = src[i];
        i += 1;
    }
    dst[i] = '\0';
    return strlen(dst);
}

size_t comment_before_the_terminator(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i] != '\0'; i++)
        dst[i] = src[i];
    /* terminate where the copy stopped */
    dst[i] = '\0';
    return strlen(dst);
}

void log_progress(void);

size_t local_counter_and_a_declared_call(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i] != '\0'; i++) {
        dst[i] = src[i];
        log_progress();
    }
    dst[i] = '\0';
    return strlen(dst);
}

size_t terminator_spelled_as_a_cast_zero(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = (char)0;
    return strlen(dst);
}

size_t terminator_spelled_as_a_hex_escape(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\x00';
    return strlen(dst);
}

#define END_OF_STRING '\0'
#define NUL_BYTE 0

enum { TERMINATOR = 0 };

static const char ZERO_CHAR = 0;

size_t terminator_spelled_as_a_character_macro(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = END_OF_STRING;
    return strlen(dst);
}

size_t terminator_spelled_as_an_integer_macro(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = NUL_BYTE;
    return strlen(dst);
}

size_t terminator_spelled_as_an_enumerator(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = TERMINATOR;
    return strlen(dst);
}

size_t terminator_spelled_as_a_file_scope_constant(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = ZERO_CHAR;
    return strlen(dst);
}

size_t terminator_spelled_as_false(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = false;
    return strlen(dst);
}

size_t terminator_spelled_as_a_constant_expression(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 1 - 1;
    return strlen(dst);
}

int compare_the_elements_written(const char *src, const char *other)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 'x';
    return memcmp(dst, other, i + 1);
}

size_t terminator_stored_after_a_nonzero_store(const char *src)
{
    char dst[17];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 'x';
    dst[i + 1] = '\0';
    return strlen(dst);
}

size_t terminator_spelled_as_a_const_local(const char *src)
{
    char dst[16];
    size_t i;
    const char nul = '\0';
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = nul;
    return strlen(dst);
}

#ifdef WIDE_TERMINATOR
#define ARM_NUL L'\0'
#else
#define ARM_NUL '\0'
#endif

size_t terminator_macro_zero_in_every_arm(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = ARM_NUL;
    return strlen(dst);
}

#ifndef DEFAULT_NUL
#define DEFAULT_NUL '\0'
#endif

size_t terminator_macro_with_a_default(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = DEFAULT_NUL;
    return strlen(dst);
}

size_t terminator_stored_as_null(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = NULL;
    return strlen(dst);
}

size_t terminator_in_a_local_nothing_writes(const char *src)
{
    char dst[16];
    size_t i;
    char nul = 0;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = nul;
    return strlen(dst);
}

size_t terminator_named_by_nothing_in_reach(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < 15 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = UNSEEN_TERMINATOR;
    return strlen(dst);
}

size_t element_the_for_loop_stopped_on(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; src[i]; i++)
        dst[i] = src[i];
    dst[i] = src[i];
    return strlen(dst);
}

size_t element_the_while_loop_stopped_on(const char *src)
{
    char dst[16];
    size_t i = 0;
    while (src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = src[i];
    return strlen(dst);
}

void show_char(char c);

size_t zero_local_passed_by_value(const char *src)
{
    char dst[16];
    size_t i;
    char zero = 0;
    show_char(zero);
    for (i = 0; i < sizeof dst - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = zero;
    return strlen(dst);
}

size_t zero_local_written_after_the_store(const char *src)
{
    char dst[16];
    size_t i;
    char zero = 0;
    for (i = 0; i < sizeof dst - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = zero;
    zero = 'x';
    show_char(zero);
    return strlen(dst);
}

size_t zero_local_named_in_sizeof(const char *src)
{
    char dst[16];
    size_t i;
    char zero = 0;
    if (sizeof(zero = 'x') == 1)
        show_char('y');
    for (i = 0; i < sizeof dst - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = zero;
    return strlen(dst);
}

size_t element_the_loop_stopped_on_by_pointer(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; *(src + i); i++)
        dst[i] = src[i];
    dst[i] = src[i];
    return strlen(dst);
}

size_t element_copied_by_the_exit_test(const char *src)
{
    char dst[16];
    size_t i;
    char c;
    for (i = 0; (c = src[i]); i++)
        dst[i] = c;
    dst[i] = c;
    return strlen(dst);
}

#if 0
#define END_OF_TEXT 'x'
#else
#define END_OF_TEXT '\0'
#endif

size_t terminator_a_dead_group_defines_otherwise(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < sizeof dst - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = END_OF_TEXT;
    return strlen(dst);
}

#define FINAL_CHAR 'x'
#undef FINAL_CHAR
#define FINAL_CHAR '\0'

size_t terminator_defined_again_after_an_undef(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < sizeof dst - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = FINAL_CHAR;
    return strlen(dst);
}

size_t terminator_redefined_only_after_its_use(const char *src)
{
    char dst[16];
    size_t i;
    for (i = 0; i < sizeof dst - 1 && src[i]; i++)
        dst[i] = src[i];
    dst[i] = FINAL_CHAR;
    return strlen(dst);
}

#ifdef ALTERNATE_TERMINATOR
#undef FINAL_CHAR
#define FINAL_CHAR 'y'
#endif

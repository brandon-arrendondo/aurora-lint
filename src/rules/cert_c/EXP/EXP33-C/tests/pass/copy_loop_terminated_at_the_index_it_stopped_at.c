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
 * counter is the function's own automatic variable.
 */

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

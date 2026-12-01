/*
 * Rule: ARR30-C
 * Source: synthetic (controls for the strlen guard credit)
 * Status: PASS - A guard evaluated before each copy proves it fits
 *
 * Each rejecting arm below never falls through to the copy (a return, a
 * goto, a continue, or a standard noreturn call), so what it writes or calls
 * cannot change the copy's objects. Between guard and copy only an
 * enumeration constant, a standard constant or a declaration of a known type
 * appears.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ERR_TOO_LONG (-7)

enum status { E_OK, E_FAIL };
typedef unsigned int my_count;
void log_msg(const char *m);

int rejection_logs_then_returns_an_error_constant(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        log_msg("too long");
        return -EINVAL;
    }
    strcpy(dst, src);
    puts(dst);
    return 0;
}

int rejection_returns_a_macro(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return ERR_TOO_LONG;
    strcpy(dst, src);
    puts(dst);
    return 0;
}

void rejection_reports_then_exits(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        fprintf(stderr, "too long\n");
        exit(EXIT_FAILURE);
    }
    strcpy(dst, src);
    puts(dst);
}

void rejection_aborts(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        abort();
    strcpy(dst, src);
    puts(dst);
}

int rejection_sets_errno_then_returns(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        errno = ERANGE;
        return -1;
    }
    strcpy(dst, src);
    puts(dst);
    return 0;
}

int rejection_jumps_to_the_failure_path(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        log_msg("too long");
        goto fail;
    }
    strcpy(dst, src);
    puts(dst);
    return 0;
fail:
    return -1;
}

void copy_on_the_else_arm_of_a_rejection_that_logs(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst) {
        log_msg("too long");
        return;
    } else {
        strcpy(dst, src);
        puts(dst);
    }
}

int enumeration_constant_stored_between(const char *src)
{
    char dst[16];
    int rc;
    if (strlen(src) >= sizeof dst)
        return E_FAIL;
    rc = E_OK;
    strcpy(dst, src);
    puts(dst);
    return rc;
}

void declarations_of_known_types_between(const char *src)
{
    char dst[16];
    if (strlen(src) >= sizeof dst)
        return;
    my_count n = 0;
    size_t len = 0;
    char *q = NULL;
    strcpy(dst, src);
    printf("%s %u %zu %p\n", dst, n, len, (void *)q);
}

void rejection_continues_the_loop(const char **items, int n)
{
    char dst[16];
    for (int i = 0; i < n; i++) {
        const char *src = items[i];
        if (strlen(src) >= sizeof dst) {
            log_msg("skipping");
            continue;
        }
        strcpy(dst, src);
        puts(dst);
    }
}

/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - A printf-family call may write the pointee
 *
 * `%n` stores the count through its argument. After a format that is not
 * a literal, any `...` argument may be one a `%n` stores through. A
 * `s*printf` destination is written.
 */

#include <stdio.h>

struct user { char name[32]; int id; };

void count_out(struct user *user)
{
    printf("%s%n\n", user->name, &user->id);
}

void show_with(const char *format, struct user *user)
{
    printf(format, user->name);
}

void fill(char *buf)
{
    sprintf(buf, "%d", 42);
}

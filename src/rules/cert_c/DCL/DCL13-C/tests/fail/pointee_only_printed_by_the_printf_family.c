/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - The pointee is only printed through a literal format
 * Expect: count=3
 *
 * A `...` argument of the standard printf family is read when the format
 * is a literal and the conversion that consumes it, paired by position,
 * is not `%n`: `%s` reads the string. In `pair`, `%n` stores through
 * `&done->id`, so only `user` could point to const.
 */

#include <stddef.h>
#include <stdio.h>

struct user { char name[32]; int id; };

void show(struct user *user) /* Expect: here */
{
    printf("%s\n", user->name);
}

int label(char *buf, size_t n, struct user *user) /* Expect: here */
{
    return snprintf(buf, n, "%d:%s", user->id, user->name);
}

void pair(struct user *user, struct user *done) /* Expect: here */
{
    fprintf(stderr, "%d %s%n\n", 1, user->name, &done->id);
}

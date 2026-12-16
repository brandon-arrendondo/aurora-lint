/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - an array sized by `sizeof` of its own name is read
 *         without looping, and its size is left unknown
 *
 * A name's scope begins only after its declarator, so the `name_buf`
 * inside the brackets is an earlier declaration of it, here one in a
 * header this scan does not read (`extern char name_buf[64];`). Reading
 * the size from this declarator instead would evaluate the same `sizeof`
 * again without end.
 */
#include <string.h>

char name_buf[sizeof(name_buf)];

void set_name(const char *s)
{
    name_buf[0] = '\0';
    strncat(name_buf, s, sizeof(name_buf) - 1);
}

/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - the terminator lands one past the array once the read or
 *         the copy filled every element
 * Expect: count=6
 *
 * `fread` and `read` return at most the count asked for; asking for the
 * whole array leaves no room for the terminator. A copy loop bounded by the
 * array's size exits with the index equal to it. A constant index equal to
 * the size is past the end on every path.
 */
#include <stdio.h>
#include <unistd.h>

void use(char *);

void read_whole_array(FILE *f)
{
    char buf[64];
    size_t got = fread(buf, 1, sizeof buf, f);
    buf[got] = '\0'; /* Expect: here */
    use(buf);
}

void read_whole_array_from_a_descriptor(int fd)
{
    char buf[64];
    ssize_t got = read(fd, buf, sizeof buf);
    if (got < 0)
        return;
    buf[got] = '\0'; /* Expect: here */
    use(buf);
}

void read_whole_array_tested_as_it_is_assigned(int fd)
{
    char buf[64];
    ssize_t got;
    if ((got = read(fd, buf, sizeof buf)) <= 0)
        return;
    buf[got] = '\0'; /* Expect: here */
    use(buf);
}

void copy_up_to_the_size(const char *s)
{
    char out[16];
    size_t i;
    for (i = 0; s[i] != '\0' && i < sizeof out; i++)
        out[i] = s[i];
    out[i] = '\0'; /* Expect: here */
    use(out);
}

void terminate_at_the_size(void)
{
    char out[8];
    out[8] = '\0'; /* Expect: here */
    use(out);
}

void index_from_the_caller(size_t n)
{
    char out[8];
    out[n] = 0; /* Expect: here */
    use(out);
}

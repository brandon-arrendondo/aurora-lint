/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - a failed read leaves an unsigned length at its largest value
 * Settings: data_model=lp64
 *
 * `read` and `recv` return -1 on failure. Stored into a `size_t` or an
 * `unsigned` the -1 becomes the type's largest value, so the terminator
 * store after it may land far past the array, though the count asked for
 * leaves room. Only a signed result with the -1 ruled out, or a value
 * shown not negative, is inside the array.
 */
#include <stddef.h>
#include <sys/socket.h>
#include <unistd.h>

void use(char *);

void read_into_a_size(int fd)
{
    char buf[64];
    size_t n = read(fd, buf, sizeof(buf) - 1);
    buf[n] = '\0'; /* Expect: here */
    use(buf);
}

void receive_into_an_unsigned(int s)
{
    char buf[64];
    unsigned int n;
    n = recv(s, buf, sizeof(buf) - 1, 0);
    buf[n] = '\0'; /* Expect: here */
    use(buf);
}

void receive_into_a_size_tested_as_assigned(int s)
{
    char buf[64];
    size_t n;
    if ((n = recv(s, buf, sizeof(buf) - 1, 0)) == 0)
        return;
    buf[n] = '\0'; /* Expect: here */
    use(buf);
}

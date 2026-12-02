/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - the receive asked for one less than the array, and its
 * failure and close are ruled out before the terminator
 *
 * `recv` returns at most the length asked for, or -1. `r == -1 || r == 0`
 * known false leaves 1 to `sizeof(buf) - 1`, inside `buf`. The same through
 * a macro for the error value, through `!=` on the path that stores, and
 * with the count assigned inside the test that rules out `<= 0`, where
 * `buf[n - 1]` is inside too.
 */
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#define SOCKET_ERROR -1

int receive_number(int s)
{
    char buf[14];
    int r = recv(s, buf, sizeof(buf) - 1, 0);
    if (r == SOCKET_ERROR || r == 0)
        return -1;
    buf[r] = '\0';
    return atoi(buf);
}

int receive_number_when_it_did_not_fail(int s)
{
    char buf[14];
    int r = recv(s, buf, 13, 0);
    if (r != -1) {
        buf[r] = '\0';
        return atoi(buf);
    }
    return -1;
}

int read_line_without_its_newline(int fd)
{
    char buf[64];
    int n;
    if ((n = read(fd, buf, sizeof(buf) - 1)) <= 0)
        return -1;
    buf[n] = '\0';
    if (buf[n - 1] == '\n')
        buf[n - 1] = '\0';
    return atoi(buf);
}

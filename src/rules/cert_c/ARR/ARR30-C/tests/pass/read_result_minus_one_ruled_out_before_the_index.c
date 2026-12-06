/*
 * Rule: ARR30-C
 * The stores write a character other than the terminator: a terminator
 * store into a character array is STR31-C's.
 * Source: synthetic
 * Status: PASS - A read call's result indexes its buffer once -1 is ruled out
 *
 * recv() and read() return at most the length they were handed, or -1. A
 * guard that leaves the function or the loop on -1 (and on 0) leaves only
 * a count no larger than that length. A guard against a constant the scan
 * cannot see, such as a platform header's error value, cannot be read
 * either way and keeps the credit the read call has without a guard.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <unistd.h>

#define SOCKET_ERROR -1

int terminate_received(int s)
{
    int r;
    char buf[14];
    r = recv(s, buf, 13, 0);
    if (r == SOCKET_ERROR || r == 0)
        return -1;
    buf[r] = 'x';
    return 0;
}

int terminate_in_a_loop(int s)
{
    int r;
    char buf[14];
    do {
        r = recv(s, buf, 13, 0);
        if (r == -1 || r == 0)
            break;
        buf[r] = 'x';
    } while (0);
    return 0;
}

int terminate_read(int fd)
{
    int r;
    char buf[32];
    r = read(fd, buf, sizeof(buf) - 1);
    if (r == -1)
        return -1;
    buf[r] = 'x';
    return r;
}

int terminate_on_an_unseen_constant(int s)
{
    int r;
    char buf[100];
    do {
        r = recv(s, buf, 99, 0);
        if (r == NET_FAILURE_FROM_A_HEADER || r == 0)
            break;
        buf[r] = 'x';
    } while (0);
    return 0;
}

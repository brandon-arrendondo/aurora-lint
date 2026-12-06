/*
 * Rule: ARR30-C
 * The stores write a character other than the terminator: a terminator
 * store into a character array is STR31-C's.
 * Source: synthetic
 * Status: FAIL - A read call's result may still be -1 where it indexes
 * Expect: count=3
 *
 * recv() and read() return -1 on failure. A result that indexes its buffer
 * with no guard, with a guard that rules out 0 alone, or after a guard on
 * an earlier result, may be -1 there.
 */
#include <sys/types.h>
#include <sys/socket.h>

int unguarded(int s)
{
    int r;
    char buf[14];
    r = recv(s, buf, 13, 0);
    buf[r] = 'x'; /* Expect: here */
    return 0;
}

int zero_ruled_out(int s)
{
    int r;
    char buf[14];
    r = recv(s, buf, 13, 0);
    if (r == 0)
        return -1;
    buf[r] = 'x'; /* Expect: here */
    return 0;
}

int guard_on_an_earlier_result(int s)
{
    int r;
    char buf[14];
    r = recv(s, buf, 13, 0);
    if (r == -1)
        return -1;
    r = recv(s, buf, 13, 0);
    buf[r] = 'x'; /* Expect: here */
    return 0;
}

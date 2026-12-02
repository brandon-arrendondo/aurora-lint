/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - the terminator may land one past the array, or before it
 *
 * `len = sizeof(buf)` handed to a callee by address is the in/out length
 * convention: the callee writes back how much it filled, at most all of
 * `buf`, so `buf[len]` may be `buf[sizeof(buf)]`. A `recv` that is not
 * checked for -1 may make the index -1.
 */
#include <stddef.h>
#include <sys/socket.h>

int request(void *ctrl, const char *cmd, char *reply, size_t *reply_len);
void use(char *);

int reply_filling_the_whole_array(void *ctrl)
{
    char buf[128];
    size_t len = sizeof(buf);
    if (request(ctrl, "STATUS", buf, &len) < 0)
        return -1;
    buf[len] = '\0'; /* Expect: here */
    use(buf);
    return 0;
}

void receive_without_checking_for_failure(int s)
{
    char buf[14];
    int r = recv(s, buf, sizeof(buf) - 1, 0);
    if (r == 0)
        return;
    buf[r] = '\0'; /* Expect: here */
    use(buf);
}

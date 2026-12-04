/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - the terminator may land past the array, or before it
 *
 * A length handed to a callee by address comes back as whatever the callee
 * writes there. The in/out length convention (write back at most what was
 * given) is a contract nothing in the file proves: a callee may write back
 * more, as `getsockname` may, or a larger constant. So `buf[len]` after the
 * call is not shown inside `buf`, however much room `len` was given. A
 * `recv` that is not checked for -1 may make the index -1.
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

int reply_given_one_less_than_the_array(void *ctrl)
{
    char buf[128];
    size_t len = sizeof(buf) - 1;
    if (request(ctrl, "STATUS", buf, &len) < 0)
        return -1;
    buf[len] = '\0'; /* Expect: here */
    use(buf);
    return 0;
}

static void grow(size_t *p)
{
    *p += 1;
}

static void set_large(size_t *p)
{
    *p = 100;
}

void length_a_callee_grows(void)
{
    char buf[16];
    size_t len = sizeof(buf) - 1;
    grow(&len);
    buf[len] = '\0'; /* Expect: here */
    use(buf);
}

void length_a_callee_sets(void)
{
    char buf[16];
    size_t len = 4;
    set_large(&len);
    buf[len] = '\0'; /* Expect: here */
    use(buf);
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

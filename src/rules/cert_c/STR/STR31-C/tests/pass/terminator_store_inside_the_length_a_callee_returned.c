/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - the callee was given one less than the array
 *
 * With `len = sizeof(buf) - 1` handed over by address, the length written
 * back is at most `sizeof(buf) - 1`, and the terminator fits.
 */
#include <stddef.h>

int request(void *ctrl, const char *cmd, char *reply, size_t *reply_len);
void use(char *);

int reply_leaving_room(void *ctrl)
{
    char buf[128];
    size_t len = sizeof(buf) - 1;
    if (request(ctrl, "STATUS", buf, &len) < 0)
        return -1;
    buf[len] = '\0';
    use(buf);
    return 0;
}

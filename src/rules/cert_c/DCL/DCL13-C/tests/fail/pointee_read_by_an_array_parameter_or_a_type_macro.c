/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - Each callee's prototype takes the pointer as one to const
 * Expect: count=3
 *
 * `count_digits` declares `const char s[]`, a pointer to const char.
 * `send_to` spells its address parameter through `CONST_ADDR_ARG`, a
 * `#define` of `const struct addr *`, as glibc spells `sendto`'s. `stat`
 * reads the path it is handed. None of `text`, `peer` or `path` has its
 * pointee written.
 */

#include <sys/stat.h>

struct addr { int family; };

#define CONST_ADDR_ARG const struct addr *

int count_digits(const char s[]);
long send_to(int fd, CONST_ADDR_ARG to, unsigned len);

int digits_in(char *text)
{
    return count_digits(text);
}

long announce(int fd, struct addr *peer)
{
    return send_to(fd, peer, sizeof *peer);
}

int exists(char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

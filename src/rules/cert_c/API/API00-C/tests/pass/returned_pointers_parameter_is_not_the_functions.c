/*
 * Rule: API00-C
 * Source: synthetic
 * Status: PASS - the returned function pointer's parameters are not the function's
 *
 * `pick` takes `int a` and returns a pointer to a function taking
 * `char *q`. The `q` in `pick`'s body is its own local, pointed at a
 * static buffer, not a parameter some caller passes.
 */
static char buf[4] = "ab";

static int first(char *q) { return q ? *q : 0; }

int (*pick(int a))(char *q)
{
    char *q = buf;
    if (a > 0 && *q == 'a') {
        return first;
    }
    return 0;
}

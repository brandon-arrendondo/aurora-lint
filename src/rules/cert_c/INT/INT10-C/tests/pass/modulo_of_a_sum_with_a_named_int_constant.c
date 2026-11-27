/*
 * Rule: INT10-C
 * Source: synthetic
 * Status: PASS - a non-negative int plus an int constant stays non-negative
 * Settings: data_model=lp64
 *
 * An enumerator is an int, and `HDR_SIZE` expands to an int constant, so
 * `a + HDR_SIZE` and `a + GREEN` are computed in int. Past `a < 0` the sum
 * can leave int only by overflowing, which is undefined and another rule's
 * finding, so the stored value stays non-negative and its remainder cannot
 * be negative, in an assignment or an initialization alike.
 */
#define HDR_SIZE 10

enum color { RED, GREEN };

void by_macro(int a, char *out)
{
    int x;
    if (a < 0)
        return;
    x = a + HDR_SIZE;
    out[0] = '0' + x % 10;
}

void by_enumerator(int a, char *out)
{
    int x;
    if (a < 0)
        return;
    x = a + GREEN;
    out[0] = '0' + x % 10;
}

void initialized(int a, char *out)
{
    if (a < 0)
        return;
    int x = a + HDR_SIZE;
    out[0] = '0' + x % 10;
}

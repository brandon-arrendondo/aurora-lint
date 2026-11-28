/*
 * Rule: INT10-C
 * Source: synthetic
 * Status: PASS - a non-negative int plus an int-typed operand stays non-negative
 * Settings: data_model=lp64
 *
 * `c & 0xff`, `c & 1` and `(c & 0xff) >> 2` are each computed in int, and
 * so is the file-scope `KC`, an int object. So `n += e` for each of them is
 * int arithmetic: past `n < 0` it can leave int only by overflowing, which
 * is undefined and another rule's finding, and the stored value stays
 * non-negative, so its remainder cannot be negative.
 */
static const int KC = 4;

int masked_byte(int n, int c)
{
    if (n < 0)
        return 0;
    n += c & 0xff;
    return n % 10;
}

int file_scope_constant(int n)
{
    if (n < 0)
        return 0;
    n += KC;
    return n % 10;
}

int low_bit(int n, int c)
{
    if (n < 0)
        return 0;
    n += c & 1;
    return n % 10;
}

int shifted_byte(int n, int c)
{
    if (n < 0)
        return 0;
    n += (c & 0xff) >> 2;
    return n % 10;
}

/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - a cast to a narrower type wraps the index, or a constant is
 *         before the array
 * Settings: data_model=lp64
 *
 * `n` is at most 255 here, but `(signed char)n` turns 128 to 255 into
 * negative values, before the start of `buf`. A constant index of -1 is
 * before the start on every path.
 */
void use(char *);

void index_through_a_signed_char(unsigned char n)
{
    char buf[256];
    buf[(signed char)n] = '\0'; /* Expect: here */
    use(buf);
}

void constant_before_the_start(void)
{
    char b[8];
    b[-1] = '\0'; /* Expect: here */
    use(b);
}

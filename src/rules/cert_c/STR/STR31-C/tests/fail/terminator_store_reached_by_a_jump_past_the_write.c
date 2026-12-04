/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - a jump to the store's label skips the write that bounds it
 *
 * `n = 2` bounds the index only on the path that runs it. A `goto` to the
 * label on the store arrives without it, with `n` whatever it was, here
 * above the array's size.
 */
void use(char *);

void jump_past_the_bound(int k)
{
    char d[8];
    int n = k;
    if (k > 100)
        goto store;
    n = 2;
store:
    d[n] = '\0'; /* Expect: here */
    use(d);
}

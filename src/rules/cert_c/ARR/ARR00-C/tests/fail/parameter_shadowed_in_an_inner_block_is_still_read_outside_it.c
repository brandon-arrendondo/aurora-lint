/*
 * Rule: ARR00-C
 * Source: synthetic
 * Status: FAIL - outside the block that shadows it, the name is the parameter
 * Expect: count=1
 *
 * The inner block's `n` is a local, but the subscript after the block
 * reads the parameter `n`, which nothing checks.
 */
void fill(int n, char *out)
{
    static char a[8];
    {
        int n = 3;
        a[n] = 1;
    }
    a[n] = 2; /* Expect: here */
    *out = a[0];
}

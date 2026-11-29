/*
 * Rule: ARR00-C
 * Source: synthetic
 * Status: FAIL - the returned array is the automatic one that shadows a static
 * Expect: count=1
 *
 * The function's own `a` is `static`, but the block declares an automatic
 * `a`, and that is the one the `return` names: it is destroyed when the
 * function returns.
 */
char *inner_automatic_shadows(void)
{
    static char a[8];
    {
        char a[4];
        a[0] = 0;
        return a; /* Expect: here */
    }
}

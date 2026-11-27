/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - The logical not of a float is not known to be in bounds
 * Expect: count=1
 *
 * `!f` of a nonzero float is 0, but a float may be read as its truncation
 * to an integer, and `0.5f` truncates to 0, so `!f` is 0 or 1 here and
 * may pass a one-element table. It is not shown to be 1.
 */
int t1[1];

int pick(void)
{
    float f = 0.5f;
    int k = !f;
    return t1[k]; /* Expect: here */
}

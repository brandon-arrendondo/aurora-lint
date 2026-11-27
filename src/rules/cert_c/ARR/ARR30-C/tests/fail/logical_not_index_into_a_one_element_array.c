/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A logical-not index may be 1, past a one-element array
 * Expect: count=2
 *
 * `!x` and `!!x` are 0 or 1, and a one-element array holds only index 0.
 */
static const int only[1] = { 7 };

int pick(int x)
{
    return only[!x]; /* Expect: here */
}

int pick_twice_negated(int x)
{
    return only[!!x]; /* Expect: here */
}

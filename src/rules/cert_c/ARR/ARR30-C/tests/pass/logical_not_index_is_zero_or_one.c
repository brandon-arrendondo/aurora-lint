/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A logical-not index is 0 or 1, within a two-element array
 *
 * `!x` is 1 when `x` is 0 and 0 otherwise, so `!x` and `!!x` index a
 * two-element array in bounds whatever `x` holds.
 */
static const int halfrate[2] = { 1, 2 };

int pick(int x)
{
    return halfrate[!x];
}

int pick_twice_negated(int x)
{
    return halfrate[!!x];
}

int pick_parenthesized(int x)
{
    return halfrate[(!!(x & 4))];
}

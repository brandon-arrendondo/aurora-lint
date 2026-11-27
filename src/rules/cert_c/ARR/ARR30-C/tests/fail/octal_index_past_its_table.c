/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An octal constant index past the end is reported at its value
 * Expect: count=1
 *
 * `020` is sixteen, one past the end of a sixteen-entry table.
 */
static int t16[16];

int past_the_end(void)
{
    return t16[020]; /* Expect: here */
}

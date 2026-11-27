/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - An octal constant index is read in base eight
 *
 * `017` is fifteen, the last entry of a sixteen-entry table.
 */
static int t16[16];

int last_entry(void)
{
    return t16[017];
}

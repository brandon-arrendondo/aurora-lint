/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An index whose value or range is fixed by its own operators passes the table
 * Expect: count=3
 *
 * A hex constant equal to the length, a mask one bit too wide and a shift
 * of a counter that reaches the length each pass a table of sixteen.
 */
static unsigned int table[16];

void fill(unsigned int x)
{
    table[0x10] = 0; /* Expect: here */
    table[x & 0x1F] = 1; /* Expect: here */
    for (int i = 0; i < 68; i++) {
        table[i >> 2] = 2; /* Expect: here */
    }
}

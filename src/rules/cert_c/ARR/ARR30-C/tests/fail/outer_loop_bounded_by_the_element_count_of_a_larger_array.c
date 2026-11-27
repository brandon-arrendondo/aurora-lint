/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An outer loop bounded by the element count of a larger array
 * Expect: count=1
 *
 * The outer loop runs to the four entries of `wide` but indexes the two of
 * `slots`.
 */
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

int wide[4];

void fill(void)
{
    int slots[2][3];
    for (unsigned int i = 0; i < ARRAY_SIZE(wide); i++)
        for (int k = 0; k < 3; k++)
            slots[i][k] = 0; /* Expect: here */
}

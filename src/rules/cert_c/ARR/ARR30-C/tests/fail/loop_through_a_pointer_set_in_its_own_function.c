/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A pointer is sized by the array its own function points it at
 * Expect: count=1
 *
 * Two functions each point a local `data` at an array, of ten elements in
 * one and eleven in the other. A loop of eleven passes through `data` is
 * past the ten-element array the first function points it at, whatever
 * the other function points its own `data` at.
 */
void use(int *p);

void into_the_smaller(void)
{
    int *data;
    int small[10];
    int big[11];
    while (1) {
        data = small;
        break;
    }
    for (int i = 0; i < 11; i++)
        data[i] = 0; /* Expect: here */
    use(big);
}

void into_the_larger(void)
{
    int *data;
    int small[10];
    int big[11];
    while (1) {
        data = big;
        break;
    }
    for (int i = 0; i < 11; i++)
        data[i] = 0;
    use(small);
}

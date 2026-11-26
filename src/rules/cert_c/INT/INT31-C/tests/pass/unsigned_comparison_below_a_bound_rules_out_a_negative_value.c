/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: PASS - A signed value below an unsigned bound is not negative
 * Settings: data_model=iso
 *
 * `x < 256u` converts `x` to unsigned, where a negative value reads as a
 * large one, so where it is true `x` lies between 0 and 255. Equality
 * with an unsigned constant an int holds is equality in the int: where
 * `x == 5u` is true, `x` is 5.
 */

void sink(int);

void below_unsigned(int x)
{
    unsigned char c = 0;
    if (x < 256u) {
        c = (unsigned char)x;
    }
    sink(c);
}

void equal_to_unsigned(int x)
{
    unsigned char c = 0;
    if (x == 5u) {
        c = (unsigned char)x;
    }
    sink(c);
}

void below_unsigned_by_range(int x)
{
    unsigned int u = 0;
    if (x < 10u) {
        u = (unsigned int)x;
    }
    sink((int)u);
}

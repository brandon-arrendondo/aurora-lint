/*
 * Rule: INT10-C
 * Source: real-world regression
 * Status: PASS - Should NOT trigger INT10-C violation
 * Settings: data_model=lp64
 *
 * `if (Y < 0) Y = -Y;` leaves Y non-negative: the one value it cannot
 * negate, INT_MIN, overflows, which is undefined (C11 6.5p5) and is
 * another rule's finding. Reading that store as a conversion of a value
 * int does not hold gave Y int's whole range, so the digit extraction
 * below was reported as a modulo of a possibly negative value. Pinned
 * to LP64: under an open int width the same lines report for another
 * reason.
 */

struct date {
    int year;
};

void year_digits(const struct date *d, char *out) {
    int y;
    y = d->year;
    if (y < 0)
        y = -y;
    out[0] = '0' + (y / 1000) % 10;
    out[1] = '0' + (y / 100) % 10;
    out[2] = '0' + (y / 10) % 10;
    out[3] = '0' + y % 10;
}

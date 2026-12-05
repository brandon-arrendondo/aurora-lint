/*
 * Rule: STR34-C
 * Source: synthetic (counterpart of pass/char_store_compared_in_a_loop.c)
 * Status: FAIL - the stored char is the value of the assignment, and using
 *   that value as an int or an array index converts it: with *s == '\xff',
 *   i becomes -1 and the subscript reads before the table. Comparing it
 *   with 0xFF, EOF, a wide character literal or an ordering also converts
 *   it, and the answer depends on its sign.
 */
int chained(const char *s) {
    char c;
    int i;
    i = c = *s; /* Expect: here */
    return i;
}

int indexed(const char *s, const int *table) {
    char c;
    return table[c = *s]; /* Expect: here */
}

/* Compared with a value whose answer depends on the char's sign: a negative
 * char never equals 0xFF, and a 0xFF byte read as signed equals EOF. */
int is_ff(const char *s) {
    char c;
    return (c = *s) == 0xFF; /* Expect: here */
}

#define EOF (-1)
int count_to_eof(const char *s) {
    char c;
    int n = 0;
    while ((c = *s++) != EOF) /* Expect: here */
        n++;
    return n;
}

/* L'\xff' is a wchar_t of value 255, which a negative char never equals. */
int is_wide_ff(const char *s) {
    char c;
    return (c = *s) == L'\xff'; /* Expect: here */
}

/* A signed char holding 0xFF is -1, but '\xff' is 255 where plain char is
 * unsigned. */
int is_signed_ff(const char *s) {
    signed char c;
    return (c = *s) == '\xff'; /* Expect: here */
}

int is_ascii(const char *s) {
    char c;
    return (c = *s) < 0x80; /* Expect: here */
}

/*
 * Rule: STR34-C
 * Source: synthetic (counterpart of pass/same_name_declared_char_elsewhere.c)
 * Status: FAIL - the operands resolve to char pointer declarations: a
 *   character used as an index, and one widened to int, without a cast to
 *   unsigned char.
 */
static int lookup(int *i, int n);

int pick(const int *table, const char *i) {
    return table[*i]; /* Expect: here */
}

int first(const char *err) {
    int x = *err; /* Expect: here */
    return x;
}

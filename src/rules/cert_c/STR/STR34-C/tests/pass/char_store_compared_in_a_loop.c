/*
 * Rule: STR34-C
 * Source: synthetic (counterpart of fail/char_store_whose_value_is_then_used.c)
 * Status: PASS - the char store's value is only tested against 0 or
 *   compared for equality with an unprefixed (plain) character literal, a
 *   constant in 0..127 or another char of the same type, which gives the
 *   same answer whatever the char's signedness, and the char itself is
 *   never read into a wider object.
 */
int count(const char *s) {
    char c;
    int n = 0;
    while ((c = *s++) != 0) {
        n++;
    }
    return n;
}

int find_comma(const char *s) {
    char c;
    while ((c = *s++))
        if ((c = *s) == ',' || (c = *s) == 0x2C)
            return 1;
    return 0;
}

int same_as(const char *s, const char *t, const char k) {
    char c;
    if ((c = *s) == *t)
        return 1;
    return (c = *s) == k || (c = *s) == '\xff';
}

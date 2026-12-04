/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - a cast past the range every implementation guarantees
 * Settings: data_model=iso
 *
 * With no data model, `signed char` and plain `char` are only known to
 * hold -127 to 127. `n` may be up to 255 here, which some implementations
 * keep and the rest wrap to a negative value, before the start of `buf`.
 */
void use(char *);

void through_a_signed_char(unsigned n)
{
    char buf[300];
    if (n > 255)
        return;
    buf[(signed char)n] = '\0'; /* Expect: here */
    use(buf);
}

void through_a_plain_char(unsigned n)
{
    char buf[300];
    if (n > 255)
        return;
    buf[(char)n] = '\0'; /* Expect: here */
    use(buf);
}

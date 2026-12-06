/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A character index may be negative
 * Expect: count=3
 *
 * A plain character constant past 127 is negative where plain `char` is
 * signed (C11 6.4.4.4p10), and no data model declares `char` unsigned
 * here. A conversion to a signed or plain character type of a value it
 * cannot represent gives a value the implementation defines (C11
 * 6.3.1.3p3), which may be negative.
 */
static unsigned char table[256];

int high_character_constant(void)
{
    return table['\xff']; /* Expect: here */
}

int converted_to_signed_char(void)
{
    return table[(signed char)200]; /* Expect: here */
}

int converted_to_char(void)
{
    return table[(char)200]; /* Expect: here */
}

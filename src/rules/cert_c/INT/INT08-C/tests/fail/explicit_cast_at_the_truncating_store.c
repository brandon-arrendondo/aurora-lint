/*
 * Rule: INT08-C
 * Source: synthetic
 * Status: FAIL - the cast written at the store is the truncation
 *
 * `data` is 32772 where it is stored, which no char holds. Writing the
 * conversion out as a cast does not make the value fit: the cast performs
 * the truncation the store would have performed, so the value it converts
 * is the one judged, through parentheses as well.
 */
void printHexCharLine(char);
void printUnsignedLine(unsigned);

void cast_to_plain_char(void)
{
    int data = 32772;
    char charData = (char)data; /* Expect: here */
    printHexCharLine(charData);
}

void cast_to_unsigned_char(void)
{
    unsigned data = 0x1ffU;
    unsigned char low = ((unsigned char)(data << 1)); /* Expect: here */
    printUnsignedLine(low);
}

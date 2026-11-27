/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - An index whose value or range is fixed by its own operators lies within the table
 *
 * A character constant, a hex constant, a mask and a shift of a bounded
 * counter each have a value or range below the table's length.
 */
static unsigned char decode[256];
static unsigned int crc_table[256];
static unsigned int state[5];

void fill(unsigned int crc, unsigned char c, unsigned char *digest)
{
    decode['='] = 0;
    decode[0x63] = 1;
    crc_table[(crc ^ c) & 0xFF] = crc;
    for (int i = 0; i < 20; i++) {
        digest[i] = (unsigned char)(state[i >> 2] >> ((3 - (i & 3)) * 8));
    }
}

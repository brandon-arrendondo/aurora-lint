/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - a string terminator store into a character array is
 *         STR31-C's, which reports this one; ARR30-C keeps the reads
 *
 * CERT gives string-sized writes to STR31-C, and a store of the terminator
 * is one, whatever bounds its index.
 */
void use(char *);

void terminate(unsigned long n)
{
    char out[8];
    out[n] = '\0';
    use(out);
}

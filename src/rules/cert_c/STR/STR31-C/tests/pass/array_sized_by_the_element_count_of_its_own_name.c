/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - the element-count idiom naming the array being declared
 *         is read without looping, and its size is left unknown
 *
 * `sizeof(table) / sizeof(table[0])` inside `table`'s own brackets names an
 * earlier declaration of `table`, one the scan does not see.
 */
char table[sizeof(table) / sizeof(table[0])];

void clear_first(void)
{
    table[0] = '\0';
}

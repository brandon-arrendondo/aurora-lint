/*
 * Rule: ARR30-C
 * The stores write a character other than the terminator: a terminator
 * store into a character array is STR31-C's, which has this file's
 * terminator form.
 * Source: synthetic
 * Status: PASS - The array the #elif arm indexes is not the #if arm's
 *
 * The #if arm declares a four-element `buf` of its own, but the access is
 * in the #elif arm, where `buf` is the eight-element file-scope array.
 * Neither of the index's arms reaches past eight elements.
 */

char buf[8];

int element(void)
{
#if defined(B)
    char buf[4];
    buf[0] = 'x';
#elif defined(C)
#if defined(A)
    int i = 7;
#else
    int i = 3;
#endif
    return buf[i];
#endif
    return 0;
}

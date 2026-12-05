/*
 * Rule: STR34-C
 * Source: synthetic (reduced from real-world false positives)
 * Status: PASS - each operand is resolved to its own declaration. `i` here is
 *   an int and `err` an int pointer; the `char` declarations of the same names
 *   in the prototypes belong to other functions.
 */
static int lookup(char **i, int n);
static void report(char *err);

void pick(char **w, int i, char **out) {
    *out = w[i];
}

int first(int *err) {
    int x = *err;
    return x;
}

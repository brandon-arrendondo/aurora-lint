/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An index past an inner dimension of a typedef'd array, a member array, an array of pointers or an array of pointers to rows
 * Expect: count=5
 *
 * Each row below has fewer elements than its index: `M` is three rows of
 * four, as is the member `a`; `names` holds three rows of eight pointers;
 * `aps` holds three pointers, each to a row of four, and `(*aps[0])` is
 * that row; `cells` is a row of a typedef'd row type.
 */
typedef int M[3][4];
typedef int Row[4];

struct S {
    int a[3][4];
};

void inner_dimensions(void)
{
    M m;
    struct S s;
    char *names[3][8];
    int (*aps[3])[4];
    Row cells[2];

    m[0][5] = 1; /* Expect: here */
    s.a[1][4] = 1; /* Expect: here */
    names[0][9] = 0; /* Expect: here */
    (*aps[0])[5] = 1; /* Expect: here */
    cells[1][4] = 1; /* Expect: here */
}

/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An index past a row whose size comes from the typedef in scope, from a typedef of a typedef, or from a declarator after the first, and one read to size a variable length array
 * Expect: count=6
 *
 * A typedef declared in a block hides the file-scope one of the same name
 * only inside that block: `K` is two rows of four in `hidden`, and `L` is
 * three rows of four again in `after_block`, where the block's `long L` has
 * gone out of scope. `KK` names `K`, so its rows are `K`'s. In
 * `int a[2][3], b[4][5]` the rows of `b` hold five, though the declaration
 * begins with `a`. `sizeof` evaluates the size of the variable length
 * array type it is given, so `z[0][5]` is read.
 */
typedef int K[3][4];
typedef int L[3][4];
typedef K KK;

int ga[2][3], gb[4][5];

void hidden(void)
{
    typedef int K[2][4];
    K k;
    k[0][6] = 1; /* Expect: here */
}

void scalar_in_block(void)
{
    typedef long L;
    L x = 0;
    (void)x;
}

void after_block(void)
{
    L l;
    KK kk;
    l[0][5] = 1; /* Expect: here */
    kk[2][4] = 1; /* Expect: here */
}

void later_declarator(void)
{
    int a[2][3], b[4][5];
    a[0][1] = 0;
    b[3][5] = 1; /* Expect: here */
    gb[0][5] = 1; /* Expect: here */
}

int sized_type(void)
{
    int z[2][3] = {{0}};
    return (int)sizeof(int[z[0][5]]); /* Expect: here */
}

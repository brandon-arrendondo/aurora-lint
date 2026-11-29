/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - Inner dimensions of typedef'd arrays, member arrays and arrays of pointers, indexed within them, and a subscript under sizeof
 *
 * Every index is below its row's length. A subscript in the operand of
 * `sizeof` is not evaluated, so `sizeof cube[3][0]` reads nothing however
 * far past the end it names. And two structures may give a member of one
 * name rows of different lengths: `y.a[0][6]` is within `struct Y`'s row
 * of eight, whatever `struct X`'s `a` holds. A comparison is 0 or 1, so
 * it indexes a row of two.
 */
#include <stddef.h>

typedef int M[3][4];

struct S {
    int a[3][4];
};

struct X {
    int a[3][4];
};

struct Y {
    int a[3][8];
};

int cube[3][4][5];
static int *pick[2][2];

size_t inner_dimensions(struct Y *py)
{
    M m;
    struct S s;
    struct Y y;
    char *names[3][8];
    int (*aps[3])[4];

    m[2][3] = 1;
    s.a[2][3] = 1;
    names[2][7] = 0;
    (*aps[2])[3] = 1;
    y.a[0][6] = 1;
    py->a[2][7] = 1;
    pick[y.a[0][0] == 1][m[0][0] != 2] = 0;
    return sizeof cube[2][0] + sizeof(cube[3][0]) + _Alignof(cube[3][9]);
}

/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A member's arm says nothing of an access once a name it tests is set inside an arm
 * Expect: count=3
 *
 * Each arm is tested where its directive is. In `s1` the `#ifndef A` arm
 * defines A ahead of its four entries, so a build without A takes that arm
 * and code under the later `#ifdef A` still sees four. `s2` defines `A2` one
 * chain deeper. And in `s3` the access's own `#ifdef A3` is read before
 * the `#undef A3` that the struct's arms then see, so they take the four.
 */
struct s1 {
#ifndef A
#define A
    int k1[4];
#else
    int k1[16];
#endif
};

struct s2 {
#ifndef A2
#ifndef B2
#define A2
#endif
    int k2[4];
#else
    int k2[16];
#endif
};

static struct s1 v1;
static struct s2 v2;

#ifdef A
void under_a(void)
{
    v1.k1[10] = 1; /* Expect: here */
}
#endif

#ifdef A2
void under_a2(void)
{
    v2.k2[10] = 1; /* Expect: here */
}
#endif

#ifdef A3
#undef A3
struct s3 {
#ifdef A3
    int k3[16];
#else
    int k3[4];
#endif
};

static struct s3 v3;

void under_a3(void)
{
    v3.k3[10] = 1; /* Expect: here */
}
#endif

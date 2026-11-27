/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - An outer loop does not prove its counter within the dimension
 * Expect: count=6
 *
 * The outer loop's bound is a parameter whose value is unknown, or is a
 * macro larger than the dimension; or its counter may be written by
 * something the loop does not name: through a pointer to it, by a call
 * handed its address, through a pointer taken before the loop, or, for a
 * counter at file scope, by a function the body calls.
 */
#define ROWS 4

int mat[3][4];
int g;

void setp(int *p);
void bump(void);

void unknown_bound(int n)
{
    for (int i = 0; i < n; i++)
        for (int k = 0; k < 4; k++)
            mat[i][k] = 0; /* Expect: here */
}

void macro_bound_past_the_dimension(void)
{
    for (int i = 0; i < ROWS; i++)
        for (int k = 0; k < 4; k++)
            mat[i][k] = 0; /* Expect: here */
}

void written_through_a_pointer(void)
{
    for (int i = 0; i < 3; i++) {
        int *pi = &i;
        for (int k = 0; k < 4; k++) {
            (*pi)++;
            mat[i][k] = 0; /* Expect: here */
        }
    }
}

void handed_to_a_call(void)
{
    for (int i = 0; i < 3; i++)
        for (int k = 0; k < 4; k++) {
            setp(&i);
            mat[i][k] = 0; /* Expect: here */
        }
}

void pointer_taken_before_the_loop(void)
{
    int i;
    int *p = &i;
    for (i = 0; i < 3; i++)
        for (int k = 0; k < 4; k++) {
            *p = 9;
            mat[i][k] = 0; /* Expect: here */
        }
}

void file_scope_counter_and_a_call(void)
{
    for (g = 0; g < 3; g++)
        for (int k = 0; k < 4; k++) {
            bump();
            mat[g][k] = 0; /* Expect: here */
        }
}

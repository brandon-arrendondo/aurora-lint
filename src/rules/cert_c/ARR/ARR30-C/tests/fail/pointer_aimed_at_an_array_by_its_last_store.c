/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A pointer is the array its last store aimed it at
 * Expect: count=3
 *
 * A pointer stored twice is the array of the later store until something
 * may store it again, and a file-scope pointer initialized with an array
 * that no function stores is that array everywhere. A call does not
 * change a local pointer whose address the function never takes.
 */
void use(int *p);

int table[3];
int *cursor = table;

void last_store(void)
{
    int *d;
    int s10[10];
    int s20[20];
    d = s20;
    d = s10;
    for (int i = 0; i < 15; i++)
        d[i] = 0; /* Expect: here */
    use(s20);
}

void local_across_a_call(void)
{
    int small[3];
    int *q = small;
    use(small);
    for (int i = 0; i < 50; i++)
        q[i] = 0; /* Expect: here */
}

void file_scope_never_stored(void)
{
    cursor[5] = 0; /* Expect: here */
}

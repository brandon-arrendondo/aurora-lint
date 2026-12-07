/* Compiled only inside unit.c, after its twice(x). */
int next_id(int n)
{
    return twice(n++);
}

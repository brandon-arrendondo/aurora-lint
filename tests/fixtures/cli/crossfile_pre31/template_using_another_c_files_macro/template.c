/* A template nothing includes: nothing else gives twice a meaning, so the
 * file it is meant to join defines it. */
int next_id(int n)
{
    return twice(n++);
}

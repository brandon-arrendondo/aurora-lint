/* Another program in the tree makes the name a function, in a translation
 * unit part.c is not compiled in. */
int twice(int value)
{
    return value + value;
}

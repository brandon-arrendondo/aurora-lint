/*
 * Rule: ARR00-C
 * Source: synthetic
 * Status: PASS - an inner local that shadows a parameter is the local
 *
 * The block declares its own `n = 3`, so the subscript and the variable
 * length array inside it read the local, not the parameter `n`.
 */
void fill(int n, char *out)
{
    static char a[8];
    {
        int n = 3;
        char v[n];
        v[0] = 1;
        a[n] = v[0];
    }
    *out = a[0];
}

/* The file a port's template is pasted into defines the macro it uses. */
#define twice(x) ((x) + (x))

int core_entry(int n)
{
    return twice(n);
}

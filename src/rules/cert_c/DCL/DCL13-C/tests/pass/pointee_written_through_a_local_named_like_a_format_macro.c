/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - A local or parameter named like a format macro is no literal
 *
 * A local or parameter spelled like an object-like macro of a string
 * literal is that object where it is in scope, not the macro: the format
 * it holds is not known, so it may give the argument `%n`. The macro is
 * defined after the functions, as another file's macro would be, so that
 * the file still compiles.
 */

extern int printf(const char *format, ...);

void shadowed(int *n)
{
    const char *FMT = "%n";
    printf(FMT, n);
}

void shadowed_by_a_parameter(int *n, const char *FMT)
{
    printf(FMT, n);
}

#define FMT "%s"

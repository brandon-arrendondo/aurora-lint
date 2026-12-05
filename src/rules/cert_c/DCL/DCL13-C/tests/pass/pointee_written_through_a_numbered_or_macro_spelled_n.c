/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - The format may store through the pointer
 *
 * `%1$n` stores through the argument it numbers. A format macro that is
 * `%n` in one build stores through its argument in that build. In a
 * format that numbers its conversions, an argument none of them names is
 * not known to be read. A project's own macro of a printf name is a
 * wrapper, read by what it calls.
 */

extern int printf(const char *format, ...);
int log_line(const char *format, ...);
#define fprintf(stream, ...) log_line(__VA_ARGS__)

#define FMT_N "%n"
#ifdef VERBOSE
#define COUNT_FMT "%s"
#else
#define COUNT_FMT "%n"
#endif

void numbered(int *a, const char *b)
{
    printf("%2$s%1$n", a, b);
}

void spelled(int *n)
{
    printf(FMT_N, n);
}

void per_build(int *n)
{
    printf(COUNT_FMT, n);
}

void unnamed(const char *a, char *b)
{
    printf("%1$s", a, b);
}

void wrapped(char *s)
{
    fprintf(0, "%s", s);
}

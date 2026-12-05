/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - Only the printed pointee is reported, not the stream
 * Expect: count=4
 *
 * The stream a printf-family call writes to is written, but what the
 * call prints through `%s`, and the format `vfprintf` reads, are only
 * read, directly or through a macro that forwards its arguments.
 */

typedef struct FILE FILE;
typedef __builtin_va_list va_list;
extern int fprintf(FILE *stream, const char *format, ...);
extern int vfprintf(FILE *stream, const char *format, va_list ap);

#define FP(f, ...) fprintf(f, __VA_ARGS__)
#define FPV(...) fprintf(__VA_ARGS__)

void direct(FILE *fp, char *s)
{
    fprintf(fp, "%s\n", s);
}

void by_a_named_parameter(FILE *fp, char *s)
{
    FP(fp, "%s\n", s);
}

void among_the_forwarded_arguments(FILE *fp, char *s)
{
    FPV(fp, "%s\n", s);
}

void with_a_list(FILE *fp, char *fmt, va_list ap)
{
    vfprintf(fp, fmt, ap);
}

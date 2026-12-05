/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - Printing to a stream writes the stream
 *
 * Output changes the `FILE` object a stream names: its position, its
 * buffer and its error state. A stream handed to `fprintf` or `vfprintf`,
 * directly or through a macro that forwards its arguments, is written, so
 * a `const FILE *` could not be passed.
 */

typedef struct FILE FILE;
typedef __builtin_va_list va_list;
extern int fprintf(FILE *stream, const char *format, ...);
extern int vfprintf(FILE *stream, const char *format, va_list ap);

#define FP(f, ...) fprintf(f, __VA_ARGS__)
#define FPV(...) fprintf(__VA_ARGS__)
#define VFP(f, fmt, ap) vfprintf(f, fmt, ap)

void direct(FILE *fp)
{
    fprintf(fp, "x\n");
}

void by_a_named_parameter(FILE *fp)
{
    FP(fp, "x\n");
}

void among_the_forwarded_arguments(FILE *fp)
{
    FPV(fp, "x\n");
}

void with_a_list(FILE *fp, const char *fmt, va_list ap)
{
    vfprintf(fp, fmt, ap);
}

void with_a_list_through_a_macro(FILE *fp, const char *fmt, va_list ap)
{
    VFP(fp, fmt, ap);
}

/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - The format a macro is handed may store through the pointer
 *
 * A macro that hands its arguments on to the printf family with the
 * format among them stores through whichever argument the call's format
 * gives `%n`, and through any argument of a format that is no literal. A
 * macro whose body pastes a callee's name together
 * (`cas_##bits(dst, ...)`) does what is unknown with what it passes it.
 */

typedef struct FILE FILE;
extern FILE *stderr;
extern int printf(const char *format, ...);
extern int fprintf(FILE *stream, const char *format, ...);
extern int snprintf(char *s, unsigned long n, const char *format, ...);

#define DBG(...) fprintf(stderr, __VA_ARGS__)
#define LOG(fmt, ...) printf(fmt, __VA_ARGS__)
#define P(...) printf(__VA_ARGS__)
#define ERR(...) { char buf_[64]; snprintf(buf_, sizeof(buf_), __VA_ARGS__); }

void not_a_literal(const char *f, int *n)
{
    DBG(f, n);
}

void counted(int *n)
{
    DBG("%n", n);
}

void counted_after_a_number(int *n)
{
    P("%d%n", 1, n);
}

void counted_by_name(int *n)
{
    LOG("%n", n);
}

void counted_into_a_buffer(int *n)
{
    ERR("x %n", n);
}

typedef unsigned char u8;
u8 cas_8(volatile u8 *dst, u8 expected, u8 replacement);
#define FETCH_AND(bits, dst, src) \
    u8 old_; \
    do { old_ = *(dst); } while (cas_##bits(dst, old_, (u8)(old_ & (src))) != old_); \
    return old_

u8 fetch_and_8(volatile u8 *dst, u8 src)
{
    FETCH_AND(8, dst, src);
}

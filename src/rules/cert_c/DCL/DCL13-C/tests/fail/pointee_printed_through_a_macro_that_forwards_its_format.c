/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - The pointee is only printed by a macro handed the format
 * Expect: count=4
 *
 * A macro that hands its arguments on to the printf family, the format
 * among them (`fprintf(stderr, __VA_ARGS__)`) or as a named parameter
 * (`printf(fmt, __VA_ARGS__)`), is given the format at each call: the
 * call's literal says which conversion consumes each argument.
 */

typedef struct FILE FILE;
extern FILE *stderr;
extern int printf(const char *format, ...);
extern int fprintf(FILE *stream, const char *format, ...);
extern int snprintf(char *s, unsigned long n, const char *format, ...);

#define DBG(...) fprintf(stderr, __VA_ARGS__)
#define LOG(fmt, ...) printf(fmt, __VA_ARGS__)
#define LOG_OPT(fmt, ...) printf(fmt, ##__VA_ARGS__)
#define ERR(...) { char buf_[64]; snprintf(buf_, sizeof(buf_), __VA_ARGS__); }

void forwarded(char *s)
{
    DBG("%s\n", s);
}

void named(char *s)
{
    LOG("%s\n", s);
}

void pasted(int count, char *s)
{
    LOG_OPT("%d %s\n", count, s);
}

void into_a_buffer(char *s)
{
    ERR("x %s", s);
}

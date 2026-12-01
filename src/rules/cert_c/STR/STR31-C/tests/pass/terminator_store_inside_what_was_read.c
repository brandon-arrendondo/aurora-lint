/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - every terminator store's index is below the array's size
 *
 * A length `strlen`/`strcspn` measures in an array stops before its end.
 * `fread` returns at most the count asked for, here clamped one short of
 * the array. A copy loop whose condition bounds the index one short of the
 * array, as one conjunct of `&&`, exits with the index at most that
 * bound. A guard or a clamp before the store bounds the index too.
 */
#include <stdio.h>
#include <string.h>

void use(char *);

void strip_newline(FILE *f)
{
    char line[256];
    if (fgets(line, sizeof line, f) == NULL)
        line[0] = '\0';
    line[strcspn(line, "\n")] = '\0';
    use(line);
}

void read_clamped(FILE *f, size_t want)
{
    char buf[256];
    size_t ask = want < sizeof buf - 1 ? want : sizeof buf - 1;
    size_t got = fread(buf, 1, ask, f);
    buf[got] = '\0';
    use(buf);
}

void read_in_the_condition(FILE *f)
{
    char buf[64];
    size_t got;
    if ((got = fread(buf, 1, sizeof buf - 1, f)) > 0) {
        buf[got] = '\0';
        use(buf);
    }
}

void copy_for(const char *s)
{
    char out[512];
    size_t i = 0;
    for (; s[i] != '\0' && i < sizeof(out) - 1; ++i)
        out[i] = s[i];
    out[i] = '\0';
    use(out);
}

void guarded(size_t k)
{
    char out[8];
    if (k < sizeof out)
        out[k] = 0;
    use(out);
}

void clamped(size_t k)
{
    char out[8];
    if (k >= sizeof out)
        k = sizeof out - 1;
    out[k] = 0;
    use(out);
}

/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - The pointee is only printed, whatever spells the format
 * Expect: count=6
 *
 * A C library's fortified `#define printf(...)`, a call of a name
 * reserved to the implementation, is still the standard printf. A
 * format that numbers its conversions pairs each with the argument it
 * names. A format spelled through object-like macros of string literals
 * is a literal after preprocessing. An argument no conversion consumes is
 * evaluated and ignored. A prototype that ends in an attribute macro
 * still declares its pointer to const.
 */

extern int printf(const char *format, ...);
extern int __printf_chk(int flag, const char *format, ...);
#define printf(...) __printf_chk(1, __VA_ARGS__)

#define PFX "log: "
#define FMT_S "%s"
#define PRI_LONG "l" "d"
#define NOTHROW_ATTR __attribute__((__nothrow__))

extern long to_long(const char *nptr, char **endptr, int base) NOTHROW_ATTR;

void fortified(char *title) /* Expect: here */
{
    printf("%s\n", title);
}

void numbered(const char *a, char *b) /* Expect: here */
{
    printf("%2$s %1$s\n", a, b);
}

void prefixed(char *s) /* Expect: here */
{
    printf(PFX FMT_S "\n", s);
}

void spliced(char *s, long v) /* Expect: here */
{
    printf("%s=%" PRI_LONG "\n", s, v);
}

void surplus(char *s) /* Expect: here */
{
    printf("done\n", s);
}

long parsed(char *text) /* Expect: here */
{
    char *end;
    return to_long(text, &end, 10);
}

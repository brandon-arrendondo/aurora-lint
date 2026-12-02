/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: PASS - the index is bounded by its type, or clamped
 * Settings: data_model=lp64
 *
 * A length read into an `unsigned char` is at most 255, inside a 256-byte
 * array; a length a callee returned is clamped to `sizeof(tmp) - 1` when it
 * is not already below it. The value trace here does not read either, and
 * the subscript check it falls back on shows both inside the array. The
 * data model is pinned: under the ISO model an `unsigned char` may be
 * wider than 8 bits.
 */
#include <string.h>

int attr(const void *msg, const unsigned char **buf, size_t *len);
void use(char *);

void name_of_a_counted_length(const unsigned char *data)
{
    char str[256];
    unsigned char namelen = data[6];
    memcpy(str, &data[7], namelen);
    str[namelen] = '\0';
    use(str);
}

void clamped_length(const void *msg)
{
    char tmp[100];
    const unsigned char *buf;
    size_t len;
    if (attr(msg, &buf, &len) == 0) {
        if (len >= sizeof(tmp))
            len = sizeof(tmp) - 1;
        memcpy(tmp, buf, len);
        tmp[len] = '\0';
        use(tmp);
    }
}

/*
 * Rule: ARR38-C
 * Source: generic reduction
 * Status: PASS - Should NOT trigger ARR38-C violation
 *
 * With an element size of one byte, fread/fwrite's count is a byte count, so
 * a count taken from sizeof(buffer) is exactly the buffer's size. The element
 * size is the constant 1, sizeof of a character type, sizeof of an element of
 * a char array or pointer, or a variable initialized to one of those.
 */

#include <stdint.h>
#include <stdio.h>

void read_bytes(FILE *f) {
    char buf[64];
    unsigned char raw[32];
    uint8_t octets[16];
    const size_t one = 1;
    char *p = buf;
    size_t n = sizeof(buf);

    fread(buf, 1, sizeof(buf), f);
    fread(buf, sizeof(char), sizeof buf, f);
    fread(raw, sizeof(unsigned char), sizeof(raw), f);
    fread(raw, sizeof raw[0], sizeof(raw), f);
    fread(p, sizeof(*p), sizeof(buf), f);
    fread(octets, sizeof(uint8_t), sizeof(octets), f);
    fread(buf, one, sizeof(buf), f);
    fread(buf, (size_t)1, n, f);
}

void write_bytes(FILE *f, size_t len) {
    char out[128];
    size_t n = len < sizeof(out) ? len : sizeof(out);

    fwrite(out, 1, n, f);
    fwrite(out, 1, len < sizeof(out) ? len : sizeof(out), f);
}

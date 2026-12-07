/* Another tool's own get4, the same way. */
#define get4(x) (((x)[0] << 24) | ((x)[1] << 16) | ((x)[2] << 8) | (x)[3])

unsigned tool_b(const unsigned char *p)
{
    return get4(p + 4);
}

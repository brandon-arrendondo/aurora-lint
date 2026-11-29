/*
 * Rule: ARR00-C
 * Source: synthetic
 * Status: PASS - a returned array whose storage outlives the call
 *
 * A block-scope `static`, `extern` or thread-local array, and a file-scope
 * one, are not destroyed when the function returns (C11 6.2.4p3, p4), so
 * returning them leaves no dangling pointer. The last function's inner
 * `static` array shadows its automatic one, and is the one returned.
 */
static char file_buf[8];

char *block_static(void)
{
    static char a[8];
    a[0] = 0;
    return a;
}

char *block_extern(void)
{
    extern char ext_buf[8];
    return ext_buf;
}

char *thread_storage(void)
{
    static _Thread_local char t[8];
    return t;
}

char *file_scope(void)
{
    return file_buf;
}

char *inner_static_shadows(void)
{
    char a[8];
    a[0] = 0;
    {
        static char a[4];
        return a;
    }
}

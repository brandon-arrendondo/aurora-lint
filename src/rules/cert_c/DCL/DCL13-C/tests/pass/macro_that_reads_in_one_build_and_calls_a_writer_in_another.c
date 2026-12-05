/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - One build hands the argument to a function that may
 * write through it
 *
 * The trace macro only reads `conn` when verbose strings are disabled,
 * and hands it to `trace_infof`, which takes a pointer to non-const, in
 * every other build. `const` on `conn` would not compile there.
 */

struct conn { int state; char peer[64]; };

void trace_infof(struct conn *conn, const char *fmt, ...);

#ifdef DISABLE_VERBOSE_STRINGS
#define TRACE(conn, ...) ((void)(conn))
#else
#define TRACE(conn, ...) trace_infof(conn, __VA_ARGS__)
#endif

int connected(struct conn *conn)
{
    TRACE(conn, "state %d", conn->state);
    return conn->state == 2;
}

/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A member declared with a size per preprocessor arm is indexed within its arm's size
 *
 * `keycodes` is 256 entries in one arm and 512 in another, and each build
 * has only its own arm's. Each access sits under tests that select one
 * declaration and stays within that declaration's size: its arm's test
 * with every earlier arm's ruled out (`USE_WIN` without `USE_X11` or
 * `USE_WAYLAND`), a macro the file defines only under the first arm's
 * test (`HAVE_UNIX`), or the `#else` of the member's own test.
 */
#if defined(USE_X11) || defined(USE_WAYLAND)
#define HAVE_UNIX
#endif

struct state {
#if defined(USE_X11) || defined(USE_WAYLAND)
    int keycodes[256];
#elif defined(USE_WIN)
    int keycodes[512];
#elif defined(USE_MAC)
    int keycodes[128];
#endif
};

struct small {
#ifdef NARROW
    int k[4];
#else
    int k[8];
#endif
};

static struct state st;
static struct small sm;

#if defined(USE_WIN) && !defined(USE_X11) && !defined(USE_WAYLAND)
void init_win_keys(void)
{
    st.keycodes[0x153] = 1;
    st.keycodes[0x14F] = 2;
    st.keycodes[300] = 3;
}
#endif

#ifdef HAVE_UNIX
void init_unix_keys(void)
{
    st.keycodes[203] = 1;
    st.keycodes[0xC9] = 2;
}
#endif

#ifdef NARROW
void init_narrow(void)
{
    sm.k[3] = 1;
}
#else
void init_wide(void)
{
    sm.k[6] = 1;
}
#endif

/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: FAIL - A member declared with a size per preprocessor arm is indexed past its arm's size
 * Expect: count=5
 *
 * Each build has only its own arm's declaration. Under `#ifdef NARROW`
 * the member is four entries, whatever the `#else` arm declares, so
 * index 6 is past its end. An access no arm decides may be compiled with
 * the smallest declaration, so it is held to that one. And an index past
 * every declaration is past the end wherever it sits.
 */
struct state {
#if defined(USE_X11)
    int keycodes[256];
#elif defined(USE_WIN)
    int keycodes[512];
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

#ifdef NARROW
void init_narrow(void)
{
    sm.k[6] = 1; /* Expect: here */
}
#endif

void init_any(void)
{
    sm.k[6] = 1; /* Expect: here */
    st.keycodes[300] = 1; /* Expect: here */
}

#ifdef USE_WIN
void init_win_keys(void)
{
    st.keycodes[0x200] = 1; /* Expect: here */
    st.keycodes[600] = 2; /* Expect: here */
}
#endif

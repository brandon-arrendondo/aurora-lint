/*
 * Rule: EXP34-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger EXP34-C violation
 *
 * Each helper returns an array object, which decays to the address of its
 * first element, or that array plus an offset: a file-scope array, a
 * static local one, an `extern` one, or `table + i`. None can return NULL,
 * so each caller's dereference before its test is safe.
 */
struct entry { int key; };

static char buffer[64];
static struct entry table[16];
extern char shared[32];

static char *get_buffer(void) {
    return buffer;
}

static char *get_scratch(void) {
    static char scratch[16];
    return scratch;
}

static char *get_shared(void) {
    return (char *)shared;
}

static struct entry *entry_at(int i) {
    return table + i;
}

static struct entry *entry_before_end(void) {
    return table + 16 - 1;
}

int use_helpers(int i) {
    char *b = get_buffer();
    char *s = get_scratch();
    char *h = get_shared();
    struct entry *e = entry_at(i);
    struct entry *last = entry_before_end();
    b[0] = 'a';
    *s = 'b';
    *h = 'c';
    e->key = 1;
    if (!b || !s || !h || !e)
        return -1;
    return last->key;
}

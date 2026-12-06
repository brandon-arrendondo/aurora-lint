/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A loop proves its counter within the dimension
 *
 * Each bound resolves to a value no larger than the dimension: a constant,
 * a macro, the element count written out (`sizeof a / sizeof a[0]`), a
 * count clamped by the array's own `sizeof`, the length of a string held
 * in a smaller array (kept in a local whose every write stores it, too),
 * the length of the string in the very array indexed, the size of an
 * array of one-byte elements through a typedef, a count clamped to an
 * array's element count whatever its element type, an element count less
 * one, a count clamped by a conditional, or the count the buffer is
 * allocated with. The counter starts at zero, also where a comma list
 * initializes it, and only steps up; nothing but the loop writes it, an
 * address handed to a call before the loop being a write at that call
 * while the loop makes no call and stores through no pointer from
 * elsewhere that the callee's kept copy could be (a store into an array
 * object is through none). A count an early return has capped, by an
 * element-count macro too, bounds the loop. An access in the
 * condition is tested after the bound it stands behind. A character
 * constant no larger than 127, and a value a
 * conversion to `unsigned char` represents, index the table as they are.
 */
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define COUNT 3
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

int a3[3];
static unsigned char table[256];

size_t read_count(void);

void constant_bound(void)
{
    for (int i = 0; i < 3; i++)
        a3[i] = 0;
}

void macro_bound_unspaced(void)
{
    for (int i = 0; i<COUNT; i++)
        a3[i] = 0;
}

void inclusive_and_reversed(void)
{
    for (int i = 0; i <= 2; i++)
        a3[i] = 0;
    for (int i = 0; 3 > i; i++)
        a3[i] = 1;
}

void element_count_written_out(void)
{
    for (size_t i = 0; i < sizeof a3 / sizeof a3[0]; i++)
        a3[i] = 0;
    for (size_t i = 0; i < sizeof(a3) / sizeof(a3[0]); i++)
        a3[i] = 1;
}

void clamped_by_the_arrays_size(const char *src)
{
    char name[64];
    size_t len = read_count();
    if (len >= sizeof(name))
        len = sizeof(name) - 1;
    for (size_t i = 0; i < len; i++)
        name[i] = src[i];
    name[len] = '\0';
}

void copy_clamped(const char *src, size_t len)
{
    char out[16];
    if (len > sizeof(out))
        len = sizeof(out);
    for (size_t i = 0; i < len; i++)
        out[i] = src[i];
    (void)out;
}

void bounded_by_a_shorter_string(char *dst)
{
    char in[32];
    char out[64];
    strncpy(in, dst, sizeof in - 1);
    in[sizeof in - 1] = '\0';
    for (size_t w = 0; w < strlen(in); w++)
        out[w] = in[w];
    (void)out;
}

void bounded_by_the_allocated_count(int n)
{
    int st[4];
    int *a = st;
    if (n > 4)
        a = malloc(sizeof(int) * n);
    if (a == NULL)
        return;
    for (int i = 0; i < n; i++)
        a[i] = 0;
}

int tested_before_it_is_read(void)
{
    int i;
    for (i = 0; i < 3 && a3[i]; i++)
        ;
    return i;
}

int character_indexes(void)
{
    return table['a'] + table[(unsigned char)200] + table['\x7f'];
}

void length_kept_in_a_local(const char *src)
{
    const char *from;
    while (1) {
        from = src;
        break;
    }
    {
        size_t i, len;
        char dest[100];
        memset(dest, 'C', sizeof dest - 1);
        dest[sizeof dest - 1] = '\0';
        len = strlen(dest);
        for (i = 0; i < len; i++)
            dest[i] = from[0];
    }
}

void own_length_of_a_wide_string(void)
{
    size_t i;
    wchar_t *w = malloc(10 * sizeof(wchar_t));
    if (!w)
        return;
    wmemset(w, L'A', 9);
    w[9] = L'\0';
    for (i = 0; i < wcslen(w); i++)
        w[i] = L'x';
    free(w);
}

typedef unsigned char byte;

struct node {
    struct node *next;
    int refs;
};

void fetch_count(unsigned *count);

void byte_pad_through_a_typedef(void)
{
    byte pad[64];
    size_t i;
    for (i = 0; i < sizeof(pad); i++)
        pad[i] = 0x36;
    (void)pad;
}

void counted_through_the_first_element(void)
{
    long cells[9];
    size_t i;
    for (i = 0; i < sizeof(cells) / sizeof(*cells); i++)
        cells[i] = 0;
    (void)cells;
}

void count_less_one(const char *names[], size_t n)
{
    const char *picked[6];
    size_t i;
    for (i = 0; i < sizeof(picked) / sizeof(picked[0]) - 1 && i < n; i++)
        picked[i] = names[i];
    (void)picked;
}

void comma_initialized_counter(struct node *head)
{
    int refs[8];
    int i;
    struct node *p;
    for (i = 0, p = head; p && i < (int)(sizeof(refs) / sizeof(refs[0])); p = p->next, i++)
        p->refs = refs[i];
}

void clamped_by_a_conditional(unsigned char *out, unsigned long left)
{
    unsigned char block[16];
    unsigned long take, i;
    memset(block, 0, sizeof block);
    take = left > 16 ? 16 : left;
    for (i = 0; i < take; i++)
        out[i] ^= block[i];
}

void address_handed_out_before_the_loop(void)
{
    int cells[4];
    unsigned j;
    fetch_count(&j);
    for (j = 0; j < 4; j++)
        cells[j] = 0;
    (void)cells;
}

void address_handed_out_then_a_local_pointer_store(void)
{
    int cells[4];
    int *p = cells;
    unsigned j;
    fetch_count(&j);
    for (j = 0; j < 4; j++) {
        p[j] = 0;
        cells[j] = 1;
    }
    (void)cells;
}

unsigned long total_of_wide_cells(size_t want)
{
    long cells[16] = {1, 2, 3};
    unsigned long total = 0;
    if (want > sizeof(cells) / sizeof(cells[0]))
        want = sizeof(cells) / sizeof(cells[0]);
    for (size_t i = 0; i < want; i++)
        total += (unsigned long)cells[i];
    return total;
}

void address_handed_out_then_an_array_store(void)
{
    unsigned j;
    fetch_count(&j);
    for (j = 0; j < 3; j++)
        a3[j] = 0;
}

int capped_by_an_early_return(size_t n, const size_t *len)
{
    size_t l[6];
    size_t i;
    if (n > ARRAY_SIZE(l) - 1)
        return -1;
    for (i = 0; i < n; i++)
        l[i] = len[i];
    return (int)l[0];
}

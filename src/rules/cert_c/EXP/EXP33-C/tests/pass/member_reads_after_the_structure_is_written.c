/*
 * Rule: EXP33-C
 * Source: aurora-lint
 * Status: PASS - every member read was written, or the object was written whole
 *
 * Writing every member, an initializer (`= {0}`), memset or an assignment
 * of the whole structure leaves no member unwritten. A write to any member
 * of a union initializes its storage. A structure whose address, or a
 * member's, is taken may be written through the pointer; one handed to a
 * function-like macro, whole or by a member, may be written by it; and an
 * array member that decays to a pointer may be filled through it. A
 * member discarded with a cast to void is not read, and a member written
 * with the structure in parentheses (`(s).b = 2`), or with a member of it
 * in parentheses (`(s.in).x = 2`), is written, not read. A write nested in
 * an expression is a write all the same: in a call's or a macro's
 * argument, an initializer, a comma operand that comes before the read,
 * or a statement expression.
 *
 * An element of an array member written through parentheses
 * (`(s.arr)[0] = 1`, `(s).arr[0] = 1`) or a dereference (`*s.name = 0`,
 * `*(s.arr + 1) = 1`, `*(s.name + n - 1) = 0`, `*(1 + s.arr) = 1`, or
 * `*s.items[0].v = 1` into an array of structures) writes the member. A plain array filled in a loop
 * that may not run counts as written for an element read, and so does an
 * array member, however its writes join.
 *
 * The members of an anonymous union share storage, so a write to one
 * covers a read of another. An array member used whole decays to a
 * pointer, as a plain array handed to a call does, so it is not read
 * there. A write and a read under the same #ifdef guard are in the same
 * builds, and the operand of typeof is not evaluated.
 *
 * Where `#if` arms define a structure differently, a member shares
 * storage if it does in any of them. A block's own definition of a tag
 * does not change what the tag names in another function. An array
 * member of a nested structure decays like one of the structure itself,
 * and one handed on whole may be filled through the pointer before an
 * element of it is read. A member of an array typedef, or of a type name
 * whose definition is not read, may be an array that decays. A structure
 * whose definition is in nothing the file can see is tracked whole, so
 * its members are not told apart. A name the definitions do not declare
 * as a member (a macro for a member path) is not checked by member, and a
 * write through one writes the structure whole. So is a name one build
 * declares and another defines, in the structure's body, as a macro for
 * a path below another member, or one a macro renames after the
 * definition.
 */

#include <string.h>

struct pair {
    int first;
    int second;
};

typedef struct {
    int first;
    int second;
} pair_t;

union bits {
    short narrow;
    int wide;
};

struct buffer {
    int length;
    int data[4];
};

#define SET_SECOND(x) ((x).second = 2)

void fill(struct pair *p);

int every_member(void)
{
    pair_t p;
    p.first = 1;
    p.second = 2;
    return p.first + p.second;
}

int both_branches(int c)
{
    struct pair p;
    p.first = 1;
    if (c) {
        p.second = 2;
    } else {
        p.second = 3;
    }
    return p.second;
}

int zero_initialized(void)
{
    struct pair p = {0};
    p.first = 1;
    return p.second;
}

int cleared_after(void)
{
    struct pair p;
    p.first = 1;
    memset(&p, 0, sizeof p);
    return p.second;
}

int assigned_whole(void)
{
    struct pair p;
    struct pair q = {1, 2};
    p.first = 1;
    p = q;
    return p.second;
}

int union_member(void)
{
    union bits u;
    u.narrow = 1;
    return u.wide;
}

int through_a_pointer(void)
{
    struct pair p;
    struct pair *alias = &p;
    p.first = 1;
    alias->second = 2;
    return p.second;
}

int through_a_member_pointer(void)
{
    struct pair p;
    int *second = &p.second;
    p.first = 1;
    *second = 2;
    return p.second;
}

int handed_to_a_function(void)
{
    struct pair p;
    p.first = 1;
    fill(&p);
    return p.second;
}

int written_by_a_macro(void)
{
    struct pair p;
    p.first = 1;
    SET_SECOND(p);
    return p.second;
}

int filled_through_a_decayed_array(const int *src)
{
    struct buffer b;
    b.length = 4;
    memcpy(b.data, src, sizeof b.data);
    return b.data[1];
}

int discarded(void)
{
    struct pair p;
    p.first = 1;
    (void)p.second;
    return p.first;
}

struct tagged {
    int tag;
    union {
        int as_int;
        float as_float;
    };
};

float anonymous_union_member(void)
{
    struct tagged t;
    t.tag = 1;
    t.as_int = 5;
    return t.as_float;
}

void fill_buffer(int *out);

void array_member_handed_to_a_call(void)
{
    struct buffer b;
    b.length = 0;
    fill_buffer(b.data);
}

int *array_member_stored_in_a_pointer(void)
{
    struct buffer b;
    int *p;
    b.length = 0;
    p = b.data;
    return p;
}

int *array_member_initializes_a_pointer(void)
{
    struct buffer b;
    b.length = 0;
    int *p = b.data;
    return p;
}

int written_and_read_under_one_guard(void)
{
    struct pair p;
    int r = 0;
    p.first = 1;
#ifdef HAVE_SECOND
    p.second = 2;
#endif
#ifdef HAVE_SECOND
    r = p.second;
#endif
    return r + p.first;
}

int typeof_is_unevaluated(void)
{
    struct pair p;
    p.first = 1;
    __typeof__(p.second) copy = 0;
    return copy + p.first;
}

#ifdef WIDE_VALUES
struct variant {
    int kind;
    union {
        long as_long;
        double as_double;
    };
};
#else
struct variant {
    int kind;
    union {
        int as_long;
        float as_double;
    };
};
#endif

double union_partners_in_either_arm(void)
{
    struct variant v;
    v.kind = 1;
    v.as_long = 2;
    return v.as_double;
}

int block_local_definition(void)
{
    struct variant {
        int kind;
        int as_long;
    };
    struct variant v = {0};
    return v.as_long;
}

double file_definition_after_a_block_one(void)
{
    struct variant v;
    v.kind = 1;
    v.as_long = 2;
    return v.as_double;
}

struct holder {
    int flags;
    struct buffer inner;
};

void nested_array_member_handed_to_a_call(void)
{
    struct holder h;
    h.flags = 0;
    fill_buffer(h.inner.data);
}

int *nested_array_member_stored_in_a_pointer(void)
{
    struct holder h;
    int *p;
    h.flags = 0;
    p = h.inner.data;
    return p;
}

int nested_array_member_filled_then_read(void)
{
    struct holder h;
    h.flags = 0;
    fill_buffer(h.inner.data);
    return h.inner.data[0];
}

int nested_array_member_stored_then_read(void)
{
    struct holder h;
    int *p;
    h.flags = 0;
    p = h.inner.data;
    *p = 1;
    return h.inner.data[0];
}

typedef char name_t[16];
void fill_name(char *out);

struct named {
    int id;
    name_t name;
};

char array_typedef_member_filled_then_read(void)
{
    struct named n;
    n.id = 0;
    fill_name(n.name);
    return n.name[0];
}

char *array_typedef_member_stored_in_a_pointer(void)
{
    struct named n;
    char *p;
    n.id = 0;
    p = n.name;
    return p;
}

struct external {
    int id;
    ext_buf_t buf;
};

void external_type_member_handed_to_a_call(void)
{
    struct external e;
    e.id = 0;
    fill_name(e.buf);
}

int structure_defined_out_of_reach(void)
{
    struct defined_elsewhere s;
    s.first = 1;
    return s.second;
}

struct stamp {
    long sec;
    long nsec;
};

struct entry {
    struct stamp when;
    int kind;
    int pad;
};

/* Member names the structure does not declare: macros for a member path. */
#define when_sec when.sec
#define kind_alias kind

long member_read_through_a_macro_for_a_nested_member(void)
{
    struct entry e;
    e.when.sec = 1;
    e.when.nsec = 0;
    return e.when_sec;
}

int member_read_through_a_macro_for_a_written_member(void)
{
    struct entry e;
    e.kind = 1;
    return e.kind_alias;
}

int member_written_through_a_macro_then_read(void)
{
    struct entry e;
    e.kind_alias = 1;
    return e.kind;
}

/* One build declares the member; the other declares another member and
 * spells the name as a macro for a path below it. */
struct times {
    long sec;
    long nsec;
};

struct file_info {
    long size;
#ifdef USE_TIMES
    struct times mtim;
#define mtime mtim.sec
#else
    long mtime;
    long mtimensec;
#endif
};

long member_one_build_spells_as_a_macro_for_a_written_path(void)
{
    struct file_info f;
    f.mtim.sec = 1;
    f.mtim.nsec = 0;
    return f.mtime;
}

long member_written_and_read_through_a_build_s_macro(void)
{
    struct file_info f;
    f.mtime = 1;
    return f.mtime;
}

struct pair {
    int a;
    int b;
};

/* A macro defined after the structure renames a member. */
#define b a

int member_renamed_by_a_later_macro(void)
{
    struct pair p;
    p.a = 1;
    return p.b;
}

#undef b

#define SET_ONE(x) ((x) = 1)
#define CLEAR(x) memset(&(x), 0, sizeof(x))

int member_set_by_a_macro(void)
{
    struct pair p;
    p.first = 1;
    SET_ONE(p.second);
    return p.second;
}

int member_cleared_by_a_macro(void)
{
    struct pair p;
    p.first = 1;
    CLEAR(p.second);
    return p.second;
}

int member_written_through_parentheses(void)
{
    struct pair p;
    p.first = 1;
    (p).second = 2;
    return p.second;
}

int check_value(int value);
#define CHECK(e) do { if (!(e)) return -1; } while (0)
#define WRAP(e) e

int member_written_in_a_call_argument(void)
{
    pair_t p;
    p.first = 1;
    check_value(p.second = 3);
    return p.second;
}

int member_written_in_a_macro_argument(void)
{
    pair_t p;
    p.first = 1;
    CHECK(p.second = 3);
    WRAP(p.first = 4);
    return p.second + p.first;
}

int member_written_in_an_initializer(void)
{
    pair_t p;
    p.first = 1;
    int r = (p.second = check_value(2)) + 1;
    return r + p.second;
}

int member_written_before_a_comma(void)
{
    pair_t p;
    p.first = 1;
    return (p.second = 2, p.second);
}

int member_written_in_a_statement_expression(void)
{
    pair_t p;
    p.first = 1;
    ({ p.second = 2; });
    return p.second;
}

int nested_member_written_through_parentheses(void)
{
    struct holder h;
    h.flags = 0;
    (h.inner).length = 2;
    return h.inner.length;
}

struct record {
    int tag;
    int slots[4];
    char name[8];
};

int element_of_a_member_written_in_parentheses(void)
{
    struct record r;
    r.tag = 1;
    (r.slots)[0] = 1;
    return r.slots[0];
}

int element_written_with_the_structure_in_parentheses(void)
{
    struct record r;
    r.tag = 1;
    (r).slots[0] = 1;
    return r.slots[0];
}

size_t array_member_written_through_a_dereference(void)
{
    struct record r;
    r.tag = 1;
    *r.name = '\0';
    return strlen(r.name);
}

int array_member_written_through_an_offset(void)
{
    struct record r;
    r.tag = 1;
    *(r.slots + 1) = 1;
    return r.slots[1];
}

int array_member_written_in_parentheses_read_elsewhere(int i)
{
    struct record r;
    r.tag = 1;
    (r.slots)[i] = 1;
    return r.tag;
}

int array_member_filled_by_a_for_loop(void)
{
    struct record r;
    int i;
    r.tag = 1;
    for (i = 0; i < 4; i++)
        r.slots[i] = 0;
    return r.slots[2];
}

int array_member_filled_by_a_while_loop(void)
{
    struct record r;
    int i = 0;
    r.tag = 1;
    while (i < 4) {
        r.slots[i] = 0;
        i++;
    }
    return r.slots[3];
}

int trailing_byte_of_an_array_member_written_through_an_offset(int n)
{
    struct record r;
    r.tag = 1;
    *(r.name + n - 1) = 0;
    return r.name[n - 1];
}

int array_member_written_through_a_commuted_offset(void)
{
    struct record r;
    r.tag = 1;
    *(1 + r.slots) = 1;
    return r.slots[1];
}

int array_member_written_through_a_longer_offset(int n)
{
    struct record r;
    r.tag = 1;
    *(n + r.slots + 1) = 1;
    return r.slots[n + 1];
}

struct item {
    int key;
    int v[4];
};

struct shelf {
    int count;
    struct item items[2];
};

int element_of_an_array_of_structures_written_through_a_member(void)
{
    struct shelf s;
    s.count = 1;
    *s.items[0].v = 1;
    return s.items[0].v[0];
}

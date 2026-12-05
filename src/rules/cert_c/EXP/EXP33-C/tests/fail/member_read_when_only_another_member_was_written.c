/*
 * Rule: EXP33-C
 * Source: aurora-lint
 * Status: FAIL - reads a structure member no write covered
 * Expect: count=21
 *
 * A write to one member of a structure initializes that member, not the
 * others. Reading a member none of the writes covered on every path reads
 * an indeterminate value, whether the structure is declared with its tag
 * or a typedef name, anonymous or not, and whether the member is written
 * on only one path or only in one arm of the preprocessor. A typedef name
 * one arm makes a union and another a structure is read as the structure,
 * the build in which the read is a defect.
 * A member beside an anonymous union is its own storage, and an
 * element read from an array member no write covered reads an
 * indeterminate value.
 *
 * A structure a block defines again is read by that definition: one
 * without the anonymous union reads its members apart. A known reader
 * of a string reads the elements of an array member it is handed, and
 * a member of a nested structure is read like any other. A member whose
 * type is a scalar typedef or a standard integer alias is no array, so
 * using it whole reads it. A read through a macro naming a member does
 * not hide another member that no write covered, and a write through a
 * macro the structure's body defines covers only the members it can
 * stand for in some build. A read the same expression makes with no
 * sequence point after a write of the member may come before the write.
 * A store through a member that holds a pointer (`*h.slot = 1`, and
 * `*(1 + h.slot) = 1` with the offset first) reads the pointer, a member
 * in the offset of a store through an array member is read, and a write
 * in the operand of `sizeof` never runs.
 */

#include <stdio.h>
#include <string.h>

typedef struct {
    int first;
    int second;
} anonymous_pair;

struct named_pair {
    int first;
    int second;
};

struct outer {
    struct named_pair inner;
    int count;
};

#ifdef AS_UNION
typedef union {
    int first;
    int second;
} either_pair;
#else
typedef struct {
    int first;
    int second;
} either_pair;
#endif

int anonymous_typedef(void)
{
    anonymous_pair p;
    p.first = 1;
    return p.second; /* Expect: here */
}

void tagged(void)
{
    struct named_pair p;
    p.first = 1;
    printf("%d\n", p.second); /* Expect: here */
}

int written_on_one_path(int c)
{
    struct named_pair p;
    p.first = 1;
    if (c) {
        p.second = 2;
    }
    return p.second; /* Expect: here */
}

int written_in_one_arm(void)
{
    struct named_pair p;
    p.first = 1;
#ifdef HAVE_SECOND
    p.second = 2;
#endif
    return p.second; /* Expect: here */
}

int nested_member(void)
{
    struct outer o;
    o.inner.first = 1;
    return o.count; /* Expect: here */
}

int union_in_another_arm(void)
{
    either_pair p;
    p.first = 1;
    return p.second; /* Expect: here */
}

struct tagged {
    int tag;
    union {
        int as_int;
        float as_float;
    };
    int count;
};

int member_beside_an_anonymous_union(void)
{
    struct tagged t;
    t.as_int = 1;
    return t.count; /* Expect: here */
}

struct buffer {
    int length;
    int data[4];
};

int element_of_an_unwritten_array_member(void)
{
    struct buffer b;
    b.length = 0;
    return b.data[2]; /* Expect: here */
}

int block_redefines_the_structure(void)
{
    struct tagged {
        int as_int;
        int count;
    };
    struct tagged t;
    t.as_int = 1;
    return t.count; /* Expect: here */
}

struct named {
    int id;
    char name[16];
};

size_t array_member_handed_to_a_string_reader(void)
{
    struct named n;
    n.id = 1;
    return strlen(n.name); /* Expect: here */
}

struct holder {
    int flags;
    struct buffer inner;
};

int member_of_a_nested_structure(void)
{
    struct holder h;
    h.flags = 0;
    return h.inner.length; /* Expect: here */
}

size_t nested_array_member_handed_to_a_string_reader(void)
{
    struct holder h;
    h.flags = 0;
    return strlen((const char *)h.inner.data); /* Expect: here */
}

typedef unsigned int count_type;

struct tally {
    int open;
    count_type total;
    size_t length;
};

unsigned int scalar_typedef_member_read_whole(void)
{
    struct tally t;
    t.open = 1;
    return t.total + 1; /* Expect: here */
}

size_t standard_alias_member_read_whole(void)
{
    struct tally t;
    t.open = 1;
    return t.length * 2; /* Expect: here */
}

struct record {
    int kind;
    int pad;
};

#define kind_name kind

int declared_member_read_beside_a_macro_named_one(void)
{
    struct record r;
    r.kind = 1;
    return r.kind_name + r.pad; /* Expect: here */
}

struct stamp {
    long sec;
    long nsec;
};

struct stamped {
    long size;
#ifdef USE_STAMP
    struct stamp when;
#define stamp_sec when.sec
#else
    long stamp_sec;
#endif
};

long member_beside_a_body_macro_never_written(void)
{
    struct stamped s;
    s.stamp_sec = 1;
    return s.size; /* Expect: here */
}

int member_read_unsequenced_with_its_write(void)
{
    struct named_pair p;
    p.first = 1;
    return (p.second = 2) + p.second; /* Expect: here */
}

struct handle {
    int id;
    int *slot;
};

int pointer_member_read_to_store_through_it(void)
{
    struct handle h;
    h.id = 1;
    *h.slot = 1; /* Expect: here */
    return h.id;
}

int member_written_only_in_an_unevaluated_operand(void)
{
    struct named_pair p;
    p.first = 1;
    (void)sizeof(p.second = 2);
    return p.second; /* Expect: here */
}

int pointer_member_read_to_store_through_a_commuted_offset(void)
{
    struct handle h;
    h.id = 1;
    *(1 + h.slot) = 1; /* Expect: here */
    return h.id;
}

struct indexed {
    int base;
    int cells[4];
    int at;
};

int member_read_in_the_offset_of_an_element_store(void)
{
    struct indexed x;
    x.base = 1;
    *(x.cells + x.at) = 1; /* Expect: here */
    return x.base;
}

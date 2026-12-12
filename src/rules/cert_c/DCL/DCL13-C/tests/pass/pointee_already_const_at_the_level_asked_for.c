/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - The parameter's pointee type is already const
 *
 * DCL13-C asks for the type a pointer parameter points to to be
 * const-qualified. When the declaration already says so, through a
 * qualifier on the pointer level outside the parameter's own, an array
 * parameter's element type, or a typedef of a const type, there is
 * nothing left to ask for.
 */

struct T;

typedef void *const cvp;
typedef cvp cvp_again;
typedef void *const *cvpp;
typedef const int cint;

unsigned pointer_to_const_pointer(void *const *data, unsigned n)
{
    return n && data[0] != 0;
}

int deeper_levels(struct T *const *const *data)
{
    return data[0] != 0 && data[0][0] != 0;
}

int array_of_const_pointers(void *const data[], int n)
{
    return n > 0 && data[0] != 0;
}

int typedef_of_const_pointer(cvp *data)
{
    return data[0] != 0;
}

int typedef_of_a_typedef(cvp_again *data)
{
    return data[0] != 0;
}

int typedef_holds_the_pointer_level(cvpp data)
{
    return data[0] != 0;
}

int typedef_of_const_int(cint *p)
{
    return *p;
}

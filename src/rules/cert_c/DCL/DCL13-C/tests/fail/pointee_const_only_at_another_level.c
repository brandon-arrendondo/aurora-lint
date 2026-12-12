/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: FAIL - A const in the declaration qualifies something other
 * than the parameter's pointee
 * Expect: count=5
 *
 * The pointee of `void **const data` is `void *`: the const makes the
 * parameter itself read-only. In `void *const **data` the pointee is
 * `void *const *`, a pointer that is not const. A typedef of a plain
 * pointer leaves the pointee writable.
 */

typedef void *vp;
typedef void **vpp;

int pointer_to_pointer(void **data) /* Expect: here */
{
    return data[0] != 0;
}

int parameter_itself_const(void **const data) /* Expect: here */
{
    return data[0] != 0;
}

int const_two_levels_out(void *const **data) /* Expect: here */
{
    return data[0] != 0;
}

int typedef_of_plain_pointer(vp *data) /* Expect: here */
{
    return data[0] != 0;
}

int typedef_holds_both_levels(vpp data) /* Expect: here */
{
    return data[0] != 0;
}

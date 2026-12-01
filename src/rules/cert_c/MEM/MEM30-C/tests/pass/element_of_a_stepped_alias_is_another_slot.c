/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger MEM30-C violation
 * Description: Two pointers into one array of pointers, one stepped after
 * the copy: their elements of one index are different slots, so freeing
 * each of them once is no double free. A step of either pointer, written
 * as a postfix or prefix increment, on a local or a parameter, before or
 * after the first free, in either arm of a branch, or inside a macro
 * wherever the macro appears (a statement, a cast, a condition, a value, a
 * loop increment, a subscript, or inside another macro), and a slot reached
 * through `*q`. A step or a rebinding inside a subscript's array or index
 * counts too.
 */
#include <stdlib.h>

void copy_stepped_after(char **p) {
    char **q = p;
    q++;
    free(p[0]);
    free(q[0]);
}

void copy_stepped_by_prefix(char **p) {
    char **q = p;
    ++q;
    free(p[0]);
    free(q[0]);
}

void copy_stepped_after_the_first_free(char **p) {
    char **q = p;
    free(p[0]);
    q++;
    free(q[0]);
}

void copy_stepped_then_dereferenced(char **p) {
    char **q = p;
    q++;
    free(p[0]);
    free(*q);
}

void original_stepped(char **p) {
    char **q;
    q = p;
    p++;
    free(q[0]);
    free(p[0]);
}

void one_or_the_other_stepped_in_each_arm(char **p, int more) {
    char **q = p;
    if (more)
        p++;
    else
        q++;
    free(q[0]);
    free(p[0]);
}

#define STEP(x) ((x)++)
#define STEP_Q (q++)
#define BUMP(v) do { (v)++; } while (0)

void copy_stepped_by_a_function_like_macro(char **p) {
    char **q = p;
    STEP(q);
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_an_object_like_macro(char **p) {
    char **q = p;
    STEP_Q;
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_statement_macro(char **p) {
    char **q = p;
    BUMP(q);
    free(q[0]);
    free(p[0]);
}

void copy_handed_to_a_macro_defined_elsewhere(char **p) {
    char **q = p;
    NEXT_SLOT(q);
    free(q[0]);
    free(p[0]);
}

void copy_whose_address_a_call_is_handed(char **p, void (*advance)(char ***)) {
    char **q = p;
    advance(&q);
    free(q[0]);
    free(p[0]);
}

#define STEP_Q_AGAIN STEP_Q
#define NEXT_OF_Q (*q++)
#define STEP_Q_FN() (q++)
#define STEP_THROUGH_OBJECT() STEP_Q
#define STEP_THROUGH_FUNCTION() STEP_Q_FN()

void copy_stepped_by_a_macro_one_level_down(char **p) {
    char **q = p;
    STEP_Q_AGAIN;
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_macro_cast_to_void(char **p) {
    char **q = p;
    (void)STEP_Q;
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_macro_in_a_comma_expression(char **p) {
    char **q = p;
    STEP_Q, (void)0;
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_macro_in_a_condition(char **p) {
    char **q = p;
    if (STEP_Q) {
        p[1] = NULL;
    }
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_function_like_macro_through_an_object_like_one(char **p) {
    char **q = p;
    STEP_THROUGH_OBJECT();
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_function_like_macro_through_another(char **p) {
    char **q = p;
    STEP_THROUGH_FUNCTION();
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_macro_read_as_a_value(char **p) {
    char **q = p;
    char *first = NEXT_OF_Q;
    char *second;
    second = NEXT_OF_Q;
    (void)first;
    (void)second;
    free(q[0]);
    free(p[0]);
}

void copy_stepped_by_a_macro_as_a_loop_increment(char **p, int n) {
    char **q = p;
    for (int i = 0; i < n; i++, STEP_Q) {
    }
    free(q[0]);
    free(p[0]);
}

#define NEXT_Q (q++)

void copy_stepped_inside_a_subscript(char **p) {
    char **q = p;
    char *first = (q++)[0];
    (void)first;
    free(p[0]);
    free(q[0]);
}

void copy_stepped_by_a_macro_inside_an_index(char **p, int *a) {
    char **q = p;
    a[NEXT_Q != 0] = 1;
    free(p[0]);
    free(q[0]);
}

void copy_rebound_inside_an_index(char **p, char **r, int *a) {
    char **q = p;
    a[(q = r) != 0] = 1;
    free(p[0]);
    free(q[0]);
}

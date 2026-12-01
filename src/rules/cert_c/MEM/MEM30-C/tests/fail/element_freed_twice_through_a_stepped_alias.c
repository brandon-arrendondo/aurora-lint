/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: FAIL - Should trigger MEM30-C violation
 * Description: A step does not hide a slot freed before it, or a copy made
 * after it; a macro that only reads or tests the copy steps nothing, and
 * neither does a macro's name that only the preprocessor tests; and a macro
 * that steps the copy in one build only, whether the other build's
 * definition reads the copy or not, leaves the other build freeing the same
 * element twice.
 */
#include <stdlib.h>

void freed_before_the_copy_is_stepped(char **p) {
    char **q = p;
    free(p[0]);
    q++;
    free(p[0]); /* violation */
}

void copied_after_the_step(char **p) {
    char **q;
    p++;
    q = p;
    free(q[0]);
    free(p[0]); /* violation */
}

#define NOTE(x) ((void)(x))

void copy_only_read_by_a_macro(char **p) {
    char **q = p;
    NOTE(q);
    free(q[0]);
    free(p[0]); /* violation */
}

#ifdef STEP_IN_THIS_BUILD
#define STEP_ONE_BUILD(x) ((x)++)
#define STEP_Q_ONE_BUILD (q++)
#else
#define STEP_ONE_BUILD(x) ((void)(x))
#define STEP_Q_ONE_BUILD ((void)0)
#endif

void copy_stepped_by_a_function_like_macro_in_one_build(char **p) {
    char **q = p;
    STEP_ONE_BUILD(q);
    free(q[0]);
    free(p[0]); /* violation */
}

void copy_stepped_by_an_object_like_macro_in_one_build(char **p) {
    char **q = p;
    STEP_Q_ONE_BUILD;
    free(q[0]);
    free(p[0]); /* violation */
}

#ifdef STEP_IN_THIS_BUILD
#define STEP_Q_OR_READ_IT (q++)
#else
#define STEP_Q_OR_READ_IT ((void)q)
#endif

void copy_stepped_in_one_build_and_read_in_the_other(char **p) {
    char **q = p;
    STEP_Q_OR_READ_IT;
    free(q[0]);
    free(p[0]); /* violation */
}

#define Q_IS_SET (q != NULL)

void copy_only_tested_by_a_macro(char **p) {
    char **q = p;
    int set = Q_IS_SET;
    (void)set;
    free(q[0]);
    free(p[0]); /* violation */
}

#define STEP_Q_HERE (q++)

void copy_whose_step_macro_is_only_tested_by_the_preprocessor(char **p) {
    char **q = p;
#ifdef STEP_Q_HERE
    (void)0;
#endif
#if defined(STEP_Q_HERE)
    (void)0;
#endif
    free(q[0]);
    free(p[0]); /* violation */
}

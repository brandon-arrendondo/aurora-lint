/*
 * Rule: MEM30-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger MEM30-C violation
 * Description: An element freed once is refilled before it is freed
 * again, by a store that names it other than by its constant index: a
 * variable index, a loop of any kind or bound, a call handed the array or
 * the element's address, a copy over the array or the object holding it,
 * a store through another name for the array or through `*p`, or the
 * array pointer stepped to another element.
 */
#include <stdlib.h>
#include <string.h>

void get(char **slot);
void refill(char **slots);

struct holder {
    char *items[2];
};

void variable_index(size_t n, int i) {
    char *p[2];
    p[0] = malloc(n);
    free(p[0]);
    p[i] = malloc(n);
    free(p[0]);
}

void loop_with_variable_bound(size_t n, int count) {
    char *p[2];
    p[0] = malloc(n);
    free(p[0]);
    for (int k = 0; k < count; k++)
        p[k] = malloc(n);
    free(p[0]);
}

void loop_without_a_free(size_t n) {
    char *p[2];
    p[0] = malloc(n);
    free(p[0]);
    for (int k = 0; k < 2; k++)
        p[k] = malloc(n);
    free(p[0]);
}

void loop_of_seventeen(size_t n) {
    char *p[17];
    p[0] = malloc(n);
    free(p[0]);
    for (int k = 0; k < 17; k++) {
        p[k] = NULL;
        free(p[k]);
    }
    free(p[0]);
}

void while_loop(size_t n) {
    char *p[2];
    int k = 0;
    p[0] = malloc(n);
    free(p[0]);
    while (k < 2) {
        p[k] = malloc(n);
        k++;
    }
    free(p[0]);
}

void element_address_to_a_call(size_t n) {
    char *p[2];
    p[0] = malloc(n);
    free(p[0]);
    get(&p[0]);
    free(p[0]);
}

void array_to_a_call(size_t n) {
    char *p[2];
    p[0] = malloc(n);
    free(p[0]);
    refill(p);
    free(p[0]);
}

void copied_over(size_t n, char *const src[2]) {
    char *p[2];
    p[0] = malloc(n);
    free(p[0]);
    memcpy(p, src, sizeof p);
    free(p[0]);
}

void holder_copied_over(size_t n, const struct holder *src) {
    struct holder s;
    s.items[0] = malloc(n);
    free(s.items[0]);
    memcpy(&s, src, sizeof s);
    free(s.items[0]);
}

void through_another_name(size_t n) {
    char *p[2];
    char **q = p;
    p[0] = malloc(n);
    free(p[0]);
    q[0] = malloc(n);
    free(p[0]);
}

void through_a_dereference(char **p, size_t n) {
    p[0] = malloc(n);
    free(p[0]);
    *p = malloc(n);
    free(p[0]);
}

void stepped(char **p) {
    free(p[0]);
    p++;
    free(p[0]);
}

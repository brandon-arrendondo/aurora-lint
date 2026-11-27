/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: FAIL - Should trigger MEM30-C violation
 *
 * `destroy_container` frees `container->buffer` under `if (container &&
 * container->buffer)` and leaves the field dangling. The guard skips the
 * free only while there is nothing to free, so every call that can free
 * does, and the second `destroy_container(&container)` frees
 * `container.buffer` again. The same release through a pointer the caller
 * holds, and through a field of a field, is the same double free.
 */

#include <stdio.h>
#include <stdlib.h>

typedef struct {
    char *name;
} label_t;

typedef struct {
    int *buffer;
    size_t size;
    label_t *label;
} data_container_t;

void destroy_container(data_container_t *container) {
    if (container && container->buffer) {
        free(container->buffer);
    }
}

void destroy_label(data_container_t *container) {
    if (container != NULL && container->label != NULL && container->label->name != NULL)
        free(container->label->name);
}

int main(void) {
    data_container_t container;
    container.buffer = malloc(100 * sizeof(int));
    container.size = 100;

    if (container.buffer) {
        printf("Processing data...\n");
        destroy_container(&container);
        destroy_container(&container); /* Expect: here */
    }
    return 0;
}

void release_twice(data_container_t *held) {
    destroy_container(held);
    destroy_container(held); /* Expect: here */
}

void release_label_twice(data_container_t *held) {
    destroy_label(held);
    destroy_label(held); /* Expect: here */
}

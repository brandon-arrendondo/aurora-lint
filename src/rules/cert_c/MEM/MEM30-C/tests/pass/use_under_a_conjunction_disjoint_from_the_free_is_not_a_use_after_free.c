/*
 * Rule: MEM30-C
 * Source: testcases
 * Status: PASS - Should not trigger MEM30-C violation
 *
 * `p` is freed only when `rc != RC_OK`, and every later store and read of
 * it sits under `rc == RC_OK && ...`: on that arm the first conjunct
 * holds, so the free did not happen. The shape of sqlite's shared-memory
 * open on Windows, which frees the connection's object on the error path
 * and opens its lock handle only on success.
 */

#include <stdlib.h>

#define RC_OK 0

struct shm {
    int readonly;
    int handle;
};

int open_handle(int *readonly, int *handle);
void close_shared(struct shm *p);

int shm_open(struct shm *p, int rc, int shared_lock) {
    if (rc == RC_OK) {
        p->handle = -1;
    } else if (p) {
        free(p);
    }

    if (rc == RC_OK && shared_lock == 0) {
        p->readonly = 1;
        rc = open_handle(&p->readonly, &p->handle);
        if (rc != RC_OK) {
            close_shared(p);
        }
    }
    return rc;
}

int shm_open_nested(struct shm *p, int rc, int shared_lock, int verbose) {
    if (rc != RC_OK) {
        free(p);
    }
    if (verbose && (rc == RC_OK && shared_lock == 0)) {
        p->readonly = 0;
    }
    return rc;
}

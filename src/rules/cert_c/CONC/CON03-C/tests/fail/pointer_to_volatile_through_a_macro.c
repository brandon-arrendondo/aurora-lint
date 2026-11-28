/* Rule: CON03-C
 * Source: testcases
 * Status: FAIL - `VOLATILE_INT_PTR` declares a pointer to a volatile
 *         `int`: the pointer itself is an ordinary object
 */

#include <pthread.h>

#define VOLATILE_INT_PTR volatile int *

static int target;
static VOLATILE_INT_PTR cursor;

void *worker(void *arg) {
    cursor = &target;
    return arg;
}

int main(void) {
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    pthread_join(t, 0);
    return 0;
}

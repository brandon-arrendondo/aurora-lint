/* Rule: CON03-C
 * Source: testcases
 * Status: FAIL - `plain_count_t` names an unqualified `int`; the `_Atomic`
 *         and `volatile` typedefs beside it qualify only their own types
 */

#include <pthread.h>

typedef _Atomic int hit_count_t;
typedef volatile int stop_flag_t;
typedef int plain_count_t;

static hit_count_t hits;
static stop_flag_t stop;
static plain_count_t misses;

void *worker(void *arg) {
    hits++;
    misses++;
    stop = 1;
    return arg;
}

int main(void) {
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    pthread_join(t, 0);
    return 0;
}

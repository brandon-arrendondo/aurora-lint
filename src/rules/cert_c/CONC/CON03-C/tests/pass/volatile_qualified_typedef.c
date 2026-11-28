/* Rule: CON03-C
 * Source: testcases
 * Status: PASS - the typedef qualifies its type `volatile`, so the object
 *         declared with it is volatile, as one declared `volatile int`
 *         is
 */

#include <pthread.h>

typedef volatile int stop_flag_t;
typedef volatile unsigned long tick_count_t;

static stop_flag_t stop;
static tick_count_t ticks;

void *worker(void *arg) {
    while (!stop) {
        ticks++;
    }
    return arg;
}

int main(void) {
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    pthread_join(t, 0);
    return 0;
}

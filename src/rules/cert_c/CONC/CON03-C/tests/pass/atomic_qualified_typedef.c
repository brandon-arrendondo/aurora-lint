/* Rule: CON03-C
 * Source: testcases
 * Status: PASS - the typedefs qualify their types `_Atomic`, in both of
 *         C11's spellings (the qualifier and the `_Atomic(T)` specifier),
 *         so the objects declared with them are atomic
 */

#include <pthread.h>

typedef _Atomic int hit_count_t;
typedef _Atomic(unsigned long) byte_total_t;

static hit_count_t hits;
static byte_total_t bytes;

void *worker(void *arg) {
    hits++;
    bytes += 4;
    return arg;
}

int main(void) {
    pthread_t t;
    pthread_create(&t, 0, worker, 0);
    pthread_join(t, 0);
    return 0;
}

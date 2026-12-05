/*
 * Rule: CON37-C
 * Source: custom
 * Status: PASS - Should NOT trigger CON37-C violation
 *
 * The program is multithreaded, and its signal() is its own function in
 * every build that compiles the call: the whole file is one #ifdef arm,
 * holding both.
 */
#ifdef OWN_THREADS
#include <pthread.h>

typedef void (*handler_t)(int);

handler_t signal(int sig, handler_t handler) {
    (void)sig;
    return handler;
}

static void on_term(int sig) { (void)sig; }

static void *worker(void *arg) {
    (void)arg;
    return 0;
}

int main(void) {
    pthread_t t;
    signal(15, on_term);
    pthread_create(&t, 0, worker, 0);
    pthread_join(t, 0);
    return 0;
}
#endif

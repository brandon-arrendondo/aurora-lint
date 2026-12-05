/*
 * Rule: CON37-C
 * Source: custom
 * Status: PASS - Should not trigger CON37-C violation
 *
 * The program defines its own signal() under a condition on SHIM_LEVEL's
 * value. Whether some build leaves it out depends on what SHIM_LEVEL is set
 * to, which nothing here reads, so the call is left to the program's own
 * function, as for any definition no build is shown to lack.
 */
#include <pthread.h>
#include <signal.h>

#if SHIM_LEVEL > 2
typedef void (*handler_t)(int);
handler_t signal(int sig, handler_t handler) { (void)sig; return handler; }
#endif

static void on_term(int sig) { (void)sig; }

static void *worker(void *arg) {
    (void)arg;
    return 0;
}

int main(void) {
    pthread_t t;
    signal(SIGTERM, on_term);
    pthread_create(&t, 0, worker, 0);
    pthread_join(t, 0);
    return 0;
}

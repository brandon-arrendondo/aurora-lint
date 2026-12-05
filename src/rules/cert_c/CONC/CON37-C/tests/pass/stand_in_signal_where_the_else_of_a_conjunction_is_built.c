/*
 * Rule: CON37-C
 * Source: custom
 * Status: PASS - Should not trigger CON37-C violation
 *
 * The program defines its own signal() where NO_A is not defined, and again
 * where NO_B is not, and calls it in the #else of
 * defined(NO_A) && defined(NO_B). Every build compiling the call leaves one
 * of the flags undefined and links the program's own signal().
 */
#include <pthread.h>
#include <signal.h>

typedef void (*handler_t)(int);

#ifndef NO_A
handler_t signal(int sig, handler_t handler) { (void)sig; return handler; }
#endif
#ifndef NO_B
handler_t signal(int sig, handler_t handler) { (void)sig; return handler; }
#endif

#if defined(NO_A) && defined(NO_B)
#else
static volatile sig_atomic_t stop;

static void on_term(int sig) {
    (void)sig;
    stop = 1;
}

static void *poller(void *arg) {
    (void)arg;
    while (!stop) {
    }
    return 0;
}

int start(void) {
    pthread_t t;
    signal(SIGTERM, on_term);
    pthread_create(&t, 0, poller, 0);
    pthread_join(t, 0);
    return 0;
}
#endif

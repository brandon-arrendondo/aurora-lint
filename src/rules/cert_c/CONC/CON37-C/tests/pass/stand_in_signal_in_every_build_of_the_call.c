/*
 * Rule: CON37-C
 * Source: custom
 * Status: PASS - Should not trigger CON37-C violation
 *
 * The program defines its own signal() under USE_A and again under USE_B,
 * and calls it only under defined(USE_A) || defined(USE_B). Every build
 * that compiles the call defines one of them and links the program's own
 * signal(), so no build calls the standard one from a multithreaded
 * program. A build with neither flag lacks both definitions, but it does
 * not compile the call either.
 */
#include <pthread.h>
#include <signal.h>

typedef void (*handler_t)(int);

#ifdef USE_A
handler_t signal(int sig, handler_t handler) { (void)sig; return handler; }
#endif
#ifdef USE_B
handler_t signal(int sig, handler_t handler) { (void)sig; return handler; }
#endif

#if defined(USE_A) || defined(USE_B)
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

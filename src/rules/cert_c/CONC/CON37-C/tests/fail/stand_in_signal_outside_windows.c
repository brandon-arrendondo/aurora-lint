/*
 * Rule: CON37-C
 * Source: custom
 * Status: FAIL - Should trigger CON37-C violation
 * Expect: count=1
 *
 * The program's own signal() is defined only where _WIN32 is not. A
 * platform macro is no proof that the other arm is never built, so a
 * Windows build calls the standard signal() from a multithreaded program.
 */
#include <pthread.h>
#include <signal.h>

#ifndef _WIN32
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
    signal(SIGTERM, on_term); /* Expect: here */
    pthread_create(&t, 0, worker, 0);
    pthread_join(t, 0);
    return 0;
}

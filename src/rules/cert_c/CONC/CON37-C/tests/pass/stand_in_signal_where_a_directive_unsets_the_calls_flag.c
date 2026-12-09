/*
 * Rule: CON37-C
 * Source: custom
 * Status: PASS - Should not trigger CON37-C violation
 *
 * The file defines USE_SIG, then takes it back with #undef in every build
 * without B, and defines its own signal() only where B is defined. The
 * call sits under #ifdef USE_SIG, so every build that compiles it defines
 * B and links the program's own signal(). A build with USE_SIG defined and
 * B undefined does not exist: no -D undoes the file's own #undef.
 */
#include <pthread.h>
#include <signal.h>

typedef void (*handler_t)(int);

#define USE_SIG 1
#ifndef B
#undef USE_SIG
#else
handler_t signal(int sig, handler_t handler) { (void)sig; return handler; }
#endif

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

#ifdef USE_SIG
int start(void) {
    pthread_t t;
    signal(SIGTERM, on_term);
    pthread_create(&t, 0, poller, 0);
    pthread_join(t, 0);
    return 0;
}
#endif

/*
 * Rule: CON37-C
 * Source: custom
 * Status: PASS - Should not trigger CON37-C violation
 *
 * Without B the file defines NO_SIG; with B it defines its own signal().
 * The call sits under #ifndef NO_SIG, so every build that compiles it
 * defines B and links the program's own signal(). NO_SIG is set by the
 * file's own #define, not a build flag, so a build with neither B nor
 * NO_SIG does not exist.
 */
#include <pthread.h>
#include <signal.h>

typedef void (*handler_t)(int);

#ifndef B
#define NO_SIG 1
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

#ifndef NO_SIG
int start(void) {
    pthread_t t;
    signal(SIGTERM, on_term);
    pthread_create(&t, 0, poller, 0);
    pthread_join(t, 0);
    return 0;
}
#endif

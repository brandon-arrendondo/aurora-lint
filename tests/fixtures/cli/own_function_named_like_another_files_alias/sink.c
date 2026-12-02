#include <stdlib.h>
static int run(const char *c) { return c != 0; }
int sink(void) { return run(getenv("CMD")); }
#define run safe_run
static int run2(const char *c) { return c != 0; }
int sink2(void) { return run2(getenv("CMD")); }
int sink3(int (*run3)(const char *)) { return run3(getenv("CMD")); }

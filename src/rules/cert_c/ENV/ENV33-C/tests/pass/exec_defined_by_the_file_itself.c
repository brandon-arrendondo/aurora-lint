/*
 * Rule: ENV33-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger ENV33-C violation
 * Expect: default=clean strict=clean pedantic=clean
 *
 * The file defines its own execl, which logs its arguments: a call to it
 * starts no program, so no shell runs the command.
 */

#include <stdarg.h>
#include <stdio.h>

static int execl(const char *path, const char *arg, ...) {
  va_list ap;
  va_start(ap, arg);
  printf("%s %s\n", path, arg);
  va_end(ap);
  return 0;
}

void record(const char *cmd) {
  execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
}

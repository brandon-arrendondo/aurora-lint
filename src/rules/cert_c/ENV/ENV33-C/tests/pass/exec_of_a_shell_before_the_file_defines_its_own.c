/*
 * Rule: ENV33-C
 * Source: synthetic
 * Status: PASS under the default and strict presets; VIOLATION under pedantic
 * Expect: default=clean strict=clean pedantic=violation
 *
 * go stands for execl until the file undefines it and defines a function
 * go of its own. The call before the #undef starts a shell with -c and a
 * command: the later definition is not what it calls. The call after it
 * calls the file's own go.
 * CERT's text names system(), so only the pedantic policy reads these in
 * (env33_shell_exec_exempt).
 */

#include <unistd.h>

#define go execl

void before(const char *cmd) { go("/bin/sh", "sh", "-c", cmd, (char *)0); }

#undef go
static int go(const char *path, ...) { return path != 0; }

void after(const char *cmd) { go("/bin/sh", "sh", "-c", cmd, (char *)0); }

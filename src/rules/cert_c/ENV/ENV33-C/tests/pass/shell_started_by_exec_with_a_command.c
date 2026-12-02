/*
 * Rule: ENV33-C
 * Source: synthetic
 * Status: PASS under the default and strict presets; VIOLATION under pedantic
 * Expect: default=clean strict=clean pedantic=violation
 *
 * Each call starts a shell with -c and a command string, which the shell
 * runs as system() would: execl and execlp with the arguments in the call,
 * execv with an argument vector, posix_spawnp with a compound literal, a
 * shell named by a #define (in either arm of an #ifdef, whichever arm
 * comes first), combined options (-ec), options before -c and an option
 * that takes an argument (-o pipefail), bash's long options before -c
 * (--norc, --login, --rcfile and its file), a shell and -c both taken
 * from the same #ifdef arm, a #define that stands before the call, wide
 * string #defines (L"/bin/sh"), #defines with a trailing comment, the
 * library's execv after an #undef of a #define that renamed it, and
 * cmd.exe with /c or /k.
 * CERT's text names system(), so only the pedantic policy reads these in
 * (env33_shell_exec_exempt).
 */

#include <spawn.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>

#define SHELL_PATH "/usr/bin/bash"

#ifdef _WIN32
#define COMMAND_PROCESSOR "cmd.exe"
#define COMMAND_SWITCH "/c"
#else
#define COMMAND_PROCESSOR "/bin/sh"
#define COMMAND_SWITCH "-c"
#endif

extern char **environ;

void run_listed(const char *cmd) {
  execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
}

void run_found(const char *cmd) {
  execlp("dash", "dash", "-ec", cmd, (char *)0);
}

void run_vector(const char *cmd) {
  char *const argv[] = {"bash", "-c", (char *)cmd, NULL};
  execv(SHELL_PATH, argv);
}

void run_spawned(char *cmd) {
  pid_t pid;
  posix_spawnp(&pid, "zsh", NULL, NULL, (char *[]){"zsh", "-c", cmd, NULL}, environ);
}

void run_windows(const char *cmd) {
  execl("C:\\Windows\\System32\\cmd.exe", "cmd.exe", "/C", cmd, (char *)NULL);
}

void run_keeping_the_window(const char *cmd) {
  execl("cmd.exe", "cmd", "/K", cmd, (char *)NULL);
}

void run_options_first(const char *cmd) {
  execl("/bin/bash", "bash", "-o", "pipefail", "-e", "-c", cmd, (char *)NULL);
}

void run_either_platform(const char *cmd) {
  execl(COMMAND_PROCESSOR, COMMAND_PROCESSOR, COMMAND_SWITCH, cmd, (char *)NULL);
}

void run_after_long_options(const char *cmd) {
  execl("/bin/bash", "bash", "--norc", "--login", "-c", cmd, (char *)NULL);
}

void run_after_an_rc_file(const char *cmd) {
  execl("/bin/bash", "bash", "--rcfile", "/etc/shell.rc", "-c", cmd, (char *)NULL);
}

#ifdef USE_SHELL
#define RUNNER "/bin/sh"
#define RUNNER_SWITCH "-c"
#else
#define RUNNER "/usr/bin/awk"
#define RUNNER_SWITCH "-f"
#endif

void run_from_one_arm(const char *cmd) {
  execl(RUNNER, "runner", RUNNER_SWITCH, cmd, (char *)NULL);
}

#define LATE_SHELL "/bin/sh"

void run_after_the_definition(const char *cmd) {
  execl(LATE_SHELL, "sh", "-c", cmd, (char *)NULL);
}

#define WIDE_SHELL L"/bin/sh"
#define WIDE_SWITCH L"-c"

void run_wide_definitions(const char *cmd) {
  execl(WIDE_SHELL, "sh", WIDE_SWITCH, cmd, (char *)NULL);
}

#define execv run_vector
#undef execv

void run_the_library_execv_after_its_undef(const char *cmd) {
  char *const argv[] = {"sh", "-c", (char *)cmd, NULL};
  execv("/bin/sh", argv);
}

#define COMMENTED_SHELL "/bin/sh" /* the system shell */
#define COMMENTED_SWITCH "-c" // run a command

void run_definitions_with_trailing_comments(const char *cmd) {
  execl(COMMENTED_SHELL, "sh", COMMENTED_SWITCH, cmd, (char *)NULL);
}

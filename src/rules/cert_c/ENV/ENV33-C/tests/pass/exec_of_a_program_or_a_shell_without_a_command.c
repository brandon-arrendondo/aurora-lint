/*
 * Rule: ENV33-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger ENV33-C violation
 * Expect: default=clean strict=clean pedantic=clean
 *
 * No command processor runs a command string: the program is not a shell,
 * the shell runs a script file rather than -c, -c is the program's own
 * name or comes last with nothing after it, -c comes after the options
 * end (after --, or after the script operand, where it is the script's
 * own argument), the program is named in another case than a shell's,
 * -c is the file an --rcfile option takes, a program named cmd outside
 * Windows, a shell #define cancelled by #undef or replaced before the call,
 * or made only after it, a shell from one #ifdef arm and -c from the
 * other, which no build has together, a call inside the #else arm that
 * a shell #define in the #if arm never reaches, the callee spelled execl
 * is a function pointer the caller was handed, not execl, and a callee
 * spelled as a #define of execl or system that is #undef'd before the
 * call, or made only after it, is the file's own function.
 */

#include <stddef.h>
#include <unistd.h>

void run_program(const char *pattern, const char *file) {
  char *const argv[] = {"grep", "--", (char *)pattern, (char *)file, NULL};
  execv("/usr/bin/grep", argv);
}

void run_script(void) {
  execl("/bin/sh", "sh", "/usr/libexec/app/setup.sh", (char *)NULL);
}

void option_without_command(void) {
  execl("/bin/sh", "-c", (char *)NULL);
  execl("/bin/sh", "sh", "-c", (char *)NULL);
}

void option_after_the_options_end(const char *arg) {
  execl("/bin/sh", "sh", "--", "-c", arg, (char *)NULL);
  execl("/bin/sh", "sh", "/usr/libexec/app/setup.sh", "-c", arg, (char *)NULL);
}

void program_in_another_case(const char *cmd) {
  execl("/opt/app/bin/SH", "SH", "-c", cmd, (char *)NULL);
}

void through_a_pointer(int (*execl)(const char *, const char *, ...), const char *cmd) {
  execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
}

void rc_file_named_like_an_option(const char *cmd) {
  execl("/bin/bash", "bash", "--rcfile", "-c", cmd, (char *)NULL);
}

void a_program_named_cmd(const char *cmd) {
  execl("/usr/bin/cmd", "cmd", "/c", cmd, (char *)NULL);
}

#define HELPER "/bin/sh"
#undef HELPER
#define HELPER "/usr/bin/env"

void shell_definition_replaced(const char *cmd) {
  execl(HELPER, "env", "-c", cmd, (char *)NULL);
}

void defined_only_later(const char *cmd) {
  const char *LAUNCHER = "/usr/bin/true";
  execl(LAUNCHER, "true", "-c", cmd, (char *)NULL);
}

#define LAUNCHER "/bin/bash"

#ifdef USE_SHELL
#define TOOL "/bin/sh"
#define TOOL_SWITCH "-x"
#else
#define TOOL "/usr/bin/awk"
#define TOOL_SWITCH "-c"
#endif

void shell_and_switch_from_different_arms(const char *cmd) {
  execl(TOOL, "tool", TOOL_SWITCH, cmd, (char *)NULL);
}

#ifdef USE_SHELL
#define PROGRAM "/bin/sh"
#else
#define PROGRAM "/usr/bin/awk"

void call_in_the_arm_without_the_shell(const char *cmd) {
  execl(PROGRAM, "program", "-c", cmd, (char *)NULL);
}
#endif

#define go execl
#undef go
void go(const char *path, const char *arg0, const char *arg1, const char *arg2, char *end);

void own_function_after_the_alias_is_undefined(const char *cmd) {
  go("/bin/sh", "sh", "-c", cmd, (char *)NULL);
}

void later(const char *path, const char *arg0, const char *arg1, const char *arg2, char *end);

void own_function_called_before_the_alias(const char *cmd) {
  later("/bin/sh", "sh", "-c", cmd, (char *)NULL);
}

#define later execl

#define run system
#undef run
int run(const char *command);

void own_function_after_a_system_alias_is_undefined(const char *cmd) {
  run(cmd);
}

/*
 * Rule: ENV33-C
 * Source: custom
 * Status: FAIL - Should trigger ENV33-C violation
 * Description: RUN_CMD is `execl` in the USE_EXEC build and `system` in
 * every other. The other builds pass a string from the environment to
 * system(), which every preset reports. The exec arm comes first in the
 * file, and an `exec*` target must not hide the `system` one.
 */

#include <stdlib.h>
#include <unistd.h>

#ifdef USE_EXEC
#define RUN_CMD execl
#else
#define RUN_CMD system
#endif

void run_editor(void)
{
    const char *cmd = getenv("EDITOR");
    RUN_CMD(cmd);
}

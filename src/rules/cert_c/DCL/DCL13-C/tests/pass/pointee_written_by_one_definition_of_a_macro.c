/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - One build's definition of the macro may write through
 * the argument
 *
 * Under `USE_PLATFORM_DUP` the macro calls a function nothing declares,
 * which may write; every other build calls `strdup`, which reads. The
 * remedy, `const` on `cfg`, has to compile in every build, so the build
 * that may write decides.
 */

#include <string.h>

#ifdef USE_PLATFORM_DUP
#define dup_text(s) platform_dup(s)
#else
#define dup_text(s) strdup(s)
#endif

struct cfg { char name[32]; };

char *copy_name(struct cfg *cfg)
{
    return dup_text(cfg->name);
}

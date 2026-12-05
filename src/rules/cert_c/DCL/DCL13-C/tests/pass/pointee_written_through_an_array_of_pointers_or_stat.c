/*
 * Rule: DCL13-C
 * Source: synthetic
 * Status: PASS - Each callee may write what the pointer points to
 *
 * `const char *argv[]` declares a `const char **`: its pointee is a
 * `const char *` the callee may store to, as `set_first` does. `stat`
 * fills the structure its second argument points to. A `#define` that
 * spells a pointer to a pointer to const is not a pointer to const.
 */

#include <sys/stat.h>

#define NAME_LIST const char **

void set_first(const char *argv[])
{
    argv[0] = "first";
}

void fill_names(NAME_LIST names);

void reset_args(char **args)
{
    set_first((const char **)args);
}

void reset_names(char **names)
{
    fill_names((const char **)names);
}

int size_of(const char *path, struct stat *st)
{
    return stat(path, st);
}

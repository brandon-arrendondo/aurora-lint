/*
 * Rule: STR31-C
 * Source: synthetic
 * Status: FAIL - the store is one past the end of `path`, whose size the
 *         `sizeof` in its brackets reads from the earlier declaration
 *
 * Inside its own brackets `path` names the `extern` declaration before it,
 * sixteen elements, so the definition has sixteen too.
 */
extern char path[16];
char path[sizeof(path)];

void terminate(void)
{
    path[sizeof(path)] = '\0'; /* Expect: here */
}

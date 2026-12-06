/*
 * Rule: ARR30-C
 * Source: synthetic
 * Status: PASS - A pointer given another value after it was aimed at an array has no size
 *
 * A pointer aimed at an array is that array only until something else may
 * store it: a later store of another value, a store in one branch, a call
 * handed its address, a step, or, for a pointer declared outside the
 * function, any call. A file-scope pointer initialized with an array is
 * that array only where no function in the file stores it.
 */
#include <stdlib.h>

char *next_text(void);
void reset(char **q);

char file_buffer[10];
char *file_cursor = file_buffer;
char *shared;

void set_shared(void)
{
    shared = next_text();
}

int stored_again(int n)
{
    char buf[10];
    char *p = buf;
    p = next_text();
    int t = 0;
    for (int i = 0; i < n; i++)
        t += p[i];
    return t;
}

int stored_through_its_address(int n)
{
    char buf[10];
    char *p = buf;
    reset(&p);
    int t = 0;
    for (int i = 0; i < n; i++)
        t += p[i];
    return t;
}

int stored_in_one_branch(int k, int n)
{
    char buf[10];
    char *p = buf;
    if (k)
        p = next_text();
    int t = 0;
    for (int i = 0; i < n; i++)
        t += p[i];
    return t;
}

int stepped(int n)
{
    char buf[10];
    char *p = buf;
    while (*p)
        p++;
    int t = 0;
    for (int i = 0; i < n; i++)
        t += p[i];
    return t;
}

int file_scope_restored(int n)
{
    file_cursor = malloc(100);
    if (!file_cursor)
        return 0;
    int t = 0;
    for (int i = 0; i < 50; i++)
        t += file_cursor[i];
    return t + n;
}

int file_scope_read(void)
{
    return file_cursor[50];
}

int across_a_call(int n)
{
    shared = file_buffer;
    set_shared();
    int t = 0;
    for (int i = 0; i < n; i++)
        t += shared[i];
    return t;
}

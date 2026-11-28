/* Nine type names, each `int` in one build and `unsigned int` in the other,
 * all converted in one function: eighteen builds, past the sixteen one
 * function is checked in. */
#include <stddef.h>

#ifdef SIGNED_T1
#define T1 int
#else
#define T1 unsigned int
#endif
#ifdef SIGNED_T2
#define T2 int
#else
#define T2 unsigned int
#endif
#ifdef SIGNED_T3
#define T3 int
#else
#define T3 unsigned int
#endif
#ifdef SIGNED_T4
#define T4 int
#else
#define T4 unsigned int
#endif
#ifdef SIGNED_T5
#define T5 int
#else
#define T5 unsigned int
#endif
#ifdef SIGNED_T6
#define T6 int
#else
#define T6 unsigned int
#endif
#ifdef SIGNED_T7
#define T7 int
#else
#define T7 unsigned int
#endif
#ifdef SIGNED_T8
#define T8 int
#else
#define T8 unsigned int
#endif
#ifdef SIGNED_T9
#define T9 int
#else
#define T9 unsigned int
#endif

size_t widen_all(T1 a1, T2 a2, T3 a3, T4 a4, T5 a5, T6 a6, T7 a7, T8 a8, T9 a9)
{
    size_t s = 0;
    s += (size_t)a1;
    s += (size_t)a2;
    s += (size_t)a3;
    s += (size_t)a4;
    s += (size_t)a5;
    s += (size_t)a6;
    s += (size_t)a7;
    s += (size_t)a8;
    s += (size_t)a9;
    return s;
}

/*
 * Rule: INT31-C
 * Source: synthetic
 * Status: PASS - A Win32 type name has the sign the file's own #define gives it
 * Settings: data_model=lp64
 *
 * After `#define DWORD int` a `DWORD` is an int, so `(int)v` converts an
 * int to an int; reading the SDK's unsigned `DWORD` reported it as an
 * unsigned to signed conversion. `LONG` is `unsigned long` here, so
 * widening it to `unsigned long long` keeps its sign. A macro whose body
 * is a number (`#define WORD 16`) defines no type and is not read as one.
 *
 * Where more than one reading of a name is in force, each is a build, and
 * a conversion is silent only where every build that compiles it keeps the
 * sign. `UINT_T` is unsigned in both arms of its `#ifdef` / `#else`, so
 * widening it to `size_t` keeps its sign in either build. `ULONG` is `int`
 * only under `#ifdef SIGNED_ULONG`, and its use sits under
 * `#ifndef SIGNED_ULONG`: every build that compiles the use keeps the
 * SDK's unsigned `ULONG`, so widening it keeps its sign too. So does a
 * use under `#ifndef SIGNED_ULONG` inside a function declared outside any
 * conditional: the build the declaration reads `ULONG` as `int` in never
 * compiles the conversion.
 *
 * Two arms of one conditional are never compiled together, whatever the
 * condition tests, so a `#define` in one arm makes nothing in another:
 * `#if VER > 2` and its `#else`, an `||` or an `&&` condition and its
 * `#else`, and an `#ifdef` and its `#elif`. Nor does a `#define` under
 * `#ifdef WIDE_A` reach a use under `#if !defined(WIDE_B) &&
 * !defined(WIDE_A)`: whatever `WIDE_B` is, that condition is false
 * wherever `WIDE_A` is defined. Nor under `#if !defined(WIDE_A) &&
 * __has_include(<limits.h>)`, whatever the header search finds.
 *
 * A later `#define` or `#undef` of a name in a conditional arm ends the
 * earlier `#define` in every build that takes the arm: `QWORD` is `int`
 * until `#ifdef WIDE_QWORD` makes it `unsigned long`, so a use under
 * `#ifdef WIDE_QWORD` keeps its sign; and `ULONG64`, `int` until
 * `#ifdef NO_ULONG64` `#undef`s it, is the SDK's unsigned `ULONG64` again
 * under `#ifdef NO_ULONG64`, so widening it to `size_t` keeps its sign
 * there.
 */

#include <stddef.h>

#define DWORD int
#define LONG unsigned long
#define WORD 16

int same(DWORD v)
{
    return (int)v;
}

unsigned long long widen(LONG v)
{
    return (unsigned long long)v;
}

int width(void)
{
    return WORD;
}

#ifdef NARROW_UINT
#define UINT_T unsigned int
#else
#define UINT_T unsigned long
#endif

size_t either_width(UINT_T v)
{
    return (size_t)v;
}

#ifdef SIGNED_ULONG
#define ULONG int
#endif

#ifndef SIGNED_ULONG
size_t never_signed(ULONG v)
{
    return (size_t)v;
}
#endif

size_t declared_outside_the_build(ULONG v)
{
#ifndef SIGNED_ULONG
    return (size_t)v;
#else
    return 0;
#endif
}

#if VER > 2
#define DWORD_T int
#else
size_t in_the_else_arm(DWORD_T v)
{
    return (size_t)v;
}
#endif

#if defined(WIDE_A) || defined(WIDE_B)
#define WORD_T int
#else
size_t after_an_or(WORD_T v)
{
    return (size_t)v;
}
#endif

#if defined(WIDE_A) && defined(WIDE_B)
#define UINT int
#else
size_t after_an_and(UINT v)
{
    return (size_t)v;
}
#endif

#ifdef WIDE_A
#define USHORT int
#elif defined(WIDE_B)
size_t in_the_elif_arm(USHORT v)
{
    return (size_t)v;
}
#endif

#ifdef WIDE_A
#define DWORD32 int
#endif

#if !defined(WIDE_B) && !defined(WIDE_A)
size_t after_a_conjunction(DWORD32 v)
{
    return (size_t)v;
}
#endif

#if !defined(WIDE_A) && __has_include(<limits.h>)
size_t after_a_has_include(DWORD32 v)
{
    return (size_t)v;
}
#endif

#define QWORD int
#ifdef WIDE_QWORD
#undef QWORD
#define QWORD unsigned long
#endif

#ifdef WIDE_QWORD
size_t after_a_redefine(QWORD v)
{
    return (size_t)v;
}
#endif

#define ULONG64 int
#ifdef NO_ULONG64
#undef ULONG64
#endif

#ifdef NO_ULONG64
size_t after_an_undef(ULONG64 v)
{
    return (size_t)v;
}
#endif

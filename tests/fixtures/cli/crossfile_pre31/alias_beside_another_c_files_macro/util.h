#ifndef UTIL_H
#define UTIL_H

unsigned get4_fn(const unsigned char *p);

/* The library's name for its function: a call evaluates its argument once. */
#define get4 get4_fn

#endif

#ifndef STATIC_ABS_H
#define STATIC_ABS_H
static inline int abs(int v) { return v < 0 ? -(int)(unsigned)v : v; }
#endif

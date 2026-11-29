/* Array typedefs a header defines: rows of four (through a macro), rows of
 * eight pointers, a type defined differently in two arms, and rows of
 * eight. */
#define WIDTH 4
typedef int Grid[3][WIDTH];
typedef char *Names[3][8];
#ifdef WIDE
typedef int Arms[2][16];
#else
typedef int Arms[2][8];
#endif
typedef int Pair[2][8];

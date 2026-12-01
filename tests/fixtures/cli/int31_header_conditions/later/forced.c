#include <stddef.h>
#define DWORD int
#ifdef A1
#undef DWORD
#define DWORD int
#endif
#ifdef B1
#undef DWORD
#define DWORD int
#endif
#ifdef A2
#undef DWORD
#define DWORD int
#endif
#ifdef B2
#undef DWORD
#define DWORD int
#endif
#ifdef A3
#undef DWORD
#define DWORD int
#endif
#ifdef B3
#undef DWORD
#define DWORD int
#endif
#ifdef A4
#undef DWORD
#define DWORD int
#endif
#ifdef B4
#undef DWORD
#define DWORD int
#endif
#ifdef A5
#undef DWORD
#define DWORD int
#endif
#ifdef B5
#undef DWORD
#define DWORD int
#endif
#ifdef A6
#undef DWORD
#define DWORD int
#endif
#ifdef B6
#undef DWORD
#define DWORD int
#endif
#ifdef A7
#undef DWORD
#define DWORD int
#endif
#ifdef B7
#undef DWORD
#define DWORD int
#endif
#ifdef Z
#undef DWORD
#define DWORD unsigned long
#endif
#ifdef Z
size_t under_z(DWORD v) { return (size_t)v; }
#endif
size_t always(DWORD v) { return (size_t)v; }

/* ULONG_PTR is int unless WIDE_PTR makes it unsigned long, and UINT32 is
 * int unless NO_UINT32 undefines it. UINT16 is int. */
#define ULONG_PTR int
#ifdef WIDE_PTR
#undef ULONG_PTR
#define ULONG_PTR unsigned long
#endif
#define UINT32 int
#ifdef NO_UINT32
#undef UINT32
#endif
#define UINT16 int

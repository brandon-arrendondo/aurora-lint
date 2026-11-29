/* SOCKLEN is int on Windows and unsigned elsewhere. */
#ifdef _WIN32
#define SOCKLEN int
#else
#define SOCKLEN unsigned
#endif

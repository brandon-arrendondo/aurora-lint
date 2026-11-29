#include <stddef.h>
#include "sock.h"
#ifndef _WIN32
size_t posix_only(SOCKLEN v) { return (size_t)v; }
#endif
size_t every_platform(SOCKLEN v) { return (size_t)v; }

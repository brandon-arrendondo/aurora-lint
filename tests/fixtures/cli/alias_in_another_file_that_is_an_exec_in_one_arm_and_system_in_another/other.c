#include <stdlib.h>
#include <unistd.h>

#ifdef USE_EXEC
#define run execl
#else
#define run system
#endif

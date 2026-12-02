#include <stdlib.h>
#define run system
#define run2 system
#define run3 system
void other(void) { run(getenv("CMD")); run2(getenv("CMD")); run3(getenv("CMD")); }

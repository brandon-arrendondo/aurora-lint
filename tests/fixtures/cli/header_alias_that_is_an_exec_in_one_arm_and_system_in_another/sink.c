#include <stdlib.h>
#include "alias.h"

void start_editor(void) {
    run(getenv("EDITOR"));
}

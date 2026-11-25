#include "my_abs.h"
#undef abs
#include <stdlib.h>

int undo(int x) {
  return abs(x);
}

#include <stdlib.h>
#include "alias.h"

void undefined_only_after_the_call(void) {
    hrun(getenv("CMD"));
}

#ifdef UNIT_TEST
#undef hrun
int hrun(const char *);
#endif

void undefined_only_in_a_test_build(void) {
    hrun(getenv("CMD"));
}

#ifdef UNIT_TEST_DEFINED
#undef hrun
static int hrun(const char *c) { return c != 0; }
#endif

void a_mock_defined_only_in_a_test_build(void) {
    hrun(getenv("CMD"));
}

#ifdef UNIT_TEST_UNDEFINED
#undef hrun
void undefined_in_its_own_arm(void) {
    hrun(getenv("CMD"));
}
#endif

void the_header_alias_outside_those_arms(void) {
    hrun(getenv("CMD"));
}

#undef hrun
int hrun(const char *c) { return c != 0; }

void undefined_in_every_build(void) {
    hrun(getenv("CMD"));
}

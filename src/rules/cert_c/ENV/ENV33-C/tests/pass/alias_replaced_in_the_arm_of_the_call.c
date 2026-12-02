/*
 * Rule: ENV33-C
 * Source: synthetic
 * Status: PASS - Should NOT trigger ENV33-C violation
 * Expect: default=clean strict=clean pedantic=clean
 *
 * The file makes hrun stand for system, then a test build undefines it and
 * makes it stand for a mock. The calls inside that arm are compiled only in
 * the builds that take it, where the #undef has applied, so they call the
 * mock and never system.
 */

#include <stdlib.h>

#define hrun system

#ifdef UNIT_TEST
#undef hrun
#define hrun mock_hrun
static int mock_hrun(const char *c) { return c != 0; }
void test_runs_the_mock(void) { hrun(getenv("CMD")); }
#endif

#ifdef UNIT_TEST_UNDEFINED
#undef hrun
static int hrun(const char *c) { return c != 0; }
void test_runs_its_own(void) { hrun(getenv("CMD")); }
#endif
